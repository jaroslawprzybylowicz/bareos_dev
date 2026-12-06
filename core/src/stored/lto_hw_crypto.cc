/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2026-2026 Bareos GmbH & Co. KG

   This program is Free Software; you can redistribute it and/or
   modify it under the terms of version three of the GNU Affero General Public
   License as published by the Free Software Foundation and included
   in the file LICENSE.

   This program is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
   Affero General Public License for more details.

   You should have received a copy of the GNU Affero General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
   02110-1301, USA.
*/

#include "include/bareos.h"
#include "stored/lto_hw_crypto.h"
#include "stored/dev.h"
#include "stored/device_resource.h"

#include <openssl/crypto.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <vector>

#if !defined(HAVE_WIN32)
#  include <fcntl.h>
#  include <poll.h>
#  include <signal.h>
#  include <sys/mtio.h>
#  include <sys/socket.h>
#  include <sys/wait.h>
#  include <unistd.h>
#endif

namespace storagedaemon {

KeyManagerResult::~KeyManagerResult()
{
  OPENSSL_cleanse(raw_key.data(), raw_key.size());
}

std::optional<VolumeEncMode> TryParseVolumeEncMode(const char* str) noexcept
{
  if (!str || str[0] == '\0' || Bstrcasecmp(str, "inherit")) {
    return VolumeEncMode::kInherit;
  }
  if (Bstrcasecmp(str, "no") || Bstrcasecmp(str, "none")
      || Bstrcasecmp(str, "plain")) {
    return VolumeEncMode::kNo;
  }
  if (Bstrcasecmp(str, "hardware") || Bstrcasecmp(str, "yes")) {
    return VolumeEncMode::kHardware;
  }
  if (Bstrcasecmp(str, "hardwarestrong") || Bstrcasecmp(str, "strong")) {
    return VolumeEncMode::kHardwareStrong;
  }
  return std::nullopt;
}

VolumeEncMode ParseVolumeEncMode(const char* str) noexcept
{
  return TryParseVolumeEncMode(str).value_or(VolumeEncMode::kInherit);
}

void LtoHwEncState::Reset() noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  m_expected_mode = VolumeEncMode::kNo;
  m_active = false;
  m_read_only = false;
  m_state_known = false;
  m_expected_kic = 0;
  m_verified_epoch = 0;
  m_dirty_epoch++;
  m_guard_tripped.store(false);
}

const char* LtoHwEncState::ScsiTargetPath(Device* dev) const noexcept
{
  if (!dev) { return nullptr; }
  if (dev->device_resource && dev->device_resource->control_device
      && dev->device_resource->control_device[0] != '\0') {
    return dev->device_resource->control_device;
  }
  return dev->archive_device_string;
}

int LtoHwEncState::ScsiTargetFd(Device* dev) const noexcept
{
  if (!dev) { return -1; }
  // When a dedicated Control Device (/dev/sgX) is configured, pass fd=-1 so
  // do_scsi_cmd_page() opens the sg control device directly even if tape fd is
  // O_RDONLY or closed.
  if (dev->device_resource && dev->device_resource->control_device
      && dev->device_resource->control_device[0] != '\0') {
    return -1;
  }
  return dev->fd;
}

bool LtoHwEncState::FlushOsTapeBuffer(Device* dev)
{
  if (!dev || !dev->IsOpen() || !dev->IsTape()) { return true; }
#if defined(MTNOP) && !defined(HAVE_WIN32)
  mtop mt_com{};
  mt_com.mt_op = MTNOP;
  mt_com.mt_count = 1;
  if (dev->d_ioctl(dev->fd, MTIOCTOP, reinterpret_cast<char*>(&mt_com)) < 0) {
    Dmsg1(100, "LtoHwEncState: MTNOP flush failed on %s\n", dev->print_name());
    return false;
  }
#endif
  return true;
}

bool LtoHwEncState::ActivateKey(Device* dev,
                                std::span<const uint8_t, SPP_KEY_LENGTH> key,
                                VolumeEncMode mode,
                                bool read_only)
{
  if (!dev) { return false; }
  std::lock_guard<std::mutex> lock(m_mutex);
  FlushOsTapeBuffer(dev);

  uint8_t used_alg = m_alg_index;
  bool ckod_used = false;
  bool lock_used = false;
  if (!SetScsiEncryptionKeyEx(ScsiTargetFd(dev), ScsiTargetPath(dev), key,
                              m_alg_index, read_only, &used_alg, &ckod_used,
                              &lock_used)) {
    Emsg1(M_ERROR, 0, T_("Failed to load LTO hardware encryption key on %s.\n"),
          dev->print_name());
    return false;
  }
  if (!ckod_used) {
    Emsg1(M_WARNING, 0,
          T_("Drive %s rejected CKOD=1; loaded key with CKOD=0 fallback.\n"),
          dev->print_name());
  }

  ScsiEncryptionStatus st{};
  if (!QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st)
      || !st.valid) {
    Emsg1(M_ERROR, 0,
          T_("Failed to verify SPIN(0x0020) encryption status on %s.\n"),
          dev->print_name());
    return false;
  }
  const uint8_t want_em
      = read_only ? SPP_ENCR_MODE_DISABLE : SPP_ENCR_MODE_ENCRYPT;
  if (st.encryption_mode != want_em
      || st.decryption_mode == SPP_DECR_MODE_DISABLE) {
    Emsg3(M_ERROR, 0,
          T_("Drive %s encryption mode mismatch after SPOUT (EM=%u DM=%u).\n"),
          dev->print_name(), st.encryption_mode, st.decryption_mode);
    return false;
  }

  m_alg_index = used_alg;
  m_expected_mode = mode;
  m_active = true;
  m_read_only = read_only;
  m_expected_kic = st.key_instance_counter;
  m_state_known = true;
  m_verified_epoch = m_dirty_epoch;
  m_guard_tripped.store(false);
  dev->SetCryptoEnabled();
  return true;
}

bool LtoHwEncState::ClearKeyLocked(Device* dev)
{
  if (!dev) { return false; }
  FlushOsTapeBuffer(dev);

  const bool ok = ClearScsiEncryptionKeyEx(ScsiTargetFd(dev),
                                           ScsiTargetPath(dev), m_alg_index);
  if (!ok) {
    m_state_known = false;
    m_verified_epoch = 0;
    return false;
  }

  ScsiEncryptionStatus st{};
  if (QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st)
      && st.valid
      && (st.encryption_mode != SPP_ENCR_MODE_DISABLE
          || st.decryption_mode != SPP_DECR_MODE_DISABLE)) {
    Emsg3(M_ERROR, 0, T_("Drive %s did not clear encryption (EM=%u DM=%u).\n"),
          dev->print_name(), st.encryption_mode, st.decryption_mode);
    m_state_known = false;
    m_verified_epoch = 0;
    return false;
  }

  m_active = false;
  m_read_only = false;
  m_expected_kic = 0;
  m_state_known = true;
  m_verified_epoch = m_dirty_epoch;
  m_guard_tripped.store(false);
  dev->ClearCryptoEnabled();
  return true;
}

bool LtoHwEncState::ClearKey(Device* dev)
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return ClearKeyLocked(dev);
}

bool LtoHwEncState::ProbeAndClearStaleKey(Device* dev)
{
  if (!dev) { return true; }
  std::lock_guard<std::mutex> lock(m_mutex);
  ScsiEncryptionStatus st{};
  if (!QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st)
      || !st.valid) {
    // Non-crypto drive or virtual drive without SPIN 0x0020
    return !m_active && !IsHardwareEncMode(m_expected_mode);
  }
  if (st.encryption_mode != SPP_ENCR_MODE_DISABLE
      || st.decryption_mode != SPP_DECR_MODE_DISABLE) {
    if (st.algorithm_index != 0) { m_alg_index = st.algorithm_index; }
    return ClearKeyLocked(dev);
  }
  m_active = false;
  m_state_known = true;
  m_verified_epoch = m_dirty_epoch;
  dev->ClearCryptoEnabled();
  return true;
}

bool LtoHwEncState::VerifyForReuse(Device* dev)
{
  if (!dev) { return false; }
  std::lock_guard<std::mutex> lock(m_mutex);
  if (m_guard_tripped.load()) { return false; }

  const VolumeEncMode hdr_mode
      = LabelByteToVolumeEncMode(dev->VolHdr.VolEncryptedMode);
  const bool want_hw
      = IsHardwareEncMode(m_expected_mode) || IsHardwareEncMode(hdr_mode);
  const bool hw_managed
      = want_hw || m_active
        || (dev->device_resource
            && (dev->device_resource->encryption_key_manager_command
                || dev->device_resource->volume_encryption));
  if (dev->num_writers > 0 && m_state_known
      && m_verified_epoch == m_dirty_epoch) {
    // Another writer is actively streaming on dev->fd; rely on cached verified
    // state rather than issuing concurrent SG_IO mid-write.
    return want_hw ? (m_active && !m_read_only) : (!m_active || m_read_only);
  }

  if (!want_hw && !m_active) {
    ScsiEncryptionStatus st{};
    const bool ok
        = QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st);
    if (!ok || !st.valid) { return !hw_managed; }
    if (st.encryption_mode != SPP_ENCR_MODE_DISABLE) { return false; }
    return true;
  }

  ScsiEncryptionStatus st{};
  if (!QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st)
      || !st.valid) {
    return false;
  }
  if (st.encryption_mode != SPP_ENCR_MODE_ENCRYPT) { return false; }
  if (st.key_instance_counter != m_expected_kic) { return false; }
  m_verified_epoch = m_dirty_epoch;
  m_state_known = true;
  return true;
}

bool LtoHwEncState::VerifyBeforeWrite(Device* dev,
                                      std::span<const uint8_t> buf,
                                      bool in_ring_worker)
{
  if (!dev) { return true; }
  std::lock_guard<std::mutex> lock(m_mutex);
  if (m_guard_tripped.load()) {
    errno = EINVAL;
    return false;
  }

  const bool is_label_write
      = !in_ring_worker && dev->file == 0
        && (IsBb02VolumeLabelBlock(buf)
            || (buf.size() == 80 && dev->HasCap(CAP_CHECKLABELS)));

  const VolumeEncMode hdr_mode
      = LabelByteToVolumeEncMode(dev->VolHdr.VolEncryptedMode);
  const bool need_hw
      = !is_label_write
        && (IsHardwareEncMode(m_expected_mode) || IsHardwareEncMode(hdr_mode));
  const bool need_probe = !m_state_known || (m_verified_epoch != m_dirty_epoch);

  if (need_probe) {
    ScsiEncryptionStatus st{};
    if (QueryScsiEncryptionStatus(ScsiTargetFd(dev), ScsiTargetPath(dev), st)
        && st.valid) {
      if (is_label_write) {
        if (st.encryption_mode != SPP_ENCR_MODE_DISABLE) {
          m_guard_tripped.store(true);
          Emsg1(M_FATAL, 0,
                T_("[SF0208] Refusing encrypted Block 0 label write on %s.\n"),
                dev->print_name());
          errno = EINVAL;
          return false;
        }
      } else if (need_hw) {
        if (st.encryption_mode != SPP_ENCR_MODE_ENCRYPT) {
          m_guard_tripped.store(true);
          Emsg1(M_FATAL, 0,
                T_("[SF0209] Drive %s encryption disabled for HW-encrypted "
                   "volume; aborting write.\n"),
                dev->print_name());
          errno = EINVAL;
          return false;
        }
        if (m_active && st.key_instance_counter != m_expected_kic) {
          m_guard_tripped.store(true);
          Emsg3(M_FATAL, 0,
                T_("[SF0212] Drive %s KIC drift detected (expected=%u "
                   "actual=%u); aborting write.\n"),
                dev->print_name(), m_expected_kic, st.key_instance_counter);
          errno = EINVAL;
          return false;
        }
      } else {
        if (st.encryption_mode != SPP_ENCR_MODE_DISABLE) {
          m_guard_tripped.store(true);
          Emsg1(M_FATAL, 0,
                T_("[SF0210] Drive %s has active encryption key on plain "
                   "volume; aborting write.\n"),
                dev->print_name());
          errno = EINVAL;
          return false;
        }
      }
      m_state_known = true;
      m_verified_epoch = m_dirty_epoch;
      return true;
    }

    if (need_hw || m_active || IsHardwareEncMode(m_expected_mode)
        || (dev->device_resource
            && (dev->device_resource->encryption_key_manager_command
                || dev->device_resource->volume_encryption))) {
      m_guard_tripped.store(true);
      Emsg1(M_FATAL, 0,
            T_("[SF0211] Cannot verify SPIN(0x0020) encryption status on %s "
               "before write.\n"),
            dev->print_name());
      errno = EINVAL;
      return false;
    }
    return true;
  }

  // Fast-path when epoch already verified
  if (is_label_write && m_active && !m_read_only) {
    m_guard_tripped.store(true);
    Emsg1(M_FATAL, 0,
          T_("[SF0208] Refusing Block 0 label write while encryption active "
             "on %s.\n"),
          dev->print_name());
    errno = EINVAL;
    return false;
  }
  if (need_hw && (!m_active || m_read_only)) {
    m_guard_tripped.store(true);
    Emsg1(M_FATAL, 0,
          T_("[SF0209] Hardware encryption not active for data write on %s.\n"),
          dev->print_name());
    errno = EINVAL;
    return false;
  }
  if (!is_label_write && !need_hw && m_active && !m_read_only) {
    m_guard_tripped.store(true);
    Emsg1(M_FATAL, 0,
          T_("[SF0210] Hardware encryption unexpectedly active on plain volume "
             "on %s.\n"),
          dev->print_name());
    errno = EINVAL;
    return false;
  }
  return true;
}

bool ParseHexKey32(std::string_view hex,
                   std::array<uint8_t, SPP_KEY_LENGTH>& out) noexcept
{
  if (hex.size() != SPP_KEY_LENGTH * 2u) { return false; }
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return 10 + (c - 'a'); }
    if (c >= 'A' && c <= 'F') { return 10 + (c - 'A'); }
    return -1;
  };
  for (std::size_t i = 0; i < SPP_KEY_LENGTH; ++i) {
    const int hi = nibble(hex[i * 2u]);
    const int lo = nibble(hex[i * 2u + 1u]);
    if (hi < 0 || lo < 0) { return false; }
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

#if !defined(HAVE_WIN32)
static std::vector<std::string> SplitCommandLine(const char* cmd_line)
{
  std::vector<std::string> argv;
  if (!cmd_line) { return argv; }
  std::string cur;
  bool in_single = false;
  bool in_double = false;
  for (const char* p = cmd_line; *p; ++p) {
    if (*p == '\'' && !in_double) {
      in_single = !in_single;
    } else if (*p == '"' && !in_single) {
      in_double = !in_double;
    } else if ((*p == ' ' || *p == '\t') && !in_single && !in_double) {
      if (!cur.empty()) {
        argv.push_back(cur);
        cur.clear();
      }
    } else {
      cur.push_back(*p);
    }
  }
  if (!cur.empty()) { argv.push_back(cur); }
  return argv;
}

static bool RunKeyManagerSubprocess(const std::vector<std::string>& args,
                                    const std::string& stdin_payload,
                                    std::string& stdout_out,
                                    std::string& stderr_out)
{
  int in_pipe[2]{-1, -1};
  int out_pipe[2]{-1, -1};
  int err_pipe[2]{-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, in_pipe) != 0
      || pipe2(out_pipe, O_CLOEXEC) != 0 || pipe2(err_pipe, O_CLOEXEC) != 0) {
    if (in_pipe[0] >= 0) {
      close(in_pipe[0]);
      close(in_pipe[1]);
    }
    if (out_pipe[0] >= 0) {
      close(out_pipe[0]);
      close(out_pipe[1]);
    }
    if (err_pipe[0] >= 0) {
      close(err_pipe[0]);
      close(err_pipe[1]);
    }
    stderr_out = "pipe2()/socketpair() failed";
    return false;
  }

  const pid_t pid = fork();
  if (pid < 0) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[0]);
    close(err_pipe[1]);
    stderr_out = "fork() failed";
    return false;
  }

  if (pid == 0) {
    dup2(in_pipe[0], STDIN_FILENO);
    dup2(out_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[0]);
    close(err_pipe[1]);

    std::vector<char*> cargv;
    cargv.reserve(args.size() + 1);
    for (const auto& s : args) {
      cargv.push_back(const_cast<char*>(s.c_str()));
    }
    cargv.push_back(nullptr);
    execvp(cargv[0], cargv.data());
    _exit(127);
  }

  close(in_pipe[0]);
  close(out_pipe[1]);
  close(err_pipe[1]);

  if (!stdin_payload.empty()) {
    const char* p = stdin_payload.data();
    std::size_t rem = stdin_payload.size();
    while (rem > 0) {
      const ssize_t n = ::send(in_pipe[1], p, rem, MSG_NOSIGNAL);
      if (n < 0) {
        if (errno == EINTR) { continue; }
        break;
      }
      if (n == 0) { break; }
      p += n;
      rem -= static_cast<std::size_t>(n);
    }
  }
  shutdown(in_pipe[1], SHUT_WR);
  close(in_pipe[1]);

  // Drain stdout and stderr concurrently via poll() with a 120s deadline so
  // large stderr output cannot deadlock the child and hung GPG/YubiKey prompts
  // fail boundedly instead of stalling the SD forever.
  const auto deadline
      = std::chrono::steady_clock::now() + std::chrono::seconds(120);
  bool timed_out = false;
  struct pollfd fds[2]{};
  fds[0].fd = out_pipe[0];
  fds[0].events = POLLIN;
  fds[1].fd = err_pipe[0];
  fds[1].events = POLLIN;

  stdout_out.reserve(16384);
  char buf[1024];
  while (fds[0].fd >= 0 || fds[1].fd >= 0) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      timed_out = true;
      break;
    }
    const auto rem_ms
        = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count();
    const int prc
        = ::poll(fds, 2, static_cast<int>(std::min<int64_t>(rem_ms, 1000)));
    if (prc < 0) {
      if (errno == EINTR) { continue; }
      break;
    }
    if (prc == 0) { continue; }

    for (int i = 0; i < 2; ++i) {
      if (fds[i].fd < 0 || fds[i].revents == 0) { continue; }
      if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        const ssize_t n = ::read(fds[i].fd, buf, sizeof(buf));
        if (n > 0) {
          if (i == 0) {
            stdout_out.append(buf, static_cast<std::size_t>(n));
          } else {
            stderr_out.append(buf, static_cast<std::size_t>(n));
          }
        } else if (n == 0 || errno != EINTR) {
          close(fds[i].fd);
          fds[i].fd = -1;
        }
      }
    }
  }
  if (fds[0].fd >= 0) { close(fds[0].fd); }
  if (fds[1].fd >= 0) { close(fds[1].fd); }
  OPENSSL_cleanse(buf, sizeof(buf));

  if (timed_out) {
    ::kill(pid, SIGKILL);
    stderr_out = "Key manager subprocess timed out";
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

static bool ParseKeyManagerOutput(std::string_view stdout_text,
                                  KeyManagerResult& out)
{
  bool got_key = false;
  std::size_t pos = 0;
  while (pos < stdout_text.size()) {
    std::size_t nl = stdout_text.find('\n', pos);
    if (nl == std::string_view::npos) { nl = stdout_text.size(); }
    std::string_view line = stdout_text.substr(pos, nl - pos);
    pos = (nl < stdout_text.size()) ? (nl + 1) : stdout_text.size();
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.remove_suffix(1);
    }
    if (line.starts_with("KEY=")) {
      got_key = ParseHexKey32(line.substr(4), out.raw_key);
    } else if (line.starts_with("ENC_KEY=")) {
      out.enc_cipher_key.assign(line.substr(8));
    } else if (line.starts_with("MASTER_KEY_ID=")) {
      out.master_key_id.assign(line.substr(14));
    }
  }
  out.ok = got_key;
  if (!got_key) { out.error_msg = "Key manager did not return valid 32B KEY="; }
  return got_key;
}

bool InvokeKeyManagerLabel(const char* cmd_line,
                           const char* volume_name,
                           const char* pool_name,
                           KeyManagerResult& out)
{
#if defined(HAVE_WIN32)
  (void)cmd_line;
  (void)volume_name;
  (void)pool_name;
  out.error_msg = "Key manager subprocess not supported on Win32";
  return false;
#else
  auto args = SplitCommandLine(cmd_line);
  if (args.empty() || !volume_name || volume_name[0] == '\0') {
    out.error_msg = "Invalid key manager command or volume name";
    return false;
  }
  args.emplace_back("LABEL");
  args.emplace_back(volume_name);
  if (pool_name && pool_name[0] != '\0') { args.emplace_back(pool_name); }

  std::string stdout_text;
  std::string stderr_text;
  const bool ran = RunKeyManagerSubprocess(args, "", stdout_text, stderr_text);
  const bool parsed = ran && ParseKeyManagerOutput(stdout_text, out);
  OPENSSL_cleanse(stdout_text.data(), stdout_text.size());
  if (!parsed) {
    out.ok = false;
    if (out.error_msg.empty()) { out.error_msg = stderr_text; }
  }
  return parsed;
#endif
}

bool InvokeKeyManagerRead(const char* cmd_line,
                          const char* volume_name,
                          const char* enc_cipher_key,
                          const char* master_key_id,
                          KeyManagerResult& out)
{
#if defined(HAVE_WIN32)
  (void)cmd_line;
  (void)volume_name;
  (void)enc_cipher_key;
  (void)master_key_id;
  out.error_msg = "Key manager subprocess not supported on Win32";
  return false;
#else
  auto args = SplitCommandLine(cmd_line);
  if (args.empty() || !volume_name || volume_name[0] == '\0') {
    out.error_msg = "Invalid key manager command or volume name";
    return false;
  }
  args.emplace_back("READ");
  args.emplace_back(volume_name);

  std::string stdin_payload;
  if (enc_cipher_key && enc_cipher_key[0] != '\0') {
    stdin_payload += "ENC_KEY=";
    stdin_payload += enc_cipher_key;
    stdin_payload += "\n";
  }
  if (master_key_id && master_key_id[0] != '\0') {
    stdin_payload += "MASTER_KEY_ID=";
    stdin_payload += master_key_id;
    stdin_payload += "\n";
  }

  std::string stdout_text;
  std::string stderr_text;
  const bool ran
      = RunKeyManagerSubprocess(args, stdin_payload, stdout_text, stderr_text);
  const bool parsed = ran && ParseKeyManagerOutput(stdout_text, out);
  OPENSSL_cleanse(stdout_text.data(), stdout_text.size());
  if (!parsed) {
    out.ok = false;
    if (out.error_msg.empty()) { out.error_msg = stderr_text; }
  }
  return parsed;
#endif
}

}  // namespace storagedaemon
