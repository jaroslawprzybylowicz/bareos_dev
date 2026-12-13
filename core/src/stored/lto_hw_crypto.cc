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
#include "include/jcr.h"
#include "stored/lto_hw_crypto.h"
#include "lib/passphrase.h"
#include "stored/block.h"
#include "stored/dev.h"
#include "stored/device_control_record.h"
#include "stored/device_resource.h"
#include "stored/label.h"
#include "stored/record.h"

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
#  include <sys/syscall.h>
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
  const bool had_cached_rung = (m_preferred_spout_rung < 3u);
  if (!SetScsiEncryptionKeyEx(ScsiTargetFd(dev), ScsiTargetPath(dev), key,
                              m_alg_index, read_only, &used_alg, &ckod_used,
                              &lock_used, &m_preferred_spout_rung)) {
    Emsg1(M_ERROR, 0, T_("Failed to load LTO hardware encryption key on %s.\n"),
          dev->print_name());
    return false;
  }
  m_alg_index = used_alg;
  m_state_known = false;
  m_verified_epoch = 0;

  if (!ckod_used && !had_cached_rung) {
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
    if (!ClearKeyLocked(dev)) { m_guard_tripped.store(true); }
    return false;
  }
  const uint8_t want_em
      = read_only ? SPP_ENCR_MODE_DISABLE : SPP_ENCR_MODE_ENCRYPT;
  if (st.encryption_mode != want_em
      || st.decryption_mode == SPP_DECR_MODE_DISABLE) {
    Emsg3(M_ERROR, 0,
          T_("Drive %s encryption mode mismatch after SPOUT (EM=%u DM=%u).\n"),
          dev->print_name(), st.encryption_mode, st.decryption_mode);
    if (!ClearKeyLocked(dev)) { m_guard_tripped.store(true); }
    return false;
  }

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
            && dev->device_resource->IsHwCryptoConfigured());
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

  bool is_label_write = false;
  if (!in_ring_worker) {
    const bool ansi_labels = dev->UsesAnsiIbmLabels();
    const bool is_label_file
        = (dev->file == 0) || (ansi_labels && dev->file == 1);
    is_label_write
        = (is_label_file && dev->block_num == 0 && IsBb02VolumeLabelBlock(buf))
          || (buf.size() == kAnsiLabelSize && ansi_labels && !m_active
              && (!IsHardwareEncMode(m_expected_mode)
                  || (dev->file == 0 && dev->block_num == 0)));
  }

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
            && dev->device_resource->IsHwCryptoConfigured())) {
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
  static_assert(SPP_KEY_LENGTH == kScsiKeyByteLength);
  return DecodeHexKey32(hex, out);
}

std::vector<std::string> SplitKeyManagerCommandLine(const char* cmd_line)
{
  std::vector<std::string> argv;
  if (!cmd_line) { return argv; }
  std::string cur;
  bool has_token = false;
  bool in_single = false;
  bool in_double = false;
  for (const char* p = cmd_line; *p; ++p) {
    if (*p == '\'' && !in_double) {
      in_single = !in_single;
      has_token = true;
    } else if (*p == '"' && !in_single) {
      in_double = !in_double;
      has_token = true;
    } else if (*p == '\\' && !in_single && p[1] != '\0') {
      ++p;
      cur.push_back(*p);
      has_token = true;
    } else if ((*p == ' ' || *p == '\t') && !in_single && !in_double) {
      if (has_token) {
        argv.push_back(cur);
        cur.clear();
        has_token = false;
      }
    } else {
      cur.push_back(*p);
      has_token = true;
    }
  }
  if (in_single || in_double) {
    argv.clear();
    return argv;
  }
  if (has_token) { argv.push_back(cur); }
  return argv;
}

#if !defined(HAVE_WIN32)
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

  // Build argv before fork() so the child performs zero heap allocations
  // between fork() and execvp() (async-signal-safety in multithreaded SD).
  std::vector<char*> cargv;
  cargv.reserve(args.size() + 1);
  for (const auto& s : args) {
    cargv.push_back(const_cast<char*>(s.c_str()));
  }
  cargv.push_back(nullptr);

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
    auto bind_std_fd = [](int src_fd, int target_fd) {
      if (src_fd != target_fd) {
        dup2(src_fd, target_fd);
      } else {
        fcntl(target_fd, F_SETFD, 0);
      }
    };
    bind_std_fd(in_pipe[0], STDIN_FILENO);
    bind_std_fd(out_pipe[1], STDOUT_FILENO);
    bind_std_fd(err_pipe[1], STDERR_FILENO);
    // Close all fds >= 3 so inherited tape (/dev/nst*) and socket descriptors
    // cannot hold sibling drives EBUSY while key-manager/gpg/scdaemon runs.
    bool closed_all = false;
#  if defined(SYS_close_range)
    if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0) { closed_all = true; }
#  endif
    if (!closed_all) {
      long max_fd = sysconf(_SC_OPEN_MAX);
      if (max_fd < 0 || max_fd > 65536) { max_fd = 4096; }
      for (int fd = STDERR_FILENO + 1; fd < static_cast<int>(max_fd); ++fd) {
        close(fd);
      }
    }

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

  stdout_out.reserve(32768);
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
  auto args = SplitKeyManagerCommandLine(cmd_line);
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
  bool parsed = ran && ParseKeyManagerOutput(stdout_text, out);
  OPENSSL_cleanse(stdout_text.data(), stdout_text.size());
  if (parsed && out.enc_cipher_key.empty()) {
    parsed = false;
    out.error_msg
        = "Key manager LABEL did not return non-empty ENC_KEY= for Block 0 DR";
  }
  if (!parsed) {
    out.ok = false;
    OPENSSL_cleanse(out.raw_key.data(), out.raw_key.size());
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
  auto args = SplitKeyManagerCommandLine(cmd_line);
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
    OPENSSL_cleanse(out.raw_key.data(), out.raw_key.size());
    if (out.error_msg.empty()) { out.error_msg = stderr_text; }
  }
  return parsed;
#endif
}

bool LtoHwEncState::PrepareForLabelRead(DeviceControlRecord* dcr)
{
  if (!dcr || !dcr->dev) { return false; }
  Device* dev = dcr->dev;
  if (dev->device_resource && dev->device_resource->IsHwCryptoConfigured()) {
    if (!ProbeAndClearStaleKey(dev)) {
      if (dcr->jcr) {
        Mmsg(dcr->jcr->errmsg,
             T_("Failed to clear stale hardware encryption key on %s.\n"),
             dev->print_name());
      }
      return false;
    }
  }
  return true;
}

bool LtoHwEncState::OnVolumeLabelRead(DeviceControlRecord* dcr)
{
  if (!dcr || !dcr->dev) { return false; }
  Device* dev = dcr->dev;
  JobControlRecord* jcr = dcr->jcr;
  const VolumeEncMode vol_mode
      = LabelByteToVolumeEncMode(dev->VolHdr.VolEncryptedMode);
  if (dev->VolHdr.LabelType == VOL_LABEL && IsHardwareEncMode(vol_mode)) {
    const bool non_job_daemon_probe
        = jcr
          && (jcr->is_JobType(JT_SYSTEM)
              || (jcr->JobId == 0 && !jcr->is_JobType(JT_CONSOLE)));
    if (non_job_daemon_probe) {
      // Daemon startup CAP_AUTOMOUNT and non-job Director admin commands
      // (readlabel / update slots scan, mount, label/relabel pre-checks)
      // inspect cleartext Block 0 only; do not invoke the key manager or leave
      // an active key loaded before a real job (JobId > 0) or standalone CLI
      // tool (JT_CONSOLE) acquires the device.
      SetExpectedMode(vol_mode);
      return ProbeAndClearStaleKey(dev);
    }
    const char* km_cmd = dev->device_resource
                             ? dev->device_resource->encryption_key_manager_command
                             : nullptr;
    if (!km_cmd || km_cmd[0] == '\0') {
      if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Volume \"%s\" requires hardware encryption key manager "
                "(EncryptionKeyManagerCommand not set).\n"),
             dev->VolHdr.VolumeName);
      }
      return false;
    }
    KeyManagerResult km_res;
    if (!InvokeKeyManagerRead(km_cmd, dev->VolHdr.VolumeName,
                              dev->VolHdr.EncCipherKey,
                              dev->VolHdr.MasterKeyId, km_res)) {
      if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Key manager READ failed for Volume \"%s\": %s\n"),
             dev->VolHdr.VolumeName, km_res.error_msg.c_str());
      }
      return false;
    }
    const bool read_only = (dev->open_mode == DeviceMode::OPEN_READ_ONLY);
    if (!ActivateKey(dev, km_res.raw_key, vol_mode, read_only)) {
      if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Failed to activate hardware encryption key for Volume "
                "\"%s\".\n"),
             dev->VolHdr.VolumeName);
      }
      return false;
    }
  } else if (dev->device_resource
             && dev->device_resource->IsHwCryptoConfigured()) {
    SetExpectedMode(VolumeEncMode::kNo);
    if (!ProbeAndClearStaleKey(dev)) {
      if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Failed to clear stale hardware encryption key on %s.\n"),
             dev->print_name());
      }
      return false;
    }
  }
  return true;
}

bool LtoHwEncState::PrepareForVolumeLabelWrite(DeviceControlRecord* dcr,
                                               const char* vol_name,
                                               const char* pool_name,
                                               bool is_rewrite,
                                               bool recycle,
                                               KeyManagerResult* out_km,
                                               VolumeEncMode* out_mode,
                                               bool* out_activate)
{
  if (!dcr || !dcr->dev) { return false; }
  Device* dev = dcr->dev;
  JobControlRecord* jcr = dcr->jcr;
  if (out_activate) { *out_activate = false; }

  const auto parsed_dev_mode
      = dev->device_resource
            ? TryParseVolumeEncMode(dev->device_resource->volume_encryption)
            : std::optional<VolumeEncMode>{VolumeEncMode::kInherit};
  if (!parsed_dev_mode) {
    if (is_rewrite) {
      Jmsg(jcr, M_FATAL, 0,
           T_("Invalid VolumeEncryption setting \"%s\" on device %s.\n"),
           dev->device_resource->volume_encryption, dev->print_name());
    } else if (jcr) {
      Mmsg(jcr->errmsg,
           T_("Invalid VolumeEncryption setting \"%s\" on device %s.\n"),
           dev->device_resource->volume_encryption, dev->print_name());
    }
    return false;
  }

  const VolumeEncMode existing_mode
      = LabelByteToVolumeEncMode(dev->VolHdr.VolEncryptedMode);
  const VolumeEncMode target_mode
      = (is_rewrite && !recycle && IsHardwareEncMode(existing_mode))
            ? existing_mode
            : ResolveVolumeEncPolicy(*parsed_dev_mode);
  if (out_mode) { *out_mode = target_mode; }

  if (dev->device_resource && dev->device_resource->IsHwCryptoConfigured()) {
    if (!ClearKey(dev)) {
      if (is_rewrite) {
        Jmsg(jcr, M_FATAL, 0,
             T_("Failed to clear hardware encryption key before rewriting "
                "label on %s.\n"),
             dev->print_name());
      } else if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Failed to clear hardware encryption key before labeling %s.\n"),
             dev->print_name());
      }
      return false;
    }
    SetExpectedMode(VolumeEncMode::kNo);
  }

  if (IsHardwareEncMode(target_mode)) {
    const char* km_cmd = dev->device_resource
                             ? dev->device_resource->encryption_key_manager_command
                             : nullptr;
    if (!km_cmd || km_cmd[0] == '\0') {
      if (is_rewrite) {
        Jmsg(jcr, M_FATAL, 0,
             T_("Refusing to rewrite HW-encrypted Volume \"%s\" without "
                "EncryptionKeyManagerCommand on %s.\n"),
             vol_name, dev->print_name());
      } else if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Refusing to label HW-encrypted Volume \"%s\" without "
                "EncryptionKeyManagerCommand on %s.\n"),
             vol_name, dev->print_name());
      }
      return false;
    }

    KeyManagerResult local_km;
    KeyManagerResult& km_res = out_km ? *out_km : local_km;
    const bool need_new_key
        = !is_rewrite || recycle || (dev->VolHdr.EncCipherKey[0] == '\0');
    const bool km_ok
        = need_new_key ? InvokeKeyManagerLabel(km_cmd, vol_name, pool_name,
                                               km_res)
                       : InvokeKeyManagerRead(km_cmd, vol_name,
                                              dev->VolHdr.EncCipherKey,
                                              dev->VolHdr.MasterKeyId, km_res);
    if (!km_ok) {
      if (is_rewrite) {
        Jmsg(jcr, M_FATAL, 0,
             T_("Key manager failed while rewriting label for Volume \"%s\": "
                "%s\n"),
             vol_name, km_res.error_msg.c_str());
      } else if (jcr) {
        Mmsg(jcr->errmsg,
             T_("Key manager LABEL failed for Volume \"%s\": %s\n"), vol_name,
             km_res.error_msg.c_str());
      }
      return false;
    }

    if (need_new_key) {
      if (km_res.enc_cipher_key.size() >= sizeof(dev->VolHdr.EncCipherKey)
          || km_res.master_key_id.size() >= sizeof(dev->VolHdr.MasterKeyId)) {
        if (is_rewrite) {
          Jmsg(jcr, M_FATAL, 0,
               T_("Key manager output too large for Block 0 while rewriting "
                  "label for Volume \"%s\" (enc=%zu/%zu id=%zu/%zu).\n"),
               vol_name, km_res.enc_cipher_key.size(),
               sizeof(dev->VolHdr.EncCipherKey) - 1,
               km_res.master_key_id.size(),
               sizeof(dev->VolHdr.MasterKeyId) - 1);
        } else if (jcr) {
          Mmsg(jcr->errmsg,
               T_("Key manager output too large for Block 0 on Volume \"%s\" "
                  "(enc=%zu/%zu id=%zu/%zu).\n"),
               vol_name, km_res.enc_cipher_key.size(),
               sizeof(dev->VolHdr.EncCipherKey) - 1,
               km_res.master_key_id.size(),
               sizeof(dev->VolHdr.MasterKeyId) - 1);
        }
        return false;
      }
      bstrncpy(dev->VolHdr.EncCipherKey, km_res.enc_cipher_key.c_str(),
               sizeof(dev->VolHdr.EncCipherKey));
      bstrncpy(dev->VolHdr.MasterKeyId, km_res.master_key_id.c_str(),
               sizeof(dev->VolHdr.MasterKeyId));
    }

    dev->VolHdr.VerNum = BareosTapeVersion;
    dev->VolHdr.VolEncryptedMode = VolumeEncModeToLabelByte(target_mode);
    if (target_mode == VolumeEncMode::kHardwareStrong) {
      bstrncpy(dev->VolHdr.HostName, "OBFUSCATED",
               sizeof(dev->VolHdr.HostName));
    }
    if (out_activate) { *out_activate = is_rewrite; }
  } else if (is_rewrite && recycle) {
    dev->VolHdr.VerNum = BareosTapeVersion;
    dev->VolHdr.VolEncryptedMode = 0;
    dev->VolHdr.EncCipherKey[0] = '\0';
    dev->VolHdr.MasterKeyId[0] = '\0';
  }

  return true;
}

bool LtoHwEncState::ActivateAfterLabelWrite(DeviceControlRecord* dcr,
                                            const KeyManagerResult& km_res,
                                            VolumeEncMode mode)
{
  if (!dcr || !dcr->dev) { return false; }
  if (!ActivateKey(dcr->dev, km_res.raw_key, mode, /*read_only=*/false)) {
    Jmsg(dcr->jcr, M_FATAL, 0,
         T_("Failed to activate LTO hardware encryption after rewriting "
            "label for Volume \"%s\".\n"),
         dcr->VolumeName);
    return false;
  }
  return true;
}

}  // namespace storagedaemon
