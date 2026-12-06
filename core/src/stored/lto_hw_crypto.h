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

#ifndef BAREOS_STORED_LTO_HW_CRYPTO_H_
#define BAREOS_STORED_LTO_HW_CRYPTO_H_

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "lib/scsi_crypto.h"
#include "stored/block.h"
#include "stored/record.h"

namespace storagedaemon {

class Device;

enum class VolumeEncMode : uint8_t
{
  kInherit = 0,
  kNo = 1,
  kHardware = 2,
  kHardwareStrong = 3,
};

constexpr VolumeEncMode ResolveVolumeEncPolicy(VolumeEncMode pool_mode,
                                               VolumeEncMode dev_mode) noexcept
{
  if (pool_mode != VolumeEncMode::kInherit) { return pool_mode; }
  if (dev_mode != VolumeEncMode::kInherit) { return dev_mode; }
  return VolumeEncMode::kNo;
}

constexpr bool IsHardwareEncMode(VolumeEncMode mode) noexcept
{
  return mode == VolumeEncMode::kHardware
         || mode == VolumeEncMode::kHardwareStrong;
}

constexpr uint8_t VolumeEncModeToLabelByte(VolumeEncMode mode) noexcept
{
  switch (mode) {
    case VolumeEncMode::kHardware:
      return 1u;
    case VolumeEncMode::kHardwareStrong:
      return 2u;
    case VolumeEncMode::kInherit:
    case VolumeEncMode::kNo:
      return 0u;
  }
  return 0u;
}

constexpr VolumeEncMode LabelByteToVolumeEncMode(uint8_t byte) noexcept
{
  switch (byte) {
    case 1u:
      return VolumeEncMode::kHardware;
    case 2u:
      return VolumeEncMode::kHardwareStrong;
    default:
      return VolumeEncMode::kNo;
  }
}

constexpr const char* VolumeEncModeToString(VolumeEncMode mode) noexcept
{
  switch (mode) {
    case VolumeEncMode::kInherit:
      return "Inherit";
    case VolumeEncMode::kNo:
      return "No";
    case VolumeEncMode::kHardware:
      return "Hardware";
    case VolumeEncMode::kHardwareStrong:
      return "HardwareStrong";
  }
  return "No";
}

std::optional<VolumeEncMode> TryParseVolumeEncMode(const char* str) noexcept;
VolumeEncMode ParseVolumeEncMode(const char* str) noexcept;

// Exact BB02 Block 0 Volume Label classifier:
// BB02 header (24 bytes): [12..15] == "BB02"
// First record header (12 bytes at offset 24): [24..27] big-endian FileIndex
// equal to VOL_LABEL (-1) or PRE_LABEL (-2).
constexpr bool IsBb02VolumeLabelBlock(std::span<const uint8_t> buf) noexcept
{
  if (buf.size() < static_cast<std::size_t>(BLKHDR2_LENGTH + RECHDR2_LENGTH)) {
    return false;
  }
  if (buf[12] != 'B' || buf[13] != 'B' || buf[14] != '0' || buf[15] != '2') {
    return false;
  }
  const uint32_t raw_fi
      = (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 0]) << 24)
        | (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 1]) << 16)
        | (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 2]) << 8)
        | static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 3]);
  const int32_t fi = static_cast<int32_t>(raw_fi);
  return fi == VOL_LABEL || fi == PRE_LABEL;
}

struct KeyManagerResult {
  bool ok{false};
  std::array<uint8_t, SPP_KEY_LENGTH> raw_key{};
  std::string enc_cipher_key;
  std::string master_key_id;
  std::string error_msg;

  ~KeyManagerResult();
};

class LtoHwEncState {
 public:
  void MarkDirty() noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_dirty_epoch++;
  }
  void Reset() noexcept;

  bool IsGuardTripped() const noexcept { return m_guard_tripped.load(); }
  void ClearGuardTripped() noexcept { m_guard_tripped.store(false); }
  bool IsActive() const noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_active;
  }
  VolumeEncMode ExpectedMode() const noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_expected_mode;
  }
  uint8_t AlgorithmIndex() const noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_alg_index;
  }
  uint32_t ExpectedKic() const noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_expected_kic;
  }
  void SetExpectedMode(VolumeEncMode mode) noexcept
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_expected_mode = mode;
  }

  bool FlushOsTapeBuffer(Device* dev);
  bool ActivateKey(Device* dev,
                   std::span<const uint8_t, SPP_KEY_LENGTH> key,
                   VolumeEncMode mode,
                   bool read_only);
  bool ClearKey(Device* dev);
  bool ProbeAndClearStaleKey(Device* dev);
  bool VerifyForReuse(Device* dev);
  bool VerifyBeforeWrite(Device* dev,
                         std::span<const uint8_t> buf,
                         bool in_ring_worker);

 private:
  bool ClearKeyLocked(Device* dev);
  const char* ScsiTargetPath(Device* dev) const noexcept;
  int ScsiTargetFd(Device* dev) const noexcept;

  mutable std::mutex m_mutex;
  VolumeEncMode m_expected_mode{VolumeEncMode::kNo};
  bool m_active{false};
  bool m_read_only{false};
  bool m_state_known{false};
  uint8_t m_alg_index{0};
  uint32_t m_expected_kic{0};
  uint64_t m_dirty_epoch{1};
  uint64_t m_verified_epoch{0};
  std::atomic<bool> m_guard_tripped{false};
};

bool InvokeKeyManagerLabel(const char* cmd_line,
                           const char* volume_name,
                           const char* pool_name,
                           KeyManagerResult& out);

bool InvokeKeyManagerRead(const char* cmd_line,
                          const char* volume_name,
                          const char* enc_cipher_key,
                          const char* master_key_id,
                          KeyManagerResult& out);

bool ParseHexKey32(std::string_view hex,
                   std::array<uint8_t, SPP_KEY_LENGTH>& out) noexcept;

}  // namespace storagedaemon

#endif  // BAREOS_STORED_LTO_HW_CRYPTO_H_
