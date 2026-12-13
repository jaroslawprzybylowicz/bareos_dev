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
#include "lib/scsi_crypto.h"
#include "lib/scsi_lli.h"
#include "lib/serial.h"
#include "stored/block.h"
#include "stored/dev.h"
#include "stored/device_control_record.h"
#include "stored/device_resource.h"
#include "stored/label.h"
#include "stored/lto_hw_crypto.h"
#include "stored/record.h"

#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace storagedaemon {
namespace {

// --- Compile-time constexpr verification ---

constexpr std::array<uint8_t, 24> MakeMockStatusPage(uint8_t scope,
                                                     uint8_t em,
                                                     uint8_t dm,
                                                     uint8_t alg,
                                                     uint32_t kic) noexcept
{
  std::array<uint8_t, 24> p{};
  p[0] = 0x00;
  p[1] = 0x20;  // SPIN_DATA_ENCRYPTION_STATUS_PAGE
  p[2] = 0x00;
  p[3] = 0x14;  // T10 SSC-4 Table 113: PAGE LENGTH = 20 (24 bytes total)
  p[4] = static_cast<uint8_t>(scope << 5);
  p[5] = em;
  p[6] = dm;
  p[7] = alg;
  p[8] = static_cast<uint8_t>((kic >> 24) & 0xffu);
  p[9] = static_cast<uint8_t>((kic >> 16) & 0xffu);
  p[10] = static_cast<uint8_t>((kic >> 8) & 0xffu);
  p[11] = static_cast<uint8_t>(kic & 0xffu);
  return p;
}

constexpr std::array<uint8_t, 16> MakeMockNbesPage(uint8_t comp,
                                                   uint8_t enc,
                                                   uint8_t alg) noexcept
{
  std::array<uint8_t, 16> p{};
  p[0] = 0x00;
  p[1] = 0x21;  // SPIN_NEXT_BLOCK_ENCRYPTION_STATUS_PAGE
  p[2] = 0x00;
  p[3] = 0x0c;
  p[11] = 42;  // logical object number = 42
  p[12] = static_cast<uint8_t>(((comp & 0x0fu) << 4) | (enc & 0x0fu));
  p[13] = alg;
  return p;
}

constexpr std::array<uint8_t, 68> MakeMockCapsPage(uint8_t alg_idx,
                                                   uint32_t alg_code) noexcept
{
  std::array<uint8_t, 68> p{};
  p[0] = 0x00;
  p[1] = 0x10;  // SPIN_DATA_ENCRYPTION_CAPABILITIES_PAGE
  p[2] = 0x00;
  p[3] = 64;  // 16 + 2 * 24
  // Descriptor 0 at offset 20 (T10 SSC-4 Table 104): wrong key length (16B)
  p[20] = 0x01;
  p[22] = 0x00;
  p[23] = 0x14;  // DESCRIPTOR LENGTH = 20
  p[30] = 0x00;
  p[31] = 16;    // KEY SIZE at off + 10..11 = 16B (skipped)
  p[32] = 0x01;  // RDMC_C / EAREM flags at off + 12
  // Descriptor 1 at offset 44: 32B AES-256-GCM
  p[44] = alg_idx;
  p[46] = 0x00;
  p[47] = 0x14;  // DESCRIPTOR LENGTH = 20
  p[54] = 0x00;
  p[55] = 32;    // KEY SIZE at off + 10..11 = 32B
  p[56] = 0x01;  // RDMC_C / EAREM flags at off + 12
  p[64] = static_cast<uint8_t>((alg_code >> 24) & 0xffu);
  p[65] = static_cast<uint8_t>((alg_code >> 16) & 0xffu);
  p[66] = static_cast<uint8_t>((alg_code >> 8) & 0xffu);
  p[67] = static_cast<uint8_t>(alg_code & 0xffu);
  return p;
}

constexpr auto kStatusSample = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS,
                                                  SPP_ENCR_MODE_ENCRYPT,
                                                  SPP_DECR_MODE_MIXED,
                                                  0x02,
                                                  0x01020304u);
constexpr auto kParsedStatus = ParseDataEncryptionStatus(kStatusSample);
static_assert(kParsedStatus.valid);
static_assert(kParsedStatus.scope == SPP_NEXUS_SC_ALL_I_T_NEXUS);
static_assert(kParsedStatus.encryption_mode == SPP_ENCR_MODE_ENCRYPT);
static_assert(kParsedStatus.decryption_mode == SPP_DECR_MODE_MIXED);
static_assert(kParsedStatus.algorithm_index == 0x02);
static_assert(kParsedStatus.key_instance_counter == 0x01020304u);

constexpr auto kNbesSample = MakeMockNbesPage(SPP_COMP_STATUS_UNCOMPRESSED,
                                              SPP_ENCR_STATUS_ENCRYPTED,
                                              0x02);
constexpr auto kParsedNbes = ParseNextBlockEncryptionStatus(kNbesSample);
static_assert(kParsedNbes.valid);
static_assert(kParsedNbes.logical_object_num == 42u);
static_assert(kParsedNbes.comp_status == SPP_COMP_STATUS_UNCOMPRESSED);
static_assert(kParsedNbes.enc_status == SPP_ENCR_STATUS_ENCRYPTED);
static_assert(kParsedNbes.algorithm_index == 0x02);

constexpr auto kCapsStd = MakeMockCapsPage(0x03, kScsiAlgCodeAes256GcmStd);
constexpr auto kDiscStd = DiscoverAes256GcmAlgorithm(kCapsStd);
static_assert(kDiscStd.found);
static_assert(kDiscStd.algorithm_index == 0x03);
static_assert(kDiscStd.key_bytes == 32);

constexpr auto kCapsIbm = MakeMockCapsPage(0x02, kScsiAlgCodeAes256GcmIbm);
constexpr auto kDiscIbm = DiscoverAes256GcmAlgorithm(kCapsIbm);
static_assert(kDiscIbm.found);
static_assert(kDiscIbm.algorithm_index == 0x02);

// Block 0 capacity checks: comfortably holds ~20+ RSA-4096 YubiKey recipients
// while staying well inside a single 64512-byte DEFAULT_BLOCK_SIZE tape Block 0
static_assert(sizeof(Volume_Label::EncCipherKey) >= 16384);
static_assert(sizeof(Volume_Label::MasterKeyId) >= 1024);
static_assert(SER_LENGTH_Volume_Label >= sizeof(Volume_Label::EncCipherKey)
                                             + sizeof(Volume_Label::MasterKeyId)
                                             + 1024);
static_assert(SER_LENGTH_Volume_Label < DEFAULT_BLOCK_SIZE);

// Policy resolution matrix
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kInherit)
              == VolumeEncMode::kNo);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kNo)
              == VolumeEncMode::kNo);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kHardware)
              == VolumeEncMode::kHardware);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kHardwareStrong)
              == VolumeEncMode::kHardwareStrong);

// BB02 Block 0 classifier
constexpr std::array<uint8_t, 40> MakeBb02Sample(int32_t fi) noexcept
{
  std::array<uint8_t, 40> b{};
  b[12] = 'B';
  b[13] = 'B';
  b[14] = '0';
  b[15] = '2';
  const uint32_t u = static_cast<uint32_t>(fi);
  b[24] = static_cast<uint8_t>((u >> 24) & 0xffu);
  b[25] = static_cast<uint8_t>((u >> 16) & 0xffu);
  b[26] = static_cast<uint8_t>((u >> 8) & 0xffu);
  b[27] = static_cast<uint8_t>(u & 0xffu);
  return b;
}

static_assert(IsBb02VolumeLabelBlock(MakeBb02Sample(VOL_LABEL)));
static_assert(IsBb02VolumeLabelBlock(MakeBb02Sample(PRE_LABEL)));
static_assert(!IsBb02VolumeLabelBlock(MakeBb02Sample(1)));
static_assert(!IsBb02VolumeLabelBlock(MakeBb02Sample(SOS_LABEL)));

// --- Minimal Mock Tape Device ---

class MockTapeDev : public Device {
 public:
  MockTapeDev()
  {
    fd = 42;
    file = 0;
    block_num = 0;
    archive_device_string = GetMemory(32);
    PmStrcpy(archive_device_string, "/dev/mock-nst");
    prt_name = GetMemory(32);
    PmStrcpy(prt_name, "\"mock-drive\" (/dev/mock-nst)");
    errmsg = GetPoolMemory(PM_EMSG);
    *errmsg = 0;
    device_resource = &res;
  }
  ~MockTapeDev() override { device_resource = nullptr; }
  bool IsTape() const override { return true; }
  SeekMode GetSeekMode() const override { return SeekMode::FILE_BLOCK; }
  int d_ioctl(int, ioctl_req_t, char*) override
  {
    ioctl_calls++;
    return 0;
  }
  int d_open(const char*, int, int) override { return 42; }
  int d_close(int) override { return 0; }
  boffset_t d_lseek(DeviceControlRecord*, boffset_t, int) override
  {
    return -1;
  }
  ssize_t d_read(int, void*, size_t) override { return 0; }
  ssize_t d_write(int, const void*, size_t count) override
  {
    return static_cast<ssize_t>(count);
  }
  bool d_truncate(DeviceControlRecord*) override { return true; }

  DeviceResource res{};
  int ioctl_calls{0};
};

}  // namespace

using ScsiMockFn = std::function<
    bool(int, const char*, std::span<const uint8_t>, std::span<uint8_t>)>;
ScsiMockFn g_scsi_mock_fn;

namespace {

class ScopedScsiMock {
 public:
  explicit ScopedScsiMock(ScsiMockFn fn) { g_scsi_mock_fn = std::move(fn); }
  ~ScopedScsiMock() { g_scsi_mock_fn = nullptr; }
};

TEST(LtoHwCryptoTest, DiscoverAlgorithmAndCkodLockFallbackLadder)
{
  uint8_t active_em = SPP_ENCR_MODE_DISABLE;
  uint8_t active_dm = SPP_DECR_MODE_DISABLE;
  uint8_t active_alg = 0;
  uint32_t kic = 0;
  int spout_attempts = 0;

  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      auto caps = MakeMockCapsPage(0x02, kScsiAlgCodeAes256GcmIbm);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      spout_attempts++;
      const auto* sps = reinterpret_cast<const SPP_PAGE_SDE*>(data.data());
      EXPECT_EQ(sps->algorithmIndex, 0x02);
      // Reject CKOD=1,LOCK=1 and CKOD=1,LOCK=0; accept CKOD=0,LOCK=0 (mhvtl)
      if (sps->CKOD != 0 || sps->lock != 0) { return false; }
      active_em = sps->encryptionMode;
      active_dm = sps->decryptionMode;
      active_alg = sps->algorithmIndex;
      kic++;
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS, active_em,
                                   active_dm, active_alg, kic);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key[0] = 0x00;
  key[15] = 0x00;
  key[31] = 0xAB;

  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_EQ(spout_attempts, 3);
  EXPECT_EQ(state.AlgorithmIndex(), 0x02);
  EXPECT_EQ(state.ExpectedKic(), 1u);
  EXPECT_TRUE(state.IsActive());
  EXPECT_GE(dev.ioctl_calls, 1);  // MTNOP barrier called before SPOUT
}

TEST(LtoHwCryptoTest, WriteChokepointEnforcesSf0208ThroughSf0212AndRecovery)
{
  uint8_t drive_em = SPP_ENCR_MODE_DISABLE;
  uint8_t drive_dm = SPP_DECR_MODE_DISABLE;
  uint32_t drive_kic = 0;

  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      auto caps = MakeMockCapsPage(0x01, kScsiAlgCodeAes256GcmStd);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      const auto* sps = reinterpret_cast<const SPP_PAGE_SDE*>(data.data());
      drive_em = sps->encryptionMode;
      drive_dm = sps->decryptionMode;
      if (drive_em != SPP_ENCR_MODE_DISABLE) { drive_kic++; }
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS, drive_em,
                                   drive_dm, 0x01, drive_kic);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key.fill(0x5A);

  const auto vol_label_blk = MakeBb02Sample(VOL_LABEL);
  const auto data_blk = MakeBb02Sample(1);

  // 1. Block 0 allowed when EM=DISABLE
  state.SetExpectedMode(VolumeEncMode::kNo);
  EXPECT_TRUE(state.VerifyBeforeWrite(&dev, vol_label_blk, false));

  // 2. Activate HW key -> data block allowed, Block 0 rejected ([SF0208])
  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_TRUE(state.VerifyBeforeWrite(&dev, data_blk, false));
  EXPECT_TRUE(state.VerifyBeforeWrite(&dev, data_blk, true));  // ring worker
  EXPECT_FALSE(state.VerifyBeforeWrite(&dev, vol_label_blk, false));
  EXPECT_EQ(errno, EINVAL);
  EXPECT_TRUE(state.IsGuardTripped());

  // 3. VerifyForReuse rejects when guard tripped; ClearKey recovers!
  EXPECT_FALSE(state.VerifyForReuse(&dev));
  ASSERT_TRUE(state.ClearKey(&dev));
  EXPECT_FALSE(state.IsGuardTripped());

  // 4. External KIC drift detected on VerifyForReuse AND dirty-epoch write
  // ([SF0212])
  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_TRUE(state.VerifyForReuse(&dev));
  drive_kic += 5;  // Simulate external SPOUT replacing the key
  EXPECT_FALSE(state.VerifyForReuse(&dev));
  state.MarkDirty();
  EXPECT_FALSE(state.VerifyBeforeWrite(&dev, data_blk, true));
  EXPECT_EQ(errno, EINVAL);
  EXPECT_TRUE(state.IsGuardTripped());

  // 5. Post-restart stale key cleared by ProbeAndClearStaleKey
  ASSERT_TRUE(state.ClearKey(&dev));
  drive_em = SPP_ENCR_MODE_ENCRYPT;
  drive_dm = SPP_DECR_MODE_MIXED;
  ASSERT_TRUE(state.ProbeAndClearStaleKey(&dev));
  EXPECT_EQ(drive_em, SPP_ENCR_MODE_DISABLE);
  EXPECT_EQ(drive_dm, SPP_DECR_MODE_DISABLE);
}

TEST(LtoHwCryptoTest, ReadOnlyActivationDisablesEncryptionMode)
{
  uint8_t seen_em = 0xFF;
  uint8_t seen_dm = 0xFF;
  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      auto caps = MakeMockCapsPage(0x01, kScsiAlgCodeAes256GcmStd);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      const auto* sps = reinterpret_cast<const SPP_PAGE_SDE*>(data.data());
      seen_em = sps->encryptionMode;
      seen_dm = sps->decryptionMode;
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS, seen_em, seen_dm,
                                   0x01, 1);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key.fill(0x33);

  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, true));
  EXPECT_EQ(seen_em, SPP_ENCR_MODE_DISABLE);
  EXPECT_EQ(seen_dm, SPP_DECR_MODE_MIXED);
}

TEST(LtoHwCryptoTest, TryParseVolumeEncModeRejectsUnknownStrings)
{
  EXPECT_EQ(TryParseVolumeEncMode(nullptr), VolumeEncMode::kInherit);
  EXPECT_EQ(TryParseVolumeEncMode(""), VolumeEncMode::kInherit);
  EXPECT_EQ(TryParseVolumeEncMode("Inherit"), VolumeEncMode::kInherit);
  EXPECT_EQ(TryParseVolumeEncMode("No"), VolumeEncMode::kNo);
  EXPECT_EQ(TryParseVolumeEncMode("Hardware"), VolumeEncMode::kHardware);
  EXPECT_EQ(TryParseVolumeEncMode("HardwareStrong"),
            VolumeEncMode::kHardwareStrong);
  EXPECT_EQ(TryParseVolumeEncMode("AES256"), std::nullopt);
  EXPECT_EQ(TryParseVolumeEncMode("True"), std::nullopt);
}

TEST(LtoHwCryptoTest, SpinFailureOnLabelWriteFailsClosedWhenKeyManagerSet)
{
  ScopedScsiMock mock([](int, const char*, std::span<const uint8_t>,
                         std::span<uint8_t>) -> bool { return false; });

  MockTapeDev dev;
  char km_cmd[] = "/usr/bin/true";
  dev.res.encryption_key_manager_command = km_cmd;
  LtoHwEncState state;
  state.SetExpectedMode(VolumeEncMode::kNo);
  const auto vol_label_blk = MakeBb02Sample(VOL_LABEL);

  EXPECT_FALSE(state.VerifyBeforeWrite(&dev, vol_label_blk, false));
  EXPECT_EQ(errno, EINVAL);
  EXPECT_TRUE(state.IsGuardTripped());
}

TEST(LtoHwCryptoTest, ClearKeyFailurePreservesActiveAndGuardState)
{
  bool allow_clear = false;
  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      auto caps = MakeMockCapsPage(0x01, kScsiAlgCodeAes256GcmStd);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      if (data.size() == kSppPageSdeHeaderLength) { return allow_clear; }
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS,
                                   SPP_ENCR_MODE_ENCRYPT, SPP_DECR_MODE_MIXED,
                                   0x01, 7);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key.fill(0x44);
  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_TRUE(state.IsActive());

  EXPECT_FALSE(state.ClearKey(&dev));
  EXPECT_TRUE(state.IsActive());
}

TEST(LtoHwCryptoTest, ConcurrentVerifyBeforeWriteAndVerifyForReuseNoDataRace)
{
  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      auto caps = MakeMockCapsPage(0x01, kScsiAlgCodeAes256GcmStd);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS,
                                   SPP_ENCR_MODE_ENCRYPT, SPP_DECR_MODE_MIXED,
                                   0x01, 42);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key.fill(0x77);
  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  const auto data_blk = MakeBb02Sample(1);

  std::thread worker([&]() {
    for (int i = 0; i < 200; ++i) {
      EXPECT_TRUE(state.VerifyBeforeWrite(&dev, data_blk, true));
    }
  });
  std::thread reuse_checker([&]() {
    for (int i = 0; i < 200; ++i) {
      dev.file = static_cast<uint32_t>(i & 3);
      dev.block_num = static_cast<uint32_t>(i);
      state.MarkDirty();
      EXPECT_TRUE(state.VerifyForReuse(&dev));
    }
  });
  worker.join();
  reuse_checker.join();
}

TEST(LtoHwCryptoTest, VerifyBeforeWriteRejectsPlaintextWhenVolHdrEncrypted)
{
  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS,
                                   SPP_ENCR_MODE_DISABLE, SPP_DECR_MODE_DISABLE,
                                   0x00, 1);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  dev.VolHdr.VolEncryptedMode = 1;  // Hardware-encrypted tape
  LtoHwEncState state;              // m_expected_mode still kNo (e.g. skipped activation)
  const auto data_blk = MakeBb02Sample(1);

  EXPECT_FALSE(state.VerifyForReuse(&dev));
  EXPECT_FALSE(state.VerifyBeforeWrite(&dev, data_blk, false));
  EXPECT_TRUE(state.IsGuardTripped());
}

TEST(LtoHwCryptoTest,
     VerifyBeforeWriteAndReuseFailClosedOnSpinErrorWhenKmConfigured)
{
  ScopedScsiMock mock(
      [&](int, const char*, std::span<const uint8_t>,
          std::span<uint8_t>) -> bool { return false; });

  MockTapeDev dev;
  DeviceResource res;
  res.encryption_key_manager_command = const_cast<char*>("/bin/true");
  dev.device_resource = &res;
  dev.VolHdr.VolEncryptedMode = 0;  // Plain volume on HW-managed drive

  LtoHwEncState state;
  const auto data_blk = MakeBb02Sample(1);

  EXPECT_FALSE(state.VerifyForReuse(&dev));
  EXPECT_FALSE(state.VerifyBeforeWrite(&dev, data_blk, false));
  EXPECT_TRUE(state.IsGuardTripped());
  res.encryption_key_manager_command = nullptr;
}

TEST(LtoHwCryptoTest, KeyManagerSubprocessEarlyExitNoSigpipe)
{
  // Large 16 KiB payload written to a command that exits immediately without
  // reading stdin must return false cleanly (not terminate via SIGPIPE).
  const std::string big_enc(16384, 'A');
  KeyManagerResult km_res;
  EXPECT_FALSE(InvokeKeyManagerRead("/bin/false", "VOL001", big_enc.c_str(),
                                    "KEYID", km_res));
}

TEST(LtoHwCryptoTest,
     UnserVolumeAndSessionLabelRejectNulLessOversizedRecordsNoOob)
{
  MockTapeDev dev;
  DeviceRecord* rec = new_record();
  ASSERT_NE(rec, nullptr);

  // Oversized Volume Label record (>= SER_LENGTH_Volume_Label) with zero NULs:
  // must not read past heap allocation under ASan and must return false.
  rec->FileIndex = VOL_LABEL;
  rec->data_len = 25000;
  rec->data = CheckPoolMemorySize(rec->data, rec->data_len);
  std::memset(rec->data, 0xFF, rec->data_len);
  EXPECT_FALSE(UnserVolumeLabel(&dev, rec));

  // Oversized Session Label record (>= SER_LENGTH_Session_Label) with zero NULs.
  Session_Label sl{};
  rec->FileIndex = SOS_LABEL;
  rec->data_len = 2000;
  rec->data = CheckPoolMemorySize(rec->data, rec->data_len);
  std::memset(rec->data, 0xFF, rec->data_len);
  EXPECT_FALSE(UnserSessionLabel(&sl, rec));

  FreeRecord(rec);
}

TEST(LtoHwCryptoTest, ExplicitVolumeEncryptionNoDoesNotEnableHwCryptoGuards)
{
  ScopedScsiMock mock(
      [&](int, const char*, std::span<const uint8_t>,
          std::span<uint8_t>) -> bool { return false; });

  DeviceResource res;
  EXPECT_FALSE(res.IsHwCryptoConfigured());

  res.volume_encryption = const_cast<char*>("No");
  EXPECT_FALSE(res.IsHwCryptoConfigured());

  // Non-crypto drive (SPIN unsupported) with explicit Volume Encryption = No
  // must allow plain writes and reuse without tripping [SF0211].
  MockTapeDev dev;
  dev.device_resource = &res;
  dev.VolHdr.VolEncryptedMode = 0;
  LtoHwEncState state;
  const auto data_blk = MakeBb02Sample(1);
  EXPECT_TRUE(state.VerifyForReuse(&dev));
  EXPECT_TRUE(state.VerifyBeforeWrite(&dev, data_blk, false));
  EXPECT_FALSE(state.IsGuardTripped());

  res.volume_encryption = const_cast<char*>("Hardware");
  EXPECT_TRUE(res.IsHwCryptoConfigured());
  res.volume_encryption = nullptr;
}

TEST(LtoHwCryptoTest,
     InvokeKeyManagerLabelRejectsMissingEncKeyMalformedHexAndLargeStderr)
{
  const std::string valid_hex(64, 'a');

  // 1. Valid KEY= but missing ENC_KEY= on LABEL -> must fail closed!
  {
    KeyManagerResult res;
    const std::string cmd
        = "/bin/sh -c 'printf \"KEY=" + valid_hex + "\\n\"' --";
    EXPECT_FALSE(InvokeKeyManagerLabel(cmd.c_str(), "VOL001", "Pool1", res));
    EXPECT_FALSE(res.ok);
  }

  // 2. Valid KEY= and non-empty ENC_KEY= + 128 KiB stderr -> succeeds without
  // pipe deadlock!
  {
    KeyManagerResult res;
    const std::string cmd
        = "/bin/sh -c 'dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr "
          "\"\\0\" \"E\" >&2; printf \"KEY="
          + valid_hex + "\\nENC_KEY=PGPBLOB\\nMASTER_KEY_ID=FPR1\\n\"' --";
    ASSERT_TRUE(InvokeKeyManagerLabel(cmd.c_str(), "VOL001", "Pool1", res));
    EXPECT_TRUE(res.ok);
    EXPECT_EQ(res.enc_cipher_key, "PGPBLOB");
    EXPECT_EQ(res.master_key_id, "FPR1");
  }

  // 3. Malformed hex KEY= -> fails closed.
  {
    KeyManagerResult res;
    const std::string cmd
        = "/bin/sh -c 'printf \"KEY=zzzz\\nENC_KEY=PGPBLOB\\n\"' --";
    EXPECT_FALSE(InvokeKeyManagerLabel(cmd.c_str(), "VOL001", "Pool1", res));
  }
}

TEST(LtoHwCryptoTest, SplitKeyManagerCommandLineHandlesQuotesAndEscapes)
{
  auto args = SplitKeyManagerCommandLine(
      "/usr/bin/python3 \"/path with spaces/km.py\" --empty \"\" --esc "
      "\"a\\\"b\"");
  ASSERT_EQ(args.size(), 6u);
  EXPECT_EQ(args[0], "/usr/bin/python3");
  EXPECT_EQ(args[1], "/path with spaces/km.py");
  EXPECT_EQ(args[2], "--empty");
  EXPECT_EQ(args[3], "");
  EXPECT_EQ(args[4], "--esc");
  EXPECT_EQ(args[5], "a\"b");

  // Unterminated quote must be rejected (empty vector).
  EXPECT_TRUE(SplitKeyManagerCommandLine("/usr/bin/km.py \"unterminated").empty());
}

TEST(LtoHwCryptoTest, ParseDesAndNbesRejectTruncatedPageLength)
{
  std::array<uint8_t, 64> des{};
  des[0] = 0x00;
  des[1] = SPIN_DATA_ENCR_STATUS_PAGE;
  des[2] = 0x00;
  des[3] = 0x00;  // Truncated page_length (< 20)
  EXPECT_FALSE(ParseDataEncryptionStatus(des).valid);

  des[3] = 20;
  des[5] = SPP_ENCR_MODE_ENCRYPT;
  EXPECT_TRUE(ParseDataEncryptionStatus(des).valid);
  EXPECT_EQ(ParseDataEncryptionStatus(des).encryption_mode,
            SPP_ENCR_MODE_ENCRYPT);

  std::array<uint8_t, 64> nbes{};
  nbes[0] = 0x00;
  nbes[1] = SPIN_NEXT_BLOCK_ENCR_STATUS_PAGE;
  nbes[2] = 0x00;
  nbes[3] = 0x04;  // Truncated page_length (< 12)
  EXPECT_FALSE(ParseNextBlockEncryptionStatus(nbes).valid);

  nbes[3] = 12;
  nbes[12] = 0x05;
  EXPECT_TRUE(ParseNextBlockEncryptionStatus(nbes).valid);
  EXPECT_EQ(ParseNextBlockEncryptionStatus(nbes).enc_status, 0x05);
}

TEST(LtoHwCryptoTest, UnserVolumeLabelRejectsZeroModeOrEmptyEncKeyInHwDrTrailer)
{
  MockTapeDev dev;
  dev.device_resource = nullptr;

  auto make_hwdr_rec = [](uint8_t mode_byte, const char* enc_key) {
    DeviceRecord* rec = new_record();
    rec->FileIndex = VOL_LABEL;
    rec->data = CheckPoolMemorySize(rec->data, SER_LENGTH_Volume_Label);
    ser_declare;
    SerBegin(rec->data, SER_LENGTH_Volume_Label);
    SerString(BareosId);
    ser_uint32(BareosTapeVersion);
    SerBtime(1);
    SerBtime(1);
    ser_float64(0.0);
    ser_float64(0.0);
    SerString("VOL1");
    SerString("");
    SerString("Pool1");
    SerString("PoolType");
    SerString("Tape");
    SerString("Host");
    SerString("Prog");
    SerString("Ver");
    SerString("Date");
    SerBytes(BareosHwDrLabelMagic,
             static_cast<uint32_t>(std::strlen(BareosHwDrLabelMagic) + 1));
    ser_uint8(mode_byte);
    SerBytes(enc_key, static_cast<uint32_t>(std::strlen(enc_key) + 1));
    SerBytes("FPR1", 5);
    SerEnd(rec->data, SER_LENGTH_Volume_Label);
    rec->data_len = static_cast<uint32_t>(SerLength(rec->data));
    return rec;
  };

  // mode_byte == 0 inside BAREOS_HWDR_V1 must be rejected.
  DeviceRecord* rec_zero_mode = make_hwdr_rec(0, "PGPBLOB");
  EXPECT_FALSE(UnserVolumeLabel(&dev, rec_zero_mode));
  FreeRecord(rec_zero_mode);

  // Empty EncCipherKey inside BAREOS_HWDR_V1 must be rejected.
  DeviceRecord* rec_empty_key = make_hwdr_rec(1, "");
  EXPECT_FALSE(UnserVolumeLabel(&dev, rec_empty_key));
  FreeRecord(rec_empty_key);

  // Valid mode_byte == 1 + non-empty EncCipherKey must succeed.
  DeviceRecord* rec_valid = make_hwdr_rec(1, "PGPBLOB");
  EXPECT_TRUE(UnserVolumeLabel(&dev, rec_valid));
  EXPECT_EQ(dev.VolHdr.VolEncryptedMode, 1);
  EXPECT_STREQ(dev.VolHdr.EncCipherKey, "PGPBLOB");
  FreeRecord(rec_valid);
}

TEST(LtoHwCryptoTest, DeviceResourceValidateRejectsHwCryptoOnNonTape)
{
  DeviceResource res;
  res.resource_name_ = const_cast<char*>("FileStorage");
  res.device_type = "File";
  res.archive_device_string = const_cast<char*>("/tmp");
  res.volume_encryption = const_cast<char*>("Hardware");
  res.encryption_key_manager_command = const_cast<char*>("/bin/true");
  EXPECT_FALSE(res.Validate());
  // Prevent ~DeviceResource() from freeing string literals.
  res.resource_name_ = nullptr;
  res.archive_device_string = nullptr;
  res.volume_encryption = nullptr;
  res.encryption_key_manager_command = nullptr;

  // Tape device with Hardware encryption and empty ("") key manager command
  // must also be rejected at startup validation.
  DeviceResource tape_res;
  tape_res.resource_name_ = const_cast<char*>("TapeHwDrive");
  tape_res.device_type = "Tape";
  tape_res.archive_device_string = const_cast<char*>("/dev/null");
  tape_res.volume_encryption = const_cast<char*>("Hardware");
  tape_res.encryption_key_manager_command = const_cast<char*>("");
  EXPECT_FALSE(tape_res.Validate());
  tape_res.resource_name_ = nullptr;
  tape_res.archive_device_string = nullptr;
  tape_res.volume_encryption = nullptr;
  tape_res.encryption_key_manager_command = nullptr;
}

TEST(LtoHwCryptoTest,
     ColdStartClearKeyDiscoversNonDefaultAlgAndActivateRollbackClearsKey)
{
  uint8_t drive_em = SPP_ENCR_MODE_ENCRYPT;
  uint8_t drive_dm = SPP_DECR_MODE_MIXED;
  uint8_t status_reported_alg = 0x00;  // Cold-start status omits alg -> force 0x0010 discovery
  bool fail_post_spout_spin_status = false;
  int clear_calls = 0;
  int spout_set_attempts = 0;

  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_CAP_PAGE) {
      // Drive advertises AES-256-GCM at non-default algorithm_index == 0x03.
      auto caps = MakeMockCapsPage(0x03, kScsiAlgCodeAes256GcmStd);
      std::memcpy(data.data(), caps.data(), caps.size());
      return true;
    }
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      if (fail_post_spout_spin_status) { return false; }
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS, drive_em,
                                   drive_dm, status_reported_alg, 99);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      const auto* sps = reinterpret_cast<const SPP_PAGE_SDE*>(data.data());
      // Strict drive: rejects any SPOUT (set OR clear) whose algorithmIndex != 0x03!
      if (sps->algorithmIndex != 0x03) { return false; }
      if (data.size() == kSppPageSdeHeaderLength
          && sps->encryptionMode == SPP_ENCR_MODE_DISABLE
          && sps->decryptionMode == SPP_DECR_MODE_DISABLE) {
        ++clear_calls;
        drive_em = SPP_ENCR_MODE_DISABLE;
        drive_dm = SPP_DECR_MODE_DISABLE;
        return true;
      }
      ++spout_set_attempts;
      // Reject CKOD=1 rungs; only accept CKOD=0, LOCK=0 (rung 2).
      if (sps->CKOD != 0 || sps->lock != 0) { return false; }
      drive_em = sps->encryptionMode;
      drive_dm = sps->decryptionMode;
      status_reported_alg = 0x03;
      return true;
    }
    return false;
  });

  MockTapeDev dev;
  LtoHwEncState state;

  // 1. Cold-start ClearKey() (m_alg_index == 0) must discover alg 0x03 via
  // SPIN(0x0010) instead of hardcoding alg 0x01.
  ASSERT_TRUE(state.ClearKey(&dev));
  EXPECT_EQ(clear_calls, 1);
  EXPECT_EQ(drive_em, SPP_ENCR_MODE_DISABLE);

  // 2. ActivateKey() succeeds on SPOUT rung (ckod=0, lock=0) (3 attempts:
  // (1,1)->fail, (1,0)->fail, (0,0)->ok), then post-SPOUT SPIN(0x0020) fails:
  // ActivateKey() MUST clear the installed key from the drive before failing!
  std::array<uint8_t, SPP_KEY_LENGTH> key{};
  key.fill(0xA5);
  fail_post_spout_spin_status = true;
  EXPECT_FALSE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_FALSE(state.IsActive());
  EXPECT_EQ(spout_set_attempts, 3);
  EXPECT_EQ(clear_calls, 2);
  EXPECT_EQ(drive_em, SPP_ENCR_MODE_DISABLE);

  // 3. Subsequent ActivateKey() must start directly at the cached working
  // SPOUT rung (ckod=0, lock=0) in 1 SPOUT attempt.
  fail_post_spout_spin_status = false;
  spout_set_attempts = 0;
  ASSERT_TRUE(state.ActivateKey(&dev, key, VolumeEncMode::kHardware, false));
  EXPECT_TRUE(state.IsActive());
  EXPECT_EQ(spout_set_attempts, 1);
}

TEST(LtoHwCryptoTest,
     StartupAutomountSystemJcrDoesNotInvokeKeyManagerAndClearsStaleKey)
{
  uint8_t drive_em = SPP_ENCR_MODE_ENCRYPT;
  uint8_t drive_dm = SPP_DECR_MODE_MIXED;
  int clear_calls = 0;

  ScopedScsiMock mock([&](int, const char*, std::span<const uint8_t> cdb,
                          std::span<uint8_t> data) -> bool {
    const uint8_t op = cdb[0];
    const uint16_t page
        = static_cast<uint16_t>((static_cast<uint16_t>(cdb[2]) << 8) | cdb[3]);
    if (op == SCSI_SPIN_OPCODE && page == SPIN_DATA_ENCR_STATUS_PAGE) {
      auto st = MakeMockStatusPage(SPP_NEXUS_SC_ALL_I_T_NEXUS, drive_em,
                                   drive_dm, 0x01, 5);
      std::memcpy(data.data(), st.data(), st.size());
      return true;
    }
    if (op == SCSI_SPOUT_OPCODE && page == SPOUT_SET_DATA_ENCRYPTION_PAGE) {
      const auto* sps = reinterpret_cast<const SPP_PAGE_SDE*>(data.data());
      if (data.size() == kSppPageSdeHeaderLength
          && sps->encryptionMode == SPP_ENCR_MODE_DISABLE
          && sps->decryptionMode == SPP_DECR_MODE_DISABLE) {
        ++clear_calls;
        drive_em = SPP_ENCR_MODE_DISABLE;
        drive_dm = SPP_DECR_MODE_DISABLE;
        return true;
      }
    }
    return false;
  });

  MockTapeDev dev;
  char bad_km[] = "/nonexistent/key-manager-must-not-run-at-sd-boot";
  dev.res.encryption_key_manager_command = bad_km;
  dev.VolHdr.LabelType = VOL_LABEL;
  dev.VolHdr.VolEncryptedMode = 1;
  bstrncpy(dev.VolHdr.VolumeName, "HWVOL01", sizeof(dev.VolHdr.VolumeName));

  JobControlRecord sys_jcr;
  sys_jcr.setJobType(JT_SYSTEM);
  DeviceControlRecord dcr;
  dcr.dev = &dev;
  dcr.jcr = &sys_jcr;

  LtoHwEncState state;
  ASSERT_TRUE(state.OnVolumeLabelRead(&dcr));
  EXPECT_FALSE(state.IsActive());
  EXPECT_EQ(clear_calls, 1);
  EXPECT_EQ(drive_em, SPP_ENCR_MODE_DISABLE);
  EXPECT_EQ(drive_dm, SPP_DECR_MODE_DISABLE);
  // Subsequent write/reuse guard knows volume requires Hardware encryption.
  EXPECT_FALSE(state.VerifyForReuse(&dev));

  // Non-job Director admin JCR (JobId == 0, default JobType == 0, e.g.
  // readlabel / update slots scan, mount, rejected label) must also inspect
  // cleartext Block 0 without invoking the key manager or loading a key.
  drive_em = SPP_ENCR_MODE_ENCRYPT;
  drive_dm = SPP_DECR_MODE_MIXED;
  JobControlRecord dir_admin_jcr;
  dcr.jcr = &dir_admin_jcr;
  ASSERT_TRUE(state.OnVolumeLabelRead(&dcr));
  EXPECT_FALSE(state.IsActive());
  EXPECT_EQ(clear_calls, 2);
  EXPECT_EQ(drive_em, SPP_ENCR_MODE_DISABLE);
  EXPECT_EQ(drive_dm, SPP_DECR_MODE_DISABLE);

  dev.res.encryption_key_manager_command = nullptr;
}

}  // namespace
}  // namespace storagedaemon

bool RecvScsiCmdPage(int fd,
                     const char* device_name,
                     void* cdb,
                     unsigned int cdb_len,
                     void* cmd_page,
                     unsigned int cmd_page_len)
{
  if (!storagedaemon::g_scsi_mock_fn) { return false; }
  return storagedaemon::g_scsi_mock_fn(
      fd, device_name, {static_cast<const uint8_t*>(cdb), cdb_len},
      {static_cast<uint8_t*>(cmd_page), cmd_page_len});
}

bool send_scsi_cmd_page(int fd,
                        const char* device_name,
                        void* cdb,
                        unsigned int cdb_len,
                        void* cmd_page,
                        unsigned int cmd_page_len)
{
  if (!storagedaemon::g_scsi_mock_fn) { return false; }
  return storagedaemon::g_scsi_mock_fn(
      fd, device_name, {static_cast<const uint8_t*>(cdb), cdb_len},
      {static_cast<uint8_t*>(cmd_page), cmd_page_len});
}
