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
#include "lib/scsi_crypto.h"
#include "lib/scsi_lli.h"
#include "stored/block.h"
#include "stored/dev.h"
#include "stored/device_resource.h"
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

constexpr std::array<uint8_t, 20> MakeMockStatusPage(uint8_t scope,
                                                     uint8_t em,
                                                     uint8_t dm,
                                                     uint8_t alg,
                                                     uint32_t kic) noexcept
{
  std::array<uint8_t, 20> p{};
  p[0] = 0x00;
  p[1] = 0x20;  // SPIN_DATA_ENCRYPTION_STATUS_PAGE
  p[2] = 0x00;
  p[3] = 0x10;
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
  // Descriptor 0 at offset 20: wrong key length (16B), should be skipped
  p[20] = 0x01;
  p[32] = 0x00;
  p[33] = 16;
  // Descriptor 1 at offset 44: 32B AES-256-GCM
  p[44] = alg_idx;
  p[56] = 0x00;
  p[57] = 32;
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

// Policy resolution matrix (C1 & C2)
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kInherit,
                                     VolumeEncMode::kInherit)
              == VolumeEncMode::kNo);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kHardware,
                                     VolumeEncMode::kNo)
              == VolumeEncMode::kHardware);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kNo,
                                     VolumeEncMode::kHardware)
              == VolumeEncMode::kNo);
static_assert(ResolveVolumeEncPolicy(VolumeEncMode::kInherit,
                                     VolumeEncMode::kHardwareStrong)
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
    if (op == SCSI_SPIN_OPCODE && page == kSpinDataEncrCapsPage) {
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
    if (op == SCSI_SPIN_OPCODE && page == kSpinDataEncrCapsPage) {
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
    if (op == SCSI_SPIN_OPCODE && page == kSpinDataEncrCapsPage) {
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
    if (op == SCSI_SPIN_OPCODE && page == kSpinDataEncrCapsPage) {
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
    if (op == SCSI_SPIN_OPCODE && page == kSpinDataEncrCapsPage) {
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
