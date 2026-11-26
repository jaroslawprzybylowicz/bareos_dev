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
#include "stored/device_resource.h"
#include "stored/tape_ring_buf.h"
#include "stored/crc32/crc32.h"
#include "lib/serial.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace storagedaemon {
namespace {

struct RecordedEvent {
  bool is_weof{false};
  int weof_count{0};
  uint32_t block_num{0};
  std::vector<uint8_t> data;
};

static std::vector<uint8_t> MakeSyntheticBb02Block(uint32_t block_num,
                                                   uint32_t payload_bytes,
                                                   uint8_t fill_byte)
{
  const uint32_t total = 24u + payload_bytes;
  std::vector<uint8_t> buf(total, fill_byte);
  ser_declare;
  SerBegin(reinterpret_cast<char*>(buf.data()), 24);
  ser_uint32(0u);           // CheckSum placeholder
  ser_uint32(total);        // block_len
  ser_uint32(block_num);    // BlockNumber
  SerBytes("BB02", 4);      // Id
  ser_uint32(1u);           // VolSessionId
  ser_uint32(1700000000u);  // VolSessionTime
  uint32_t csum = crc32_fast(buf.data() + 4, total - 4);
  SerBegin(reinterpret_cast<char*>(buf.data()), 4);
  ser_uint32(csum);
  return buf;
}

static uint32_t ReadBb02BlockNum(const std::vector<uint8_t>& buf)
{
  ser_declare;
  uint32_t blk = 0;
  UnserBegin(reinterpret_cast<const char*>(buf.data() + 8), 4);
  unser_uint32(blk);
  return blk;
}

static bool VerifyBb02Checksum(const std::vector<uint8_t>& buf)
{
  ser_declare;
  uint32_t stored = 0;
  UnserBegin(reinterpret_cast<const char*>(buf.data()), 4);
  unser_uint32(stored);
  uint32_t calc = crc32_fast(buf.data() + 4, buf.size() - 4);
  return stored == calc;
}

TEST(TapeRingBufTest, InitValidationAndLifecycle)
{
  TapeRingBuf rb;
  RingBufConfig cfg{};
  RingBufIoOps ops{};

  // Too small capacity rejected
  cfg.capacity_bytes = 64;
  ops.write_fn = [](const void*, size_t len) -> ssize_t {
    return static_cast<ssize_t>(len);
  };
  EXPECT_FALSE(rb.Init(cfg, ops));
  EXPECT_FALSE(rb.IsInitialized());

  // Overflowing capacity (> SIZE_MAX - kRingSlotAlign) rejected
  cfg.capacity_bytes = UINT64_MAX;
  EXPECT_FALSE(rb.Init(cfg, ops));
  EXPECT_FALSE(rb.IsInitialized());

  // Missing write_fn rejected
  cfg.capacity_bytes = 4096;
  RingBufIoOps empty_ops{};
  EXPECT_FALSE(rb.Init(cfg, empty_ops));

  // Valid init + watermark clamping > 95%
  cfg.low_watermark_pct = 120;
  ASSERT_TRUE(rb.Init(cfg, ops));
  EXPECT_TRUE(rb.IsInitialized());
  EXPECT_TRUE(rb.Start());
  EXPECT_TRUE(rb.Start());  // idempotent
  EXPECT_TRUE(rb.IsRunning());
  rb.Stop();
  rb.Stop();  // idempotent
  EXPECT_FALSE(rb.IsRunning());
}

TEST(TapeRingBufTest, BasicEnqueueHarvestDrainAndWorkerThreadFlag)
{
  std::mutex mu;
  std::vector<std::vector<uint8_t>> written;
  std::vector<RingSlotHeader> committed;
  std::atomic<bool> worker_flag_ok{true};

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 16384;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void* buf, size_t len) -> ssize_t {
    if (!TapeRingBuf::IsOnWorkerWriteThread()) { worker_flag_ok = false; }
    std::lock_guard<std::mutex> g(mu);
    const auto* p = static_cast<const uint8_t*>(buf);
    written.emplace_back(p, p + len);
    return static_cast<ssize_t>(len);
  };
  ops.commit_slot_fn
      = [&](const RingSlotHeader& hdr) { committed.push_back(hdr); };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());
  EXPECT_FALSE(TapeRingBuf::IsOnWorkerWriteThread());

  for (uint32_t i = 0; i < 64; ++i) {
    auto blk = MakeSyntheticBb02Block(i, 512, static_cast<uint8_t>(i & 0xFF));
    RingSlotHeader meta{};
    meta.first_index = i + 1;
    meta.last_index = i + 1;
    meta.block_num_hint = i;
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), meta));
  }

  ASSERT_TRUE(rb.Drain());
  rb.Stop();

  EXPECT_TRUE(worker_flag_ok.load());
  ASSERT_EQ(written.size(), 64u);
  ASSERT_EQ(committed.size(), 64u);
  for (uint32_t i = 0; i < 64; ++i) {
    EXPECT_EQ(ReadBb02BlockNum(written[i]), i);
    EXPECT_TRUE(VerifyBb02Checksum(written[i]));
    EXPECT_EQ(committed[i].written_file, 0u);
    EXPECT_EQ(committed[i].written_block_num, i);
  }
}

TEST(TapeRingBufTest, WrapAroundAndPadInsertionPreservesExactOrder)
{
  std::mutex mu;
  std::vector<std::vector<uint8_t>> written;
  std::vector<uint32_t> committed_hints;

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 4096;  // Forces many wraps across 200 blocks
  RingBufIoOps ops{};
  ops.write_fn = [&](const void* buf, size_t len) -> ssize_t {
    std::lock_guard<std::mutex> g(mu);
    const auto* p = static_cast<const uint8_t*>(buf);
    written.emplace_back(p, p + len);
    return static_cast<ssize_t>(len);
  };
  ops.commit_slot_fn = [&](const RingSlotHeader& hdr) {
    committed_hints.push_back(hdr.block_num_hint);
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  for (uint32_t i = 0; i < 200; ++i) {
    // Vary payload sizes so wrap-around frequently hits kPad boundaries
    const uint32_t payload = 100u + ((i * 73u) % 400u);
    auto blk = MakeSyntheticBb02Block(i, payload,
                                      static_cast<uint8_t>((i * 7u) & 0xFF));
    RingSlotHeader meta{};
    meta.block_num_hint = i;
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), meta));
    if (i % 7 == 0) { rb.Harvest(); }
  }

  ASSERT_TRUE(rb.Drain());
  rb.Stop();

  ASSERT_EQ(written.size(), 200u);
  ASSERT_EQ(committed_hints.size(), 200u);
  for (uint32_t i = 0; i < 200; ++i) {
    EXPECT_EQ(ReadBb02BlockNum(written[i]), i);
    EXPECT_EQ(committed_hints[i], i);
    EXPECT_TRUE(VerifyBb02Checksum(written[i]));
  }
}

TEST(TapeRingBufTest, InBandAsyncWeofOrderingAndDeferredBookkeeping)
{
  std::mutex mu;
  std::vector<RecordedEvent> events;
  std::vector<RingSlotHeader> committed;

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 32768;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void* buf, size_t len) -> ssize_t {
    std::lock_guard<std::mutex> g(mu);
    const auto* p = static_cast<const uint8_t*>(buf);
    RecordedEvent ev{};
    ev.is_weof = false;
    ev.data.assign(p, p + len);
    ev.block_num = ReadBb02BlockNum(ev.data);
    events.push_back(std::move(ev));
    return static_cast<ssize_t>(len);
  };
  ops.weof_fn = [&](int count) -> int {
    std::lock_guard<std::mutex> g(mu);
    RecordedEvent ev{};
    ev.is_weof = true;
    ev.weof_count = count;
    events.push_back(std::move(ev));
    return 0;
  };
  ops.commit_slot_fn
      = [&](const RingSlotHeader& hdr) { committed.push_back(hdr); };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  // File 0: 3 blocks -> WEOF(1) -> File 1: 2 blocks -> WEOF(2) -> File 3: 2
  // blocks
  uint32_t seq = 0;
  for (int i = 0; i < 3; ++i) {
    auto blk = MakeSyntheticBb02Block(seq++, 256, 0x11);
    RingSlotHeader m{};
    m.block_num_hint = static_cast<uint32_t>(i);
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }
  {
    RingSlotHeader wm{};
    wm.flags = kRingSlotFlagFromMaxFileSize;
    ASSERT_TRUE(rb.EnqueueWeof(1, wm));
  }
  for (int i = 0; i < 2; ++i) {
    auto blk = MakeSyntheticBb02Block(seq++, 256, 0x22);
    RingSlotHeader m{};
    m.block_num_hint = static_cast<uint32_t>(i);
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }
  {
    RingSlotHeader wm{};
    wm.flags = kRingSlotFlagFromMaxFileSize;
    ASSERT_TRUE(rb.EnqueueWeof(2, wm));
  }
  for (int i = 0; i < 2; ++i) {
    auto blk = MakeSyntheticBb02Block(seq++, 256, 0x33);
    RingSlotHeader m{};
    m.block_num_hint = static_cast<uint32_t>(i);
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }

  ASSERT_TRUE(rb.Drain());
  rb.Stop();

  ASSERT_EQ(events.size(), 9u);
  EXPECT_FALSE(events[0].is_weof);
  EXPECT_FALSE(events[1].is_weof);
  EXPECT_FALSE(events[2].is_weof);
  EXPECT_TRUE(events[3].is_weof);
  EXPECT_EQ(events[3].weof_count, 1);
  EXPECT_FALSE(events[4].is_weof);
  EXPECT_FALSE(events[5].is_weof);
  EXPECT_TRUE(events[6].is_weof);
  EXPECT_EQ(events[6].weof_count, 2);
  EXPECT_FALSE(events[7].is_weof);
  EXPECT_FALSE(events[8].is_weof);

  ASSERT_EQ(committed.size(), 9u);
  EXPECT_EQ(committed[2].written_file, 0u);
  EXPECT_EQ(committed[2].written_block_num, 2u);
  EXPECT_EQ(committed[3].type, RingSlotType::kWeof);
  EXPECT_EQ(committed[3].written_file, 1u);
  EXPECT_EQ(committed[4].written_file, 1u);
  EXPECT_EQ(committed[4].written_block_num, 0u);
  EXPECT_EQ(committed[6].type, RingSlotType::kWeof);
  EXPECT_EQ(committed[6].written_file, 3u);
  EXPECT_EQ(committed[7].written_file, 3u);
  EXPECT_EQ(committed[7].written_block_num, 0u);
  EXPECT_EQ(committed[8].written_block_num, 1u);
}

TEST(TapeRingBufTest, LosslessMultiVolumeEotAndRecursiveDoubleEotReplay)
{
  std::mutex mu;
  std::atomic<bool> allow_writes{false};
  int current_vol = 1;
  uint32_t vol_written_count = 0;
  uint32_t vol_limit = 5;  // Vol 1 fills after 5 blocks
  std::vector<std::vector<uint8_t>> vol1, vol2, vol3;
  uint32_t replay_block_num = 1;  // After VOL_LABEL block 0 on new volume

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 65536;
  cfg.low_watermark_pct = 0;

  RingBufIoOps ops{};
  ops.write_fn = [&](const void* buf, size_t len) -> ssize_t {
    while (!allow_writes.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::lock_guard<std::mutex> g(mu);
    if (vol_written_count >= vol_limit) {
      errno = ENOSPC;
      return -1;
    }
    const auto* p = static_cast<const uint8_t*>(buf);
    if (current_vol == 1) {
      vol1.emplace_back(p, p + len);
    } else if (current_vol == 2) {
      vol2.emplace_back(p, p + len);
    } else {
      vol3.emplace_back(p, p + len);
    }
    vol_written_count++;
    return static_cast<ssize_t>(len);
  };
  ops.replay_transform_fn = [&](uint8_t* payload, uint32_t payload_len,
                                RingSlotHeader& hdr) -> bool {
    const uint32_t new_num = replay_block_num++;
    hdr.block_num_hint = new_num;
    ser_declare;
    SerBegin(reinterpret_cast<char*>(payload + 8), 4);
    ser_uint32(new_num);
    uint32_t csum = crc32_fast(payload + 4, payload_len - 4);
    SerBegin(reinterpret_cast<char*>(payload), 4);
    ser_uint32(csum);
    return true;
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  // Enqueue all 14 blocks deterministically before releasing worker so
  // [m_tail_off .. m_head_off) holds all 9 unacknowledged blocks on Vol 1 EOT.
  for (uint32_t i = 0; i < 14; ++i) {
    auto blk = MakeSyntheticBb02Block(i, 512, static_cast<uint8_t>(i + 1));
    RingSlotHeader m{};
    m.block_num_hint = i;
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }
  allow_writes = true;

  // Drain triggers/observes Vol 1 EOT
  EXPECT_FALSE(rb.Drain());
  EXPECT_TRUE(rb.HasError());
  EXPECT_EQ(rb.GetErrorErrno(), ENOSPC);

  int err = 0;
  ASSERT_TRUE(rb.PrepareErrorForReplay(&err));
  EXPECT_EQ(err, ENOSPC);
  EXPECT_EQ(vol1.size(), 5u);
  EXPECT_TRUE(rb.HasUnreplayedData());

  // Switch to Vol 2 with a tiny limit of 4 blocks -> forces recursive EOT!
  {
    std::lock_guard<std::mutex> g(mu);
    current_vol = 2;
    vol_written_count = 0;
    vol_limit = 4;
    replay_block_num = 1;
  }
  rb.SetInitialPosition(0, 1);

  uint32_t replayed_v2 = 0;
  int err_v2 = 0;
  EXPECT_FALSE(rb.Replay(&replayed_v2, &err_v2));
  EXPECT_EQ(err_v2, ENOSPC);
  EXPECT_EQ(replayed_v2, 4u);
  EXPECT_EQ(vol2.size(), 4u);
  EXPECT_TRUE(rb.HasUnreplayedData());

  // Switch to Vol 3 with ample capacity -> replays remaining 5 blocks &
  // restarts
  {
    std::lock_guard<std::mutex> g(mu);
    current_vol = 3;
    vol_written_count = 0;
    vol_limit = 100;
    replay_block_num = 1;
  }
  rb.SetInitialPosition(0, 1);

  uint32_t replayed_v3 = 0;
  int err_v3 = 0;
  ASSERT_TRUE(rb.Replay(&replayed_v3, &err_v3));
  EXPECT_EQ(err_v3, 0);
  EXPECT_EQ(replayed_v3, 5u);
  EXPECT_FALSE(rb.HasUnreplayedData());

  ASSERT_TRUE(rb.Drain());
  rb.Stop();

  // Verify lossless concatenation: 5 + 4 + 5 = 14 exact blocks, zero loss/dup!
  ASSERT_EQ(vol1.size() + vol2.size() + vol3.size(), 14u);
  std::vector<uint8_t> seen_fill;
  for (const auto& b : vol1) {
    EXPECT_TRUE(VerifyBb02Checksum(b));
    seen_fill.push_back(b[24]);
  }
  for (size_t i = 0; i < vol2.size(); ++i) {
    EXPECT_TRUE(VerifyBb02Checksum(vol2[i]));
    EXPECT_EQ(ReadBb02BlockNum(vol2[i]), static_cast<uint32_t>(i + 1));
    seen_fill.push_back(vol2[i][24]);
  }
  for (const auto& b : vol3) {
    EXPECT_TRUE(VerifyBb02Checksum(b));
    seen_fill.push_back(b[24]);
  }
  ASSERT_EQ(seen_fill.size(), 14u);
  for (uint32_t i = 0; i < 14; ++i) {
    EXPECT_EQ(seen_fill[i], static_cast<uint8_t>(i + 1));
  }
}

TEST(TapeRingBufTest, AntiStarvationWakeOnFullBufferEot)
{
  std::atomic<bool> release_worker{false};
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 2048;

  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t) -> ssize_t {
    while (!release_worker.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    errno = ENOSPC;
    return -1;
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  std::atomic<bool> producer_exited{false};
  std::thread producer([&]() {
    auto blk = MakeSyntheticBb02Block(0, 512, 0xAA);
    RingSlotHeader m{};
    while (rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m)) {
      // Fill until blocked, then wake on worker ENOSPC
    }
    producer_exited = true;
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  release_worker = true;
  producer.join();
  EXPECT_TRUE(producer_exited.load());
  EXPECT_TRUE(rb.HasError());
  EXPECT_EQ(rb.GetErrorErrno(), ENOSPC);
  rb.Stop();
}

TEST(TapeRingBufTest, PrefillWatermarkHysteresisAndShortJobDrainOverride)
{
  std::atomic<size_t> writes{0};
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 8192;
  cfg.low_watermark_pct = 70;

  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    writes++;
    return static_cast<ssize_t>(len);
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  // Enqueue 1 small block (< 70% watermark): worker must remain PREFILLING
  auto blk = MakeSyntheticBb02Block(0, 256, 0x55);
  RingSlotHeader m{};
  ASSERT_TRUE(
      rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  EXPECT_EQ(writes.load(), 0u);
  EXPECT_EQ(rb.GetStats().worker_state, RingWorkerState::kPrefilling);

  // Drain overrides PREFILLING immediately for short jobs!
  ASSERT_TRUE(rb.Drain());
  EXPECT_EQ(writes.load(), 1u);
  rb.Stop();
}

TEST(TapeRingBufTest, AbortCallbackAbortsReplayWithEinval)
{
  std::atomic<bool> fail_first{true};
  std::atomic<bool> should_abort{false};
  std::atomic<size_t> replay_writes{0};

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 8192;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    if (fail_first.load()) {
      errno = ENOSPC;
      return -1;
    }
    replay_writes++;
    return static_cast<ssize_t>(len);
  };
  ops.should_abort_fn = [&]() -> bool { return should_abort.load(); };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  auto blk = MakeSyntheticBb02Block(0, 256, 0x77);
  RingSlotHeader m{};
  ASSERT_TRUE(
      rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  EXPECT_FALSE(rb.Drain());
  ASSERT_TRUE(rb.PrepareErrorForReplay());

  fail_first = false;
  should_abort = true;
  int err = 0;
  EXPECT_FALSE(rb.Replay(nullptr, &err));
  EXPECT_EQ(err, EINVAL);
  EXPECT_EQ(replay_writes.load(), 0u);

  rb.DiscardUnreplayed();
  EXPECT_FALSE(rb.HasUnreplayedData());
  rb.Stop();
}

TEST(TapeRingBufTest, ConcurrentProducersAndStatusReaderNoDataRace)
{
  std::atomic<uint64_t> written_blocks{0};
  std::atomic<bool> stop_reader{false};

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 32768;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    written_blocks++;
    return static_cast<ssize_t>(len);
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  // Status reader thread (simulates concurrent `status storage`)
  std::thread reader([&]() {
    while (!stop_reader.load()) {
      auto st = rb.GetStats();
      EXPECT_LE(st.used_bytes, st.capacity_bytes);
      std::this_thread::yield();
    }
  });

  constexpr int kThreads = 4;
  constexpr int kBlocksPerThread = 150;
  std::vector<std::thread> producers;
  for (int t = 0; t < kThreads; ++t) {
    producers.emplace_back([&, t]() {
      for (int i = 0; i < kBlocksPerThread; ++i) {
        auto blk
            = MakeSyntheticBb02Block(static_cast<uint32_t>(t * 1000 + i), 256,
                                     static_cast<uint8_t>((t + i) & 0xFF));
        RingSlotHeader m{};
        m.jcr_id = static_cast<uint32_t>(t + 1);
        ASSERT_TRUE(
            rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
      }
    });
  }

  for (auto& th : producers) { th.join(); }
  ASSERT_TRUE(rb.Drain());
  stop_reader = true;
  reader.join();
  rb.Stop();

  EXPECT_EQ(written_blocks.load(),
            static_cast<uint64_t>(kThreads * kBlocksPerThread));
  EXPECT_EQ(rb.GetStats().total_written_blocks,
            static_cast<uint64_t>(kThreads * kBlocksPerThread));
}

TEST(TapeRingBufTest, LargeSlotGreaterThanHalfCapacityDoesNotDeadlock)
{
  for (uint32_t low_wm : {0u, 80u}) {
    std::atomic<uint64_t> written{0};
    TapeRingBuf rb;
    RingBufConfig cfg{};
    cfg.capacity_bytes = 2048;
    cfg.low_watermark_pct = low_wm;

    RingBufIoOps ops{};
    ops.write_fn = [&](const void*, size_t len) -> ssize_t {
      written++;
      return static_cast<ssize_t>(len);
    };

    ASSERT_TRUE(rb.Init(cfg, ops));
    ASSERT_TRUE(rb.Start());

    // First enqueue a 512B block so offsets move mid-buffer, then enqueue
    // multiple 1200B blocks (> capacity / 2) that would previously deadlock.
    auto small_blk = MakeSyntheticBb02Block(0, 512, 0x11);
    RingSlotHeader m{};
    ASSERT_TRUE(rb.EnqueueBlock(small_blk.data(),
                                static_cast<uint32_t>(small_blk.size()), m));
    for (uint32_t i = 1; i <= 5; ++i) {
      auto large_blk = MakeSyntheticBb02Block(i, 1200, static_cast<uint8_t>(i));
      ASSERT_TRUE(rb.EnqueueBlock(large_blk.data(),
                                  static_cast<uint32_t>(large_blk.size()), m));
    }

    ASSERT_TRUE(rb.Drain());
    rb.Stop();
    EXPECT_EQ(written.load(), 6u);
  }
}

TEST(TapeRingBufTest, LowSpeedHoldWaitsEvenWhenLowWatermarkIsZero)
{
  std::atomic<int> writes{0};
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 64 * 1024;
  cfg.low_watermark_pct = 0;  // Default: must still enter kLowSpeedHold!
  cfg.min_speed_bytes_per_sec = 100ULL * 1024ULL * 1024ULL * 1024ULL;
  cfg.min_speed_threshold_sec = 0;
  cfg.min_speed_recovery_sec = 1;

  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    writes++;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    return static_cast<ssize_t>(len);
  };

  ASSERT_TRUE(rb.Init(cfg, ops));
  ASSERT_TRUE(rb.Start());

  RingSlotHeader m{};
  for (uint32_t i = 0; i < 4; ++i) {
    auto blk = MakeSyntheticBb02Block(i, 256, static_cast<uint8_t>(i));
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }

  // Wait briefly for worker to trip low-speed hold on writes 1..2, then drain.
  std::this_thread::sleep_for(std::chrono::milliseconds(80));
  EXPECT_GE(rb.GetStats().low_speed_hold_count, 1u);
  ASSERT_TRUE(rb.Drain());
  rb.Stop();
  EXPECT_EQ(writes.load(), 4);
}

TEST(TapeRingBufTest, DiscardUnreplayedHarvestsPhysicallyWrittenSlots)
{
  std::atomic<uint32_t> written{0};
  std::atomic<uint32_t> committed{0};
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 64 * 1024;
  cfg.low_watermark_pct = 0;

  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    written.fetch_add(1);
    return static_cast<ssize_t>(len);
  };
  ops.commit_slot_fn = [&](const RingSlotHeader& hdr) {
    if (hdr.type == RingSlotType::kData) { committed.fetch_add(1); }
  };

  ASSERT_TRUE(rb.Init(cfg, ops));
  ASSERT_TRUE(rb.Start());

  RingSlotHeader m{};
  for (uint32_t i = 0; i < 4; ++i) {
    auto blk = MakeSyntheticBb02Block(i, 256, static_cast<uint8_t>(i));
    ASSERT_TRUE(
        rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  }

  // Wait for worker to physically write all 4 blocks without calling Drain()
  // or Harvest(), then simulate canceled job DiscardUnreplayed().
  for (int i = 0; i < 100 && written.load() < 4; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_EQ(written.load(), 4u);
  rb.DiscardUnreplayed();
  EXPECT_EQ(committed.load(), written.load());
}

TEST(TapeRingBufTest, ReplaySuppressesLeadingWeofAtBlockZero)
{
  std::atomic<bool> fail_weof_once{true};
  std::vector<std::string> vol2_events;
  std::vector<uint32_t> committed_files;
  bool on_vol2 = false;

  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 64 * 1024;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    if (on_vol2) { vol2_events.emplace_back("DATA"); }
    return static_cast<ssize_t>(len);
  };
  ops.weof_fn = [&](int) -> int {
    if (fail_weof_once.exchange(false)) {
      errno = ENOSPC;
      return -1;
    }
    if (on_vol2) { vol2_events.emplace_back("WEOF"); }
    return 0;
  };
  ops.commit_slot_fn = [&](const RingSlotHeader& hdr) {
    if (on_vol2 && hdr.type == RingSlotType::kData) {
      committed_files.push_back(hdr.written_file);
    }
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  RingSlotHeader m{};
  auto b1 = MakeSyntheticBb02Block(0, 256, 0x11);
  auto b2 = MakeSyntheticBb02Block(1, 256, 0x22);
  auto b3 = MakeSyntheticBb02Block(2, 256, 0x33);
  ASSERT_TRUE(rb.EnqueueBlock(b1.data(), static_cast<uint32_t>(b1.size()), m));
  ASSERT_TRUE(rb.EnqueueWeof(1, m));  // Fails with ENOSPC on Vol 1!
  ASSERT_TRUE(rb.EnqueueBlock(b2.data(), static_cast<uint32_t>(b2.size()), m));
  ASSERT_TRUE(rb.EnqueueWeof(1, m));  // Mid-stream WEOF after b2
  ASSERT_TRUE(rb.EnqueueBlock(b3.data(), static_cast<uint32_t>(b3.size()), m));

  EXPECT_FALSE(rb.Drain());
  ASSERT_TRUE(rb.PrepareErrorForReplay());

  // Mount fresh Vol 2 at (file=1, block=0): leading WEOF must be suppressed so
  // Vol 2 never starts with [VOL_LABEL][EOF][EOF], while mid-stream WEOF after
  // b2 IS preserved!
  on_vol2 = true;
  rb.SetInitialPosition(1, 0);
  uint32_t replayed = 0;
  ASSERT_TRUE(rb.Replay(&replayed));
  rb.Stop();

  EXPECT_EQ(replayed, 2u);
  ASSERT_EQ(vol2_events.size(), 3u);
  EXPECT_EQ(vol2_events[0], "DATA");
  EXPECT_EQ(vol2_events[1], "WEOF");
  EXPECT_EQ(vol2_events[2], "DATA");
  ASSERT_EQ(committed_files.size(), 2u);
  EXPECT_EQ(committed_files[0], 1u);
  EXPECT_EQ(committed_files[1], 2u);
}

TEST(TapeRingBufTest, UncommittedPayloadBytesIncludesUnharvestedWrittenSlots)
{
  std::atomic<uint32_t> written{0};
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 64 * 1024;
  RingBufIoOps ops{};
  ops.write_fn = [&](const void*, size_t len) -> ssize_t {
    written.fetch_add(1);
    return static_cast<ssize_t>(len);
  };

  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  ASSERT_TRUE(rb.Start());

  RingSlotHeader m{};
  auto blk = MakeSyntheticBb02Block(0, 512, 0x55);
  const uint32_t blen = static_cast<uint32_t>(blk.size());
  ASSERT_TRUE(rb.EnqueueBlock(blk.data(), blen, m));
  ASSERT_TRUE(rb.EnqueueBlock(blk.data(), blen, m));

  for (int i = 0; i < 100 && written.load() < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_EQ(written.load(), 2u);

  // Worker has written both blocks (in_flight == 0), but Harvest() has not run
  // yet -> uncommitted_payload_bytes must still include both blocks!
  EXPECT_EQ(rb.GetStats().uncommitted_payload_bytes, 2ULL * blen);
  rb.Harvest();
  EXPECT_EQ(rb.GetStats().uncommitted_payload_bytes, 0ULL);
  rb.Stop();
}

TEST(TapeRingBufTest, ReinitResetsUncommittedBytesAndDrainFailsWithUnwrittenData)
{
  TapeRingBuf rb;
  RingBufConfig cfg{};
  cfg.capacity_bytes = 64 * 1024;
  RingBufIoOps ops{};
  ops.write_fn = [](const void*, size_t len) -> ssize_t {
    return static_cast<ssize_t>(len);
  };

  ASSERT_TRUE(rb.Init(cfg, ops));
  auto blk = MakeSyntheticBb02Block(0, 512, 0x77);
  RingSlotHeader m{};
  ASSERT_TRUE(rb.EnqueueBlock(blk.data(), static_cast<uint32_t>(blk.size()), m));
  EXPECT_GT(rb.GetStats().uncommitted_payload_bytes, 0ULL);

  // Worker was never started: Drain() must fail rather than reporting success
  // while unwritten data sits in [m_tail_off .. m_head_off).
  EXPECT_FALSE(rb.Drain());

  // Re-initializing must reset uncommitted_payload_bytes to zero.
  ASSERT_TRUE(rb.Init(cfg, std::move(ops)));
  EXPECT_EQ(rb.GetStats().uncommitted_payload_bytes, 0ULL);
}

TEST(TapeRingBufTest, DeviceResourceValidateRejectsUndersizedRingBuffer)
{
  auto check_ring_cfg = [](uint64_t ring_bytes, uint32_t max_blk) -> bool {
    DeviceResource res;
    res.resource_name_ = const_cast<char*>("TapeDrive0");
    res.device_type = "Tape";
    res.archive_device_string = const_cast<char*>("/dev/null");
    res.max_concurrent_jobs = 1;
    res.max_block_size = max_blk;
    res.ring_buffer_size = ring_bytes;
    const bool valid = res.Validate();
    res.resource_name_ = nullptr;
    res.archive_device_string = nullptr;
    return valid;
  };

  // < 256 bytes must be rejected.
  EXPECT_FALSE(check_ring_cfg(128ULL, 64512U));
  // 1 MiB ring with 1 MiB max_block_size cannot hold 2 full slots -> rejected.
  EXPECT_FALSE(check_ring_cfg(1024ULL * 1024ULL, 1024U * 1024U));
  // 4 MiB ring with 1 MiB max_block_size holds >= 2 full slots -> accepted.
  EXPECT_TRUE(check_ring_cfg(4ULL * 1024ULL * 1024ULL, 1024U * 1024U));
}

}  // namespace
}  // namespace storagedaemon
