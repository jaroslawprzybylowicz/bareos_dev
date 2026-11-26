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

#ifndef BAREOS_STORED_TAPE_RING_BUF_H_
#define BAREOS_STORED_TAPE_RING_BUF_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

#include <sys/types.h>

namespace storagedaemon {

constexpr uint32_t kRingSlotMagic = 0x42524E47u;  // "BRNG"
constexpr size_t kRingSlotAlign = 64u;
constexpr uint32_t kRingSlotFlagFromMaxFileSize = 1u << 0;
constexpr uint32_t kRingSlotFlagWrittenOk = 1u << 1;

enum class RingSlotType : uint32_t {
  kData = 1,
  kWeof = 2,
  kPad = 3,
};

enum class RingWorkerState : uint32_t {
  kIdle = 0,
  kPrefilling = 1,
  kStreaming = 2,
  kDraining = 3,
  kLowSpeedHold = 4,
  kErrorStopped = 5,
};

struct alignas(64) RingSlotHeader {
  uint32_t magic{kRingSlotMagic};
  RingSlotType type{RingSlotType::kData};
  uint32_t total_bytes{0};
  uint32_t payload_len{0};
  uint32_t binbuf{0};
  uint32_t first_index{0};
  uint32_t last_index{0};
  uint32_t block_num_hint{0};
  uint32_t written_file{0};
  uint32_t written_block_num{0};
  uint32_t flags{0};
  uint32_t jcr_id{0};
  void* dcr{nullptr};
  uint64_t write_time_us{0};
};

static_assert(sizeof(RingSlotHeader) == 64,
              "RingSlotHeader must be exactly 64 bytes");
static_assert(alignof(RingSlotHeader) == 64,
              "RingSlotHeader must be 64-byte aligned");

constexpr size_t AlignUp64(size_t n) noexcept
{
  return (n + (kRingSlotAlign - 1u)) & ~(kRingSlotAlign - 1u);
}

constexpr size_t RingSlotTotalBytes(uint32_t payload_len) noexcept
{
  return AlignUp64(sizeof(RingSlotHeader) + static_cast<size_t>(payload_len));
}

constexpr size_t RingBytesUsed(size_t head_off, size_t commit_off) noexcept
{
  return head_off >= commit_off ? (head_off - commit_off) : 0u;
}

constexpr size_t RingBytesAvailable(size_t capacity,
                                    size_t head_off,
                                    size_t commit_off) noexcept
{
  const size_t used = RingBytesUsed(head_off, commit_off);
  return used <= capacity ? (capacity - used) : 0u;
}

constexpr size_t RingBytesInFlight(size_t head_off, size_t tail_off) noexcept
{
  return head_off >= tail_off ? (head_off - tail_off) : 0u;
}

constexpr size_t RingBytesCommittedPending(size_t tail_off,
                                           size_t commit_off) noexcept
{
  return tail_off >= commit_off ? (tail_off - commit_off) : 0u;
}

constexpr bool RingCursorsValid(size_t capacity,
                                size_t commit_off,
                                size_t tail_off,
                                size_t head_off) noexcept
{
  return (commit_off <= tail_off) && (tail_off <= head_off)
         && ((head_off - commit_off) <= capacity);
}

constexpr double RingFillRatio(size_t capacity,
                               size_t head_off,
                               size_t commit_off) noexcept
{
  if (capacity == 0u) { return 0.0; }
  return static_cast<double>(RingBytesUsed(head_off, commit_off))
         / static_cast<double>(capacity);
}

constexpr bool ShouldEnterStreaming(size_t in_flight_bytes,
                                    size_t capacity,
                                    uint32_t low_watermark_pct,
                                    bool force_drain) noexcept
{
  if (force_drain || low_watermark_pct == 0u || capacity == 0u) { return true; }
  const uint32_t clamped = low_watermark_pct > 95u ? 95u : low_watermark_pct;
  const size_t threshold = (capacity / 100u) * clamped
                           + ((capacity % 100u) * clamped) / 100u;
  return in_flight_bytes >= threshold;
}

constexpr const char* RingWorkerStateToString(RingWorkerState st) noexcept
{
  switch (st) {
    case RingWorkerState::kIdle:
      return "IDLE";
    case RingWorkerState::kPrefilling:
      return "PREFILLING";
    case RingWorkerState::kStreaming:
      return "STREAMING";
    case RingWorkerState::kDraining:
      return "DRAINING";
    case RingWorkerState::kLowSpeedHold:
      return "LOW_SPEED_HOLD";
    case RingWorkerState::kErrorStopped:
      return "ERROR_STOPPED";
  }
  return "UNKNOWN";
}

struct RingBufConfig {
  uint64_t capacity_bytes{0};
  uint32_t low_watermark_pct{0};
  uint64_t min_speed_bytes_per_sec{0};
  uint32_t min_speed_threshold_sec{0};
  uint32_t min_speed_recovery_sec{0};
};

struct RingBufStats {
  uint64_t capacity_bytes{0};
  uint64_t used_bytes{0};
  uint64_t in_flight_bytes{0};
  uint64_t unharvested_bytes{0};
  uint64_t uncommitted_payload_bytes{0};
  uint64_t high_water_bytes{0};
  uint64_t total_enqueued_blocks{0};
  uint64_t total_written_blocks{0};
  uint64_t total_enqueued_weofs{0};
  uint64_t total_written_weofs{0};
  uint64_t total_replayed_blocks{0};
  uint64_t total_replayed_weofs{0};
  uint64_t underrun_count{0};
  uint64_t low_speed_hold_count{0};
  double last_speed_bytes_per_sec{0.0};
  RingWorkerState worker_state{RingWorkerState::kIdle};
  int error_errno{0};
  bool error_stopped{false};
};

struct RingBufIoOps {
  std::function<ssize_t(const void* buf, size_t len)> write_fn;
  std::function<int(int count)> weof_fn;
  std::function<bool()> should_abort_fn;
  std::function<void(const RingSlotHeader& hdr)> commit_slot_fn;
  std::function<bool(uint8_t* payload, uint32_t payload_len, RingSlotHeader& hdr)>
      replay_transform_fn;
};

class TapeRingBuf {
 public:
  static bool IsOnWorkerWriteThread() noexcept
  {
    return t_in_ring_worker_write;
  }

  TapeRingBuf() = default;
  ~TapeRingBuf();

  TapeRingBuf(const TapeRingBuf&) = delete;
  TapeRingBuf& operator=(const TapeRingBuf&) = delete;

  bool Init(const RingBufConfig& cfg, RingBufIoOps ops);
  bool Start();
  void Stop();

  bool EnqueueBlock(const void* data,
                    uint32_t wlen,
                    const RingSlotHeader& meta);
  bool EnqueueWeof(int count, const RingSlotHeader& meta);

  size_t Harvest();
  bool Drain();

  bool PrepareErrorForReplay(int* out_errno = nullptr);
  bool Replay(uint32_t* out_replayed_blocks = nullptr,
              int* out_errno = nullptr);
  void DiscardUnreplayed();

  void SetInitialPosition(uint32_t file_num, uint32_t block_num);

  bool IsInitialized() const noexcept;
  bool IsRunning() const noexcept;
  bool HasError() const noexcept;
  int GetErrorErrno() const noexcept;
  bool HasUnreplayedData() const noexcept;
  RingBufStats GetStats() const;

 private:
  static thread_local bool t_in_ring_worker_write;

  void WorkerLoop();
  bool EnqueueSlotInternal(RingSlotType type,
                           const void* payload,
                           uint32_t payload_len,
                           const RingSlotHeader& meta);
  size_t HarvestLocked(std::unique_lock<std::mutex>& lock);
  void JoinWorkerLocked(std::unique_lock<std::mutex>& lock);

  mutable std::mutex m_mutex;
  std::condition_variable m_data_cv;
  std::condition_variable m_space_cv;
  std::condition_variable m_drain_cv;

  RingBufConfig m_cfg{};
  RingBufIoOps m_ops{};
  std::vector<uint8_t> m_arena;
  size_t m_capacity{0};

  // Monotonic byte offsets into the circular arena (index = off % m_capacity).
  // Invariant: m_commit_off <= m_tail_off <= m_head_off
  //            and (m_head_off - m_commit_off) <= m_capacity.
  size_t m_commit_off{0};
  size_t m_tail_off{0};
  size_t m_head_off{0};

  uint32_t m_worker_file{0};
  uint32_t m_worker_block{0};

  std::thread m_worker;
  bool m_initialized{false};
  bool m_running{false};
  bool m_shutdown{false};
  bool m_draining{false};
  bool m_error_stopped{false};
  int m_error_errno{0};
  RingWorkerState m_worker_state{RingWorkerState::kIdle};

  // Telemetry & low-speed hold tracking
  uint64_t m_uncommitted_payload_bytes{0};
  uint64_t m_high_water_bytes{0};
  uint64_t m_total_enqueued_blocks{0};
  uint64_t m_total_written_blocks{0};
  uint64_t m_total_enqueued_weofs{0};
  uint64_t m_total_written_weofs{0};
  uint64_t m_total_replayed_blocks{0};
  uint64_t m_total_replayed_weofs{0};
  uint64_t m_underrun_count{0};
  uint64_t m_low_speed_hold_count{0};
  double m_last_speed_bytes_per_sec{0.0};
  std::chrono::steady_clock::time_point m_low_speed_since{};
  bool m_low_speed_active{false};
};

}  // namespace storagedaemon

#endif  // BAREOS_STORED_TAPE_RING_BUF_H_
