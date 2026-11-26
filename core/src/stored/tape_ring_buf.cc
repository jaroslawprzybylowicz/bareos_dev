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

#include "stored/tape_ring_buf.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace storagedaemon {

thread_local bool TapeRingBuf::t_in_ring_worker_write = false;

TapeRingBuf::~TapeRingBuf() { Stop(); }

bool TapeRingBuf::Init(const RingBufConfig& cfg, RingBufIoOps ops)
{
  Stop();

  std::lock_guard<std::mutex> lock(m_mutex);
  if (cfg.capacity_bytes < AlignUp64(sizeof(RingSlotHeader) * 4u)
      || cfg.capacity_bytes > (SIZE_MAX - kRingSlotAlign)
      || !ops.write_fn) {
    return false;
  }

  m_cfg = cfg;
  if (m_cfg.low_watermark_pct > 95u) { m_cfg.low_watermark_pct = 95u; }
  m_capacity = AlignUp64(static_cast<size_t>(m_cfg.capacity_bytes));
  m_cfg.capacity_bytes = m_capacity;
  m_ops = std::move(ops);

  try {
    m_arena.assign(m_capacity, 0u);
  } catch (...) {
    m_capacity = 0;
    m_initialized = false;
    return false;
  }

  m_commit_off = 0;
  m_tail_off = 0;
  m_head_off = 0;
  m_uncommitted_payload_bytes = 0;
  m_worker_file = 0;
  m_worker_block = 0;
  m_shutdown = false;
  m_draining = false;
  m_error_stopped = false;
  m_error_errno = 0;
  m_worker_state = RingWorkerState::kIdle;
  m_high_water_bytes = 0;
  m_total_enqueued_blocks = 0;
  m_total_written_blocks = 0;
  m_total_enqueued_weofs = 0;
  m_total_written_weofs = 0;
  m_total_replayed_blocks = 0;
  m_total_replayed_weofs = 0;
  m_underrun_count = 0;
  m_low_speed_hold_count = 0;
  m_last_speed_bytes_per_sec = 0.0;
  m_low_speed_active = false;
  m_initialized = true;
  return true;
}

bool TapeRingBuf::Start()
{
  std::unique_lock<std::mutex> lock(m_mutex);
  if (!m_initialized) { return false; }
  if (m_running) { return true; }
  if (m_worker.joinable()) { JoinWorkerLocked(lock); }

  m_shutdown = false;
  m_draining = false;
  m_error_stopped = false;
  m_error_errno = 0;
  m_low_speed_active = false;
  m_worker_state = (m_cfg.low_watermark_pct > 0u) ? RingWorkerState::kPrefilling
                                                  : RingWorkerState::kStreaming;
  m_running = true;
  m_worker = std::thread(&TapeRingBuf::WorkerLoop, this);
  return true;
}

void TapeRingBuf::JoinWorkerLocked(std::unique_lock<std::mutex>& lock)
{
  if (!m_worker.joinable()) { return; }
  std::thread t = std::move(m_worker);
  lock.unlock();
  if (t.joinable()) { t.join(); }
  lock.lock();
}

void TapeRingBuf::Stop()
{
  std::unique_lock<std::mutex> lock(m_mutex);
  m_shutdown = true;
  m_data_cv.notify_all();
  m_space_cv.notify_all();
  m_drain_cv.notify_all();
  JoinWorkerLocked(lock);
  m_running = false;
  m_worker_state = RingWorkerState::kIdle;
}

void TapeRingBuf::SetInitialPosition(uint32_t file_num, uint32_t block_num)
{
  std::lock_guard<std::mutex> lock(m_mutex);
  m_worker_file = file_num;
  m_worker_block = block_num;
}

bool TapeRingBuf::EnqueueBlock(const void* data,
                               uint32_t wlen,
                               const RingSlotHeader& meta)
{
  if (!data || wlen == 0u) { return false; }
  return EnqueueSlotInternal(RingSlotType::kData, data, wlen, meta);
}

bool TapeRingBuf::EnqueueWeof(int count, const RingSlotHeader& meta)
{
  if (count <= 0) { return false; }
  RingSlotHeader copy = meta;
  copy.payload_len = static_cast<uint32_t>(count);
  return EnqueueSlotInternal(RingSlotType::kWeof, nullptr, 0u, copy);
}

bool TapeRingBuf::EnqueueSlotInternal(RingSlotType type,
                                      const void* payload,
                                      uint32_t payload_len,
                                      const RingSlotHeader& meta)
{
  const size_t slot_bytes = RingSlotTotalBytes(payload_len);
  std::unique_lock<std::mutex> lock(m_mutex);

  if (!m_initialized || slot_bytes > m_capacity || slot_bytes > UINT32_MAX) {
    errno = EINVAL;
    return false;
  }

  for (;;) {
    if (m_error_stopped || m_shutdown) {
      errno = m_error_errno != 0 ? m_error_errno : EIO;
      return false;
    }

    if (m_commit_off == m_tail_off && m_tail_off == m_head_off) {
      m_commit_off = 0;
      m_tail_off = 0;
      m_head_off = 0;
    }

    const size_t avail
        = RingBytesAvailable(m_capacity, m_head_off, m_commit_off);
    const size_t pos = m_head_off % m_capacity;
    const size_t contig_to_end = m_capacity - pos;

    size_t needed = slot_bytes;
    bool need_pad = false;
    if (contig_to_end < slot_bytes) {
      if (contig_to_end > UINT32_MAX) {
        errno = EINVAL;
        return false;
      }
      need_pad = true;
      needed = contig_to_end + slot_bytes;
    }

    if (avail >= needed) {
      if (need_pad) {
        RingSlotHeader pad{};
        pad.magic = kRingSlotMagic;
        pad.type = RingSlotType::kPad;
        pad.total_bytes = static_cast<uint32_t>(contig_to_end);
        std::memcpy(m_arena.data() + pos, &pad, sizeof(RingSlotHeader));
        m_head_off += contig_to_end;
      }

      const size_t write_pos = m_head_off % m_capacity;
      RingSlotHeader hdr = meta;
      hdr.magic = kRingSlotMagic;
      hdr.type = type;
      hdr.total_bytes = static_cast<uint32_t>(slot_bytes);
      if (type == RingSlotType::kData) { hdr.payload_len = payload_len; }
      hdr.flags &= ~kRingSlotFlagWrittenOk;

      std::memcpy(m_arena.data() + write_pos, &hdr, sizeof(RingSlotHeader));
      if (type == RingSlotType::kData && payload_len > 0u) {
        std::memcpy(m_arena.data() + write_pos + sizeof(RingSlotHeader),
                    payload, payload_len);
      }

      m_head_off += slot_bytes;
      const size_t used = RingBytesUsed(m_head_off, m_commit_off);
      if (used > m_high_water_bytes) { m_high_water_bytes = used; }

      if (type == RingSlotType::kData) {
        m_total_enqueued_blocks++;
        m_uncommitted_payload_bytes += payload_len;
      } else if (type == RingSlotType::kWeof) {
        m_total_enqueued_weofs++;
      }

      m_data_cv.notify_one();
      return true;
    }

    // Reclaim any already-written slots before sleeping so a single producer
    // never deadlocks waiting for itself to harvest!
    if (m_commit_off < m_tail_off) {
      HarvestLocked(lock);
      continue;
    }

    // Anti-starvation: if in-flight slots block contiguous allocation while
    // the worker is holding in prefill or low-speed hold, wake the worker to
    // flush so space can be reclaimed.
    if (m_tail_off < m_head_off
        && (m_worker_state == RingWorkerState::kPrefilling
            || m_worker_state == RingWorkerState::kLowSpeedHold)) {
      m_worker_state = RingWorkerState::kStreaming;
      m_data_cv.notify_one();
    }

    m_space_cv.wait(lock, [this, slot_bytes]() {
      if (m_error_stopped || m_shutdown || (m_commit_off < m_tail_off)
          || (m_commit_off == m_tail_off && m_tail_off == m_head_off)) {
        return true;
      }
      if (m_tail_off < m_head_off
          && (m_worker_state == RingWorkerState::kPrefilling
              || m_worker_state == RingWorkerState::kLowSpeedHold)) {
        return true;
      }
      const size_t cur_pos = m_head_off % m_capacity;
      const size_t cur_contig = m_capacity - cur_pos;
      const size_t cur_needed
          = (cur_contig < slot_bytes) ? (cur_contig + slot_bytes) : slot_bytes;
      return RingBytesAvailable(m_capacity, m_head_off, m_commit_off)
             >= cur_needed;
    });
  }
}

size_t TapeRingBuf::Harvest()
{
  std::unique_lock<std::mutex> lock(m_mutex);
  return HarvestLocked(lock);
}

size_t TapeRingBuf::HarvestLocked(std::unique_lock<std::mutex>& lock)
{
  size_t harvested = 0;

  while (m_commit_off < m_tail_off) {
    const size_t pos = m_commit_off % m_capacity;
    RingSlotHeader hdr{};
    std::memcpy(&hdr, m_arena.data() + pos, sizeof(RingSlotHeader));
    m_commit_off += hdr.total_bytes;

    if (hdr.type == RingSlotType::kPad) { continue; }
    if (hdr.type == RingSlotType::kData) {
      m_uncommitted_payload_bytes
          = (m_uncommitted_payload_bytes >= hdr.payload_len)
                ? (m_uncommitted_payload_bytes - hdr.payload_len)
                : 0u;
    }
    harvested++;

    if (m_ops.commit_slot_fn) {
      auto cb = m_ops.commit_slot_fn;
      lock.unlock();
      cb(hdr);
      lock.lock();
    }
  }

  if (harvested > 0u) { m_space_cv.notify_all(); }
  return harvested;
}

bool TapeRingBuf::Drain()
{
  std::unique_lock<std::mutex> lock(m_mutex);
  if (!m_initialized) { return true; }

  m_draining = true;
  m_data_cv.notify_all();

  while (m_running && !m_error_stopped && !m_shutdown
         && m_tail_off < m_head_off) {
    if (m_commit_off < m_tail_off) {
      HarvestLocked(lock);
      continue;
    }
    m_drain_cv.wait(lock, [this]() {
      return !m_running || m_error_stopped || m_shutdown
             || (m_tail_off == m_head_off) || (m_commit_off < m_tail_off);
    });
  }

  HarvestLocked(lock);
  m_draining = false;

  if (m_error_stopped || m_tail_off < m_head_off) {
    errno = m_error_errno != 0 ? m_error_errno : EIO;
    return false;
  }
  return true;
}

bool TapeRingBuf::PrepareErrorForReplay(int* out_errno)
{
  std::unique_lock<std::mutex> lock(m_mutex);
  if (!m_initialized) { return false; }

  // Stop worker without clearing [m_tail_off .. m_head_off).
  m_shutdown = true;
  m_data_cv.notify_all();
  m_space_cv.notify_all();
  m_drain_cv.notify_all();
  JoinWorkerLocked(lock);
  m_running = false;
  m_shutdown = false;

  // Commit everything that physically landed on the previous volume.
  HarvestLocked(lock);

  if (out_errno) { *out_errno = m_error_errno; }
  return true;
}

bool TapeRingBuf::Replay(uint32_t* out_replayed_blocks, int* out_errno)
{
  std::unique_lock<std::mutex> lock(m_mutex);
  if (!m_initialized) { return false; }
  if (m_running) {
    // Caller must have called PrepareErrorForReplay() first.
    m_shutdown = true;
    m_data_cv.notify_all();
    JoinWorkerLocked(lock);
    m_running = false;
    m_shutdown = false;
  }

  uint32_t replayed_blocks = 0;

  while (m_tail_off < m_head_off) {
    if (m_ops.should_abort_fn && m_ops.should_abort_fn()) {
      m_error_stopped = true;
      m_error_errno = EINVAL;
      if (out_replayed_blocks) { *out_replayed_blocks = replayed_blocks; }
      if (out_errno) { *out_errno = EINVAL; }
      errno = EINVAL;
      return false;
    }

    const size_t pos = m_tail_off % m_capacity;
    RingSlotHeader hdr{};
    std::memcpy(&hdr, m_arena.data() + pos, sizeof(RingSlotHeader));

    if (hdr.type == RingSlotType::kPad) {
      m_tail_off += hdr.total_bytes;
      m_commit_off = m_tail_off;
      continue;
    }

    if (hdr.type == RingSlotType::kData) {
      uint8_t* payload = m_arena.data() + pos + sizeof(RingSlotHeader);
      if (m_ops.replay_transform_fn) {
        auto xform = m_ops.replay_transform_fn;
        lock.unlock();
        bool xok = xform(payload, hdr.payload_len, hdr);
        lock.lock();
        if (!xok) {
          m_error_stopped = true;
          m_error_errno = EIO;
          if (out_replayed_blocks) { *out_replayed_blocks = replayed_blocks; }
          if (out_errno) { *out_errno = m_error_errno; }
          errno = m_error_errno;
          return false;
        }
      }

      auto write_fn = m_ops.write_fn;
      const uint32_t wlen = hdr.payload_len;
      lock.unlock();
      t_in_ring_worker_write = true;
      errno = 0;
      const ssize_t rc = write_fn(payload, wlen);
      const int saved_errno = errno;
      t_in_ring_worker_write = false;
      lock.lock();

      if (rc != static_cast<ssize_t>(wlen)) {
        m_error_stopped = true;
        m_error_errno = (rc < 0 && saved_errno != 0) ? saved_errno : ENOSPC;
        m_worker_state = RingWorkerState::kErrorStopped;
        if (out_replayed_blocks) { *out_replayed_blocks = replayed_blocks; }
        if (out_errno) { *out_errno = m_error_errno; }
        errno = m_error_errno;
        return false;
      }

      hdr.written_file = m_worker_file;
      hdr.written_block_num = m_worker_block++;
      hdr.flags |= kRingSlotFlagWrittenOk;
      std::memcpy(m_arena.data() + pos, &hdr, sizeof(RingSlotHeader));

      m_tail_off += hdr.total_bytes;
      m_commit_off = m_tail_off;
      m_uncommitted_payload_bytes
          = (m_uncommitted_payload_bytes >= hdr.payload_len)
                ? (m_uncommitted_payload_bytes - hdr.payload_len)
                : 0u;
      m_total_written_blocks++;
      m_total_replayed_blocks++;
      replayed_blocks++;

      if (m_ops.commit_slot_fn) {
        auto cb = m_ops.commit_slot_fn;
        lock.unlock();
        cb(hdr);
        lock.lock();
      }
    } else if (hdr.type == RingSlotType::kWeof) {
      // Never write an in-band WEOF at block 0 of a newly mounted volume (or
      // after zero data blocks): laying down [EOF][EOF] creates a double
      // filemark that standalone DR readers (bextract/bscan/bcopy/bls) treat
      // as logical EOD, truncating all subsequent blocks on the volume.
      if (m_worker_block == 0) {
        m_tail_off += hdr.total_bytes;
        m_commit_off = m_tail_off;
        continue;
      }
      auto weof_fn = m_ops.weof_fn;
      const int count = static_cast<int>(hdr.payload_len);
      int rc = 0;
      int saved_errno = 0;
      if (weof_fn) {
        lock.unlock();
        errno = 0;
        rc = weof_fn(count);
        saved_errno = errno;
        lock.lock();
      }

      if (rc != 0) {
        m_error_stopped = true;
        m_error_errno = saved_errno != 0 ? saved_errno : ENOSPC;
        m_worker_state = RingWorkerState::kErrorStopped;
        if (out_replayed_blocks) { *out_replayed_blocks = replayed_blocks; }
        if (out_errno) { *out_errno = m_error_errno; }
        errno = m_error_errno;
        return false;
      }

      m_worker_file += static_cast<uint32_t>(count);
      m_worker_block = 0;
      hdr.written_file = m_worker_file;
      hdr.written_block_num = 0;
      hdr.flags |= kRingSlotFlagWrittenOk;
      std::memcpy(m_arena.data() + pos, &hdr, sizeof(RingSlotHeader));

      m_tail_off += hdr.total_bytes;
      m_commit_off = m_tail_off;
      m_total_written_weofs++;
      m_total_replayed_weofs++;

      if (m_ops.commit_slot_fn) {
        auto cb = m_ops.commit_slot_fn;
        lock.unlock();
        cb(hdr);
        lock.lock();
      }
    }
  }

  // All pending slots replayed cleanly! Reset cursors and restart worker.
  m_commit_off = 0;
  m_tail_off = 0;
  m_head_off = 0;
  m_uncommitted_payload_bytes = 0;
  m_error_stopped = false;
  m_error_errno = 0;
  m_draining = false;
  m_low_speed_active = false;
  m_worker_state = (m_cfg.low_watermark_pct > 0u) ? RingWorkerState::kPrefilling
                                                  : RingWorkerState::kStreaming;
  m_running = true;
  m_worker = std::thread(&TapeRingBuf::WorkerLoop, this);
  m_space_cv.notify_all();

  if (out_replayed_blocks) { *out_replayed_blocks = replayed_blocks; }
  if (out_errno) { *out_errno = 0; }
  return true;
}

void TapeRingBuf::DiscardUnreplayed()
{
  std::unique_lock<std::mutex> lock(m_mutex);
  m_shutdown = true;
  m_data_cv.notify_all();
  m_space_cv.notify_all();
  m_drain_cv.notify_all();
  JoinWorkerLocked(lock);
  m_running = false;
  m_shutdown = false;
  // Harvest any blocks/filemarks that physically landed on tape before
  // discarding unacknowledged tail slots so dev->file/block_num stay in sync
  // with the drive head (prevents JobMedia StartBlock drift on AlwaysOpen).
  HarvestLocked(lock);
  m_commit_off = 0;
  m_tail_off = 0;
  m_head_off = 0;
  m_uncommitted_payload_bytes = 0;
  m_error_stopped = false;
  m_error_errno = 0;
  m_draining = false;
  m_worker_state = RingWorkerState::kIdle;
}

void TapeRingBuf::WorkerLoop()
{
  std::unique_lock<std::mutex> lock(m_mutex);

  for (;;) {
    if (m_shutdown) { break; }

    // Wait for data or prefill threshold
    if (m_tail_off == m_head_off) {
      if (m_worker_state == RingWorkerState::kStreaming
          && m_cfg.low_watermark_pct > 0u && !m_draining) {
        m_underrun_count++;
        m_worker_state = RingWorkerState::kPrefilling;
      }
      m_drain_cv.notify_all();
      m_data_cv.wait(
          lock, [this]() { return m_shutdown || (m_tail_off < m_head_off); });
      continue;
    }

    if (m_worker_state == RingWorkerState::kLowSpeedHold) {
      const uint32_t hold_pct
          = m_cfg.low_watermark_pct > 0u ? m_cfg.low_watermark_pct : 80u;
      const size_t in_flight = RingBytesInFlight(m_head_off, m_tail_off);
      if (m_cfg.min_speed_recovery_sec > 0u
          && !ShouldEnterStreaming(in_flight, m_capacity, hold_pct,
                                   m_draining)) {
        m_data_cv.wait_for(
            lock, std::chrono::seconds(m_cfg.min_speed_recovery_sec),
            [this, hold_pct]() {
              return m_shutdown || m_draining
                     || m_worker_state != RingWorkerState::kLowSpeedHold
                     || ShouldEnterStreaming(
                         RingBytesInFlight(m_head_off, m_tail_off), m_capacity,
                         hold_pct, m_draining);
            });
      }
      if (!m_shutdown) {
        m_worker_state = m_draining ? RingWorkerState::kDraining
                                    : RingWorkerState::kStreaming;
      }
      continue;
    }

    if (m_worker_state == RingWorkerState::kPrefilling) {
      const size_t in_flight = RingBytesInFlight(m_head_off, m_tail_off);
      if (!ShouldEnterStreaming(in_flight, m_capacity, m_cfg.low_watermark_pct,
                                m_draining)) {
        m_data_cv.wait(lock, [this]() {
          return m_shutdown || m_draining
                 || m_worker_state != RingWorkerState::kPrefilling
                 || ShouldEnterStreaming(
                     RingBytesInFlight(m_head_off, m_tail_off), m_capacity,
                     m_cfg.low_watermark_pct, m_draining);
        });
        continue;
      }
    }

    m_worker_state
        = m_draining ? RingWorkerState::kDraining : RingWorkerState::kStreaming;

    const size_t pos = m_tail_off % m_capacity;
    RingSlotHeader hdr{};
    std::memcpy(&hdr, m_arena.data() + pos, sizeof(RingSlotHeader));

    if (hdr.type == RingSlotType::kPad) {
      m_tail_off += hdr.total_bytes;
      m_space_cv.notify_all();
      continue;
    }

    if (hdr.type == RingSlotType::kData) {
      const uint8_t* payload = m_arena.data() + pos + sizeof(RingSlotHeader);
      const uint32_t wlen = hdr.payload_len;
      auto write_fn = m_ops.write_fn;

      lock.unlock();
      const auto t0 = std::chrono::steady_clock::now();
      t_in_ring_worker_write = true;
      errno = 0;
      const ssize_t rc = write_fn(payload, wlen);
      const int saved_errno = errno;
      t_in_ring_worker_write = false;
      const auto t1 = std::chrono::steady_clock::now();
      lock.lock();

      const auto elapsed_us
          = std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0)
                .count();

      if (rc != static_cast<ssize_t>(wlen)) {
        m_error_stopped = true;
        m_error_errno = (rc < 0 && saved_errno != 0) ? saved_errno : ENOSPC;
        m_worker_state = RingWorkerState::kErrorStopped;
        m_space_cv.notify_all();
        m_drain_cv.notify_all();
        break;
      }

      hdr.written_file = m_worker_file;
      hdr.written_block_num = m_worker_block++;
      hdr.write_time_us
          = elapsed_us > 0 ? static_cast<uint64_t>(elapsed_us) : 1u;
      hdr.flags |= kRingSlotFlagWrittenOk;
      std::memcpy(m_arena.data() + pos, &hdr, sizeof(RingSlotHeader));

      m_tail_off += hdr.total_bytes;
      m_total_written_blocks++;

      // Track instantaneous speed & low-speed hold hysteresis
      m_last_speed_bytes_per_sec = (static_cast<double>(wlen) * 1e6)
                                   / static_cast<double>(hdr.write_time_us);

      if (m_cfg.min_speed_bytes_per_sec > 0u && !m_draining) {
        if (m_last_speed_bytes_per_sec
            < static_cast<double>(m_cfg.min_speed_bytes_per_sec)) {
          if (!m_low_speed_active) {
            m_low_speed_active = true;
            m_low_speed_since = t1;
          } else {
            const auto low_dur
                = std::chrono::duration_cast<std::chrono::seconds>(
                      t1 - m_low_speed_since)
                      .count();
            if (low_dur
                >= static_cast<int64_t>(m_cfg.min_speed_threshold_sec)) {
              m_low_speed_hold_count++;
              m_low_speed_active = false;
              m_worker_state = RingWorkerState::kLowSpeedHold;
            }
          }
        } else {
          m_low_speed_active = false;
        }
      }

      m_space_cv.notify_all();
      m_drain_cv.notify_all();
    } else if (hdr.type == RingSlotType::kWeof) {
      const int count = static_cast<int>(hdr.payload_len);
      auto weof_fn = m_ops.weof_fn;

      lock.unlock();
      int rc = 0;
      int saved_errno = 0;
      if (weof_fn) {
        errno = 0;
        rc = weof_fn(count);
        saved_errno = errno;
      }
      lock.lock();

      if (rc != 0) {
        m_error_stopped = true;
        m_error_errno = saved_errno != 0 ? saved_errno : ENOSPC;
        m_worker_state = RingWorkerState::kErrorStopped;
        m_space_cv.notify_all();
        m_drain_cv.notify_all();
        break;
      }

      m_worker_file += static_cast<uint32_t>(count);
      m_worker_block = 0;
      hdr.written_file = m_worker_file;
      hdr.written_block_num = 0;
      hdr.flags |= kRingSlotFlagWrittenOk;
      std::memcpy(m_arena.data() + pos, &hdr, sizeof(RingSlotHeader));

      m_tail_off += hdr.total_bytes;
      m_total_written_weofs++;
      m_space_cv.notify_all();
      m_drain_cv.notify_all();
    }
  }

  m_running = false;
  m_space_cv.notify_all();
  m_drain_cv.notify_all();
}

bool TapeRingBuf::IsInitialized() const noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_initialized;
}

bool TapeRingBuf::IsRunning() const noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_running;
}

bool TapeRingBuf::HasError() const noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_error_stopped;
}

int TapeRingBuf::GetErrorErrno() const noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_error_errno;
}

bool TapeRingBuf::HasUnreplayedData() const noexcept
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_tail_off < m_head_off;
}

RingBufStats TapeRingBuf::GetStats() const
{
  std::lock_guard<std::mutex> lock(m_mutex);
  RingBufStats st{};
  st.capacity_bytes = m_capacity;
  st.used_bytes = RingBytesUsed(m_head_off, m_commit_off);
  st.in_flight_bytes = RingBytesInFlight(m_head_off, m_tail_off);
  st.unharvested_bytes = RingBytesCommittedPending(m_tail_off, m_commit_off);
  st.uncommitted_payload_bytes = m_uncommitted_payload_bytes;
  st.high_water_bytes = m_high_water_bytes;
  st.total_enqueued_blocks = m_total_enqueued_blocks;
  st.total_written_blocks = m_total_written_blocks;
  st.total_enqueued_weofs = m_total_enqueued_weofs;
  st.total_written_weofs = m_total_written_weofs;
  st.total_replayed_blocks = m_total_replayed_blocks;
  st.total_replayed_weofs = m_total_replayed_weofs;
  st.underrun_count = m_underrun_count;
  st.low_speed_hold_count = m_low_speed_hold_count;
  st.last_speed_bytes_per_sec = m_last_speed_bytes_per_sec;
  st.worker_state = m_worker_state;
  st.error_errno = m_error_errno;
  st.error_stopped = m_error_stopped;
  return st;
}

}  // namespace storagedaemon
