/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2014-2014 Planets Communications B.V.
   Copyright (C) 2014-2023 Bareos GmbH & Co. KG

   This program is Free Software; you can redistribute it and/or
   modify it under the terms of version three of the GNU Affero General Public
   License as published by the Free Software Foundation, which is
   listed in the file LICENSE.

   This program is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
   Affero General Public License for more details.

   You should have received a copy of the GNU Affero General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
   02110-1301, USA.
*/
/*
 * GENERIC Tape API device abstraction.
 *
 * Marco van Wieringen, June 2014
 */

#ifndef BAREOS_STORED_BACKENDS_GENERIC_TAPE_DEVICE_H_
#define BAREOS_STORED_BACKENDS_GENERIC_TAPE_DEVICE_H_

#include <atomic>
#include <memory>

#include "stored/dev.h"
#include "stored/lto_hw_crypto.h"
#include "stored/tape_ring_buf.h"

namespace storagedaemon {

class generic_tape_device : public Device {
 public:
  generic_tape_device() = default;
  virtual ~generic_tape_device()
  {
    close(nullptr);
    if (m_ring_buf) { m_ring_buf->Stop(); }
  }

  // Interface from Device
  virtual SeekMode GetSeekMode() const override { return SeekMode::FILE_BLOCK; }
  virtual bool IsTape() const override { return true; }
  virtual void OpenDevice(DeviceControlRecord* dcr, DeviceMode omode) override;
  virtual char* StatusDev() override;
  virtual bool eod(DeviceControlRecord* dcr) override;
  virtual void SetAteof() override;
  virtual void SetAteot() override;
  virtual bool offline() override;
  virtual bool weof(int num) override;
  virtual bool fsf(int num) override;
  virtual bool bsf(int num) override;
  virtual bool fsr(int num) override;
  virtual bool bsr(int num) override;
  virtual bool LoadDev() override;
  virtual void LockDoor() override;
  virtual void UnlockDoor() override;
  virtual void clrerror(int func) override;
  virtual void SetOsDeviceParameters(DeviceControlRecord* dcr) override;
  virtual int32_t GetOsTapeFile() override;
  virtual bool rewind(DeviceControlRecord* dcr) override;
  virtual bool UpdatePos(DeviceControlRecord* dcr) override;
  virtual bool Reposition(DeviceControlRecord* dcr,
                          uint32_t rfile,
                          uint32_t rblock) override;
  virtual bool MountBackend(DeviceControlRecord* dcr, int timeout) override;
  virtual bool UnmountBackend(DeviceControlRecord* dcr, int timeout) override;
  virtual int d_close(int) override;
  virtual int d_open(const char* pathname, int flags, int mode) override;
  virtual int d_ioctl(int fd, ioctl_req_t request, char* mt = NULL) override;
  virtual boffset_t d_lseek(DeviceControlRecord* dcr,
                            boffset_t offset,
                            int whence) override;
  virtual ssize_t d_read(int fd, void* buffer, size_t count) override;
  virtual ssize_t d_write(int fd, const void* buffer, size_t count) override;
  virtual bool d_truncate(DeviceControlRecord* dcr) override;

  // Lossless tape ring buffer overrides
  bool HasRingBuffer() const override { return ring_buffer_size > 0; }
  bool CanEnqueueRingPayload(uint32_t payload_len) const override
  {
    return ring_buffer_size > 0
           && RingSlotTotalBytes(payload_len) <= ring_buffer_size;
  }
  bool HasActiveRingData() const override
  {
    const TapeRingBuf* rb = m_ring_buf_ptr.load(std::memory_order_acquire);
    if (!rb || !rb->IsInitialized()) { return false; }
    const RingBufStats st = rb->GetStats();
    return rb->HasUnreplayedData() || st.used_bytes > 0
           || st.uncommitted_payload_bytes > 0;
  }
  bool IsRingOwnedBy(const DeviceControlRecord* dcr) const override
  {
    return dcr != nullptr && m_ring_owner_dcr == dcr;
  }
  bool EnqueueRingBlock(DeviceControlRecord* dcr,
                        DeviceBlock* block,
                        uint32_t wlen) override;
  bool EnqueueRingWeof(DeviceControlRecord* dcr,
                       int count,
                       bool from_max_file_size) override;
  bool DrainRingBuffer(DeviceControlRecord* dcr) override;
  bool PrepareRingErrorForReplay(DeviceControlRecord* dcr) override;
  bool ReplayRingBuffer(DeviceControlRecord* dcr) override;
  void DiscardRingBuffer() override;
  void StopRingBuffer() override;
  bool HasUnreplayedRingData() const override
  {
    const TapeRingBuf* rb = m_ring_buf_ptr.load(std::memory_order_acquire);
    return rb && rb->HasUnreplayedData();
  }
  uint64_t RingBufferedPayloadBytes() const override
  {
    const TapeRingBuf* rb = m_ring_buf_ptr.load(std::memory_order_acquire);
    return rb ? rb->GetStats().uncommitted_payload_bytes : 0;
  }
  void FormatRingBufferStatus(PoolMem& msg) const override;
  bool raw_weof(int num) override;
  ssize_t raw_d_write(int t_fd, const void* buffer, size_t count) override;

  // LTO hardware encryption state & write-guard overrides
  LtoHwEncState* GetHwEncState() override { return &m_hw_enc; }
  bool IsCryptoGuardTripped() const override
  {
    return m_hw_enc.IsGuardTripped();
  }
  void ClearCryptoGuardTripped() override { m_hw_enc.ClearGuardTripped(); }
  void ClearHwEncryptionKey() override
  {
    if (IsOpen()
        && (m_hw_enc.IsActive()
            || (device_resource && device_resource->IsHwCryptoConfigured()))) {
      m_hw_enc.ClearKey(this);
    }
  }
  bool VerifyHwEncryptionForReuse(DeviceControlRecord*) override
  {
    if (!device_resource || !device_resource->IsHwCryptoConfigured()) {
      return true;
    }
    return m_hw_enc.VerifyForReuse(this);
  }

 private:
  bool do_mount(DeviceControlRecord* dcr, int mount, int dotimeout);
  void OsClrError();
  void HandleError(int func);
  bool EnsureRingBufReady();
  void CommitRingSlot(const RingSlotHeader& hdr);
  bool RenumberBlockHeaderForReplay(uint8_t* payload,
                                    uint32_t payload_len,
                                    RingSlotHeader& hdr);
  bool IsDcrAttached(const DeviceControlRecord* candidate) const;

  LtoHwEncState m_hw_enc;
  std::unique_ptr<TapeRingBuf> m_ring_buf;
  std::atomic<TapeRingBuf*> m_ring_buf_ptr{nullptr};
  DeviceControlRecord* m_ring_owner_dcr{nullptr};
  DeviceControlRecord* m_harvest_caller_dcr{nullptr};
  uint32_t m_replay_next_block_num{0};
};

} /* namespace storagedaemon */

#endif  // BAREOS_STORED_BACKENDS_GENERIC_TAPE_DEVICE_H_
