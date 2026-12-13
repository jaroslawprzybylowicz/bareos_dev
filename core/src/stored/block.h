/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2000-2012 Free Software Foundation Europe e.V.
   Copyright (C) 2016-2026 Bareos GmbH & Co. KG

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
// Kern Sibbald, MM
/**
 * @file
 * Block definitions for Bareos media data format.
 */
#ifndef BAREOS_STORED_BLOCK_H_
#define BAREOS_STORED_BLOCK_H_

#include <cstddef>
#include <cstdint>
#include <span>

namespace storagedaemon {

class Device; /* for forward reference */
class DeviceControlRecord;

#define MAX_BLOCK_LENGTH 20000000 /**< this is a sort of sanity check */
#define DEFAULT_BLOCK_SIZE                                 \
  (512 * 126) /**< 64,512 N.B. do not use 65,536 here      \
                 the POSIX standard defaults the size of a \
                 tape record to 126 blocks (63k). */

/* Block Header definitions. */
#define BLKHDR1_ID "BB01"
#define BLKHDR2_ID "BB02"
#define BLKHDR_ID_LENGTH 4
#define BLKHDR_CS_LENGTH 4 /**< checksum length */
#define BLKHDR1_LENGTH 16  /**< Total length */
#define BLKHDR2_LENGTH 24  /**< Total length */

#define WRITE_BLKHDR_ID BLKHDR2_ID
#define WRITE_BLKHDR_LENGTH BLKHDR2_LENGTH
#define BLOCK_VER 2

/* Record header definitions */
#define RECHDR1_LENGTH 20
#define RECHDR2_LENGTH 12
#define WRITE_RECHDR_LENGTH RECHDR2_LENGTH

inline constexpr uint32_t kBlkHdrLenOffset = 4;
inline constexpr uint32_t kBlkHdrNumOffset = 8;
inline constexpr uint32_t kBlkHdrIdOffset = 12;

// Exact BB02 Block 0 Volume Label wire classifier:
// BB02 header (24 bytes): [12..15] == "BB02"
// First record header (12 bytes at offset 24): [24..27] big-endian FileIndex
// equal to PRE_LABEL (-1) or VOL_LABEL (-2).
constexpr bool IsBb02VolumeLabelBlock(std::span<const uint8_t> buf) noexcept
{
  if (buf.size() < static_cast<std::size_t>(BLKHDR2_LENGTH + RECHDR2_LENGTH)) {
    return false;
  }
  if (buf[kBlkHdrIdOffset + 0] != 'B' || buf[kBlkHdrIdOffset + 1] != 'B'
      || buf[kBlkHdrIdOffset + 2] != '0' || buf[kBlkHdrIdOffset + 3] != '2') {
    return false;
  }
  const uint32_t raw_fi
      = (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 0]) << 24)
        | (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 1]) << 16)
        | (static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 2]) << 8)
        | static_cast<uint32_t>(buf[BLKHDR2_LENGTH + 3]);
  const int32_t fi = static_cast<int32_t>(raw_fi);
  return fi == -1 /* PRE_LABEL */ || fi == -2 /* VOL_LABEL */;
}

/* Tape label and version definitions */
#define BareosId "Bareos 2.0 immortal\n"
#define BareosTapeVersion 20
#define BareosHwDrLabelMagic "BAREOS_HWDR_V1"

/**
 * This is the Media structure for a block header
 *  Note, when written, it is serialized.

   uint32_t CheckSum;
   uint32_t block_len;
   uint32_t BlockNumber;
   char     Id[BLKHDR_ID_LENGTH];

 * for BB02 block, we also have

   uint32_t VolSessionId;
   uint32_t VolSessionTime;
 */

/**
 * DeviceBlock for reading and writing blocks.
 * This is the basic unit that is written to the device, and
 * it contains a Block Header followed by Records.  Note,
 * at times (when reading a file), this block may contain
 * multiple blocks.
 *
 *  This is the memory structure for a device block.
 */
struct DeviceBlock {
  DeviceBlock* next; /* pointer to next one */
  Device* dev;       /* pointer to device */
  /* binbuf is the number of bytes remaining in the buffer.
   *   For writes, it is bytes not yet written.
   *   For reads, it is remaining bytes not yet read.
   */
  uint32_t binbuf;         /* bytes in buffer */
  uint32_t block_len;      /* length of current block read */
  uint32_t buf_len;        /* max/default block length */
  uint32_t BlockNumber;    /* sequential Bareos block number */
  uint32_t read_len;       /* bytes read into buffer, if zero, block empty */
  uint32_t VolSessionId;   /* */
  uint32_t VolSessionTime; /* */
  uint32_t read_errors;    /* block errors (checksum, header, ...) */
  int BlockVer;            /* block version 1 or 2 */
  bool write_failed;       /* set if write failed */
  bool block_read;         /* set when block read */
  int32_t FirstIndex;      /* first index this block */
  int32_t LastIndex;       /* last index this block */
  char* bufp;              /* pointer into buffer */
  POOLMEM* buf;            /* actual data buffer */
};

inline uint32_t BlockWriteNavail(DeviceBlock* block)
{
  return ((block)->buf_len - (block)->binbuf);
}

void DumpBlock(DeviceBlock* b, const char* msg);
DeviceBlock* new_block(Device* dev);
DeviceBlock* dup_block(DeviceBlock* eblock);
void InitBlockWrite(DeviceBlock* block);
void EmptyBlock(DeviceBlock* block);
void FreeBlock(DeviceBlock* block);
void PrintBlockReadErrors(JobControlRecord* jcr, DeviceBlock* block);
void SerBlockHeader(DeviceBlock* block);
bool FlushPendingJobMedia(DeviceControlRecord* dcr);
bool TerminateWritingVolume(DeviceControlRecord* dcr);

} /* namespace storagedaemon */

#endif  // BAREOS_STORED_BLOCK_H_
