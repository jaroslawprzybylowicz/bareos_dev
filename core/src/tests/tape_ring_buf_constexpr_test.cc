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

#include <gtest/gtest.h>
#include <string_view>

namespace storagedaemon {
namespace {

// Compile-time checks for 64-byte alignment and slot sizing
static_assert(AlignUp64(0u) == 0u);
static_assert(AlignUp64(1u) == 64u);
static_assert(AlignUp64(63u) == 64u);
static_assert(AlignUp64(64u) == 64u);
static_assert(AlignUp64(65u) == 128u);
static_assert(AlignUp64(64512u) == 64512u);

static_assert(RingSlotTotalBytes(0u) == 64u);
static_assert(RingSlotTotalBytes(1u) == 128u);
static_assert(RingSlotTotalBytes(64u) == 128u);
static_assert(RingSlotTotalBytes(65u) == 192u);
static_assert(RingSlotTotalBytes(65536u) == 65600u);

// Compile-time checks for 3-cursor invariants
static_assert(RingBytesUsed(0u, 0u) == 0u);
static_assert(RingBytesUsed(256u, 64u) == 192u);
static_assert(RingBytesUsed(64u, 256u) == 0u);

static_assert(RingBytesAvailable(1024u, 0u, 0u) == 1024u);
static_assert(RingBytesAvailable(1024u, 256u, 64u) == 832u);
static_assert(RingBytesAvailable(1024u, 1024u, 0u) == 0u);
static_assert(RingBytesAvailable(1024u, 2048u, 0u) == 0u);

static_assert(RingBytesInFlight(512u, 128u) == 384u);
static_assert(RingBytesInFlight(128u, 512u) == 0u);

static_assert(RingBytesCommittedPending(512u, 128u) == 384u);
static_assert(RingBytesCommittedPending(128u, 512u) == 0u);

static_assert(RingCursorsValid(1024u, 0u, 0u, 0u));
static_assert(RingCursorsValid(1024u, 64u, 256u, 512u));
static_assert(RingCursorsValid(1024u, 100u, 500u, 1124u));
static_assert(!RingCursorsValid(1024u, 256u, 128u, 512u));
static_assert(!RingCursorsValid(1024u, 64u, 600u, 512u));
static_assert(!RingCursorsValid(1024u, 0u, 512u, 1025u));

// Compile-time checks for watermark hysteresis
static_assert(ShouldEnterStreaming(0u, 1000u, 0u, false));
static_assert(ShouldEnterStreaming(0u, 1000u, 70u, true));
static_assert(!ShouldEnterStreaming(699u, 1000u, 70u, false));
static_assert(ShouldEnterStreaming(700u, 1000u, 70u, false));
static_assert(!ShouldEnterStreaming(949u, 1000u, 99u, false));
static_assert(ShouldEnterStreaming(950u, 1000u, 99u, false));

// Compile-time checks for worker state strings
static_assert(std::string_view(RingWorkerStateToString(RingWorkerState::kIdle))
              == "IDLE");
static_assert(
    std::string_view(RingWorkerStateToString(RingWorkerState::kPrefilling))
    == "PREFILLING");
static_assert(
    std::string_view(RingWorkerStateToString(RingWorkerState::kStreaming))
    == "STREAMING");
static_assert(
    std::string_view(RingWorkerStateToString(RingWorkerState::kDraining))
    == "DRAINING");
static_assert(
    std::string_view(RingWorkerStateToString(RingWorkerState::kLowSpeedHold))
    == "LOW_SPEED_HOLD");
static_assert(
    std::string_view(RingWorkerStateToString(RingWorkerState::kErrorStopped))
    == "ERROR_STOPPED");

TEST(TapeRingBufConstexpr, RuntimeSanityMirror)
{
  EXPECT_DOUBLE_EQ(RingFillRatio(0u, 0u, 0u), 0.0);
  EXPECT_DOUBLE_EQ(RingFillRatio(1000u, 250u, 0u), 0.25);
  EXPECT_DOUBLE_EQ(RingFillRatio(1000u, 750u, 250u), 0.5);
}

}  // namespace
}  // namespace storagedaemon
