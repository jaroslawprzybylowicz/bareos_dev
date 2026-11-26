/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2000-2012 Free Software Foundation Europe e.V.
   Copyright (C) 2011-2012 Planets Communications B.V.
   Copyright (C) 2013-2020 Bareos GmbH & Co. KG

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
#include "stored/device_control_record.h"
#include "stored/dev.h"
#include "stored/stored_jcr_impl.h"

namespace storagedaemon {

void DeviceControlRecord::dblock(int why) { dev->dblock(why); }

void DeviceControlRecord::EnqueuePendingJobMedia(bool zero,
                                                 uint32_t end_file,
                                                 uint32_t end_block,
                                                 bool reset_current)
{
  if (!jcr || !jcr->sd_impl) { return; }
  std::lock_guard<std::mutex> jl(jcr->sd_impl->jobmedia_mutex);
  PendingJobMedia pm{};
  pm.zero = zero;
  pm.vol_media_id = VolMediaId;
  pm.first_index = VolFirstIndex;
  pm.last_index = VolLastIndex;
  pm.start_file = StartFile;
  pm.end_file = end_file;
  pm.start_block = StartBlock;
  pm.end_block = end_block;
  jcr->sd_impl->pending_jobmedia.push_back(pm);
  if (reset_current) {
    VolFirstIndex = 0;
    VolLastIndex = 0;
    WroteVol = false;
  }
}

}  // namespace storagedaemon
