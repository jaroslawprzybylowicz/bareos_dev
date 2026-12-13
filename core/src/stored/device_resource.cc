/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2000-2011 Free Software Foundation Europe e.V.
   Copyright (C) 2011-2012 Planets Communications B.V.
   Copyright (C) 2013-2025 Bareos GmbH & Co. KG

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

#include "lib/parse_conf.h"
#include "stored/device_resource.h"
#include "stored/block.h"
#include "stored/lto_hw_crypto.h"
#include "stored/tape_ring_buf.h"
#include "stored/stored_globals.h"
#include <fmt/format.h>

namespace storagedaemon {

DeviceResource::DeviceResource(const DeviceResource& other)
    : BareosResource(other)
    , media_type(nullptr)
    , archive_device_string(nullptr)
    , device_options(nullptr)
    , diag_device_name(nullptr)
    , changer_name(nullptr)
    , changer_command(nullptr)
    , alert_command(nullptr)
    , spool_directory(nullptr)
    , control_device(nullptr)
    , encryption_key_manager_command(nullptr)
    , volume_encryption(nullptr)
    , mount_point(nullptr)
    , mount_command(nullptr)
    , unmount_command(nullptr)
{
  if (other.media_type) { media_type = strdup(other.media_type); }
  if (other.archive_device_string) {
    archive_device_string = strdup(other.archive_device_string);
  }
  if (other.device_options) { device_options = strdup(other.device_options); }
  if (other.diag_device_name) {
    diag_device_name = strdup(other.diag_device_name);
  }
  if (other.changer_name) { changer_name = strdup(other.changer_name); }
  if (other.changer_command) {
    changer_command = strdup(other.changer_command);
  }
  if (other.alert_command) { alert_command = strdup(other.alert_command); }
  if (other.spool_directory) {
    spool_directory = strdup(other.spool_directory);
  }
  if (other.control_device) { control_device = strdup(other.control_device); }
  if (other.encryption_key_manager_command) {
    encryption_key_manager_command
        = strdup(other.encryption_key_manager_command);
  }
  if (other.volume_encryption) {
    volume_encryption = strdup(other.volume_encryption);
  }
  device_type = other.device_type;
  label_type = other.label_type;
  access_mode = other.access_mode;
  autoselect = other.autoselect;
  norewindonclose = other.norewindonclose;
  drive_tapealert_enabled = other.drive_tapealert_enabled;
  drive_crypto_enabled = other.drive_crypto_enabled;
  query_crypto_status = other.query_crypto_status;
  collectstats = other.collectstats;
  eof_on_error_is_eot = other.eof_on_error_is_eot;
  drive = other.drive;
  drive_index = other.drive_index;
  memcpy(cap_bits, other.cap_bits, CAP_BYTES);
  max_changer_wait = other.max_changer_wait;
  max_rewind_wait = other.max_rewind_wait;
  max_open_wait = other.max_open_wait;
  max_open_vols = other.max_open_vols;
  label_block_size = other.label_block_size;
  min_block_size = other.min_block_size;
  max_block_size = other.max_block_size;
  max_network_buffer_size = other.max_network_buffer_size;
  max_concurrent_jobs = other.max_concurrent_jobs;
  autodeflate_algorithm = other.autodeflate_algorithm;
  autodeflate_level = other.autodeflate_level;
  autodeflate = other.autodeflate;
  autoinflate = other.autoinflate;
  vol_poll_interval = other.vol_poll_interval;
  max_file_size = other.max_file_size;
  volume_capacity = other.volume_capacity;
  max_spool_size = other.max_spool_size;
  max_job_spool_size = other.max_job_spool_size;
  ring_buffer_size = other.ring_buffer_size;
  ring_buffer_low_watermark = other.ring_buffer_low_watermark;
  ring_buffer_min_speed = other.ring_buffer_min_speed;
  ring_buffer_min_speed_threshold = other.ring_buffer_min_speed_threshold;
  ring_buffer_min_speed_recovery = other.ring_buffer_min_speed_recovery;

  if (other.mount_point) { mount_point = strdup(other.mount_point); }
  if (other.mount_command) { mount_command = strdup(other.mount_command); }
  if (other.unmount_command) {
    unmount_command = strdup(other.unmount_command);
  }
  count = other.count;
  multiplied_device_resource = other.multiplied_device_resource;
  dev = other.dev;
  changer_res = other.changer_res;
}

DeviceResource& DeviceResource::operator=(const DeviceResource& rhs)
{
  BareosResource::operator=(rhs);
  media_type = rhs.media_type;
  archive_device_string = rhs.archive_device_string;
  device_options = rhs.device_options;
  diag_device_name = rhs.diag_device_name;
  changer_name = rhs.changer_name;
  changer_command = rhs.changer_command;
  alert_command = rhs.alert_command;
  spool_directory = rhs.spool_directory;
  control_device = rhs.control_device;
  encryption_key_manager_command = rhs.encryption_key_manager_command;
  volume_encryption = rhs.volume_encryption;
  device_type = rhs.device_type;
  label_type = rhs.label_type;
  access_mode = rhs.access_mode;
  autoselect = rhs.autoselect;
  norewindonclose = rhs.norewindonclose;
  drive_tapealert_enabled = rhs.drive_tapealert_enabled;
  drive_crypto_enabled = rhs.drive_crypto_enabled;
  query_crypto_status = rhs.query_crypto_status;
  collectstats = rhs.collectstats;
  eof_on_error_is_eot = rhs.eof_on_error_is_eot;
  drive = rhs.drive;
  drive_index = rhs.drive_index;
  memcpy(cap_bits, rhs.cap_bits, CAP_BYTES);
  max_changer_wait = rhs.max_changer_wait;
  max_rewind_wait = rhs.max_rewind_wait;
  max_open_wait = rhs.max_open_wait;
  max_open_vols = rhs.max_open_vols;
  label_block_size = rhs.label_block_size;
  min_block_size = rhs.min_block_size;
  max_block_size = rhs.max_block_size;
  max_network_buffer_size = rhs.max_network_buffer_size;
  max_concurrent_jobs = rhs.max_concurrent_jobs;
  autodeflate_algorithm = rhs.autodeflate_algorithm;
  autodeflate_level = rhs.autodeflate_level;
  autodeflate = rhs.autodeflate;
  autoinflate = rhs.autoinflate;
  vol_poll_interval = rhs.vol_poll_interval;
  max_file_size = rhs.max_file_size;
  volume_capacity = rhs.volume_capacity;
  max_spool_size = rhs.max_spool_size;
  max_job_spool_size = rhs.max_job_spool_size;
  ring_buffer_size = rhs.ring_buffer_size;
  ring_buffer_low_watermark = rhs.ring_buffer_low_watermark;
  ring_buffer_min_speed = rhs.ring_buffer_min_speed;
  ring_buffer_min_speed_threshold = rhs.ring_buffer_min_speed_threshold;
  ring_buffer_min_speed_recovery = rhs.ring_buffer_min_speed_recovery;

  mount_point = rhs.mount_point;
  mount_command = rhs.mount_command;
  unmount_command = rhs.unmount_command;
  count = rhs.count;
  multiplied_device_resource = rhs.multiplied_device_resource;
  dev = rhs.dev;
  changer_res = rhs.changer_res;

  return *this;
}


bool DeviceResource::PrintConfig(OutputFormatterResource& send,
                                 const ConfigurationParser&,
                                 bool hide_sensitive_data,
                                 bool verbose)
{
  if (multiplied_device_resource) { return true; }
  // This should only be the case for devices that where multiplied, i.e. count
  // > 1 to avoid naming collision with its implicit autochanger.
  bool dollar_prefixed = (resource_name_[0] == '$');

  // this is generally true, except for the small time slice _after_ the config
  // has been parsed, but _before_ the device multiplication happened.
  // Sadly this function does get called inbetween: When the debug level
  // is high enough we dump the config right after parsing ...
  // As far as i know, we do not have a way to check if we are in this case
  // even if we access "private" variables of the configurationparser

  // ASSERT((count > 1) == dollar_prefixed);
  if (dollar_prefixed) { ++resource_name_; }
  bool res = BareosResource::PrintConfig(send, *my_config, hide_sensitive_data,
                                         verbose);
  if (dollar_prefixed) { --resource_name_; }
  return res;
}

std::unique_ptr<DeviceResource> DeviceResource::CreateCopy(
    const std::string& copy_name)
{
  auto device = std::make_unique<DeviceResource>(*this);
  if (device->resource_name_) { free(device->resource_name_); }
  device->resource_name_ = strdup(copy_name.c_str());
  device->multiplied_device_resource = this;
  device->count = 0;
  return device;
}

static void WarnOnSetMaxBlockSize(const DeviceResource& resource)
{
  if (resource.IsMemberPresent("MaximumBlockSize")) {
    my_config->AddWarning(fmt::format(
        FMT_STRING(
            "Device {:s}: Setting 'Maximum Block Size' is only supported on "
            "tape devices"),
        resource.resource_name_));
  }
}

static void WarnOnZeroMaxConcurrentJobs(int max_concurrent_jobs,
                                        std::string_view name)
{
  if (max_concurrent_jobs == 0) {
    my_config->AddWarning(
        fmt::format(FMT_STRING("Device {:s}: unlimited (0) 'Maximum Concurrent "
                               "Jobs' reduces the restore performance."),
                    name));
  }
}

static void WarnOnGtOneMaxConcurrentJobs(int max_concurrent_jobs,
                                         std::string_view name)
{
  if (max_concurrent_jobs > 1) {
    my_config->AddWarning(fmt::format(
        FMT_STRING(
            "Device {:s}: setting 'Maximum Concurrent Jobs' on "
            "device that are not of type tape to a value higher than 1 is not "
            "recommended as it will reduce the restore performance."),
        name));
  }
}

static bool ValidateTapeDevice(const DeviceResource& resource)
{
  ASSERT(resource.device_type == DeviceType::B_TAPE_DEV);

  WarnOnZeroMaxConcurrentJobs(resource.max_concurrent_jobs,
                              resource.resource_name_);

  return true;
}

static bool ValidateGenericDevice(const DeviceResource& resource)
{
  WarnOnSetMaxBlockSize(resource);
  WarnOnZeroMaxConcurrentJobs(resource.max_concurrent_jobs,
                              resource.resource_name_);
  WarnOnGtOneMaxConcurrentJobs(resource.max_concurrent_jobs,
                               resource.resource_name_);
  return true;
}


bool DeviceResource::Validate()
{
  if (IsMemberPresent("AutoDeflate")
      && !IsMemberPresent("AutoDeflateAlgorithm")) {
    Jmsg(nullptr, M_ERROR, 0,
         T_("Device %s: If 'AutoDeflate' is set, then 'AutoDeflateAlgorithm' "
            "also has to be set.\n"),
         resource_name_);

    return false;
  }

  to_lower(device_type);

  const auto enc_mode = TryParseVolumeEncMode(volume_encryption);
  if (!enc_mode) {
    Jmsg(nullptr, M_ERROR, 0,
         T_("Device %s: Invalid 'Volume Encryption' value '%s' (expected No, "
            "Hardware, or HardwareStrong).\n"),
         resource_name_, volume_encryption);
    return false;
  }
  const bool has_km_cmd = encryption_key_manager_command
                          && encryption_key_manager_command[0] != '\0';
  if (IsHardwareEncMode(*enc_mode) && !has_km_cmd) {
    Jmsg(nullptr, M_ERROR, 0,
         T_("Device %s: 'Volume Encryption = %s' requires a non-empty "
            "'Encryption Key Manager Command'.\n"),
         resource_name_, volume_encryption);
    return false;
  }
  if (drive_crypto_enabled && (has_km_cmd || IsHardwareEncMode(*enc_mode))) {
    Jmsg(nullptr, M_ERROR, 0,
         T_("Device %s: 'Drive Crypto Enabled' (scsicrypto-sd) cannot be "
            "combined with 'Volume Encryption' or 'Encryption Key Manager "
            "Command'.\n"),
         resource_name_);
    return false;
  }
  if ((IsHwCryptoConfigured() || IsHardwareEncMode(*enc_mode))
      && device_type != DeviceType::B_TAPE_DEV) {
    Jmsg(nullptr, M_ERROR, 0,
         T_("Device %s: Hardware tape encryption ('Volume Encryption' / "
            "'Encryption Key Manager Command') is only supported for "
            "DeviceType = Tape.\n"),
         resource_name_);
    return false;
  }
  if (ring_buffer_size > 0) {
    if (device_type != DeviceType::B_TAPE_DEV) {
      Jmsg(nullptr, M_WARNING, 0,
           T_("Device %s: 'Ring Buffer Size' is only used for DeviceType = "
              "Tape and will be ignored.\n"),
           resource_name_);
    } else {
      const uint32_t eff_max_blk
          = std::max<uint32_t>({max_block_size, label_block_size,
                                static_cast<uint32_t>(DEFAULT_BLOCK_SIZE)});
      const uint64_t min_ring_bytes = std::max<uint64_t>(
          256ULL, RingSlotTotalBytes(eff_max_blk) * 2ULL);
      if (ring_buffer_size < min_ring_bytes) {
        Jmsg(nullptr, M_ERROR, 0,
             T_("Device %s: 'Ring Buffer Size' (%" PRIu64
                " bytes) must be at least %" PRIu64
                " bytes (2x Maximum Block Size + slot headers).\n"),
             resource_name_, ring_buffer_size, min_ring_bytes);
        return false;
      }
    }
  }
#if defined(HAVE_LINUX_OS)
  if (IsHwCryptoConfigured()
      && (!control_device || control_device[0] == '\0')) {
    Jmsg(nullptr, M_WARNING, 0,
         T_("Device %s: Hardware encryption configured without 'Control "
            "Device' (/dev/sgX); non-root read-only restores/tools may hit "
            "EPERM on O_RDONLY tape SG_IO SPOUT.\n"),
         resource_name_);
  }
#endif

  if (device_type == DeviceType::B_TAPE_DEV) {
    return ValidateTapeDevice(*this);
  }

  return ValidateGenericDevice(*this);
}

bool DeviceResource::IsHwCryptoConfigured() const noexcept
{
  if (encryption_key_manager_command
      && encryption_key_manager_command[0] != '\0') {
    return true;
  }
  return IsHardwareEncMode(ParseVolumeEncMode(volume_encryption));
}

} /* namespace storagedaemon  */
