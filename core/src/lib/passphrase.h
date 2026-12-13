/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2018-2026 Bareos GmbH & Co. KG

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
#ifndef BAREOS_LIB_PASSPHRASE_H_
#define BAREOS_LIB_PASSPHRASE_H_

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

inline constexpr std::size_t kScsiKeyByteLength = 32;
inline constexpr std::size_t kKekByteLength = 16;
inline constexpr std::string_view kHexKeyPrefix = "hexkey:";
inline constexpr std::size_t kHexKeyStringLength
    = kHexKeyPrefix.size() + (kScsiKeyByteLength * 2);
inline constexpr std::size_t kHexKeyWrappedBlockLength
    = ((kHexKeyStringLength + 8) / 8) * 8;
static_assert(kHexKeyStringLength < kHexKeyWrappedBlockLength
              && (kHexKeyWrappedBlockLength % 8) == 0);

inline constexpr std::string_view kLegacyPassphraseChars
    = "abcdefghijklmnopqrstuvwxyz"
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
      "0123456789"
      "!@#$%^&*()-_=+|[]{};:,.<>?/~";

namespace passphrase_detail {

constexpr int DecodeHexNibble(char ch) noexcept
{
  if (ch >= '0' && ch <= '9') { return ch - '0'; }
  if (ch >= 'a' && ch <= 'f') { return 10 + (ch - 'a'); }
  if (ch >= 'A' && ch <= 'F') { return 10 + (ch - 'A'); }
  return -1;
}

constexpr bool StartsWithAsciiIgnoreCase(std::string_view str,
                                         std::string_view prefix) noexcept
{
  if (str.size() < prefix.size()) { return false; }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    char a = str[i];
    if (a >= 'A' && a <= 'Z') { a = static_cast<char>(a - 'A' + 'a'); }
    if (a != prefix[i]) { return false; }
  }
  return true;
}

}  // namespace passphrase_detail

constexpr bool DecodeHexKey32(
    std::string_view hex,
    std::array<uint8_t, kScsiKeyByteLength>& out) noexcept
{
  if (hex.size() != kScsiKeyByteLength * 2u) { return false; }
  for (std::size_t i = 0; i < kScsiKeyByteLength; ++i) {
    const int hi = passphrase_detail::DecodeHexNibble(hex[i * 2u]);
    const int lo = passphrase_detail::DecodeHexNibble(hex[i * 2u + 1u]);
    if (hi < 0 || lo < 0) { return false; }
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

constexpr std::optional<std::array<uint8_t, kScsiKeyByteLength>>
DecodeScsiEncryptionKey(std::string_view key) noexcept
{
  if (key.starts_with(kHexKeyPrefix)) {
    if (key.size() != kHexKeyStringLength) { return std::nullopt; }

    std::array<uint8_t, kScsiKeyByteLength> out{};
    if (!DecodeHexKey32(key.substr(kHexKeyPrefix.size()), out)) {
      return std::nullopt;
    }
    return out;
  }

  // Legacy format: 32 ASCII chars from generate_crypto_passphrase()'s alphabet,
  // loaded as 31 bytes + trailing NUL to match historical bstrncpy(..., 32).
  if (key.size() == kScsiKeyByteLength
      && std::all_of(key.begin(), key.end(), [](char ch) {
           return kLegacyPassphraseChars.find(ch) != std::string_view::npos;
         })) {
    std::array<uint8_t, kScsiKeyByteLength> out{};
    std::copy_n(key.data(), kScsiKeyByteLength - 1, out.data());
    out[kScsiKeyByteLength - 1] = 0;
    return out;
  }

  return std::nullopt;
}

constexpr std::optional<std::array<uint8_t, kKekByteLength>> ExtractKekBytes(
    std::string_view kek) noexcept
{
  if (passphrase_detail::StartsWithAsciiIgnoreCase(kek, kHexKeyPrefix)) {
    if (!kek.starts_with(kHexKeyPrefix)) { return std::nullopt; }
    auto decoded = DecodeScsiEncryptionKey(kek);
    if (!decoded) { return std::nullopt; }
    std::array<uint8_t, kKekByteLength> out{};
    std::copy_n(decoded->data(), kKekByteLength, out.data());
    return out;
  }

  if (kek.size() < kKekByteLength || kek.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }

  std::array<uint8_t, kKekByteLength> out{};
  std::copy_n(kek.data(), kKekByteLength, out.data());
  return out;
}

char* generate_crypto_passphrase(uint16_t length);
std::optional<std::string> GenerateCryptoHexKey();
std::optional<std::string> EncodeScsiVolumeKey(
    std::string_view plain_key,
    std::optional<std::string_view> kek,
    char* b64_out,
    std::size_t b64_size);
std::optional<std::string> DecodeScsiVolumeKey(
    std::string_view b64_in,
    std::optional<std::string_view> kek,
    std::string& plain_key_out);

#endif  // BAREOS_LIB_PASSPHRASE_H_
