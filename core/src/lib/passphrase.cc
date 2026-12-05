/*
   BAREOS® - Backup Archiving REcovery Open Sourced

   Copyright (C) 2011-2012 Planets Communications B.V.
   Copyright (C) 2013-2026 Bareos GmbH & Co. KG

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
/*
 * passphrase.c Generate semi random ASCII passphrases
 *
 * Marco van Wieringen, March 2012
 */

#include "include/bareos.h"
#include "lib/passphrase.h"
#include "lib/base64.h"
#include "lib/crypto_wrap.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include <cstring>

/*
 * Generate a semi random passphrase using normal ASCII chars
 * using the openssl rand_bytes() function of the length given
 * in the length argument. The returned argument should be
 * freed by the caller.
 */
char* generate_crypto_passphrase(uint16_t length)
{
  uint16_t vc_len, cnt, c;
  char* passphrase;
  unsigned char* rand_bytes;

  rand_bytes = (unsigned char*)malloc(length);
  passphrase = (char*)malloc(length);

  if (RAND_bytes(rand_bytes, length) != 1) {
    unsigned long error;

    error = ERR_get_error();
    Emsg1(M_ERROR, 0,
          T_("Failed to get random bytes from RAND_bytes for passphrase: "
             "ERR=%s\n"),
          ERR_lib_error_string(error));

    free(rand_bytes);
    free(passphrase);

    return NULL;
  }

  /* Convert the random bytes into a readable string.
   *
   * This conversion gives reasonable good passphrases with 32 bytes.
   * Tested was around 300k passphrases without one duplicate. */
  vc_len = static_cast<uint16_t>(kLegacyPassphraseChars.size());
  for (cnt = 0; cnt < length; cnt++) {
    c = rand_bytes[cnt] % vc_len;
    passphrase[cnt] = kLegacyPassphraseChars[c];
  }

  free(rand_bytes);

  return passphrase;
}

std::optional<std::string> GenerateCryptoHexKey()
{
  constexpr char kHexDigits[] = "0123456789abcdef";
  std::array<uint8_t, kScsiKeyByteLength> raw{};

  if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
    unsigned long error = ERR_get_error();
    Emsg1(M_ERROR, 0,
          T_("Failed to get random bytes from RAND_bytes for passphrase: "
             "ERR=%s\n"),
          NPRT(ERR_lib_error_string(error)));
    OPENSSL_cleanse(raw.data(), raw.size());
    return std::nullopt;
  }

  std::string out;
  out.reserve(kHexKeyStringLength);
  out.append(kHexKeyPrefix);
  for (uint8_t byte : raw) {
    out.push_back(kHexDigits[(byte >> 4) & 0x0f]);
    out.push_back(kHexDigits[byte & 0x0f]);
  }

  OPENSSL_cleanse(raw.data(), raw.size());
  return out;
}

std::optional<std::string> EncodeScsiVolumeKey(
    std::string_view plain_key,
    std::optional<std::string_view> kek,
    char* b64_out,
    std::size_t b64_size)
{
  if (!b64_out || b64_size == 0) {
    return "Invalid output buffer for encoded key";
  }
  b64_out[0] = '\0';

  if (!DecodeScsiEncryptionKey(plain_key)) {
    return "Invalid SCSI encryption key format or length";
  }

  if (kek) {
    auto kek_bytes = ExtractKekBytes(*kek);
    if (!kek_bytes) { return "Invalid KeyEncryptionKey"; }

    const std::size_t block_len = plain_key.starts_with(kHexKeyPrefix)
                                      ? kHexKeyWrappedBlockLength
                                      : kScsiKeyByteLength;
    uint8_t plain[kHexKeyWrappedBlockLength]{};
    std::memcpy(plain, plain_key.data(), plain_key.size());

    uint8_t wrapped[kHexKeyWrappedBlockLength + 8]{};
    auto error = AesWrap(kek_bytes->data(), static_cast<int>(block_len / 8),
                         plain, wrapped);
    OPENSSL_cleanse(kek_bytes->data(), kek_bytes->size());
    OPENSSL_cleanse(plain, sizeof(plain));
    if (error) {
      OPENSSL_cleanse(wrapped, sizeof(wrapped));
      return error;
    }

    const int wrapped_len = static_cast<int>(block_len + 8);
    if (static_cast<int>(b64_size) <= Base64LengthUnpadded(wrapped_len)) {
      OPENSSL_cleanse(wrapped, sizeof(wrapped));
      return "Output buffer too small for wrapped encryption key";
    }
    BinToBase64(b64_out, static_cast<int>(b64_size),
                reinterpret_cast<const char*>(wrapped), wrapped_len, true);
    OPENSSL_cleanse(wrapped, sizeof(wrapped));
    return std::nullopt;
  }

  const int plain_len = static_cast<int>(plain_key.size());
  if (static_cast<int>(b64_size) <= Base64LengthUnpadded(plain_len)) {
    return "Output buffer too small for encryption key";
  }
  BinToBase64(b64_out, static_cast<int>(b64_size), plain_key.data(), plain_len,
              true);
  return std::nullopt;
}

std::optional<std::string> DecodeScsiVolumeKey(
    std::string_view b64_in,
    std::optional<std::string_view> kek,
    std::string& plain_key_out)
{
  plain_key_out.clear();
  if (b64_in.empty() || b64_in.size() >= MAX_NAME_LENGTH
      || b64_in.find('\0') != std::string_view::npos
      || b64_in.find(' ') != std::string_view::npos) {
    return "Invalid base64 encryption key";
  }

  char b64_buf[MAX_NAME_LENGTH]{};
  std::memcpy(b64_buf, b64_in.data(), b64_in.size());

  uint8_t raw[MAX_NAME_LENGTH]{};
  const int decoded_len = Base64ToBin(reinterpret_cast<char*>(raw), sizeof(raw),
                                      b64_buf, static_cast<int>(b64_in.size()));
  OPENSSL_cleanse(b64_buf, sizeof(b64_buf));
  if (decoded_len <= 0) {
    OPENSSL_cleanse(raw, sizeof(raw));
    return "Failed to base64 decode encryption key";
  }

  constexpr int kLegacyWrappedLen = static_cast<int>(kScsiKeyByteLength + 8);
  constexpr int kHexWrappedLen
      = static_cast<int>(kHexKeyWrappedBlockLength + 8);

  if (kek) {
    if (decoded_len != kLegacyWrappedLen && decoded_len != kHexWrappedLen) {
      OPENSSL_cleanse(raw, sizeof(raw));
      return "Unexpected wrapped encryption key length";
    }

    auto kek_bytes = ExtractKekBytes(*kek);
    if (!kek_bytes) {
      OPENSSL_cleanse(raw, sizeof(raw));
      return "Invalid KeyEncryptionKey";
    }

    uint8_t unwrapped[kHexKeyWrappedBlockLength + 1]{};
    auto error
        = AesUnwrap(kek_bytes->data(), (decoded_len / 8) - 1, raw, unwrapped);
    OPENSSL_cleanse(kek_bytes->data(), kek_bytes->size());
    OPENSSL_cleanse(raw, sizeof(raw));
    if (error) {
      OPENSSL_cleanse(unwrapped, sizeof(unwrapped));
      return error;
    }

    std::string_view cand;
    bool format_ok = false;
    if (decoded_len == kLegacyWrappedLen) {
      cand = std::string_view(reinterpret_cast<const char*>(unwrapped),
                              kScsiKeyByteLength);
      format_ok = !cand.starts_with(kHexKeyPrefix)
                  && DecodeScsiEncryptionKey(cand).has_value();
    } else {
      cand = std::string_view(reinterpret_cast<const char*>(unwrapped),
                              kHexKeyStringLength);
      format_ok = unwrapped[kHexKeyStringLength] == 0
                  && cand.starts_with(kHexKeyPrefix)
                  && DecodeScsiEncryptionKey(cand).has_value();
    }

    if (!format_ok) {
      OPENSSL_cleanse(unwrapped, sizeof(unwrapped));
      return "Unwrapped encryption key failed validation";
    }

    plain_key_out.assign(cand);
    OPENSSL_cleanse(unwrapped, sizeof(unwrapped));
    return std::nullopt;
  }

  if (decoded_len == kLegacyWrappedLen || decoded_len == kHexWrappedLen) {
    OPENSSL_cleanse(raw, sizeof(raw));
    return "Encryption key is wrapped, but no KeyEncryptionKey is configured";
  }

  if (decoded_len != static_cast<int>(kScsiKeyByteLength)
      && decoded_len != static_cast<int>(kHexKeyStringLength)) {
    OPENSSL_cleanse(raw, sizeof(raw));
    return "Unexpected encryption key length";
  }

  std::string_view cand(reinterpret_cast<const char*>(raw),
                        static_cast<std::size_t>(decoded_len));
  const bool want_hex = (decoded_len == static_cast<int>(kHexKeyStringLength));
  if (cand.starts_with(kHexKeyPrefix) != want_hex
      || !DecodeScsiEncryptionKey(cand)) {
    OPENSSL_cleanse(raw, sizeof(raw));
    return "Invalid SCSI encryption key format";
  }

  plain_key_out.assign(cand);
  OPENSSL_cleanse(raw, sizeof(raw));
  return std::nullopt;
}
