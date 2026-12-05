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

#include "gtest/gtest.h"
#include "include/bareos.h"
#include "lib/base64.h"
#include "lib/passphrase.h"

#include <cstring>
#include <string>

namespace {

// Compile-time verification of constexpr decoding and KEK extraction.
constexpr auto kCompileTimeHex = DecodeScsiEncryptionKey(
    "hexkey:000102030405060708090a0b0c0d0e0f100012131415161718191a1b1c1d1eff");
static_assert(kCompileTimeHex.has_value());
static_assert((*kCompileTimeHex)[0] == 0x00);
static_assert((*kCompileTimeHex)[17] == 0x00);
static_assert((*kCompileTimeHex)[31] == 0xff);

constexpr auto kCompileTimeLegacy
    = DecodeScsiEncryptionKey("AbCdEfGhIjKlMnOpQrStUvWxYz01234!");
static_assert(kCompileTimeLegacy.has_value());
static_assert((*kCompileTimeLegacy)[0] == 'A');
static_assert((*kCompileTimeLegacy)[30] == '4');
static_assert((*kCompileTimeLegacy)[31] == 0x00);

static_assert(!DecodeScsiEncryptionKey("hexkey:short").has_value());
static_assert(!ExtractKekBytes("HEXKEY:"
                               "000102030405060708090a0b0c0d0e0f"
                               "101112131415161718191a1b1c1d1e1f")
                   .has_value());
static_assert(!ExtractKekBytes("15_bytes_short!").has_value());
static_assert(ExtractKekBytes("16_bytes_exact!!").has_value());

TEST(PassphraseTest, GenerateCryptoHexKeyRoundTripsFull32Bytes)
{
  auto key1 = GenerateCryptoHexKey();
  auto key2 = GenerateCryptoHexKey();
  ASSERT_TRUE(key1.has_value());
  ASSERT_TRUE(key2.has_value());
  EXPECT_EQ(key1->size(), kHexKeyStringLength);
  EXPECT_TRUE(std::string_view(*key1).starts_with(kHexKeyPrefix));
  EXPECT_NE(*key1, *key2);

  auto decoded1 = DecodeScsiEncryptionKey(*key1);
  auto decoded2 = DecodeScsiEncryptionKey(*key2);
  ASSERT_TRUE(decoded1.has_value());
  ASSERT_TRUE(decoded2.has_value());
  EXPECT_NE(*decoded1, *decoded2);
}

TEST(PassphraseTest, DecodeHexKeyPreservesEmbeddedNullsAndLastByte)
{
  const std::string key_a
      = "hexkey:"
        "000102030405060708090a0b0c0d0e0f"
        "100012131415161718191a1b1c1d1eff";
  const std::string key_b
      = "hexkey:"
        "000102030405060708090a0b0c0d0e0f"
        "100012131415161718191a1b1c1d1EFE";

  auto dec_a = DecodeScsiEncryptionKey(key_a);
  auto dec_b = DecodeScsiEncryptionKey(key_b);
  ASSERT_TRUE(dec_a.has_value());
  ASSERT_TRUE(dec_b.has_value());

  EXPECT_EQ((*dec_a)[0], 0x00);
  EXPECT_EQ((*dec_a)[17], 0x00);
  EXPECT_EQ((*dec_a)[31], 0xff);
  EXPECT_EQ((*dec_b)[31], 0xfe);
  EXPECT_NE(*dec_a, *dec_b);
}

TEST(PassphraseTest, DecodeLegacyPassphraseCoversFullAlphabetAndTrailingNull)
{
  for (std::size_t offset = 0; offset < kLegacyPassphraseChars.size();
       offset += 30) {
    std::string legacy(32, 'a');
    for (std::size_t i = 0; i < 32; ++i) {
      legacy[i] = kLegacyPassphraseChars[(offset + i)
                                         % kLegacyPassphraseChars.size()];
    }
    std::string legacy_alt = legacy;
    legacy[31] = 'A';
    legacy_alt[31] = 'Z';

    auto dec_a = DecodeScsiEncryptionKey(legacy);
    auto dec_b = DecodeScsiEncryptionKey(legacy_alt);
    ASSERT_TRUE(dec_a.has_value());
    ASSERT_TRUE(dec_b.has_value());
    EXPECT_EQ((*dec_a)[31], 0x00);
    EXPECT_EQ(*dec_a, *dec_b);
    EXPECT_EQ(std::memcmp(dec_a->data(), legacy.data(), 31), 0);
  }
}

TEST(PassphraseTest, RejectsMalformedHexKeysAndOutOfAlphabetLegacyKeys)
{
  EXPECT_FALSE(DecodeScsiEncryptionKey("hexkey:").has_value());
  EXPECT_FALSE(DecodeScsiEncryptionKey("hexkey:0123").has_value());
  EXPECT_FALSE(
      DecodeScsiEncryptionKey(std::string("hexkey:") + std::string(63, 'a'))
          .has_value());
  EXPECT_FALSE(
      DecodeScsiEncryptionKey(std::string("hexkey:") + std::string(65, 'a'))
          .has_value());
  EXPECT_FALSE(DecodeScsiEncryptionKey(std::string("hexkey:")
                                       + std::string(63, 'a') + "g")
                   .has_value());

  EXPECT_FALSE(DecodeScsiEncryptionKey("").has_value());
  EXPECT_FALSE(DecodeScsiEncryptionKey(std::string(31, 'a')).has_value());
  EXPECT_FALSE(DecodeScsiEncryptionKey(std::string(33, 'a')).has_value());
  EXPECT_FALSE(DecodeScsiEncryptionKey(std::string(64, 'a')).has_value());

  std::string bad_space(32, 'a');
  bad_space[10] = ' ';
  EXPECT_FALSE(DecodeScsiEncryptionKey(bad_space).has_value());

  std::string bad_quote(32, 'a');
  bad_quote[10] = '"';
  EXPECT_FALSE(DecodeScsiEncryptionKey(bad_quote).has_value());

  std::string bad_nul(32, 'a');
  bad_nul[5] = '\0';
  EXPECT_FALSE(DecodeScsiEncryptionKey(bad_nul).has_value());
}

TEST(PassphraseTest, ExtractKekBytesHandlesHexKeyAndRejectsWeakFallbacks)
{
  const std::string hex_kek
      = "hexkey:"
        "deadbeef0102030405060708090a0b0c"
        "f0e1d2c3b4a5968778695a4b3c2d1e0f";
  auto kek = ExtractKekBytes(hex_kek);
  ASSERT_TRUE(kek.has_value());
  EXPECT_EQ((*kek)[0], 0xde);
  EXPECT_EQ((*kek)[1], 0xad);
  EXPECT_EQ((*kek)[2], 0xbe);
  EXPECT_EQ((*kek)[3], 0xef);
  EXPECT_EQ((*kek)[15], 0x0c);

  // Malformed or case-variant hexkey: KEKs must fail closed rather than
  // degrading to weak ASCII KEKs.
  EXPECT_FALSE(ExtractKekBytes("hexkey:not_valid_hex_at_all").has_value());
  EXPECT_FALSE(ExtractKekBytes("HEXKEY:"
                               "deadbeef0102030405060708090a0b0c"
                               "f0e1d2c3b4a5968778695a4b3c2d1e0f")
                   .has_value());
  EXPECT_FALSE(ExtractKekBytes("Hexkey:"
                               "deadbeef0102030405060708090a0b0c"
                               "f0e1d2c3b4a5968778695a4b3c2d1e0f")
                   .has_value());

  // Legacy ASCII KEK: >= 16 non-NUL bytes accepted; < 16 or embedded NUL
  // rejected.
  const std::string legacy_kek = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  auto leg = ExtractKekBytes(legacy_kek);
  ASSERT_TRUE(leg.has_value());
  EXPECT_EQ(std::memcmp(leg->data(), legacy_kek.data(), kKekByteLength), 0);

  EXPECT_FALSE(ExtractKekBytes(std::string(15, 'k')).has_value());
  EXPECT_TRUE(ExtractKekBytes(std::string(16, 'k')).has_value());

  std::string embedded_nul("0123456789abcdef", 16);
  embedded_nul[3] = '\0';
  EXPECT_FALSE(ExtractKekBytes(embedded_nul).has_value());
}

TEST(PassphraseTest, EncodeAndDecodeVolumeKeyWrappedAndUnwrapped)
{
  auto kek_hex = GenerateCryptoHexKey();
  auto vol_hex = GenerateCryptoHexKey();
  ASSERT_TRUE(kek_hex.has_value());
  ASSERT_TRUE(vol_hex.has_value());
  const std::string leg_kek = "LegacyKek0123456789abcdefABCDEF!";
  const std::string leg_vol = "AbCdEfGhIjKlMnOpQrStUvWxYz01234!";

  // 1. Wrapped hexkey (107 Base64 chars) + missing-KEK / wrong-KEK rejection
  char b64[MAX_NAME_LENGTH]{};
  ASSERT_FALSE(
      EncodeScsiVolumeKey(*vol_hex, *kek_hex, b64, sizeof(b64)).has_value());
  EXPECT_EQ(std::strlen(b64), 107u);

  std::string out;
  EXPECT_FALSE(DecodeScsiVolumeKey(b64, *kek_hex, out).has_value());
  EXPECT_EQ(out, *vol_hex);

  EXPECT_TRUE(DecodeScsiVolumeKey(b64, std::nullopt, out).has_value());
  EXPECT_TRUE(DecodeScsiVolumeKey(b64, leg_kek, out).has_value());

  // 2. Unwrapped hexkey (95 Base64 chars)
  ASSERT_FALSE(EncodeScsiVolumeKey(*vol_hex, std::nullopt, b64, sizeof(b64))
                   .has_value());
  EXPECT_EQ(std::strlen(b64), 95u);
  EXPECT_FALSE(DecodeScsiVolumeKey(b64, std::nullopt, out).has_value());
  EXPECT_EQ(out, *vol_hex);

  // 3. Wrapped legacy 32-char key (54 Base64 chars)
  ASSERT_FALSE(
      EncodeScsiVolumeKey(leg_vol, leg_kek, b64, sizeof(b64)).has_value());
  EXPECT_EQ(std::strlen(b64), 54u);
  EXPECT_FALSE(DecodeScsiVolumeKey(b64, leg_kek, out).has_value());
  EXPECT_EQ(out, leg_vol);
  EXPECT_TRUE(DecodeScsiVolumeKey(b64, std::nullopt, out).has_value());

  // 4. Unwrapped legacy 32-char key (43 Base64 chars)
  ASSERT_FALSE(
      EncodeScsiVolumeKey(leg_vol, std::nullopt, b64, sizeof(b64)).has_value());
  EXPECT_EQ(std::strlen(b64), 43u);
  EXPECT_FALSE(DecodeScsiVolumeKey(b64, std::nullopt, out).has_value());
  EXPECT_EQ(out, leg_vol);
}

}  // namespace
