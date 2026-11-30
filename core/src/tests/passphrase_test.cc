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
#include "lib/crypto_wrap.h"
#include "lib/passphrase.h"

#include <cstring>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view kExpectedLegacyAlphabet
    = "abcdefghijklmnopqrstuvwxyz"
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
      "0123456789"
      "!@#$%^&*()-_=+|[]{};:,.<>?/~";

TEST(PassphraseTest, GenerateLegacyPassphraseProducesValidAscii)
{
  char* p1 = generate_crypto_passphrase(DEFAULT_PASSPHRASE_LENGTH);
  char* p2 = generate_crypto_passphrase(DEFAULT_PASSPHRASE_LENGTH);
  ASSERT_NE(p1, nullptr);
  ASSERT_NE(p2, nullptr);

  std::string s1(p1, DEFAULT_PASSPHRASE_LENGTH);
  std::string s2(p2, DEFAULT_PASSPHRASE_LENGTH);
  free(p1);
  free(p2);

  EXPECT_NE(s1, s2);
  for (char ch : s1) {
    EXPECT_NE(kExpectedLegacyAlphabet.find(ch), std::string_view::npos);
  }
}

TEST(PassphraseTest, LegacyPassphraseWrapAndBase64RoundTrip)
{
  const std::string kek = "LegacyKek0123456789abcdefABCDEF!";
  const std::string key = "AbCdEfGhIjKlMnOpQrStUvWxYz01234!";

  uint8_t wrapped[DEFAULT_PASSPHRASE_LENGTH + 8]{};
  ASSERT_FALSE(AesWrap(reinterpret_cast<const uint8_t*>(kek.data()),
                       DEFAULT_PASSPHRASE_LENGTH / 8,
                       reinterpret_cast<const uint8_t*>(key.data()), wrapped)
                   .has_value());

  char b64[MAX_NAME_LENGTH]{};
  const int b64_len
      = BinToBase64(b64, sizeof(b64), reinterpret_cast<const char*>(wrapped),
                    sizeof(wrapped), true);
  EXPECT_EQ(b64_len, 54);

  uint8_t decoded[MAX_NAME_LENGTH]{};
  const int decoded_len = Base64ToBin(reinterpret_cast<char*>(decoded),
                                      sizeof(decoded), b64, b64_len);
  ASSERT_EQ(decoded_len, DEFAULT_PASSPHRASE_LENGTH + 8);

  char unwrapped[DEFAULT_PASSPHRASE_LENGTH + 1]{};
  ASSERT_FALSE(AesUnwrap(reinterpret_cast<const uint8_t*>(kek.data()),
                         DEFAULT_PASSPHRASE_LENGTH / 8, decoded,
                         reinterpret_cast<uint8_t*>(unwrapped))
                   .has_value());
  EXPECT_EQ(std::string(unwrapped, DEFAULT_PASSPHRASE_LENGTH), key);
}

}  // namespace
