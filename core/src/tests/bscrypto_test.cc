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

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct CmdResult {
  int exit_code{-1};
  std::string out;
};

CmdResult RunBscrypto(const std::vector<std::string>& args)
{
  std::string cmd = std::string("\"") + BSCRYPTO_BIN + "\"";
  for (const auto& arg : args) { cmd += " \"" + arg + "\""; }
  cmd += " 2>&1";

  CmdResult res;
  FILE* pipe = popen(cmd.c_str(), "r");
  if (!pipe) { return res; }
  char buf[256];
  while (fgets(buf, sizeof(buf), pipe)) { res.out += buf; }
  const int status = pclose(pipe);
  if (WIFEXITED(status)) { res.exit_code = WEXITSTATUS(status); }
  while (!res.out.empty()
         && (res.out.back() == '\n' || res.out.back() == '\r')) {
    res.out.pop_back();
  }
  return res;
}

std::string ReadFile(const std::filesystem::path& path)
{
  std::ifstream ifs(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(ifs),
                     std::istreambuf_iterator<char>());
}

void WriteFile(const std::filesystem::path& path, const std::string& content)
{
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

class BscryptoTest : public ::testing::Test {
 protected:
  void SetUp() override
  {
    std::string tmpl = "/tmp/bareos-bscrypto-test-XXXXXX";
    char* dir = mkdtemp(tmpl.data());
    ASSERT_NE(dir, nullptr);
    tmp_dir_ = dir;
  }

  void TearDown() override
  {
    if (!tmp_dir_.empty()) { std::filesystem::remove_all(tmp_dir_); }
  }

  std::filesystem::path tmp_dir_;
};

TEST_F(BscryptoTest, GenerateAndShowPlainKeyRoundTrip)
{
  const auto keyfile = tmp_dir_ / "plain.key";
  auto gen = RunBscrypto({"-g", keyfile.string()});
  ASSERT_EQ(gen.exit_code, 0) << gen.out;

  const std::string raw = ReadFile(keyfile);
  EXPECT_GE(raw.size(), static_cast<std::size_t>(DEFAULT_PASSPHRASE_LENGTH));

  auto show = RunBscrypto({"-k", keyfile.string()});
  ASSERT_EQ(show.exit_code, 0) << show.out;
  EXPECT_EQ(show.out, raw);
}

TEST_F(BscryptoTest, GenerateAndShowBase64KeyRoundTrip)
{
  const auto keyfile = tmp_dir_ / "b64.key";
  auto gen = RunBscrypto({"-g", keyfile.string(), "-b"});
  ASSERT_EQ(gen.exit_code, 0) << gen.out;

  auto show = RunBscrypto({"-k", keyfile.string(), "-b"});
  ASSERT_EQ(show.exit_code, 0) << show.out;
  EXPECT_GE(show.out.size(),
            static_cast<std::size_t>(DEFAULT_PASSPHRASE_LENGTH));
}

TEST_F(BscryptoTest, GenerateAndShowWrappedKeyRoundTrip)
{
  const auto kekfile = tmp_dir_ / "kek.key";
  const auto wrappedfile = tmp_dir_ / "wrapped.key";

  ASSERT_EQ(RunBscrypto({"-g", kekfile.string()}).exit_code, 0);
  auto gen = RunBscrypto({"-g", wrappedfile.string(), "-w", kekfile.string()});
  ASSERT_EQ(gen.exit_code, 0) << gen.out;

  auto show = RunBscrypto({"-k", wrappedfile.string(), "-w", kekfile.string()});
  ASSERT_EQ(show.exit_code, 0) << show.out;
  EXPECT_GE(show.out.size(),
            static_cast<std::size_t>(DEFAULT_PASSPHRASE_LENGTH));
}

TEST_F(BscryptoTest, UnwrapsLegacy32CharWrappedKey)
{
  const std::string leg_kek = "LegacyKek0123456789abcdefABCDEF!";
  const std::string leg_vol = "AbCdEfGhIjKlMnOpQrStUvWxYz01234!";

  uint8_t wrapped[DEFAULT_PASSPHRASE_LENGTH + 8]{};
  ASSERT_FALSE(AesWrap(reinterpret_cast<const uint8_t*>(leg_kek.data()),
                       DEFAULT_PASSPHRASE_LENGTH / 8,
                       reinterpret_cast<const uint8_t*>(leg_vol.data()),
                       wrapped)
                   .has_value());
  char b64[MAX_NAME_LENGTH]{};
  BinToBase64(b64, sizeof(b64), reinterpret_cast<const char*>(wrapped),
              sizeof(wrapped), true);

  const auto kekfile = tmp_dir_ / "legacy-kek.key";
  const auto wrappedfile = tmp_dir_ / "legacy-wrapped.key";
  WriteFile(kekfile, leg_kek);
  WriteFile(wrappedfile, b64);

  auto show = RunBscrypto({"-k", wrappedfile.string(), "-w", kekfile.string()});
  ASSERT_EQ(show.exit_code, 0) << show.out;
  EXPECT_EQ(show.out, leg_vol);
}

TEST_F(BscryptoTest, UnwrapWithWrongKekExitsNonZero)
{
  const auto kek1 = tmp_dir_ / "kek1.key";
  const auto kek2 = tmp_dir_ / "kek2.key";
  const auto wrapped = tmp_dir_ / "wrapped.key";

  ASSERT_EQ(RunBscrypto({"-g", kek1.string()}).exit_code, 0);
  ASSERT_EQ(RunBscrypto({"-g", kek2.string()}).exit_code, 0);
  ASSERT_EQ(
      RunBscrypto({"-g", wrapped.string(), "-w", kek1.string()}).exit_code, 0);

  auto bad = RunBscrypto({"-k", wrapped.string(), "-w", kek2.string()});
  EXPECT_NE(bad.exit_code, 0);
}

TEST_F(BscryptoTest, GenerateTruncatesExistingLongerKeyfile)
{
  const auto keyfile = tmp_dir_ / "overwrite.key";
  WriteFile(keyfile, std::string(120, 'X'));

  auto gen = RunBscrypto({"-g", keyfile.string()});
  ASSERT_EQ(gen.exit_code, 0) << gen.out;

  const std::string content = ReadFile(keyfile);
  EXPECT_LT(content.size(), 120u);
}

}  // namespace
