/**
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
#include "gtest/gtest.h"
#include "include/bareos.h"

#include "include/version_numbers.h"
#define BAREOS_TEST_LIB
#include "lib/bnet.h"
#include "lib/bstringlist.h"
#include "lib/ascii_control_characters.h"
#include "lib/bareos_resource.h"
#include "stored/butil.h"
#include "lib/scsi_lli.h"
#include "lib/util.h"
#include "lib/version.h"

#include <array>

namespace {
constexpr bool PrintfCheckAcceptsValidFormats()
{
  printf_check("%s", "test");
  printf_check("%s %d", "test", 42);
  printf_check("%p", static_cast<void*>(nullptr));
  return true;
}

static_assert(PrintfCheckAcceptsValidFormats());

// Fixed-format current sense (0x70 and 0xF0 with VALID bit set).
constexpr std::array<uint8_t, 18> kFixedCurrentUa
    = {0x70, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
       0x00, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedFixedCurrentUa
    = DecodeScsiSense(kFixedCurrentUa);
static_assert(kDecodedFixedCurrentUa.valid);
static_assert(!kDecodedFixedCurrentUa.deferred);
static_assert(kDecodedFixedCurrentUa.sense_key == 0x06);
static_assert(kDecodedFixedCurrentUa.asc == 0x28);
static_assert(kDecodedFixedCurrentUa.ascq == 0x01);
static_assert(kDecodedFixedCurrentUa.IsUnitAttention());

constexpr std::array<uint8_t, 18> kFixedValidBitUa
    = {0xf0, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
       0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedFixedValidBitUa
    = DecodeScsiSense(kFixedValidBitUa);
static_assert(kDecodedFixedValidBitUa.IsUnitAttention());
static_assert(kDecodedFixedValidBitUa.asc == 0x29);

// Fixed-format deferred sense (0x71): valid, deferred, never UNIT ATTENTION.
constexpr std::array<uint8_t, 18> kFixedDeferredUa
    = {0x71, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
       0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedFixedDeferredUa
    = DecodeScsiSense(kFixedDeferredUa);
static_assert(kDecodedFixedDeferredUa.valid);
static_assert(kDecodedFixedDeferredUa.deferred);
static_assert(kDecodedFixedDeferredUa.sense_key == 0x06);
static_assert(!kDecodedFixedDeferredUa.IsUnitAttention());

// Fixed-format truncated additional sense length: avail 10 vs 13 vs 14.
constexpr std::array<uint8_t, 18> kFixedTruncNoAsc
    = {0x70, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
       0x00, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedFixedTruncNoAsc
    = DecodeScsiSense(kFixedTruncNoAsc);
static_assert(kDecodedFixedTruncNoAsc.valid);
static_assert(kDecodedFixedTruncNoAsc.asc == 0x00);
static_assert(kDecodedFixedTruncNoAsc.ascq == 0x00);

constexpr std::array<uint8_t, 18> kFixedTruncAscOnly
    = {0x70, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
       0x00, 0x00, 0x00, 0x24, 0x07, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedFixedTruncAscOnly
    = DecodeScsiSense(kFixedTruncAscOnly);
static_assert(kDecodedFixedTruncAscOnly.valid);
static_assert(kDecodedFixedTruncAscOnly.asc == 0x24);
static_assert(kDecodedFixedTruncAscOnly.ascq == 0x00);

// Descriptor-format current (0x72) and deferred (0x73), plus truncated lengths.
constexpr std::array<uint8_t, 8> kDescCurrent
    = {0x72, 0x05, 0x24, 0x02, 0x00, 0x00, 0x00, 0x00};
constexpr ScsiSenseInfo kDecodedDescCurrent = DecodeScsiSense(kDescCurrent);
static_assert(kDecodedDescCurrent.valid);
static_assert(!kDecodedDescCurrent.deferred);
static_assert(kDecodedDescCurrent.sense_key == 0x05);
static_assert(kDecodedDescCurrent.asc == 0x24);
static_assert(kDecodedDescCurrent.ascq == 0x02);
static_assert(!kDecodedDescCurrent.IsUnitAttention());

constexpr std::array<uint8_t, 4> kDescDeferredUa = {0x73, 0x06, 0x28, 0x00};
constexpr ScsiSenseInfo kDecodedDescDeferredUa
    = DecodeScsiSense(kDescDeferredUa);
static_assert(kDecodedDescDeferredUa.valid);
static_assert(kDecodedDescDeferredUa.deferred);
static_assert(!kDecodedDescDeferredUa.IsUnitAttention());

constexpr std::array<uint8_t, 2> kDescKeyOnly = {0x72, 0x06};
constexpr ScsiSenseInfo kDecodedDescKeyOnly = DecodeScsiSense(kDescKeyOnly);
static_assert(kDecodedDescKeyOnly.IsUnitAttention());
static_assert(kDecodedDescKeyOnly.asc == 0x00);
static_assert(kDecodedDescKeyOnly.ascq == 0x00);

constexpr std::array<uint8_t, 3> kDescKeyAndAsc = {0x72, 0x06, 0x28};
constexpr ScsiSenseInfo kDecodedDescKeyAndAsc = DecodeScsiSense(kDescKeyAndAsc);
static_assert(kDecodedDescKeyAndAsc.IsUnitAttention());
static_assert(kDecodedDescKeyAndAsc.asc == 0x28);
static_assert(kDecodedDescKeyAndAsc.ascq == 0x00);

// Descriptor-format with reserved bit 7 set (0xF2/0xF3), empty, or too short.
constexpr std::array<uint8_t, 4> kDescBit7Current = {0xf2, 0x06, 0x28, 0x00};
constexpr std::array<uint8_t, 4> kDescBit7Deferred = {0xf3, 0x06, 0x28, 0x00};
constexpr std::array<uint8_t, 1> kDescTooShort = {0x72};
constexpr std::array<uint8_t, 2> kFixedTooShort = {0x70, 0x00};
constexpr std::array<uint8_t, 4> kUnknownSense = {0x00, 0x06, 0x28, 0x00};
static_assert(!DecodeScsiSense({}).valid);
static_assert(!DecodeScsiSense(kDescBit7Current).valid);
static_assert(!DecodeScsiSense(kDescBit7Deferred).valid);
static_assert(!DecodeScsiSense(kDescTooShort).valid);
static_assert(!DecodeScsiSense(kFixedTooShort).valid);
static_assert(!DecodeScsiSense(kUnknownSense).valid);

// UNIT ATTENTION retry predicate checks.
static_assert(ShouldRetryScsiUnitAttention(kDecodedFixedCurrentUa, 0));
static_assert(ShouldRetryScsiUnitAttention(kDecodedFixedCurrentUa, 2));
static_assert(!ShouldRetryScsiUnitAttention(kDecodedFixedCurrentUa,
                                            kMaxScsiUnitAttentionRetries));
static_assert(!ShouldRetryScsiUnitAttention(kDecodedFixedDeferredUa, 0));
static_assert(!ShouldRetryScsiUnitAttention(kDecodedDescDeferredUa, 0));
static_assert(!ShouldRetryScsiUnitAttention(kDecodedDescCurrent, 0));
static_assert(!ShouldRetryScsiUnitAttention(ScsiSenseInfo{}, 0));
}  // namespace

TEST(BStringList, ConstructorsTest)
{
  BStringList list1;
  EXPECT_TRUE(list1.empty());

  list1.emplace_back(std::string("Test123"));
  EXPECT_EQ(0, list1.at(0).compare(std::string("Test123")));

  BStringList list2(list1);
  EXPECT_EQ(1, list2.size());
  EXPECT_EQ(0, list2.front().compare(std::string("Test123")));
}

TEST(BStringList, AppendTest)
{
  BStringList list1;
  std::vector<std::string> list{"T", "est", "123"};
  list1.Append(list);
  EXPECT_EQ(0, list1.front().compare(std::string("T")));
  list1.erase(list1.begin());
  EXPECT_EQ(0, list1.front().compare(std::string("est")));
  list1.erase(list1.begin());
  EXPECT_EQ(0, list1.front().compare(std::string("123")));

  BStringList list2;
  list2.Append('T');
  list2.Append('e');
  EXPECT_EQ(0, list2.front().compare(std::string("T")));
  list2.erase(list2.begin());
  EXPECT_EQ(0, list2.front().compare(std::string("e")));
}

TEST(BStringList, JoinTest)
{
  BStringList list1;
  list1 << "Test";
  list1 << 1 << 23;
  EXPECT_EQ(3, list1.size());
  EXPECT_STREQ(list1.Join().c_str(), "Test123");
  EXPECT_STREQ(list1.Join(' ').c_str(), "Test 1 23");

  BStringList list2;
  list2.Append("Test");
  list2.Append("123");

  std::string s = list2.Join(AsciiControlCharacters::RecordSeparator());
  EXPECT_EQ(8, s.size());

  std::string test{"Test"};
  test += AsciiControlCharacters::RecordSeparator();  // 0x1e
  test += "123";

  EXPECT_STREQ(s.c_str(), test.c_str());
}

TEST(BStringList, SplitStringTest)
{
  std::string test{"Test@123@String"};
  BStringList list1(test, '@');
  EXPECT_EQ(3, list1.size());

  EXPECT_STREQ("Test", list1.front().c_str());
  list1.erase(list1.begin());
  EXPECT_STREQ("123", list1.front().c_str());
  list1.erase(list1.begin());
  EXPECT_STREQ("String", list1.front().c_str());
}

TEST(BStringList, SplitStringTestStringSeparator)
{
  std::string test{"Test::123::String::::"};
  BStringList list1(test, "::");
  EXPECT_EQ(5, list1.size());

  EXPECT_STREQ("Test", list1.front().c_str());
  list1.erase(list1.begin());
  EXPECT_STREQ("123", list1.front().c_str());
  list1.erase(list1.begin());
  EXPECT_STREQ("String", list1.front().c_str());
}

TEST(BNet, ReadoutCommandIdFromStringTest)
{
  bool ok;
  uint32_t id;

  std::string message1 = "1000";
  message1 += 0x1e;
  message1 += "OK: <director-name> Version: <version>";
  BStringList list_of_arguments1(message1, 0x1e);
  ok = ReadoutCommandIdFromMessage(list_of_arguments1, id);
  EXPECT_EQ(id, kMessageIdOk);
  EXPECT_EQ(ok, true);

  std::string message2 = "1001";
  message2 += 0x1e;
  message2 += "OK: <director-name> Version: <version>";
  BStringList list_of_arguments2(message2, 0x1e);
  ok = ReadoutCommandIdFromMessage(list_of_arguments2, id);
  EXPECT_NE(id, kMessageIdOk);
  EXPECT_EQ(ok, true);
}

TEST(BNet, EvaluateResponseMessage_Wrong_Id)
{
  bool ok;

  std::string message3 = "A1001";
  message3 += 0x1e;
  message3 += "OK: <director-name> Version: <version>";

  uint32_t id = kMessageIdUnknown;
  BStringList args;
  ok = EvaluateResponseMessageId(message3, id, args);

  EXPECT_EQ(id, kMessageIdUnknown);
  EXPECT_EQ(ok, false);

  const char* m3{"A1001 OK: <director-name> Version: <version>"};
  EXPECT_STREQ(args.JoinReadable().c_str(), m3);
}

TEST(BNet, EvaluateResponseMessage_Correct_Id)
{
  bool ok;
  uint32_t id;

  std::string message4 = "1001";
  message4 += 0x1e;
  message4 += "OK: <director-name> Version: <version>";

  BStringList args;
  ok = EvaluateResponseMessageId(message4, id, args);

  EXPECT_EQ(id, kMessageIdPamRequired);
  EXPECT_EQ(ok, true);

  const char* m3{"1001 OK: <director-name> Version: <version>"};
  EXPECT_STREQ(args.JoinReadable().c_str(), m3);
}

enum
{
  R_DIRECTOR = 1,
  R_CLIENT,
  R_JOB,
  R_STORAGE,
  R_CONSOLE
};

TEST(Util, version_number_test)
{
  EXPECT_EQ(BareosVersionNumber::kRelease_18_2,
            static_cast<BareosVersionNumber>(1802));
  EXPECT_EQ(BareosVersionNumber::kUndefined,
            static_cast<BareosVersionNumber>(1));
  EXPECT_NE(BareosVersionNumber::kRelease_18_2,
            static_cast<BareosVersionNumber>(1702));
  EXPECT_GT(BareosVersionNumber::kRelease_18_2,
            BareosVersionNumber::kUndefined);
}

TEST(Util, version_number_major_minor)
{
  BareosVersionNumber version = BareosVersionNumber::kRelease_18_2;
  BareosVersionToMajorMinor v(version);
  EXPECT_EQ(v.major, 18);
  EXPECT_EQ(v.minor, 2);
}

TEST(Util, printf_check_accepts_valid_formats)
{
  EXPECT_TRUE(PrintfCheckAcceptsValidFormats());
}

#include "filed/evaluate_job_command.h"

TEST(Filedaemon, evaluate_jobcommand_from_18_2_test)
{
  /* command with ssl argument */
  static const char jobcmd_kVersionFrom_18_2[]
      = "JobId=111 Job=FirstJob SDid=222 SDtime=333 Authorization=SecretOne "
        "ssl=4\n";

  filedaemon::JobCommand eval(jobcmd_kVersionFrom_18_2);

  EXPECT_TRUE(eval.EvaluationSuccesful());
  EXPECT_EQ(eval.protocol_version_,
            filedaemon::JobCommand::ProtocolVersion::kVersionFrom_18_2);
  EXPECT_EQ(eval.job_id_, 111);
  EXPECT_STREQ(eval.job_, "FirstJob");
  EXPECT_EQ(eval.vol_session_id_, 222);
  EXPECT_EQ(eval.vol_session_time_, 333);
  EXPECT_STREQ(eval.sd_auth_key_, "SecretOne");
  EXPECT_EQ(eval.tls_policy_, 4);
}

TEST(Filedaemon, evaluate_jobcommand_before_18_2_test)
{
  /* command without ssl argument */
  static char jobcmdssl_KVersionBefore_18_2[]
      = "JobId=123 Job=SecondJob SDid=456 SDtime=789 Authorization=SecretTwo";

  filedaemon::JobCommand eval(jobcmdssl_KVersionBefore_18_2);

  EXPECT_TRUE(eval.EvaluationSuccesful());
  EXPECT_EQ(eval.protocol_version_,
            filedaemon::JobCommand::ProtocolVersion::KVersionBefore_18_2);
  EXPECT_EQ(eval.job_id_, 123);
  EXPECT_STREQ(eval.job_, "SecondJob");
  EXPECT_EQ(eval.vol_session_id_, 456);
  EXPECT_EQ(eval.vol_session_time_, 789);
  EXPECT_STREQ(eval.sd_auth_key_, "SecretTwo");
}

TEST(Filedaemon, evaluate_jobcommand_wrong_format_test)
{
  /* malformed command  */
  static char jobcmdssl_KVersionBefore_18_2[] = "JobId=123 Job=Foo";

  filedaemon::JobCommand eval(jobcmdssl_KVersionBefore_18_2);

  EXPECT_FALSE(eval.EvaluationSuccesful());
  EXPECT_EQ(eval.protocol_version_,
            filedaemon::JobCommand::ProtocolVersion::kVersionUndefinded);
}

TEST(StringManipulation,
     DelimitedSting_PrintsEmptySingleElementWhenNoElementIsGiven)
{
  std::vector<char> jobtypes{};

  std::string result = CreateDelimitedStringForSqlQueries(jobtypes, ',');

  EXPECT_STREQ(result.c_str(), "''");
}

TEST(StringManipulation, DelimitedSting_PrintsCorrectSingleCharacter)
{
  std::vector<char> jobtypes{65};

  std::string result = CreateDelimitedStringForSqlQueries(jobtypes, ',');

  EXPECT_STREQ(result.c_str(), "'A'");
}

TEST(StringManipulation, DelimitedString_PrintsCorrectMultipleCharacters)
{
  std::vector<char> jobtypes{65, 66, 67, 68, 69, 70};

  std::string result = CreateDelimitedStringForSqlQueries(jobtypes, ',');

  EXPECT_STREQ(result.c_str(), "'A','B','C','D','E','F'");
}


TEST(BareosVersion, try_parse)
{
#define BAD(Input) EXPECT_EQ(BareosVersion::try_parse(Input), std::nullopt)

  BAD("");
  BAD("1.2.3~");
  BAD("1.2.3~pre");
  BAD("1.2.3~34");
  BAD("1.2.3abc");
  BAD("1.2.3~abc");
  BAD("hard");
  BAD("1.2.E");
  BAD("256.1.1");
  BAD("1.256.1");
  BAD("1.1.256");

#define GOOD(Input, ...) \
  EXPECT_EQ(BareosVersion::try_parse(Input), (BareosVersion __VA_ARGS__))

  GOOD("1.2.3", {1, 2, 3});
  GOOD("1.2.3~preversion", {1, 2, 3, "version"});
  GOOD("255.255.255~preversion", {255, 255, 255, "version"});
  GOOD("1.02.3", {1, 2, 3});

#undef BAD
#undef GOOD
}
