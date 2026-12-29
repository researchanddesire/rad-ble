// Host-compiled tests for the RAD BLE server's input checks and fairness rules.
// Build: c++ -std=c++17 -I src tests/native/test_guards.cpp

#include <cstdio>
#include <cstring>
#include <string>

#include "RadBleGuards.h"

using namespace radble::guard;

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

NameCheck name(const std::string &value, unsigned char *bad = nullptr) {
  return checkDeviceName(value.data(), value.size(), bad);
}

void testDeviceNames() {
  EXPECT(name("OSSM") == NameCheck::Ok);
  EXPECT(name("My Box_2.0-a") == NameCheck::Ok);
  EXPECT(name(std::string(radble::DEVICE_NAME_MAX_BYTES, 'a')) == NameCheck::Ok);
  EXPECT(name(std::string(radble::DEVICE_NAME_MAX_BYTES + 1, 'a')) ==
         NameCheck::TooLong);
  EXPECT(name("") == NameCheck::Empty);
  EXPECT(checkDeviceName(nullptr, 3) == NameCheck::Empty);
  unsigned char bad = 0;
  EXPECT(name("line\nbreak", &bad) == NameCheck::InvalidCharacter);
  EXPECT(bad == '\n');
  EXPECT(name("quote\"", &bad) == NameCheck::InvalidCharacter);
  EXPECT(bad == '"');
  EXPECT(name("caf\xc3\xa9", &bad) == NameCheck::InvalidCharacter);
  EXPECT(bad == 0xc3);
  EXPECT(name(std::string("nul\0x", 5)) == NameCheck::InvalidCharacter);
}

void testRenameLimiter() {
  RenameLimiter limiter;
  EXPECT(limiter.allow(0));
  EXPECT(limiter.allow(123456));
  limiter.accepted(1000);
  EXPECT(!limiter.allow(1000));
  EXPECT(!limiter.allow(1000 + RENAME_MIN_INTERVAL_MS - 1));
  EXPECT(limiter.allow(1000 + RENAME_MIN_INTERVAL_MS));
  // millis() wraps after about 49 days.
  limiter.accepted(0xfffffff0U);
  EXPECT(!limiter.allow(0x10));
  EXPECT(limiter.allow(0xfffffff0U + RENAME_MIN_INTERVAL_MS));
}

void testReadOnlyAllowlist() {
  const char *readOnly[] = {"setting.read", "sensor.read",      "state.read",
                            "catalog.read", "output.read",      "sensor.readMany",
                            "wifi.status",  "ota.capabilities"};
  for (const char *operation : readOnly)
    EXPECT(operationIsReadOnly(operation));
  // A suffix is not enough: new product operations are gated by default.
  const char *gated[] = {"history.read", "factory.read", "secret.read",
                         "setting.write", "target.set",  "ota.begin",
                         "ota.provenance", "wifi.scan",  "device.name",
                         "", "setting.read ", "Setting.read"};
  for (const char *operation : gated)
    EXPECT(!operationIsReadOnly(operation));
  EXPECT(!operationIsReadOnly(nullptr));
}

void testRequestsNeedingVerification() {
  const char *reads[] = {"setting.read", "sensor.read",      "state.read",
                         "catalog.read", "output.read",      "sensor.readMany",
                         "wifi.status",  "ota.capabilities",
                         "device.capabilities"};
  for (const char *operation : reads)
    EXPECT(!requestNeedsVerification(operation));
  // The lease operations are answered by the server itself and still count.
  const char *changes[] = {"control.acquire", "control.renew",
                           "control.release", "session.apply",
                           "setting.write",   "target.set",
                           "wifi.scan",       "wifi.configure",
                           "stream.start",    "system.restart",
                           "ota.begin",       "history.read",
                           "device.name",     "",
                           "state.read ",     "device.capabilities2"};
  for (const char *operation : changes)
    EXPECT(requestNeedsVerification(operation));
  EXPECT(requestNeedsVerification(nullptr));
}

std::string safe(const std::string &text, size_t outSize = 64,
                 size_t maxChars = LOG_FIELD_MAX_CHARS) {
  char out[256];
  logSafe(text.data(), text.size(), out, outSize, maxChars);
  return out;
}

void testLogSafe() {
  EXPECT(safe("target.set") == "target.set");
  EXPECT(safe("") == "");
  EXPECT(safe("a\nLKBX_HEALTH {}") == "a?LKBX_HEALTH {}");
  EXPECT(safe("\r\x1b[2J") == "??[2J");
  EXPECT(safe("caf\xc3\xa9") == "caf??");
  EXPECT(safe(std::string("a\0b", 3)) == "a?b");
  const std::string longText(300, 'x');
  const std::string cut = safe(longText);
  EXPECT(cut.size() == LOG_FIELD_MAX_CHARS);
  EXPECT(cut.compare(cut.size() - 3, 3, "...") == 0);
  // The output buffer bounds the result even when maxChars is larger.
  EXPECT(safe(longText, 10, 100).size() == 9);
  EXPECT(safe("abc", 10, 100) == "abc");
  char tiny[1] = {'z'};
  logSafe("abc", 3, tiny, sizeof(tiny));
  EXPECT(tiny[0] == '\0');
  char out[8];
  logSafe(nullptr, 5, out, sizeof(out));
  EXPECT(out[0] == '\0');
}

std::string redact(const std::string &json, size_t outSize = 256) {
  char out[256];
  redactSecrets(json.data(), json.size(), out, outSize);
  return out;
}

void testRedactSecrets() {
  EXPECT(redact(R"({"id":4,"result":{"lease":3735928559,"ttlMs":10000}})") ==
         R"({"id":4,"result":{"lease":**********,"ttlMs":10000}})");
  EXPECT(redact(R"({"result":{"session":7,"resumeKey":12345}})") ==
         R"({"result":{"session":7,"resumeKey":*****}})");
  EXPECT(redact(R"({"lease":1,"x":{"lease":22}})") ==
         R"({"lease":*,"x":{"lease":**}})");
  EXPECT(redact(R"({"leases":5,"id":9})") == R"({"leases":5,"id":9})");
  EXPECT(redact(R"({"lease":)") == R"({"lease":)");
  // Cut at the buffer, never past it.
  EXPECT(redact(R"({"lease":123})", 8) == R"({"lease)");
  // A key a product hands over, wherever it stands and however it ends.
  EXPECT(redact(R"({"id":4,"result":{"key":"LKBX1.ab","state":"ready"}})") ==
         R"({"id":4,"result":{"key":"********","state":"ready"}})");
  EXPECT(redact(R"({"key":"a\"b","lease":12})") ==
         R"({"key":"****","lease":**})");
  EXPECT(redact(R"({"key":"cut)") == R"({"key":"***)");
  EXPECT(redact(R"({"key":"ab\)") == R"({"key":"***)");
  EXPECT(redact(R"({"key":"","keys":"x","monkey":"y"})") ==
         R"({"key":"","keys":"x","monkey":"y"})");
  EXPECT(redact(R"({"key":7})") == R"({"key":7})");
  EXPECT(redact(R"({"key":"abcdef"})", 11) == R"({"key":"**)");
}

void testSingleClientQueueUnchanged() {
  QueueShares<4> shares;
  // One client may fill the whole main queue, then the overflow queue.
  for (int index = 0; index < 16; ++index)
    EXPECT(shares.admit(1, false, 1, 16 - index, 16, 16) == Route::Main);
  EXPECT(shares.admit(1, false, 1, 0, 16, 16) == Route::Overflow);
  EXPECT(shares.admit(1, false, 1, 0, 0, 16) == Route::Drop);
  EXPECT(shares.pendingMain(1) == 16);
}

void testSharedQueue() {
  QueueShares<4> shares;
  const size_t depth = 16;
  size_t mainFree = depth;
  size_t overflowFree = depth;
  // A second client that does not hold the lease gets half of each queue.
  size_t main = 0, overflow = 0, dropped = 0;
  for (int index = 0; index < 40; ++index) {
    const Route route = shares.admit(2, false, 2, mainFree, overflowFree, depth);
    if (route == Route::Main) { ++main; --mainFree; }
    else if (route == Route::Overflow) { ++overflow; --overflowFree; }
    else ++dropped;
  }
  EXPECT(main == depth / 2);
  EXPECT(overflow == depth / 2);
  EXPECT(dropped == 40 - depth);
  EXPECT(shares.pendingMain(2) == depth / 2);
  // The lease holder still gets in, down to the last slot.
  for (int index = 0; index < 8; ++index) {
    EXPECT(shares.admit(1, true, 2, mainFree, overflowFree, depth) == Route::Main);
    --mainFree;
  }
  EXPECT(mainFree == 0);
  EXPECT(shares.admit(1, true, 2, mainFree, overflowFree, depth) == Route::Overflow);
  // Releasing frees the client's share again.
  shares.release(2, Route::Main);
  EXPECT(shares.pendingMain(2) == depth / 2 - 1);
  EXPECT(shares.admit(2, false, 2, 3, 0, depth) == Route::Main);
}

void testLastSlotReservedForLeaseHolder() {
  QueueShares<4> shares;
  // Two clients without the lease, one free slot: neither may take it.
  EXPECT(shares.admit(2, false, 3, 1, 0, 16) == Route::Drop);
  EXPECT(shares.admit(3, false, 3, 1, 4, 16) == Route::Overflow);
  EXPECT(shares.admit(1, true, 3, 1, 0, 16) == Route::Main);
}

void testShareTableBounds() {
  QueueShares<2> shares;
  EXPECT(shares.admit(1, false, 3, 10, 10, 16) == Route::Main);
  EXPECT(shares.admit(2, false, 3, 10, 10, 16) == Route::Main);
  // No slot left for a third handle: refused rather than unaccounted.
  EXPECT(shares.admit(3, false, 3, 10, 10, 16) == Route::Drop);
  shares.release(1, Route::Main);
  EXPECT(shares.pendingMain(1) == 0);
  EXPECT(shares.admit(3, false, 3, 10, 10, 16) == Route::Main);
  // Releasing an unknown handle or an empty count is harmless.
  shares.release(9, Route::Main);
  shares.release(3, Route::Overflow);
  EXPECT(shares.pendingMain(3) == 1);
  shares.reset();
  EXPECT(shares.pendingMain(2) == 0);
  // Tiny queues still give each client one slot.
  QueueShares<2> small;
  EXPECT(small.admit(5, false, 2, 3, 1, 1) == Route::Main);
  EXPECT(small.admit(5, false, 2, 2, 1, 1) == Route::Overflow);
  EXPECT(small.admit(5, false, 2, 2, 1, 1) == Route::Drop);
}

// A client that never confirms an indication: total time the server task
// spends waiting on its responses stays bounded however many it queues.
void testStalledClientCostIsBounded() {
  StalledSessions<4> stalled;
  const uint32_t session = 7;
  uint32_t waitedMs = 0;
  for (int request = 0; request < 32; ++request) {
    for (int stage = 0; stage < 2; ++stage) {
      const bool optional = stage == 0;  // accepted, then completed
      const uint16_t attempts = indicationAttempts(optional, stalled.contains(session));
      // Every attempt fails; the server waits between attempts.
      waitedMs += (attempts - 1) * INDICATION_RETRY_MS;
      stalled.mark(session);
    }
  }
  EXPECT(waitedMs < 300);
  // Before 1.3, every stage retried 200 times: the same burst blocked the
  // server task for over a minute.
  EXPECT(32U * 2U * 199U * INDICATION_RETRY_MS > 60000U);
  // A confirmed indication clears the flag.
  stalled.clear(session);
  EXPECT(indicationAttempts(false, stalled.contains(session)) ==
         TERMINAL_INDICATION_ATTEMPTS);
  EXPECT(indicationAttempts(true, false) == OPTIONAL_INDICATION_ATTEMPTS);
  EXPECT(indicationAttempts(true, false) < TERMINAL_INDICATION_ATTEMPTS);
}

void testStalledSessions() {
  StalledSessions<2> stalled;
  EXPECT(!stalled.contains(0));
  stalled.mark(0);
  EXPECT(!stalled.contains(0));
  stalled.mark(5);
  stalled.mark(5);
  stalled.mark(6);
  EXPECT(stalled.contains(5) && stalled.contains(6));
  stalled.mark(7);  // oldest entry is reused
  EXPECT(stalled.contains(7));
  EXPECT(stalled.contains(5) != stalled.contains(6));
  stalled.clear(7);
  EXPECT(!stalled.contains(7));
}

void testSleepUntil() {
  EXPECT(sleepUntil(1000, 1100, 250) == 100);
  EXPECT(sleepUntil(1000, 5000, 250) == 250);
  EXPECT(sleepUntil(1000, 1000, 250) == 0);
  EXPECT(sleepUntil(1000, 900, 250) == 0);
  // millis() wraps after 49.7 days.
  EXPECT(sleepUntil(0xfffffff0U, 0x10U, 250) == 0x20);
  EXPECT(sleepUntil(0x10U, 0xfffffff0U, 250) == 0);
}

// With nobody connected and nothing pending the server task sleeps on.
void testLongestSleep() {
  EXPECT(longestSleepMs(false, false, false) == QUIET_INTERVAL_MS);
  EXPECT(longestSleepMs(true, false, false) == TIMER_INTERVAL_MS);
  EXPECT(longestSleepMs(false, true, false) == TIMER_INTERVAL_MS);
  EXPECT(longestSleepMs(false, false, true) == TIMER_INTERVAL_MS);
  EXPECT(longestSleepMs(true, true, true) == TIMER_INTERVAL_MS);
  EXPECT(TIMER_INTERVAL_MS < QUIET_INTERVAL_MS);
}

void testStateRefresh() {
  StateRefresh state;
  EXPECT(state.due(5000, false, false, 1));  // never built
  EXPECT(!state.due(5250, false, false, 1));
  EXPECT(!state.due(5999, false, false, 1));
  EXPECT(state.due(6000, false, false, 1));  // heartbeat
  EXPECT(state.due(6250, true, false, 1));   // the product's state
  EXPECT(state.due(6500, false, true, 1));   // a lease was taken
  EXPECT(!state.due(6750, false, true, 1));
  EXPECT(state.due(7000, false, false, 1));  // and released
  EXPECT(state.due(7250, false, false, 2));  // what clients read
  EXPECT(!state.due(8249, false, false, 2));
  EXPECT(state.due(8250, false, false, 2));  // a second after the last one
}

void testTextHash() {
  EXPECT(textHash("", 0) == 2166136261U);
  EXPECT(textHash("a", 1) == 0xe40c292cU);
  EXPECT(textHash("ab", 2) != textHash("ba", 2));
}

void testOversizeLog() {
  OversizeLog<2> log;
  EXPECT(log.newLongest(0, 510));
  EXPECT(!log.newLongest(0, 510));  // the same text at the next refresh
  EXPECT(!log.newLongest(0, 509));
  EXPECT(log.newLongest(0, 523));  // a longer one
  EXPECT(!log.newLongest(0, 510));
  EXPECT(log.newLongest(1, 510));  // another value has its own line
  EXPECT(!log.newLongest(2, 600));  // no such value
  EXPECT(log.newLongest(1, 70000));
  EXPECT(!log.newLongest(1, 80000));  // counted up to 65535
}

}  // namespace

int main() {
  testOversizeLog();
  testSleepUntil();
  testLongestSleep();
  testStateRefresh();
  testTextHash();
  testDeviceNames();
  testRenameLimiter();
  testReadOnlyAllowlist();
  testRequestsNeedingVerification();
  testLogSafe();
  testRedactSecrets();
  testSingleClientQueueUnchanged();
  testSharedQueue();
  testLastSlotReservedForLeaseHolder();
  testShareTableBounds();
  testStalledClientCostIsBounded();
  testStalledSessions();
  if (failures != 0) {
    std::fprintf(stderr, "%d guard check(s) failed\n", failures);
    return 1;
  }
  std::puts("guard tests passed");
  return 0;
}
