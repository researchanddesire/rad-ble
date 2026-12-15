// Host-compiled tests for the RAD BLE pairing policy.
// Build: c++ -std=c++17 -I src tests/native/test_pairing.cpp

#include <cstdio>
#include <cstring>
#include <vector>

#include "RadBlePairing.h"

using radble::Security;
namespace pairing = radble::pairing;

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

constexpr uint16_t READ = pairing::PROPERTY_READ;
constexpr uint16_t WRITE = pairing::PROPERTY_WRITE;
constexpr uint16_t WRITE_NR = pairing::PROPERTY_WRITE_NR;
constexpr uint16_t NOTIFY = 0x0010;
constexpr uint16_t READ_GUARD =
    pairing::PROPERTY_READ_ENC | pairing::PROPERTY_READ_AUTHEN;
constexpr uint16_t WRITE_GUARD =
    pairing::PROPERTY_WRITE_ENC | pairing::PROPERTY_WRITE_AUTHEN;

void testOpenLeavesPropertiesAlone() {
  EXPECT(pairing::protect(READ | WRITE | NOTIFY, Security::Open) ==
         (READ | WRITE | NOTIFY));
  EXPECT(pairing::protect(WRITE_NR, Security::Open) == WRITE_NR);
}

void testPairedProtectsReadsAndWrites() {
  EXPECT(pairing::protect(READ | NOTIFY, Security::Paired) ==
         (READ | NOTIFY | READ_GUARD));
  EXPECT(pairing::protect(WRITE | WRITE_NR, Security::Paired) ==
         (WRITE | WRITE_NR | WRITE_GUARD));
  EXPECT(pairing::protect(WRITE_NR, Security::Paired) ==
         (WRITE_NR | WRITE_GUARD));
  // Notify-only characteristics get nothing: their CCCD is protected
  // separately.
  EXPECT(pairing::protect(NOTIFY, Security::Paired) == NOTIFY);
}

void testOpenReadKeepsTheReadOpen() {
  // Device name: anyone may read it, only a paired client may rename.
  EXPECT(pairing::protect(READ | WRITE | NOTIFY, Security::Paired, true) ==
         (READ | WRITE | NOTIFY | WRITE_GUARD));
  // Protecting twice changes nothing (reused characteristics are checked
  // this way).
  const uint16_t once = pairing::protect(READ | WRITE, Security::Paired);
  EXPECT(pairing::protect(once, Security::Paired) == once);
}

void testIsPaired() {
  EXPECT(pairing::isPaired({true, true, true, 16}));
  EXPECT(pairing::isPaired({true, true, false, 16}));
  EXPECT(!pairing::isPaired({true, false, true, 16}));   // Just Works
  EXPECT(!pairing::isPaired({false, true, true, 16}));   // not encrypted
  EXPECT(!pairing::isPaired({true, true, true, 7}));     // short key
}

void testOpenModeDecidesNothing() {
  const auto decision =
      pairing::decideAuthentication(Security::Open, {true, false, true, 16},
                                    true);
  EXPECT(!decision.deleteBond && !decision.drop && !decision.reportPaired &&
         !decision.reportFailed);
}

void testJustWorksIsDeletedAndDropped() {
  // Outside a window the device offers no input or output, so any pairing
  // is Just Works.
  const auto outside = pairing::decideAuthentication(
      Security::Paired, {true, false, true, 16}, false);
  EXPECT(outside.deleteBond && outside.drop);
  EXPECT(!outside.reportPaired && !outside.reportFailed);
  // Inside a window, a client without a keyboard gets Just Works too; the
  // code on screen was for nothing.
  const auto inside = pairing::decideAuthentication(
      Security::Paired, {true, false, true, 16}, true);
  EXPECT(inside.deleteBond && inside.drop && inside.reportFailed);
  EXPECT(!inside.reportPaired);
  // A short key is no better.
  const auto shortKey = pairing::decideAuthentication(
      Security::Paired, {true, true, true, 10}, true);
  EXPECT(shortKey.deleteBond && shortKey.drop && shortKey.reportFailed);
  // Outside a window bonding is off: nothing was stored, nothing to delete.
  const auto unbonded = pairing::decideAuthentication(
      Security::Paired, {true, false, false, 16}, false);
  EXPECT(!unbonded.deleteBond && unbonded.drop);
}

void testBondRemovalPausesAdvertisingAndRetries() {
  // NimBLE refuses while advertising; a disconnect restarts advertising
  // after the first pause.
  bool advertising = true;
  int pauses = 0;
  int tries = 0;
  int waits = 0;
  const bool removed = pairing::removeBonds(
      [&] {
        ++pauses;
        advertising = false;
      },
      [&] {
        ++tries;
        if (tries == 1) {
          advertising = true;  // restarted by a disconnect
          return false;
        }
        return !advertising;
      },
      [&] { ++waits; });
  EXPECT(removed && pauses == 2 && tries == 2 && waits == 1);

  // Still refused after every attempt: gives up.
  int attempts = 0;
  int pauses2 = 0;
  const bool never = pairing::removeBonds([&] { ++pauses2; },
                                          [&] {
                                            ++attempts;
                                            return false;
                                          },
                                          [] {});
  EXPECT(!never && attempts == pairing::BOND_REMOVAL_ATTEMPTS &&
         pauses2 == pairing::BOND_REMOVAL_ATTEMPTS);
}

void testFailedPairingKeepsTheLink() {
  const auto failed = pairing::decideAuthentication(
      Security::Paired, {false, false, false, 0}, true);
  EXPECT(!failed.deleteBond && !failed.drop && failed.reportFailed);
  const auto quiet = pairing::decideAuthentication(
      Security::Paired, {false, false, false, 0}, false);
  EXPECT(!quiet.reportFailed);
}

void testPasskeyPairingSucceeds() {
  const auto paired = pairing::decideAuthentication(
      Security::Paired, {true, true, true, 16}, true);
  EXPECT(paired.reportPaired && !paired.deleteBond && !paired.drop &&
         !paired.reportFailed);
  // A bonded client encrypting again with its stored key: no code was shown,
  // nothing to report.
  const auto bonded = pairing::decideAuthentication(
      Security::Paired, {true, true, true, 16}, false);
  EXPECT(!bonded.reportPaired && !bonded.deleteBond && !bonded.drop);
}

void testRequestRefusal() {
  EXPECT(pairing::requestRefusal(Security::Open, false) == nullptr);
  EXPECT(pairing::requestRefusal(Security::Paired, true) == nullptr);
  const char *code = pairing::requestRefusal(Security::Paired, false);
  EXPECT(code != nullptr && std::strcmp(code, "pairing_required") == 0);
}

void testPasskeyRange() {
  std::vector<uint32_t> values = {0U, 999999U, 1000000U, 123456789U,
                                  UINT32_MAX - 300U, 4294000000U};
  size_t next = 0;
  auto source = [&] { return values[next++ % values.size()]; };
  for (int index = 0; index < 20; ++index)
    EXPECT(pairing::passkey(source) < radble::PASSKEY_LIMIT);
  // Values in the biased tail are skipped, not folded.
  std::vector<uint32_t> tail = {UINT32_MAX, UINT32_MAX - 1U, 42U};
  size_t position = 0;
  auto tailSource = [&] { return tail[position++]; };
  EXPECT(pairing::passkey(tailSource) == 42U);
  EXPECT(position == 3);
}

void testWindowLifecycle() {
  pairing::Window window;
  EXPECT(!window.isOpen());
  window.notePasskeyShown();
  EXPECT(!window.passkeyShown());  // no window, no code
  window.open(1000, 5000);
  EXPECT(window.isOpen());
  EXPECT(window.acceptsPairing(5999));
  EXPECT(!window.expire(5999));
  EXPECT(window.expire(6000));  // no code on screen: closes on time
  EXPECT(!window.isOpen() && !window.acceptsPairing(6000));
  EXPECT(!window.expire(7000));  // reports once
  window.open(10, 0);            // 0 = default duration
  EXPECT(!window.expire(10 + radble::DEFAULT_PAIRING_WINDOW_MS - 1));
  EXPECT(window.expire(10 + radble::DEFAULT_PAIRING_WINDOW_MS));
  // millis() wraps after ~49 days.
  window.open(UINT32_MAX - 100U, 1000);
  EXPECT(!window.expire(500));
  EXPECT(window.expire(900));
  window.open(0, 1000);
  window.close();
  EXPECT(!window.isOpen() && !window.expire(5000));
}

// rad-app#3416: the time ran out while the person was typing the code. The
// window stays open for that pairing so the product can show its result.
void testWindowHoldsThePairingInProgress() {
  const uint32_t grace = radble::PAIRING_FINISH_GRACE_MS;
  pairing::Window window;
  window.open(1000, 5000);  // time is up at 6000
  window.notePasskeyShown();
  EXPECT(window.passkeyShown());
  EXPECT(!window.takeHoldNotice(5999));
  EXPECT(!window.expire(6000));
  EXPECT(window.isOpen() && window.passkeyShown());
  EXPECT(!window.acceptsPairing(6000));  // no new code after the deadline
  EXPECT(window.takeHoldNotice(6000));
  EXPECT(!window.takeHoldNotice(6500));  // noted once
  EXPECT(!window.expire(6000 + grace - 1));
  window.close();  // it paired: the server closes the window
  EXPECT(!window.isOpen() && !window.expire(7000));

  // It failed, or its client left: the next check closes the window.
  window.open(1000, 5000);
  window.notePasskeyShown();
  EXPECT(!window.expire(6100));
  window.clearPasskey();
  EXPECT(window.expire(6120));
  EXPECT(!window.isOpen() && !window.expire(6140));

  // No result at all: closed once the grace has passed.
  window.open(1000, 5000);
  window.notePasskeyShown();
  EXPECT(!window.expire(6000 + grace - 1));
  EXPECT(window.expire(6000 + grace));
  EXPECT(!window.isOpen() && !window.passkeyShown());

  // A failure before the deadline still leaves time for another try.
  window.open(1000, 5000);
  window.notePasskeyShown();
  window.clearPasskey();
  EXPECT(!window.expire(5999) && window.acceptsPairing(5999));
  EXPECT(!window.takeHoldNotice(6000));
  EXPECT(window.expire(6000));

  // Each window is noted once.
  window.open(10000, 1000);
  window.notePasskeyShown();
  EXPECT(window.takeHoldNotice(11000));
  window.close();
  window.open(20000, 1000);
  window.notePasskeyShown();
  EXPECT(window.takeHoldNotice(21000));

  // millis() wraps during the hold.
  window.open(UINT32_MAX - 2000U, 1000);
  window.notePasskeyShown();
  const uint32_t end = (UINT32_MAX - 1000U) + grace;
  EXPECT(!window.acceptsPairing(UINT32_MAX - 999U));
  EXPECT(!window.expire(UINT32_MAX - 999U));
  EXPECT(!window.expire(500));
  EXPECT(!window.expire(end - 1));
  EXPECT(window.expire(end));
}

void testGracePeriod() {
  pairing::Connections<3> connections;
  EXPECT(connections.add(1, 0));
  EXPECT(connections.add(2, 1000));
  EXPECT(connections.add(3, 2000));
  EXPECT(!connections.add(4, 3000));  // full
  EXPECT(connections.count() == 3);
  connections.add(2, 1500);            // reconnect replaces, not duplicates
  EXPECT(connections.count() == 3);

  const uint32_t grace = 10000;
  auto expiredHandles = [&](uint32_t now) {
    std::vector<uint16_t> handles;
    for (const auto &entry : connections.snapshot())
      if (pairing::Connections<3>::graceExpired(entry, now, grace))
        handles.push_back(entry.handle);
    return handles;
  };
  EXPECT(expiredHandles(9999).empty());
  EXPECT(expiredHandles(10000) == std::vector<uint16_t>({1}));
  EXPECT(expiredHandles(11500).size() == 2);
  connections.markDropRequested(1);
  EXPECT(expiredHandles(11500) == std::vector<uint16_t>({2}));

  auto pairedTwo = [](uint16_t handle) { return handle == 2; };
  const auto seen = connections.snapshot();
  EXPECT(pairing::Connections<3>::otherUnpaired(seen, 1, pairedTwo) == 1);
  EXPECT(pairing::Connections<3>::otherUnpaired(seen, 3, pairedTwo) == 1);
  connections.remove(1);
  connections.remove(3);
  EXPECT(pairing::Connections<3>::otherUnpaired(connections.snapshot(), 2,
                                                pairedTwo) == 0);
  EXPECT(connections.count() == 1);
}

void testSecurityNames() {
  EXPECT(std::strcmp(radble::securityName(Security::Open), "open") == 0);
  EXPECT(std::strcmp(radble::securityName(Security::Paired), "paired") == 0);
}

}  // namespace

int main() {
  testOpenLeavesPropertiesAlone();
  testPairedProtectsReadsAndWrites();
  testOpenReadKeepsTheReadOpen();
  testIsPaired();
  testOpenModeDecidesNothing();
  testJustWorksIsDeletedAndDropped();
  testBondRemovalPausesAdvertisingAndRetries();
  testFailedPairingKeepsTheLink();
  testPasskeyPairingSucceeds();
  testRequestRefusal();
  testPasskeyRange();
  testWindowLifecycle();
  testWindowHoldsThePairingInProgress();
  testGracePeriod();
  testSecurityNames();
  if (failures != 0) {
    std::fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  std::puts("pairing tests passed");
  return 0;
}
