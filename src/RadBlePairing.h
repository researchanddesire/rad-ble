#pragma once

// Pairing policy for RAD BLE. Pure: no NimBLE or Arduino dependencies, so
// tests/native builds it with a host compiler. RadBle.cpp applies these
// decisions to NimBLE.

#include <array>
#include <cstddef>
#include <cstdint>

namespace radble {

// How a server protects its characteristics.
enum class Security : uint8_t {
  // No pairing: every characteristic is readable and writable by any client.
  Open,
  // LE Secure Connections passkey pairing with bonding. Only a client that
  // paired while the product's pairing window was open (by typing the code
  // the product showed) can use protected characteristics.
  Paired,
};

inline const char *securityName(Security security) {
  return security == Security::Paired ? "paired" : "open";
}

// How long a pairing window stays open when the product does not say.
inline constexpr uint32_t DEFAULT_PAIRING_WINDOW_MS = 120000;
// A window whose time runs out while a code is on screen stays open until
// that pairing ends, so its result is reported. The Security Manager ends a
// pairing 30 s after its last message; this bounds the wait if no result
// arrives at all.
inline constexpr uint32_t PAIRING_FINISH_GRACE_MS = 35000;
// A connection that has not paired by then is dropped (Paired mode only), so
// a client that connects and stays connected cannot keep the owner out.
inline constexpr uint32_t UNPAIRED_CONNECTION_GRACE_MS = 60000;
// LE Secure Connections keys are always 16 bytes.
inline constexpr uint8_t PAIRED_KEY_SIZE = 16;
inline constexpr uint32_t PASSKEY_LIMIT = 1000000;

namespace pairing {

// GATT characteristic property bits (Bluetooth Core, as NimBLE's
// BLE_GATT_CHR_F_*). RadBle.cpp checks they match NIMBLE_PROPERTY.
inline constexpr uint16_t PROPERTY_READ = 0x0002;
inline constexpr uint16_t PROPERTY_WRITE_NR = 0x0004;
inline constexpr uint16_t PROPERTY_WRITE = 0x0008;
inline constexpr uint16_t PROPERTY_READ_ENC = 0x0200;
inline constexpr uint16_t PROPERTY_READ_AUTHEN = 0x0400;
inline constexpr uint16_t PROPERTY_WRITE_ENC = 0x1000;
inline constexpr uint16_t PROPERTY_WRITE_AUTHEN = 0x2000;

// Adds the encryption and authentication requirements a characteristic
// needs in Paired mode. Readable and writable access are protected
// independently, so `openRead` keeps a read open while writes need pairing.
inline uint16_t protect(uint16_t properties, Security security,
                        bool openRead = false) {
  if (security != Security::Paired)
    return properties;
  if ((properties & PROPERTY_READ) != 0 && !openRead)
    properties |= PROPERTY_READ_ENC | PROPERTY_READ_AUTHEN;
  if ((properties & (PROPERTY_WRITE | PROPERTY_WRITE_NR)) != 0)
    properties |= PROPERTY_WRITE_ENC | PROPERTY_WRITE_AUTHEN;
  return properties;
}

// Security of one link as the host reports it.
struct LinkSecurity {
  bool encrypted;
  bool authenticated;
  bool bonded;
  uint8_t keySize;
};

// Paired means encrypted with a key from authenticated (passkey) LE Secure
// Connections pairing.
inline bool isPaired(const LinkSecurity &link) {
  return link.encrypted && link.authenticated &&
         link.keySize == PAIRED_KEY_SIZE;
}

// What to do when a link's encryption changes: a pairing ended, or a bonded
// client encrypted again with its stored key.
struct AuthenticationDecision {
  bool deleteBond;     // remove whatever bond the link left behind
  bool drop;           // disconnect the link
  bool reportPaired;   // a pairing the product showed a code for succeeded
  bool reportFailed;   // a pairing the product showed a code for failed
};

// NimBLE will not remove a bond whose peer sent an identity resolving key
// (phones and computers do) while the device advertises or scans: it answers
// BLE_HS_EBUSY. pause() stops advertising before every try; a disconnect can
// start it again between tries, hence more than one.
inline constexpr uint8_t BOND_REMOVAL_ATTEMPTS = 3;

template <typename Pause, typename Remove, typename Wait>
bool removeBonds(Pause pause, Remove remove, Wait wait) {
  for (uint8_t attempt = 0; attempt < BOND_REMOVAL_ATTEMPTS; ++attempt) {
    if (attempt != 0)
      wait();
    pause();
    if (remove())
      return true;
  }
  return false;
}

inline AuthenticationDecision decideAuthentication(Security security,
                                                   const LinkSecurity &link,
                                                   bool passkeyShown) {
  AuthenticationDecision decision{false, false, false, false};
  if (security != Security::Paired)
    return decision;
  if (!link.encrypted) {
    // Pairing failed (wrong code, cancelled, timed out). The client may try
    // again while the window is open; the grace timer drops it otherwise.
    decision.reportFailed = passkeyShown;
    return decision;
  }
  if (!isPaired(link)) {
    // Encrypted without authentication (Just Works) or with a short key: it
    // can never use a protected characteristic, so it must not keep a bond
    // slot either (outside a window bonding is off and nothing was stored).
    decision.deleteBond = link.bonded;
    decision.drop = true;
    decision.reportFailed = passkeyShown;
    return decision;
  }
  decision.reportPaired = passkeyShown;
  return decision;
}

// Refusal code for a request on a link that is not paired, or nullptr.
inline const char *requestRefusal(Security security, bool linkPaired) {
  return security == Security::Paired && !linkPaired ? "pairing_required"
                                                     : nullptr;
}

// A six-digit passkey (000000..999999) from a uniform 32-bit random source,
// without modulo bias.
template <typename Random> uint32_t passkey(Random random) {
  constexpr uint32_t limit =
      UINT32_MAX - (UINT32_MAX % PASSKEY_LIMIT) - 1U;
  uint32_t value = random();
  while (value > limit)
    value = random();
  return value % PASSKEY_LIMIT;
}

inline bool deadlinePassed(uint32_t now, uint32_t deadline) {
  return static_cast<int32_t>(now - deadline) >= 0;
}

// The pairing window a product opens from a physical action.
class Window {
public:
  void open(uint32_t now, uint32_t durationMs) {
    open_ = true;
    closesAt_ = now + (durationMs == 0 ? DEFAULT_PAIRING_WINDOW_MS : durationMs);
    passkeyShown_ = false;
    holdNoted_ = false;
  }
  void close() {
    open_ = false;
    passkeyShown_ = false;
  }
  bool isOpen() const { return open_; }
  // A new pairing may show its code: the window is open and its time has
  // not run out.
  bool acceptsPairing(uint32_t now) const {
    return open_ && !deadlinePassed(now, closesAt_);
  }
  // Closes an expired window. True once, when it closed. A window whose time
  // ran out while a code was on screen stays open for that pairing until it
  // ends (clearPasskey) or PAIRING_FINISH_GRACE_MS more have passed.
  bool expire(uint32_t now) {
    if (!open_ || !deadlinePassed(now, closesAt_))
      return false;
    if (passkeyShown_ &&
        !deadlinePassed(now, closesAt_ + PAIRING_FINISH_GRACE_MS))
      return false;
    close();
    return true;
  }
  // True once per window, when expire() first keeps it open for the pairing
  // in progress.
  bool takeHoldNotice(uint32_t now) {
    if (holdNoted_ || !open_ || !passkeyShown_ ||
        !deadlinePassed(now, closesAt_))
      return false;
    holdNoted_ = true;
    return true;
  }
  // A code was shown for a pairing in this window.
  void notePasskeyShown() { passkeyShown_ = open_; }
  void clearPasskey() { passkeyShown_ = false; }
  bool passkeyShown() const { return passkeyShown_; }

private:
  bool open_ = false;
  bool passkeyShown_ = false;
  bool holdNoted_ = false;
  uint32_t closesAt_ = 0;
};

// Connections the server has seen, for the unpaired grace period. The server
// guards it with a critical section and asks the host about each link from a
// snapshot, outside that section.
template <size_t N> class Connections {
public:
  struct Entry {
    bool used;
    bool dropRequested;
    uint16_t handle;
    uint32_t connectedAt;
  };
  using Snapshot = std::array<Entry, N>;

  bool add(uint16_t handle, uint32_t now) {
    remove(handle);
    for (auto &entry : entries_)
      if (!entry.used) {
        entry = Entry{true, false, handle, now};
        return true;
      }
    return false;
  }
  void remove(uint16_t handle) {
    for (auto &entry : entries_)
      if (entry.used && entry.handle == handle)
        entry = Entry{};
  }
  void markDropRequested(uint16_t handle) {
    for (auto &entry : entries_)
      if (entry.used && entry.handle == handle)
        entry.dropRequested = true;
  }
  size_t count() const {
    size_t total = 0;
    for (const auto &entry : entries_)
      total += entry.used ? 1U : 0U;
    return total;
  }
  Snapshot snapshot() const { return entries_; }

  // The connection has had its grace period and has not been dropped yet.
  static bool graceExpired(const Entry &entry, uint32_t now, uint32_t graceMs) {
    return entry.used && !entry.dropRequested &&
           deadlinePassed(now, entry.connectedAt + graceMs);
  }
  // Connections in `snapshot` other than `handle` that are not paired
  // (paired(handle) asks the host).
  template <typename Paired>
  static size_t otherUnpaired(const Snapshot &snapshot, uint16_t handle,
                              Paired paired) {
    size_t total = 0;
    for (const auto &entry : snapshot)
      if (entry.used && entry.handle != handle && !paired(entry.handle))
        ++total;
    return total;
  }

private:
  Snapshot entries_{};
};

} // namespace pairing
} // namespace radble
