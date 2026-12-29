#pragma once

// Input checks and fairness rules for the RAD BLE server. Pure: no Arduino,
// FreeRTOS or NimBLE, so tests/native builds and tests them on the host.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "RadBleProtocol.generated.h"

namespace radble {
namespace guard {

// ---------------------------------------------------------------------------
// Device names

enum class NameCheck : uint8_t { Ok, Empty, TooLong, InvalidCharacter };

inline bool deviceNameCharacterAllowed(unsigned char value) {
  return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
         (value >= '0' && value <= '9') || value == ' ' || value == '-' ||
         value == '_' || value == '.';
}

// A device name is 1..DEVICE_NAME_MAX_BYTES letters, digits, spaces, dots,
// dashes and underscores. `badByte` receives the first rejected byte.
inline NameCheck checkDeviceName(const char *name, size_t length,
                                 unsigned char *badByte = nullptr) {
  if (name == nullptr || length == 0)
    return NameCheck::Empty;
  if (length > DEVICE_NAME_MAX_BYTES)
    return NameCheck::TooLong;
  for (size_t index = 0; index < length; ++index) {
    const unsigned char value = static_cast<unsigned char>(name[index]);
    if (!deviceNameCharacterAllowed(value)) {
      if (badByte != nullptr)
        *badByte = value;
      return NameCheck::InvalidCharacter;
    }
  }
  return NameCheck::Ok;
}

// Accepted renames are spaced out: each one writes flash and rebuilds the
// advertising data.
inline constexpr uint32_t RENAME_MIN_INTERVAL_MS = 10000;

class RenameLimiter {
public:
  bool allow(uint32_t nowMs) const {
    return !used_ ||
           static_cast<uint32_t>(nowMs - lastAcceptedMs_) >= RENAME_MIN_INTERVAL_MS;
  }
  void accepted(uint32_t nowMs) {
    used_ = true;
    lastAcceptedMs_ = nowMs;
  }

private:
  bool used_ = false;
  uint32_t lastAcceptedMs_ = 0;
};

// ---------------------------------------------------------------------------
// Lease gating

// Operations any connected client may run without the control lease. Every
// other operation, including one a product handler adds later, needs it.
inline bool operationIsReadOnly(const char *operation) {
  if (operation == nullptr)
    return false;
  static const char *const READ_ONLY[] = {
      "setting.read", "sensor.read",      "state.read",  "catalog.read",
      "output.read",  "sensor.readMany", "wifi.status", "ota.capabilities",
  };
  for (const char *candidate : READ_ONLY)
    if (std::strcmp(operation, candidate) == 0)
      return true;
  return false;
}

// Requests that go to the product's requestVerifyHandler: everything that is
// not a read. device.capabilities is answered from Protocol Info. An unknown
// operation counts as a change, like one a product handler adds later.
inline bool requestNeedsVerification(const char *operation) {
  return !operationIsReadOnly(operation) &&
         (operation == nullptr ||
          std::strcmp(operation, "device.capabilities") != 0);
}

// ---------------------------------------------------------------------------
// Logging

// Default length a client-supplied field is cut to in a log line.
inline constexpr size_t LOG_FIELD_MAX_CHARS = 48;

// Copies client text into `out` for a serial log line. Bytes outside
// printable ASCII (line breaks, escape sequences, UTF-8) become '?', and text
// longer than `maxChars` ends in "...". Always terminates `out`.
inline size_t logSafe(const char *text, size_t length, char *out,
                      size_t outSize, size_t maxChars = LOG_FIELD_MAX_CHARS) {
  if (out == nullptr || outSize == 0)
    return 0;
  if (text == nullptr)
    length = 0;
  size_t limit = maxChars < outSize - 1 ? maxChars : outSize - 1;
  const bool cut = length > limit;
  if (cut)
    limit = limit > 3 ? limit - 3 : 0;
  size_t written = 0;
  for (; written < length && written < limit; ++written) {
    const unsigned char value = static_cast<unsigned char>(text[written]);
    out[written] = value >= 0x20 && value < 0x7f ? static_cast<char>(value) : '?';
  }
  if (cut)
    for (int dot = 0; dot < 3 && written < outSize - 1; ++dot)
      out[written++] = '.';
  out[written] = '\0';
  return written;
}

// Copies a JSON response into `out` for verbose logs, with the digits of every
// "lease" and "resumeKey" number and the text of every "key" string replaced by
// '*'. Always terminates `out`; text that does not fit is cut.
inline size_t redactSecrets(const char *json, size_t length, char *out,
                            size_t outSize) {
  if (out == nullptr || outSize == 0)
    return 0;
  if (json == nullptr)
    length = 0;
  static const char *const NUMBERS[] = {"\"lease\":", "\"resumeKey\":"};
  static const char *const STRINGS[] = {"\"key\":\""};
  size_t written = 0;
  size_t index = 0;
  const auto copy = [&](size_t count) {
    for (; count > 0 && index < length; --count, ++index)
      if (written < outSize - 1)
        out[written++] = json[index];
  };
  const auto mask = [&] {
    if (written < outSize - 1)
      out[written++] = '*';
    ++index;
  };
  const auto starts = [&](const char *key) {
    const size_t keyLength = std::strlen(key);
    return index + keyLength <= length &&
           std::memcmp(json + index, key, keyLength) == 0;
  };
  while (index < length && written < outSize - 1) {
    bool masked = false;
    for (const char *key : NUMBERS) {
      if (!starts(key))
        continue;
      copy(std::strlen(key));
      while (index < length && json[index] >= '0' && json[index] <= '9')
        mask();
      masked = true;
      break;
    }
    for (const char *key : STRINGS) {
      if (masked || !starts(key))
        continue;
      copy(std::strlen(key));
      // An escaped quote does not end the text.
      while (index < length && json[index] != '"') {
        if (json[index] == '\\' && index + 1 < length)
          mask();
        mask();
      }
      masked = true;
    }
    if (!masked)
      copy(1);
  }
  out[written] = '\0';
  return written;
}

// Decides which texts too long for one message are worth a log line: each new
// longest one of its slot. A text that stays too long is then logged once
// instead of at every refresh.
template <size_t Slots> class OversizeLog {
public:
  bool newLongest(size_t slot, size_t length) {
    const auto bytes =
        static_cast<uint16_t>(length < UINT16_MAX ? length : UINT16_MAX);
    if (slot >= Slots || bytes <= longest_[slot])
      return false;
    longest_[slot] = bytes;
    return true;
  }

private:
  uint16_t longest_[Slots]{};
};

// ---------------------------------------------------------------------------
// Request queues

// How long a task may sleep: until `dueAt`, or for `limitMs` when that is
// sooner. 0 when `dueAt` has passed. Deadlines wrap with millis().
inline uint32_t sleepUntil(uint32_t now, uint32_t dueAt, uint32_t limitMs) {
  const int32_t left = static_cast<int32_t>(dueAt - now);
  if (left <= 0)
    return 0;
  return static_cast<uint32_t>(left) < limitMs ? static_cast<uint32_t>(left)
                                               : limitMs;
}

// How long the server task sleeps at most when nothing wakes it before. A
// connected client, an open pairing window and an unfinished update have
// deadlines, which are looked at once per TIMER_INTERVAL_MS. With none of them
// nothing is due: a request, a connection and a new pairing window wake the
// task themselves. A battery-powered product that sleeps until its next
// advertisement is then not woken four times a second for nothing.
inline constexpr uint32_t TIMER_INTERVAL_MS = 250;
inline constexpr uint32_t QUIET_INTERVAL_MS = 10000;

inline constexpr uint32_t longestSleepMs(bool clientConnected,
                                         bool pairingWindowOpen,
                                         bool updateUnfinished) {
  return clientConnected || pairingWindowOpen || updateUnfinished
             ? TIMER_INTERVAL_MS
             : QUIET_INTERVAL_MS;
}

inline constexpr uint32_t STATE_HEARTBEAT_MS = 1000;

// Tells two texts apart without keeping the first (32-bit FNV-1a).
inline uint32_t textHash(const char *text, size_t length) {
  uint32_t hash = 2166136261U;
  for (size_t index = 0; index < length; ++index) {
    hash ^= static_cast<uint8_t>(text[index]);
    hash *= 16777619U;
  }
  return hash;
}

// When the State value is built and notified again: when what the product
// reports or whether a lease is held changed, and once per heartbeat.
class StateRefresh {
public:
  bool due(uint32_t now, bool changed, bool leased, uint32_t readHash) {
    if (built_ && !changed && leased == leased_ && readHash == readHash_ &&
        static_cast<uint32_t>(now - builtAt_) < STATE_HEARTBEAT_MS)
      return false;
    built_ = true;
    builtAt_ = now;
    leased_ = leased;
    readHash_ = readHash;
    return true;
  }

private:
  bool built_ = false;
  bool leased_ = false;
  uint32_t builtAt_ = 0;
  uint32_t readHash_ = 0;
};

// Where a newly written message goes.
enum class Route : uint8_t {
  Main,     // dispatched in order
  Overflow, // answered "busy"
  Drop,     // over this connection's share of both queues
};

// Per-connection counts of queued messages. With one client connected
// nothing changes. With several, a client that is not the lease holder may
// hold at most half of each queue, and the last free slot of the main queue
// is kept for the lease holder. Callers serialise access.
template <size_t Slots> class QueueShares {
public:
  Route admit(uint16_t handle, bool leaseHolder, size_t connections,
              size_t mainFree, size_t overflowFree, size_t depth) {
    Entry *entry = find(handle, true);
    if (entry == nullptr)
      return Route::Drop;
    const size_t share = depth / 2 == 0 ? 1 : depth / 2;
    const bool shared = connections > 1 && !leaseHolder;
    Route route = Route::Drop;
    if (mainFree > (shared ? 1U : 0U) && (!shared || entry->main < share))
      route = Route::Main;
    else if (overflowFree > 0 && (!shared || entry->overflow < share))
      route = Route::Overflow;
    if (route == Route::Main)
      ++entry->main;
    else if (route == Route::Overflow)
      ++entry->overflow;
    else
      clearIfIdle(*entry);
    return route;
  }

  // A message admitted with `route` left its queue, or could not be queued.
  void release(uint16_t handle, Route route) {
    Entry *entry = find(handle, false);
    if (entry == nullptr)
      return;
    if (route == Route::Main && entry->main > 0)
      --entry->main;
    else if (route == Route::Overflow && entry->overflow > 0)
      --entry->overflow;
    clearIfIdle(*entry);
  }

  size_t pendingMain(uint16_t handle) {
    const Entry *entry = find(handle, false);
    return entry == nullptr ? 0 : entry->main;
  }

  void reset() {
    for (auto &entry : entries_)
      entry = Entry{};
  }

private:
  static constexpr uint16_t NO_HANDLE = 0xffff;
  struct Entry {
    uint16_t handle = NO_HANDLE;
    uint16_t main = 0;
    uint16_t overflow = 0;
  };

  Entry *find(uint16_t handle, bool create) {
    Entry *empty = nullptr;
    for (auto &entry : entries_) {
      if (entry.handle == handle)
        return &entry;
      if (entry.handle == NO_HANDLE && empty == nullptr)
        empty = &entry;
    }
    if (!create || empty == nullptr)
      return nullptr;
    empty->handle = handle;
    return empty;
  }

  static void clearIfIdle(Entry &entry) {
    if (entry.main == 0 && entry.overflow == 0)
      entry = Entry{};
  }

  Entry entries_[Slots]{};
};

// ---------------------------------------------------------------------------
// Response delivery

// NimBLE allows one outstanding indication per connection, so a response
// waits for the previous one to be confirmed. The waits are bounded: an
// "accepted" stage gives up first, and once a connection has let a response
// time out, it gets one attempt per response until it confirms again. A
// client that stops confirming then costs the server task about a second,
// not a second per queued request.
inline constexpr uint32_t INDICATION_RETRY_MS = 5;
inline constexpr uint16_t TERMINAL_INDICATION_ATTEMPTS = 200; // about 1 s
inline constexpr uint16_t OPTIONAL_INDICATION_ATTEMPTS = 50;  // about 250 ms

inline uint16_t indicationAttempts(bool optionalStage, bool stalled) {
  if (stalled)
    return 1;
  return optionalStage ? OPTIONAL_INDICATION_ATTEMPTS
                       : TERMINAL_INDICATION_ATTEMPTS;
}

// Response sessions (connection generations) whose last response timed out.
template <size_t Slots> class StalledSessions {
public:
  bool contains(uint32_t session) const {
    if (session == 0)
      return false;
    for (const auto value : sessions_)
      if (value == session)
        return true;
    return false;
  }
  void mark(uint32_t session) {
    if (session == 0 || contains(session))
      return;
    sessions_[next_] = session;
    next_ = (next_ + 1) % Slots;
  }
  void clear(uint32_t session) {
    for (auto &value : sessions_)
      if (value == session)
        value = 0;
  }

private:
  uint32_t sessions_[Slots]{};
  size_t next_ = 0;
};

} // namespace guard
} // namespace radble
