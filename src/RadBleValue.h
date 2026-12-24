#pragma once

// Renews a value that clients read while the device changes it. Pure: the lock
// and the characteristic are template parameters, so tests/native builds and
// tests it on the host.

#include <cstddef>
#include <cstdint>

#include "RadBleProtocol.generated.h"

namespace radble {
namespace value {

// Stores `text` in one step: a read gets the text before or the new one.
//
// NimBLE's own setValue first sets the length and the first byte to zero, and
// takes its lock only to copy the text. The host task answers reads under that
// lock, so a read that met those first steps got an empty answer, or the old
// text with a zero as its first byte. Here the lock covers all of setValue,
// which takes it once more inside.
//
// `room` is the length the value can hold without growing. NimBLE reallocates
// for a longer text, and nothing may allocate under the lock, so such a text is
// stored without it, as NimBLE does by itself.
//
// Returns false and leaves the value alone for a text longer than a message.
// NimBLE would empty the value instead.
template <typename Lock, typename Characteristic>
bool renew(Characteristic &characteristic, const uint8_t *text, size_t length,
           size_t room) {
  if (length > MAX_MESSAGE_BYTES)
    return false;
  if (length > room) {
    characteristic.setValue(text, length);
    return true;
  }
  const Lock lock;
  characteristic.setValue(text, length);
  return true;
}

} // namespace value
} // namespace radble
