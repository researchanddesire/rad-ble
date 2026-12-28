#pragma once

// Request envelope parsing for RAD BLE v1. Pure: depends only on ArduinoJson
// and the generated protocol constants, so tests/native builds it with a host
// compiler.

#include <ArduinoJson.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "RadBleProtocol.generated.h"

namespace radble {

struct RequestCheck {
  bool ok;
  uint32_t id;          // request id; 0 when the request could not be read
  const char *code;     // error code when !ok
  const char *message;  // error message when !ok
  // The client wrote an unsigned 32-bit id, an op and a path itself, and the
  // message is that request and nothing else (isOneObject). False when one was
  // missing or of another type, also when a default below filled it in.
  bool spelledOut = false;
};

// A characteristic write fits the server queue (enqueue copies it into a
// fixed MAX_MESSAGE_BYTES buffer).
inline bool fitsRequestQueue(size_t length) {
  return length > 0 && length <= MAX_MESSAGE_BYTES;
}

// The top-level "id" of a request, without a JSON document: the NimBLE host
// task reads it from a request the server has no room to keep, so that the
// "busy" answer names it. 0 when there is none, or it is not an unsigned
// 32-bit integer. Text that is not JSON gives 0 or any id found in it.
inline uint32_t requestId(const uint8_t *data, size_t length) {
  uint32_t id = 0;
  int depth = 0;
  size_t at = 0;
  const auto skipSpace = [&] {
    while (at < length && (data[at] == ' ' || data[at] == '\t' ||
                           data[at] == '\r' || data[at] == '\n'))
      ++at;
  };
  while (at < length) {
    const uint8_t symbol = data[at++];
    if (symbol == '{' || symbol == '[') {
      ++depth;
    } else if (symbol == '}' || symbol == ']') {
      --depth;
    } else if (symbol == '"') {
      const size_t start = at;
      while (at < length && data[at] != '"')
        at += data[at] == '\\' ? 2 : 1;
      if (at >= length)
        return id;
      const bool named = depth == 1 && at - start == 2 &&
                         data[start] == 'i' && data[start + 1] == 'd';
      ++at;
      skipSpace();
      if (!named || at >= length || data[at] != ':')
        continue;
      ++at;
      skipSpace();
      uint64_t value = 0;
      const size_t digits = at;
      while (at < length && data[at] >= '0' && data[at] <= '9' &&
             value <= UINT32_MAX)
        value = value * 10 + (data[at++] - '0');
      skipSpace();
      const bool whole =
          at > digits && at < length && (data[at] == ',' || data[at] == '}');
      // As in a JSON document, the last "id" counts.
      id = whole && value <= UINT32_MAX ? static_cast<uint32_t>(value) : 0;
    }
  }
  return id;
}

// Whether the bytes are one object in standard JSON, with nothing but white
// space around it. ArduinoJson is less strict: it stops reading at the end of
// the object, and it takes text in single quotes. A signature covers every byte
// of a message, so every byte has to belong to the request that runs. Expects
// text that ArduinoJson read as an object.
inline bool isOneObject(const uint8_t *data, size_t length) {
  int depth = 0;
  bool ended = false;
  for (size_t at = 0; at < length; ++at) {
    const uint8_t symbol = data[at];
    if (symbol == ' ' || symbol == '\t' || symbol == '\r' || symbol == '\n')
      continue;
    if (ended || symbol == '\'')
      return false;
    if (symbol == '"') {
      ++at;
      while (at < length && data[at] != '"')
        at += data[at] == '\\' ? 2 : 1;
    } else if (symbol == '{' || symbol == '[') {
      ++depth;
    } else if (symbol == '}' || symbol == ']') {
      ended = --depth == 0;
    }
  }
  return ended;
}

// The two requests that stop a device's motion: the emergency stop, and a speed
// of zero. Any connected client may send them, also while another client holds
// the control lease (README "Stopping without the lease"). Only the number 0 is
// a speed of zero: nothing, null, false or text is not.
inline bool requestStopsMotion(JsonVariantConst request) {
  const char *operation = request["op"] | "";
  const char *path = request["path"] | "";
  if (strcmp(operation, "target.set") == 0)
    return strcmp(path, "target.emergencyStop") == 0;
  const JsonVariantConst value = request["args"]["value"];
  return strcmp(operation, "setting.write") == 0 &&
         strcmp(path, "motion.speed") == 0 && value.is<double>() &&
         value.as<double>() == 0;
}

// Whether a request is about the control lease itself (control.renew,
// control.release, control.acquire), without a JSON document: the NimBLE host
// task asks it for each request of the lease holder. The text "control. in any
// other place of a request counts too.
inline bool isLeaseRequest(const uint8_t *data, size_t length) {
  static constexpr char PREFIX[] = "\"control.";
  constexpr size_t size = sizeof(PREFIX) - 1;
  for (size_t at = 0; at + size <= length; ++at)
    if (data[at] == '"' && memcmp(data + at, PREFIX, size) == 0)
      return true;
  return false;
}

// Parses `length` bytes (no terminator needed) into `document`, applies the
// defaults v1 allows, and validates the envelope:
// - a missing or non-integer `id` becomes `fallbackId`;
// - a missing `v` becomes `protocolVersion`, a missing `op` becomes
//   `defaultOperation` (the operation implied by the characteristic written);
// - device-name writes may send {"name": ...} and omit path/args.value;
// - OTA control writes may send op "ota.control" with args.action.
// The request must then be a JSON object with v == protocolVersion (an
// integer), a non-zero id and a non-empty string op.
inline RequestCheck parseRequestEnvelope(JsonDocument &document,
                                         const uint8_t *data, size_t length,
                                         const char *defaultOperation,
                                         bool deviceNameWrite,
                                         bool otaControlWrite,
                                         uint32_t fallbackId,
                                         int protocolVersion) {
  if (data == nullptr || length == 0 ||
      deserializeJson(document, data, length) != DeserializationError::Ok)
    return {false, 0, "invalid_request", "Request is not valid JSON"};
  if (!document.is<JsonObject>())
    return {false, 0, "invalid_request", "Request must be a JSON object"};

  const bool spelledOut = document["id"].is<uint32_t>() &&
                          document["op"].is<const char *>() &&
                          document["path"].is<const char *>() &&
                          isOneObject(data, length);
  if (!document["id"].is<uint32_t>())
    document["id"] = fallbackId;
  if (document["v"].isNull())
    document["v"] = protocolVersion;
  if (document["op"].isNull() && defaultOperation != nullptr)
    document["op"] = defaultOperation;

  if (deviceNameWrite) {
    if (document["path"].isNull())
      document["path"] = "device.name";
    JsonObject args = document["args"].is<JsonObject>()
                          ? document["args"].as<JsonObject>()
                          : document["args"].to<JsonObject>();
    if (args["value"].isNull() && !document["name"].isNull())
      args["value"] = document["name"];
  }

  if (otaControlWrite && document["op"].is<const char *>() &&
      strcmp(document["op"].as<const char *>(), "ota.control") == 0) {
    const char *action = document["args"]["action"] | "";
    if (*action != '\0')
      document["op"] = std::string("ota.") + action;
  }

  const uint32_t id = document["id"].as<uint32_t>();
  // Compare as an integer: reading v into a uint8_t would let 257 pass as 1.
  const bool versionOk = document["v"].is<int>() &&
                         document["v"].as<int>() == protocolVersion;
  const char *operation =
      document["op"].is<const char *>() ? document["op"].as<const char *>()
                                        : "";
  if (!versionOk || id == 0 || *operation == '\0')
    return {false, id, "invalid_request",
            "v=1, a non-zero id, and op are required", spelledOut};
  return {true, id, nullptr, nullptr, spelledOut};
}

}  // namespace radble
