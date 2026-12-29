// Host-compiled tests for RAD BLE v1 request envelope parsing.
// Build: c++ -std=c++17 -I src -I <dir with ArduinoJson.h> tests/native/test_request_envelope.cpp

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "RadBleRequest.h"

using radble::fitsRequestQueue;
using radble::MAX_MESSAGE_BYTES;
using radble::parseRequestEnvelope;
using radble::isLeaseRequest;
using radble::requestId;
using radble::RequestCheck;

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

RequestCheck parse(JsonDocument &document, const std::string &text,
                   const char *defaultOperation = "request",
                   bool deviceName = false, bool otaControl = false,
                   uint32_t fallbackId = 77) {
  return parseRequestEnvelope(
      document, reinterpret_cast<const uint8_t *>(text.data()), text.size(),
      defaultOperation, deviceName, otaControl, fallbackId, 1);
}

bool rejected(const std::string &text, uint32_t fallbackId = 77) {
  JsonDocument document;
  const RequestCheck check =
      parse(document, text, "request", false, false, fallbackId);
  return !check.ok && check.code != nullptr &&
         std::strcmp(check.code, "invalid_request") == 0;
}

void testValidRequest() {
  JsonDocument document;
  const RequestCheck check =
      parse(document, R"({"v":1,"id":42,"op":"target.set","path":"target.menu","lease":7})");
  EXPECT(check.ok);
  EXPECT(check.id == 42);
  EXPECT(std::strcmp(document["op"].as<const char *>(), "target.set") == 0);
  EXPECT(document["lease"].as<int>() == 7);
}

void testDefaults() {
  JsonDocument document;
  const RequestCheck check = parse(document, "{}", "input.emit");
  EXPECT(check.ok);
  EXPECT(check.id == 77);
  EXPECT(document["v"].as<int>() == 1);
  EXPECT(std::strcmp(document["op"].as<const char *>(), "input.emit") == 0);
}

void testNonIntegerIdUsesFallback() {
  JsonDocument document;
  EXPECT(parse(document, R"({"v":1,"id":"5","op":"state.read"})").id == 77);
  JsonDocument negative;
  EXPECT(parse(negative, R"({"v":1,"id":-3,"op":"state.read"})").id == 77);
  JsonDocument fraction;
  EXPECT(parse(fraction, R"({"v":1,"id":1.5,"op":"state.read"})").id == 77);
}

void testZeroIdRejected() {
  EXPECT(rejected(R"({"v":1,"id":0,"op":"state.read"})"));
  EXPECT(rejected(R"({"v":1,"op":"state.read"})", 0));
}

void testVersionChecks() {
  EXPECT(rejected(R"({"v":2,"id":1,"op":"state.read"})"));
  EXPECT(rejected(R"({"v":0,"id":1,"op":"state.read"})"));
  // 257 must not wrap to 1.
  EXPECT(rejected(R"({"v":257,"id":1,"op":"state.read"})"));
  EXPECT(rejected(R"({"v":"1","id":1,"op":"state.read"})"));
  EXPECT(rejected(R"({"v":1.5,"id":1,"op":"state.read"})"));
  EXPECT(rejected(R"({"v":true,"id":1,"op":"state.read"})"));
}

void testOperationChecks() {
  EXPECT(rejected(R"({"v":1,"id":1,"op":""})"));
  EXPECT(rejected(R"({"v":1,"id":1,"op":123})"));
  EXPECT(rejected(R"({"v":1,"id":1,"op":["target.set"]})"));
  JsonDocument document;
  EXPECT(!parse(document, R"({"v":1,"id":1})", nullptr).ok);
}

void testMalformedJson() {
  EXPECT(rejected(""));
  EXPECT(rejected("{"));
  EXPECT(rejected(R"({"v":1,"id":2,)"));
  EXPECT(rejected(R"({"v":1,"id":2,"op":"state.read")"));
  EXPECT(rejected("not json"));
  EXPECT(rejected("[1,2,3]"));
  EXPECT(rejected("42"));
  EXPECT(rejected(R"("text")"));
  EXPECT(rejected("null"));
  JsonDocument document;
  EXPECT(!parseRequestEnvelope(document, nullptr, 10, "request", false, false,
                               1, 1).ok);
}

void testBinaryGarbage() {
  std::string bytes;
  for (int value = 0; value < 256; ++value)
    bytes.push_back(static_cast<char>(value));
  EXPECT(rejected(bytes));
  EXPECT(rejected(std::string("\x00\x01\xff{", 4)));
}

void testDeepNestingRejected() {
  std::string text = R"({"v":1,"id":1,"op":"state.read","args":)";
  for (int level = 0; level < 64; ++level) text += "[";
  for (int level = 0; level < 64; ++level) text += "]";
  text += "}";
  EXPECT(rejected(text));
}

void testLengthIsRespected() {
  // A valid prefix followed by bytes outside the given length is parsed
  // without reading past `length`.
  const std::string text = R"({"v":1,"id":9,"op":"state.read"}GARBAGE)";
  JsonDocument document;
  const RequestCheck check = parseRequestEnvelope(
      document, reinterpret_cast<const uint8_t *>(text.data()),
      text.size() - 7, "request", false, false, 1, 1);
  EXPECT(check.ok);
  EXPECT(check.id == 9);
}

void testQueueBounds() {
  EXPECT(!fitsRequestQueue(0));
  EXPECT(fitsRequestQueue(1));
  EXPECT(fitsRequestQueue(MAX_MESSAGE_BYTES));
  EXPECT(!fitsRequestQueue(MAX_MESSAGE_BYTES + 1));
  EXPECT(!fitsRequestQueue(static_cast<size_t>(-1)));
}

void testDeviceNameShorthand() {
  JsonDocument document;
  const RequestCheck check =
      parse(document, R"({"name":"Rig"})", "setting.write", true);
  EXPECT(check.ok);
  EXPECT(std::strcmp(document["path"].as<const char *>(), "device.name") == 0);
  EXPECT(std::strcmp(document["args"]["value"].as<const char *>(), "Rig") == 0);
  // An explicit value wins over the shorthand; non-object args are replaced.
  JsonDocument explicitValue;
  EXPECT(parse(explicitValue, R"({"name":"A","args":{"value":"B"}})",
               "setting.write", true).ok);
  EXPECT(std::strcmp(explicitValue["args"]["value"].as<const char *>(), "B") == 0);
  JsonDocument badArgs;
  EXPECT(parse(badArgs, R"({"name":"A","args":5})", "setting.write", true).ok);
  EXPECT(std::strcmp(badArgs["args"]["value"].as<const char *>(), "A") == 0);
}

void testOtaControlShorthand() {
  JsonDocument document;
  EXPECT(parse(document, R"({"v":1,"id":3,"op":"ota.control","args":{"action":"begin"}})",
               "ota.control", false, true).ok);
  EXPECT(std::strcmp(document["op"].as<const char *>(), "ota.begin") == 0);
  JsonDocument noAction;
  EXPECT(parse(noAction, R"({"v":1,"id":3,"op":"ota.control"})", "ota.control",
               false, true).ok);
  EXPECT(std::strcmp(noAction["op"].as<const char *>(), "ota.control") == 0);
  JsonDocument otherWrite;
  EXPECT(parse(otherWrite, R"({"v":1,"id":3,"op":"ota.control","args":{"action":"begin"}})",
               "request", false, false).ok);
  EXPECT(std::strcmp(otherWrite["op"].as<const char *>(), "ota.control") == 0);
}

void testMaximumSizeRequest() {
  std::string text = R"({"v":1,"id":5,"op":"setting.write","args":{"value":")";
  const std::string tail = R"("}})";
  text += std::string(MAX_MESSAGE_BYTES - text.size() - tail.size(), 'x');
  text += tail;
  EXPECT(text.size() == MAX_MESSAGE_BYTES);
  JsonDocument document;
  EXPECT(parse(document, text).ok);
}

uint32_t idOf(const std::string &text) {
  // A copy of exactly this length, so that a read past it is reported.
  const std::vector<uint8_t> bytes(text.begin(), text.end());
  return requestId(bytes.data(), bytes.size());
}

// What a JSON document gives for the same bytes.
uint32_t parsedId(const std::string &text) {
  JsonDocument document;
  if (deserializeJson(document, text) != DeserializationError::Ok) return 0;
  return document["id"] | 0U;
}

void testRequestIdMatchesTheDocument() {
  const char *requests[] = {
      R"({"v":1,"id":42,"op":"target.set","path":"target.menu"})",
      R"({"op":"input.emit","args":{"id":7,"name":"id"},"id":4294967295})",
      R"({ "id" : 9 })",
      "{\n\t\"id\":\r\n 10 \n}",
      R"({"path":"a\"id\":5","id":6})",
      R"({"path":"back\\","id":8})",
      R"({"list":[{"id":3},"id",4],"id":11})",
      R"({"args":{"id":12}})",
      R"({"id":1,"id":2})",
      R"({"id":1,"id":"x"})",
      R"({"idx":13,"xid":14})",
      R"({"id":"15"})",
      R"({"id":-1})",
      R"({"id":4294967296})",
      R"({"id":99999999999999999999999999})",
      R"({"id":1.5})",
      R"({"id":true})",
      R"({"id":null})",
      R"({"id":[16]})",
      R"({"id":{"id":17}})",
      R"({"name":"id"})",
      R"(["id",18])",
      "{}",
      "5",
  };
  for (const char *request : requests) {
    if (idOf(request) != parsedId(request))
      std::fprintf(stderr, "%s: %u, the document has %u\n", request,
                   static_cast<unsigned>(idOf(request)),
                   static_cast<unsigned>(parsedId(request)));
    EXPECT(idOf(request) == parsedId(request));
  }
}

void testRequestIdOfDamagedText() {
  const std::string request = R"({"path":"a\\b","id":4242,"op":"x"})";
  for (size_t length = 0; length <= request.size(); ++length) {
    const uint32_t id = idOf(request.substr(0, length));
    EXPECT(id == 0 || id == 4242);
  }
  EXPECT(idOf("\"") == 0);
  EXPECT(idOf("\"\\") == 0);
  EXPECT(idOf("{\"id\":") == 0);
  EXPECT(requestId(nullptr, 0) == 0);
}

bool concernsLease(const std::string &text) {
  // A copy of exactly this length, so that a read past it is reported.
  const std::vector<uint8_t> bytes(text.begin(), text.end());
  return isLeaseRequest(bytes.data(), bytes.size());
}

void testLeaseRequests() {
  EXPECT(concernsLease(R"({"v":1,"id":2,"op":"control.renew","args":{"ttl":5},"lease":7})"));
  EXPECT(concernsLease(R"({"lease":7,"v":1,"id":3,"op" : "control.release"})"));
  EXPECT(concernsLease(R"({"v":1,"id":4,"op":"control.acquire"})"));
  EXPECT(!concernsLease(R"({"v":1,"id":5,"op":"target.set","path":"target.home","lease":7})"));
  EXPECT(!concernsLease(R"({"v":1,"id":6,"op":"setting.write","path":"remote.control.mode"})"));
  EXPECT(!concernsLease(R"({"v":1,"id":7,"op":"control)"));
  EXPECT(!concernsLease("\""));
  EXPECT(!isLeaseRequest(nullptr, 0));
}

}  // namespace

// What a client signs must be in its message: a value the server filled in is
// not. `spelledOut` tells a request that carries its own id, op and path.
void testSpelledOut() {
  const auto spelledOut = [](const char *text,
                             const char *defaultOperation = "request",
                             bool deviceName = false) {
    JsonDocument document;
    const RequestCheck check =
        parse(document, text, defaultOperation, deviceName);
    return check.ok && check.spelledOut;
  };
  EXPECT(spelledOut(
      R"({"v":1,"id":3,"op":"session.apply","path":"owner.session"})"));
  EXPECT(spelledOut(R"({"v":1,"id":3,"op":"control.acquire","path":""})"));
  EXPECT(!spelledOut("{}"));
  EXPECT(!spelledOut(R"({"v":1,"op":"control.acquire","path":""})"));
  EXPECT(!spelledOut(R"({"v":1,"id":3,"path":""})", "control.acquire"));
  EXPECT(!spelledOut(R"({"v":1,"id":3,"op":"control.acquire"})"));
  EXPECT(!spelledOut(R"({"v":1,"id":3,"op":"control.acquire","path":null})"));
  EXPECT(!spelledOut(R"({"v":1,"id":3,"op":"control.acquire","path":7})"));
  EXPECT(!spelledOut(R"({"v":1,"id":"3","op":"control.acquire","path":""})"));
  EXPECT(!spelledOut(R"({"v":1,"id":-3,"op":"control.acquire","path":""})"));
  // The device name shorthand fills in the operation and the path.
  EXPECT(!spelledOut(R"({"name":"Rig"})", "setting.write", true));
}

// A signature covers the whole text of a message, so the whole text is one
// request. With anything behind it a message is refused, or at least does not
// count as one the client spelled out.
void testNothingFollowsASignedRequest() {
  const std::string request =
      R"({"v":1,"id":3,"op":"session.apply","path":"owner.session"})";
  const auto signable = [](const std::string &text) {
    JsonDocument document;
    const RequestCheck check = parse(document, text);
    return check.ok && check.spelledOut;
  };
  EXPECT(signable(request));
  EXPECT(signable(request + " \r\n\t"));
  EXPECT(!signable(request + "x"));
  EXPECT(!signable(request + request));
  EXPECT(!signable(request + "." + request));
  EXPECT(!signable(request + std::string("\0{}", 3)));

  // Nor in single quotes, which ArduinoJson takes and JSON has not.
  const std::string open = request.substr(0, request.size() - 1);
  EXPECT(signable(open + R"(,"name":"Anna's \"box\"","args":[{"a":"}"}]})"));
  EXPECT(!signable(open + R"(,"name":'Rig'})"));
  EXPECT(!signable(open + R"(,'name':"Rig"})"));
  EXPECT(!signable(open + R"(,"name":'.)" + request + R"('})"));
}

int main() {
  testRequestIdMatchesTheDocument();
  testRequestIdOfDamagedText();
  testLeaseRequests();
  testValidRequest();
  testDefaults();
  testNonIntegerIdUsesFallback();
  testZeroIdRejected();
  testVersionChecks();
  testOperationChecks();
  testMalformedJson();
  testBinaryGarbage();
  testDeepNestingRejected();
  testLengthIsRespected();
  testQueueBounds();
  testDeviceNameShorthand();
  testOtaControlShorthand();
  testMaximumSizeRequest();
  testSpelledOut();
  testNothingFollowsASignedRequest();
  if (failures != 0) {
    std::fprintf(stderr, "%d request envelope check(s) failed\n", failures);
    return 1;
  }
  std::puts("request envelope tests passed");
  return 0;
}
