// Runs the real server (src/RadBle.cpp) with several connected clients on the
// stand-ins in host/HostDevice.h: who may do what while another client holds the
// control lease. tests/test_native.py builds it and runs it in the repository's
// root.

#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "RadBle.h"

namespace {

int failures = 0;

void expect(bool condition, const std::string &what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what.c_str());
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

constexpr uint16_t PHONE = 1;
constexpr uint16_t REMOTE = 2;

constexpr uint16_t CONTROL = radble::RESOURCE_READABLE | radble::RESOURCE_WRITABLE |
                             radble::RESOURCE_AVAILABLE |
                             radble::RESOURCE_LEASE_REQUIRED;
constexpr uint16_t READING = radble::RESOURCE_READABLE | radble::RESOURCE_AVAILABLE;

// A machine that moves.
const std::vector<radble::Resource> MACHINE = {
    {"emergency", "target.emergencyStop", "target", "action", "", CONTROL, ""},
    {"menu", "target.menu", "target", "action", "", CONTROL, ""},
    {"speed", "motion.speed", "setting", "int", "percent", CONTROL, ""},
    {"stroke", "motion.stroke", "setting", "int", "percent", CONTROL, ""},
};

struct Answer {
  std::string code = "no answer"; // "ok" when the request completed
  JsonDocument json;
};

void expectCode(const Answer &answer, const std::string &wanted,
                const std::string &what, int line) {
  expect(answer.code == wanted, what + ": " + answer.code + ", not " + wanted, line);
}
#define EXPECT_CODE(answer, wanted) expectCode((answer), (wanted), #answer, __LINE__)

const std::string SIGNED = R"(,"sig":"test")";

// A request the product's command handler was given.
struct Handled {
  uint16_t connection;
  std::string path;
  int value;
  bool hasLease;
};

// The product: its handlers, its server and the clients. One at a time.
class Device {
public:
  explicit Device(const std::vector<radble::Resource> &resources = MACHINE,
                  radble::Security security = radble::Security::Open,
                  bool stopsOnExpiry = true)
      : resources_(resources) {
    host::clients.clear();
    host::answers.clear();
    host::log.clear();
    radble::Config config{};
    config.identity = {"OSSM",  "OSSM", radble::OSSM_SERVICE_UUID,
                       "1.0.0", "test", nullptr};
    config.resources = resources_.data();
    config.resourceCount = resources_.size();
    config.callbacks.commandHandler = handleCommand;
    config.callbacks.snapshotHandler = [](radble::Surface, void *) -> String {
      return R"({"state":"running"})";
    };
    config.callbacks.leaseReleaseHandler = [](void *context) {
      ++static_cast<Device *>(context)->leaseReleases;
    };
    config.callbacks.authorizeHandler = authorize;
    config.callbacks.requestVerifyHandler = verify;
    if (stopsOnExpiry)
      config.callbacks.leaseStopHandler = [](uint16_t connection, void *context) {
        auto &device = *static_cast<Device *>(context);
        device.expiryStops.push_back(connection);
        // Never inside a request: handling one takes stack that a stop needs.
        EXPECT(device.server_.currentRequestConnection() == BLE_HS_CONN_HANDLE_NONE);
      };
    config.context = this;
    config.security = security;
    EXPECT(server_.begin(&gatt_, config));
    request_ = gatt_.getServiceByUUID(radble::OSSM_SERVICE_UUID)
                   ->getCharacteristic("522b443a-4f53-534d-1000-420badbabe69");
    connect(PHONE);
    connect(REMOTE);
  }
  ~Device() {
    server_.end();
    if (failures > failuresBefore_) std::fputs(host::log.c_str(), stderr);
  }

  void connect(uint16_t connection, bool paired = false) {
    host::clients[connection] = {paired};
    server_.onConnect(connection);
    host::runServerTask();
  }

  void disconnect(uint16_t connection) {
    host::clients.erase(connection);
    server_.onDisconnect(connection);
    host::runServerTask();
  }

  // Time passes with nothing to do.
  void wait(uint32_t ms) {
    host::nowMs += ms;
    host::runServerTask();
  }

  // Writes a request, e.g. write(PHONE, R"("op":"state.read")"), without giving
  // the server time to handle it. Returns its id.
  uint32_t write(uint16_t connection, const std::string &fields) {
    const uint32_t id = ++lastId_;
    request_->clientWrites(connection,
                           R"({"v":1,"id":)" + std::to_string(id) + "," + fields + "}");
    return id;
  }

  // Writes a request and returns its final answer.
  Answer send(uint16_t connection, const std::string &fields) {
    const uint32_t id = write(connection, fields);
    host::runServerTask();
    return answerTo(connection, id);
  }

  Answer answerTo(uint16_t connection, uint32_t id) {
    Answer answer;
    for (const auto &received : host::answers) {
      JsonDocument json;
      if (received.connection != connection || deserializeJson(json, received.json) ||
          json["id"] != id || json["stage"] == "accepted")
        continue;
      answer.code = json["code"] | "ok";
      answer.json = json;
    }
    return answer;
  }

  // Takes the control lease and returns the field that names it in a request.
  std::string acquire(uint16_t connection, int seconds = 10) {
    return leaseField(send(connection, acquisition(seconds)));
  }

  static std::string acquisition(int seconds, const std::string &more = "") {
    return R"("op":"control.acquire","args":{"ttl":)" + std::to_string(seconds) +
           more + "}";
  }

  static std::string leaseField(const Answer &acquired) {
    EXPECT_CODE(acquired, "ok");
    return R"("lease":)" +
           std::to_string(acquired.json["result"]["lease"].as<uint32_t>());
  }

  std::vector<Handled> handled;
  std::function<void()> meanwhile; // happens while the next request is handled
  std::vector<uint32_t> authorizedLeases;
  const char *refuse = nullptr; // error code the product's authorizeHandler gives
  bool signedOnly = false;      // the product takes only signed requests
  int leaseReleases = 0;
  std::vector<uint16_t> expiryStops; // whose lease ended with a stop

private:
  static radble::Result handleCommand(JsonObjectConst request, void *context) {
    auto &device = *static_cast<Device *>(context);
    device.handled.push_back({device.server_.currentRequestConnection(),
                              request["path"] | "", request["args"]["value"] | -1,
                              !request["lease"].isNull()});
    if (device.meanwhile) std::exchange(device.meanwhile, nullptr)();
    return radble::Result::success();
  }

  static radble::Result authorize(const radble::AccessRequest &request, void *context) {
    auto &device = *static_cast<Device *>(context);
    device.authorizedLeases.push_back(request.lease);
    return device.refuse == nullptr
               ? radble::Result::success()
               : radble::Result::failure(device.refuse, "Refused by the product");
  }

  // SIGNED at the end of the bytes stands for a signature.
  static radble::Result verify(const radble::RequestMessage &request, void *context) {
    const std::string bytes(reinterpret_cast<const char *>(request.data), request.length);
    if (!static_cast<Device *>(context)->signedOnly ||
        (request.spelledOut && bytes.size() > SIGNED.size() &&
         bytes.compare(bytes.size() - 1 - SIGNED.size(), SIGNED.size(), SIGNED) == 0))
      return radble::Result::success();
    return radble::Result::failure("unauthorized", "Not signed");
  }

  const int failuresBefore_ = failures;
  std::vector<radble::Resource> resources_;
  NimBLEServer gatt_;
  radble::Server server_;
  NimBLECharacteristic *request_ = nullptr;
  uint32_t lastId_ = 0;
};

JsonDocument readManifest() {
  JsonDocument manifest;
  std::ifstream file("protocol/rad-ble-v1.json");
  EXPECT(!deserializeJson(manifest, file));
  return manifest;
}

const std::string EMERGENCY_STOP = R"("op":"target.set","path":"target.emergencyStop")";
const std::string SPEED_ZERO =
    R"("op":"setting.write","path":"motion.speed","args":{"value":0})";

std::string speed(const std::string &value) {
  return R"("op":"setting.write","path":"motion.speed","args":{"value":)" + value + "}";
}

// Both stops the manifest lists run for a client without the lease while another
// one holds it.
void testAnyClientCanStop() {
  const JsonDocument manifest = readManifest();
  EXPECT(manifest["stopsWithoutLease"].size() == 2);
  for (JsonVariantConst entry : manifest["stopsWithoutLease"].as<JsonArrayConst>()) {
    std::string stop;
    serializeJson(entry, stop);
    stop = stop.substr(1, stop.size() - 2); // without the braces
    Device device;
    const std::string lease = device.acquire(PHONE);
    EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "ok");
    EXPECT_CODE(device.send(REMOTE, R"("op":"control.acquire")"), "lease_conflict");

    device.handled.clear();
    EXPECT_CODE(device.send(REMOTE, stop), "ok");
    EXPECT(device.handled.size() == 1);
    EXPECT(device.handled[0].connection == REMOTE);

    // The phone still holds its lease, and the remote still has none.
    EXPECT(device.leaseReleases == 0);
    EXPECT_CODE(device.send(PHONE, speed("30") + "," + lease), "ok");
    EXPECT_CODE(device.send(PHONE, R"("op":"control.renew",)" + lease), "ok");
    EXPECT_CODE(device.send(REMOTE, R"("op":"control.acquire")"), "lease_conflict");
    EXPECT_CODE(device.send(REMOTE, speed("30")), "lease_required");
  }
}

void testStopWithoutAnyLease() {
  Device device;
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "ok");
  EXPECT_CODE(device.send(REMOTE, SPEED_ZERO), "ok");
  // The other name of target.set.
  EXPECT_CODE(device.send(REMOTE, R"("op":"state.request","path":"target.emergencyStop")"),
              "ok");
  EXPECT(device.handled.size() == 3);
}

// The holder's own stop is an ordinary command under its lease.
void testStopFromLeaseHolder() {
  Device device;
  const std::string lease = device.acquire(PHONE);
  EXPECT_CODE(device.send(PHONE, EMERGENCY_STOP + "," + lease), "ok");
  EXPECT_CODE(device.send(PHONE, SPEED_ZERO), "ok");
  EXPECT(device.handled.size() == 2);
  EXPECT(device.handled[0].hasLease && !device.handled[1].hasLease);
}

// A stop with a lease that ran out, or that belongs to someone else, still
// stops. The product never sees that lease.
void testStopWithWrongLease() {
  Device device;
  const std::string lease = device.acquire(PHONE, 2);
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP + "," + lease), "ok");
  EXPECT_CODE(device.send(REMOTE, SPEED_ZERO + R"(,"lease":12345)"), "ok");
  device.wait(2001);
  EXPECT(device.leaseReleases == 1);
  EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "lease_required");
  EXPECT_CODE(device.send(PHONE, SPEED_ZERO + "," + lease), "ok");
  EXPECT(device.handled.size() == 3);
  for (const Handled &request : device.handled) EXPECT(!request.hasLease);
  EXPECT(device.authorizedLeases == std::vector<uint32_t>({0, 0, 0}));
}

// A stop from someone else does not make the holder's lease last longer.
void testStopLeavesExpiryAlone() {
  Device device;
  const std::string lease = device.acquire(PHONE, 5);
  device.wait(4000);
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "ok");
  EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "ok");
  device.wait(1000);
  EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "lease_required");
}

// Of every operation in the manifest, only reads and the two stops reach the
// product without a lease.
void testEverythingElseNeedsTheLease() {
  const JsonDocument manifest = readManifest();
  std::vector<std::string> operations = {"motion.go", "setting.READ"};
  for (JsonPairConst entry : manifest["operations"].as<JsonObjectConst>())
    operations.push_back(entry.value().as<std::string>());
  EXPECT(operations.size() > 40);

  size_t stops = 0;
  for (const bool leased : {false, true}) {
    for (const std::string &operation : operations) {
      for (const radble::Resource &resource : MACHINE) {
        Device device;
        if (leased) device.acquire(PHONE);
        device.send(REMOTE, R"("op":")" + operation + R"(","path":")" + resource.path +
                                R"(","args":{"value":0})");
        const std::string path = resource.path;
        const bool stop =
            (path == "target.emergencyStop" &&
             (operation == "target.set" || operation == "state.request")) ||
            (path == "motion.speed" && operation == "setting.write");
        const bool read = radble::guard::operationIsReadOnly(operation.c_str());
        stops += stop ? 1 : 0;
        expect(device.handled.empty() ? !stop : stop || read,
               operation + " " + path + " without a lease", __LINE__);
      }
    }
  }
  EXPECT(stops == 6);
}

// Only the number 0 is a speed of zero.
void testOtherSpeedsNeedTheLease() {
  Device device;
  device.acquire(PHONE);
  for (const char *value : {"1", "100", "-1", "0.4", "\"0\"", "null", "false", "[0]", "{}"})
    EXPECT_CODE(device.send(REMOTE, speed(value)), "lease_required");
  EXPECT_CODE(device.send(REMOTE, R"("op":"setting.write","path":"motion.speed")"),
              "lease_required");
  EXPECT_CODE(device.send(REMOTE, R"("op":"setting.write","path":"motion.speed","value":0)"),
              "lease_required");
  EXPECT(device.handled.empty());
}

// A product that does not list a stop as writable answers as before: the
// Trainer only reports a speed, and the Lockbox has neither.
void testProductWithoutStops() {
  const std::vector<std::vector<radble::Resource>> products = {
      {{"speed", "motion.speed", "sensor", "int", "percent", READING, ""}},
      {{"stroke", "motion.stroke", "setting", "int", "percent", CONTROL, ""}},
      {},
  };
  for (const auto &resources : products) {
    Device device(resources);
    EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "lease_required");
    EXPECT_CODE(device.send(REMOTE, SPEED_ZERO), "lease_required");
    EXPECT(device.handled.empty() && device.authorizedLeases.empty());
  }
}

// A stop passes every other check: the client's own condition on the state and
// the product's authorizeHandler.
void testOtherChecksStay() {
  Device device;
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP + R"(,"ifState":"menu")"), "invalid_state");
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP + R"(,"ifState":"running")"), "ok");
  device.refuse = "unauthorized";
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "unauthorized");
  EXPECT(device.handled.size() == 1);
}

// A product that takes only signed requests gets none past its
// requestVerifyHandler: no stop, and no lease operation either.
void testSignedRequestsOnly() {
  Device device;
  device.signedOnly = true;
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "unauthorized");
  EXPECT_CODE(device.send(REMOTE, SPEED_ZERO), "unauthorized");
  EXPECT_CODE(device.send(REMOTE, R"("op":"control.acquire")"), "unauthorized");
  EXPECT(device.handled.empty() && device.authorizedLeases.empty());

  EXPECT_CODE(device.send(REMOTE, R"("op":"control.acquire","path":"")" + SIGNED), "ok");
  EXPECT_CODE(device.send(PHONE, EMERGENCY_STOP + SIGNED), "ok");
  EXPECT_CODE(device.send(PHONE, SPEED_ZERO + SIGNED), "ok");
  EXPECT(device.handled.size() == 2);
}

void testPairingStays() {
  Device device(MACHINE, radble::Security::Paired);
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "pairing_required");
  EXPECT_CODE(device.send(REMOTE, SPEED_ZERO), "pairing_required");
  EXPECT(device.handled.empty());
  device.connect(3, true);
  EXPECT_CODE(device.send(3, EMERGENCY_STOP), "ok");
}

// The holder's requests that already wait go first, so none of them can start
// the machine again after the stop.
void testStopRunsAfterWaitingRequests() {
  Device device;
  const std::string lease = device.acquire(PHONE);
  device.write(PHONE, speed("40") + "," + lease);
  const uint32_t stop = device.write(REMOTE, SPEED_ZERO);
  device.write(PHONE, speed("60") + "," + lease);
  host::runServerTask();
  EXPECT_CODE(device.answerTo(REMOTE, stop), "ok");
  EXPECT(device.handled.size() == 3);
  EXPECT(device.handled.back().connection == REMOTE && device.handled.back().value == 0);
}

// The remote leaves after its stop: the phone keeps the lease. The phone
// leaves: its lease ends, as before.
void testDisconnects() {
  Device device;
  const std::string lease = device.acquire(PHONE);
  EXPECT_CODE(device.send(REMOTE, EMERGENCY_STOP), "ok");
  device.disconnect(REMOTE);
  EXPECT(device.leaseReleases == 0);
  EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "ok");
  device.disconnect(PHONE);
  EXPECT(device.leaseReleases == 2); // on the host task, then on the server task
  device.connect(REMOTE);
  device.acquire(REMOTE);
}

const std::string STOP_ON_EXPIRY = R"(,"onExpiry":"stop")";

// A client that asked for it: the machine stops once when its lease runs out,
// counted from the last renewal.
void testStopWhenLeaseRunsOut() {
  Device device;
  const Answer acquired = device.send(PHONE, Device::acquisition(5, STOP_ON_EXPIRY));
  EXPECT(acquired.json["result"]["onExpiry"] == "stop");
  const std::string lease = Device::leaseField(acquired);
  device.wait(4000);
  EXPECT_CODE(device.send(PHONE, R"("op":"control.renew","args":{"ttl":5},)" + lease), "ok");
  device.wait(4000);
  EXPECT(device.expiryStops.empty());
  device.wait(1000);
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
  EXPECT_CODE(device.send(PHONE, speed("50") + "," + lease), "lease_required");
  device.wait(60000);
  EXPECT(device.expiryStops.size() == 1 && device.leaseReleases == 1);
}

// Without the argument the machine keeps running, as before. So it does after a
// lease that ended in another way: the product itself handles a lost connection.
void testOtherLeaseEndsDoNotStop() {
  Device device;
  const Answer plain = device.send(PHONE, Device::acquisition(5));
  EXPECT(plain.json["result"]["onExpiry"].isNull());
  device.wait(5000);
  EXPECT(device.leaseReleases == 1);

  const std::string released =
      Device::leaseField(device.send(PHONE, Device::acquisition(5, STOP_ON_EXPIRY)));
  EXPECT_CODE(device.send(PHONE, R"("op":"control.release",)" + released), "ok");
  device.wait(5000);
  device.acquire(PHONE, 5);
  device.wait(5000);

  EXPECT_CODE(device.send(PHONE, Device::acquisition(5, STOP_ON_EXPIRY)), "ok");
  device.disconnect(PHONE);
  device.wait(5000);
  EXPECT(device.expiryStops.empty());
}

// Another client has been waiting when the lease runs out and takes over: the
// machine has stopped before the new lease begins, and that lease has its own
// setting.
void testTakeoverAfterExpiry() {
  Device device;
  device.send(PHONE, Device::acquisition(5, STOP_ON_EXPIRY));
  const uint32_t takeover = device.write(REMOTE, Device::acquisition(5));
  host::nowMs += 5000;
  host::runServerTask();
  EXPECT_CODE(device.answerTo(REMOTE, takeover), "ok");
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
  EXPECT(device.leaseReleases == 1);
  device.wait(5000);
  EXPECT(device.expiryStops.size() == 1 && device.leaseReleases == 2);
}

const std::string STROKE = R"("op":"setting.write","path":"motion.stroke","args":{"value":50},)";
const std::string RENEWAL = R"("op":"control.renew","args":{"ttl":3},)";

// A renewal that arrived in time counts, although the request before it took
// longer than the lease had left. After it the lease runs out as always.
void testRenewalBehindLongRequest() {
  Device device;
  const std::string lease =
      Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
  host::notifications.clear();
  device.meanwhile = [] { host::nowMs += 3500; };
  device.write(PHONE, STROKE + lease);
  const uint32_t renewal = device.write(PHONE, RENEWAL + lease);
  host::runServerTask();
  EXPECT_CODE(device.answerTo(PHONE, renewal), "ok");

  // Nobody was told in between that the lease had ended.
  size_t states = 0;
  for (const std::string &notification : host::notifications) {
    JsonDocument json;
    if (deserializeJson(json, notification) || json["lease"].isNull()) continue;
    ++states;
    EXPECT(json["lease"]["active"] == true && json["lease"]["expiresInMs"] <= 3000);
  }
  EXPECT(states > 0);

  device.wait(2900);
  EXPECT(device.expiryStops.empty());
  device.wait(200);
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
}

// No other request holds up the end: a client that went quiet can't put off its
// stop with the requests it left behind. A renewal that arrives after the end is
// too late.
void testOnlyRenewalInTimeHoldsUpTheEnd() {
  Device device;
  const std::string lease =
      Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
  uint32_t late = 0;
  device.meanwhile = [&] {
    host::nowMs += 3500;
    late = device.write(PHONE, RENEWAL + lease);
  };
  device.write(PHONE, STROKE + lease);
  std::vector<uint32_t> waiting;
  for (int request = 0; request < 8; ++request)
    waiting.push_back(device.write(PHONE, STROKE + lease));
  host::runServerTask();
  EXPECT(device.handled.size() == 1);
  for (const uint32_t id : waiting)
    EXPECT_CODE(device.answerTo(PHONE, id), "lease_required");
  EXPECT_CODE(device.answerTo(PHONE, late), "lease_required");
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
}

// A renewal without a signature that the product asks for holds up nothing: the
// lease ends as soon as it has been refused.
void testRefusedRenewalKeepsNothing() {
  Device device;
  device.signedOnly = true;
  const std::string lease = Device::leaseField(device.send(
      PHONE, Device::acquisition(3, STOP_ON_EXPIRY) + R"(,"path":"")" + SIGNED));
  device.meanwhile = [] { host::nowMs += 3500; };
  device.write(PHONE, STROKE + lease + SIGNED);
  const uint32_t renewal = device.write(PHONE, RENEWAL + lease);
  host::runServerTask();
  EXPECT(device.handled.size() == 1);
  EXPECT_CODE(device.answerTo(PHONE, renewal), "unauthorized");
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
}

// A lease that its holder gave back in time, or took anew, stops nothing either.
void testDecisionBehindLongRequest() {
  for (const bool givesBack : {true, false}) {
    Device device;
    const std::string lease =
        Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
    device.meanwhile = [] { host::nowMs += 3500; };
    device.write(PHONE, STROKE + lease);
    const uint32_t decision = device.write(
        PHONE, givesBack ? R"("op":"control.release",)" + lease : Device::acquisition(3));
    host::runServerTask();
    EXPECT_CODE(device.answerTo(PHONE, decision), "ok");
    device.wait(3000);
    EXPECT(device.expiryStops.empty());
  }
}

// Another client can't take over a lease whose renewal is still waiting.
void testTakeoverWaitsForTheRenewal() {
  Device device;
  const std::string lease =
      Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
  uint32_t takeover = 0, renewal = 0;
  device.meanwhile = [&] {
    device.write(REMOTE, R"("op":"state.read")"); // the one request the phone's overtake
    takeover = device.write(REMOTE, Device::acquisition(5));
    renewal = device.write(PHONE, RENEWAL + lease);
    host::nowMs += 3500;
  };
  device.send(PHONE, STROKE + lease);
  EXPECT_CODE(device.answerTo(REMOTE, takeover), "lease_conflict");
  EXPECT_CODE(device.answerTo(PHONE, renewal), "ok");
  EXPECT(device.expiryStops.empty());
}

// The holder goes while its long request runs, with or without a renewal
// waiting, and a new client gets its connection handle. The old lease neither
// stops the new client's motion nor lengthens its lease.
void testNewClientOnTheSameHandle() {
  for (const bool renews : {false, true}) {
    Device device;
    const std::string lease =
        Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
    device.meanwhile = [&] {
      host::nowMs += 3500;
      device.disconnect(PHONE);
      device.connect(PHONE);
    };
    device.write(PHONE, STROKE + lease);
    if (renews) device.write(PHONE, RENEWAL + lease);
    host::runServerTask();
    EXPECT(device.handled.size() == 1 && device.expiryStops.empty());

    device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY));
    device.wait(3000);
    EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));
  }
}

// A renewal that was not queued never gets a turn, so it doesn't keep a lease.
void testRenewalsWithoutRoom() {
  Device device;
  const std::string lease =
      Device::leaseField(device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY)));
  for (int request = 0; request < 16; ++request) device.write(PHONE, STROKE + lease);
  // 16 of these are answered "busy", the last 8 are dropped.
  for (int request = 0; request < 24; ++request) device.write(PHONE, RENEWAL + lease);
  host::runServerTask();
  EXPECT(device.handled.size() == 16);
  device.wait(3000);
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE}));

  // The phone comes back when other clients have every session.
  device.send(PHONE, Device::acquisition(3, STOP_ON_EXPIRY));
  for (const uint16_t other : {REMOTE, uint16_t{3}, uint16_t{4}}) {
    device.connect(other);
    device.send(other, SPEED_ZERO);
  }
  device.meanwhile = [&] {
    device.disconnect(PHONE);
    device.connect(5);
    device.write(5, Device::acquisition(3, STOP_ON_EXPIRY));
    device.connect(PHONE);
    device.write(PHONE, RENEWAL + lease);
  };
  device.send(REMOTE, SPEED_ZERO);
  device.wait(3000);
  EXPECT(device.expiryStops == std::vector<uint16_t>({PHONE, 5}));
}

// The answer never promises a stop that will not come.
void testUnknownExpiryIsNotRepeated() {
  Device device;
  EXPECT(device.send(PHONE, Device::acquisition(5, R"(,"onExpiry":"pause")"))
             .json["result"]["onExpiry"].isNull());
  device.wait(5000);
  EXPECT(device.expiryStops.empty());
}

void testProductWithoutExpiryStop() {
  Device device(MACHINE, radble::Security::Open, false);
  EXPECT(device.send(PHONE, Device::acquisition(5, STOP_ON_EXPIRY))
             .json["result"]["onExpiry"].isNull());
  device.wait(5000);
  EXPECT(device.leaseReleases == 1);
}

} // namespace

int main() {
  testAnyClientCanStop();
  testStopWithoutAnyLease();
  testStopFromLeaseHolder();
  testStopWithWrongLease();
  testStopLeavesExpiryAlone();
  testEverythingElseNeedsTheLease();
  testOtherSpeedsNeedTheLease();
  testProductWithoutStops();
  testOtherChecksStay();
  testSignedRequestsOnly();
  testPairingStays();
  testStopRunsAfterWaitingRequests();
  testDisconnects();
  testStopWhenLeaseRunsOut();
  testOtherLeaseEndsDoNotStop();
  testTakeoverAfterExpiry();
  testRenewalBehindLongRequest();
  testOnlyRenewalInTimeHoldsUpTheEnd();
  testRefusedRenewalKeepsNothing();
  testDecisionBehindLongRequest();
  testTakeoverWaitsForTheRenewal();
  testNewClientOnTheSameHandle();
  testRenewalsWithoutRoom();
  testUnknownExpiryIsNotRepeated();
  testProductWithoutExpiryStop();
  if (failures != 0) {
    std::fprintf(stderr, "%d server check(s) failed\n", failures);
    return 1;
  }
  std::puts("server tests passed");
  return 0;
}
