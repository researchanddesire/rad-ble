// Runs the real server (src/RadBle.cpp) on the stand-ins in host/HostDevice.h:
// how it renews the values clients read. tests/test_native.py builds it and runs
// it in the repository's root.

#include <cstdio>
#include <string>
#include <vector>

#include "RadBle.h"

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

constexpr uint16_t PHONE = 1;

const std::vector<radble::Resource> RESOURCES = {
    {"battery", "power.battery", "sensor", "json", "",
     radble::RESOURCE_READABLE | radble::RESOURCE_AVAILABLE |
         radble::RESOURCE_STREAMABLE,
     ""},
};

// A battery-powered product with every value the server can renew.
class Product {
public:
  Product() {
    host::clients.clear();
    host::notifications.clear();
    host::storedWithoutLock.clear();
    host::log.clear();
    radble::Config config{};
    config.identity = {"OSSM",  "OSSM", radble::OSSM_SERVICE_UUID,
                       "1.0.0", "test", nullptr};
    config.capabilities = radble::CAP_POWER | radble::CAP_SENSOR_STREAM;
    config.channels = radble::CHANNEL_POWER | radble::CHANNEL_BATTERY |
                      radble::CHANNEL_SENSOR_STREAM |
                      radble::CHANNEL_APPLICATION_OTA;
    config.resources = RESOURCES.data();
    config.resourceCount = RESOURCES.size();
    config.callbacks.commandHandler = [](JsonObjectConst, void *) {
      return radble::Result::success();
    };
    config.callbacks.snapshotHandler = [](radble::Surface surface,
                                          void *context) -> String {
      auto &product = *static_cast<Product *>(context);
      return surface == radble::Surface::Power ? product.power.c_str()
                                               : product.state.c_str();
    };
    config.callbacks.otaSafetyHandler = [](bool, const char *, void *) {
      return radble::Result::success();
    };
    config.context = this;
    EXPECT(server.begin(&gatt_, config));
    host::clients[PHONE] = {};
    server.onConnect(PHONE);
    host::runServerTask();
  }
  ~Product() {
    server.end();
    if (failures > failuresBefore_) std::fputs(host::log.c_str(), stderr);
  }

  void wait(uint32_t ms) {
    host::nowMs += ms;
    host::runServerTask();
  }

  // Sends a request, with the control lease once the phone has it.
  void request(const std::string &fields) {
    static uint32_t id = 0;
    characteristic("1000")->clientWrites(
        PHONE, R"({"v":1,"id":)" + std::to_string(++id) + lease_ + "," + fields +
                   "}");
    host::runServerTask();
  }

  void acquireLease() {
    request(R"("op":"control.acquire","args":{"ttl":10})");
    JsonDocument answer;
    EXPECT(!deserializeJson(answer, host::answers.back().json));
    lease_ = R"(,"lease":)" +
             std::to_string(answer["result"]["lease"].as<uint32_t>());
  }

  NimBLECharacteristic *characteristic(const std::string &suffix) {
    return gatt_.getServiceByUUID(radble::OSSM_SERVICE_UUID)
        ->getCharacteristic(
            ("522b443a-4f53-534d-" + suffix + "-420badbabe69").c_str());
  }

  std::string value(const std::string &suffix) {
    const auto value = characteristic(suffix)->getValue();
    return {reinterpret_cast<const char *>(value.data()), value.size()};
  }

  std::string state = R"({"state":"menu"})";
  std::string power = R"({"percent":50})";
  radble::Server server;

private:
  const int failuresBefore_ = failures;
  std::string lease_;
  NimBLEServer gatt_;
};

int logged(const std::string &text) {
  int count = 0;
  for (size_t at = host::log.find(text); at != std::string::npos;
       at = host::log.find(text, at + 1))
    ++count;
  return count;
}

bool notified(const std::string &text) {
  for (const auto &notification : host::notifications)
    if (notification == text) return true;
  return false;
}

// Every place that renews a value holds NimBLE's lock while it does.
void testEveryValueIsRenewedUnderTheLock() {
  Product product;
  product.state = R"({"state":"running"})";
  product.power = R"({"percent":49})";
  product.wait(250);
  EXPECT(product.value("2000").find("running") != std::string::npos);
  EXPECT(product.value("3110") == product.power);
  product.server.publishEvent(R"({"event":"test"})");
  EXPECT(product.value("2100") == R"({"event":"test"})");
  product.server.publishOtaStatus(R"({"stage":"test"})");
  EXPECT(product.value("5020") == R"({"stage":"test"})");
  const uint8_t frame[] = {'a', 'b', 'c'};
  product.server.publishStream(frame, sizeof(frame));
  EXPECT(product.value("2300") == "abc");
  product.acquireLease();
  product.request(R"("op":"stream.start","path":"power.battery","args":{"rateHz":10})");
  product.wait(100);
  EXPECT(product.value("2300").find(product.power) != std::string::npos);
  product.request(
      R"("op":"setting.write","path":"device.name","args":{"value":"Box"})");
  const std::string name = product.value("0004");
  EXPECT(name.find(R"("name":"Box")") != std::string::npos);
  EXPECT(product.value("0005").find(R"("name":"Box")") != std::string::npos);
  // What a client writes there is taken away again.
  product.characteristic("0004")->clientWrites(PHONE, "{}");
  EXPECT(product.value("0004") == name);
  product.characteristic("5000")->clientWrites(PHONE, "{}");
  EXPECT(product.value("5000") != "{}");
  // The answer of a client that leaves is taken away.
  product.request(R"("op":"state.read")");
  EXPECT(product.value("1100").find("running") != std::string::npos);
  product.server.onDisconnect(PHONE);
  host::runServerTask();
  EXPECT(product.value("1100").find("running") == std::string::npos);

  EXPECT(host::storedWithoutLock.empty());
  EXPECT(host::lockDepth == 0);
  for (const auto &text : host::storedWithoutLock)
    std::fprintf(stderr, "  stored without the lock: %s\n", text.c_str());
}

// An optional surface has no reserved room: a text longer than every one before
// needs memory, which must not be asked for under the lock.
void testGrowingSurface() {
  Product product;
  const std::string longer = R"({"percent":48,"charging":true,"usb":true})";
  product.power = longer;
  product.wait(250);
  EXPECT(product.value("3110") == longer);
  EXPECT(host::storedWithoutLock == std::vector<std::string>{longer});
  product.power = R"({"percent":49,"charging":true,"usb":true})";
  product.wait(250);
  EXPECT(product.value("3110") == product.power);
  EXPECT(host::storedWithoutLock.size() == 1);
}

void testTooLongStateIsLeftOutAndLogged() {
  Product product;
  product.state = R"({"state":"menu","page":"one"})";
  product.wait(250);
  const std::string before = product.value("2000");
  host::notifications.clear();

  product.state = R"({"state":"menu","page":")" + std::string(600, 'x') + R"("})";
  for (int refresh = 0; refresh < 20; ++refresh) product.wait(250);
  EXPECT(product.value("2000") == before);
  EXPECT(host::notifications.empty());
  EXPECT(logged("warning: state not sent") == 1);

  product.state = R"({"state":"menu","page":"two"})";
  product.wait(250);
  EXPECT(product.value("2000").find("two") != std::string::npos);
}

void testTooLongEventAndSurface() {
  Product product;
  const std::string longText(radble::MAX_MESSAGE_BYTES + 1, 'x');
  const std::string event = product.value("2100");
  const std::string power = product.value("3110");
  host::notifications.clear();
  product.power = longText;
  for (int times = 0; times < 3; ++times) {
    product.server.publishEvent(longText.c_str());
    product.server.publishOtaStatus(longText.c_str());
    product.wait(250);
  }
  EXPECT(product.value("2100") == event);
  EXPECT(product.value("3110") == power);
  EXPECT(!notified("") && !notified(longText));
  EXPECT(logged("warning: event not sent, 510 bytes") == 1);
  EXPECT(logged("warning: ota status not sent, 510 bytes") == 1);
  EXPECT(logged("warning: power not sent, 510 bytes") == 1);
}

} // namespace

int main() {
  testEveryValueIsRenewedUnderTheLock();
  testGrowingSurface();
  testTooLongStateIsLeftOutAndLogged();
  testTooLongEventAndSurface();
  if (failures != 0) {
    std::fprintf(stderr, "%d server value check(s) failed\n", failures);
    return 1;
  }
  std::puts("server value tests passed");
  return 0;
}
