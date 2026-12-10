// Direct (Bluetooth) OTA that installs only signed releases. The library
// checks the release provenance against the R+D release keys and the device
// type; this example also names the hardware variant and refuses migration
// releases in its own check. See "Direct OTA" in the README.
#include <Arduino.h>
#include <NimBLEDevice.h>
#include <RadBle.h>

namespace {

radble::Server server;

radble::Result handleCommand(JsonObjectConst, void *) {
  return radble::Result::failure("unsupported",
                                 "No product commands configured");
}

String snapshot(radble::Surface surface, void *) {
  if (surface == radble::Surface::Essential)
    return R"({"state":"ready","powered":true})";
  return R"({"state":"ready"})";
}

// Runs before the safety handler, after the library verified the release.
radble::Result checkRelease(const radble::OtaRelease &release, void *) {
  if (strcmp(release.kind, "firmware") != 0)
    return radble::Result::failure("release_mismatch",
                                   "Only firmware releases install over BLE");
  Serial.printf("installing %s %s from %s\n", release.deviceType,
                release.version, release.keyId);
  return radble::Result::success();
}

// Stop outputs before the partition is written; allow it again on abort.
radble::Result prepareOta(bool starting, const char *component, void *) {
  Serial.printf("OTA %s for %s\n", starting ? "starting" : "ended", component);
  return radble::Result::success();
}

// Required: the server releases the lease, pauses an OTA session and frees
// the staged release documents on disconnect.
class ServerCallbacks final : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer *, NimBLEConnInfo &connection) override {
    server.onConnect(connection.getConnHandle());
  }
  void onDisconnect(NimBLEServer *nimbleServer, NimBLEConnInfo &connection,
                    int) override {
    server.onDisconnect(connection.getConnHandle());
    nimbleServer->startAdvertising();
  }
} serverCallbacks;

} // namespace

void setup() {
  Serial.begin(115200);
  NimBLEDevice::init("RAD BLE OTA Example");
  auto *nimbleServer = NimBLEDevice::createServer();
  nimbleServer->setCallbacks(&serverCallbacks, false);
  const radble::Config config = {
      .identity =
          {
              .deviceType = "EXAMPLE",
              .deviceName = "RAD BLE OTA Example",
              .serviceUuid = "522b443a-4558-414d-0001-420badbabe69",
              .firmwareVersion = "1.0.0",
              .build = "example",
              .partitionLayout = nullptr,
          },
      .capabilities = 0,
      .channels = radble::CHANNEL_APPLICATION_OTA,
      .resources = nullptr,
      .resourceCount = 0,
      .callbacks =
          {
              .commandHandler = handleCommand,
              .snapshotHandler = snapshot,
              .otaDataHandler = nullptr,
              .otaSafetyHandler = prepareOta,
              .leaseReleaseHandler = nullptr,
              .streamSafetyHandler = nullptr,
              .readSnapshotHandler = nullptr,
              .otaVerifyHandler = checkRelease,
          },
      .context = nullptr,
      .otaVerification = {.hardwareVariant = "default", .track = "main"},
  };
  if (!server.begin(nimbleServer, config))
    return;
  auto *advertising = NimBLEDevice::getAdvertising();
  advertising->addServiceUUID(server.serviceUuid());
  advertising->start();
}

void loop() { delay(1000); }
