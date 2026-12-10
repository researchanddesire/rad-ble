// A RAD BLE server that requires pairing. Hold the BOOT button to open a
// two-minute pairing window; when a phone or computer pairs, the six-digit
// code it must type is printed here (a product draws it on its screen).
#include <Arduino.h>
#include <NimBLEDevice.h>
#include <RadBle.h>

#if !RADBLE_HAS_PAIRING
#error "This example needs a RadBLE release with Security::Paired"
#endif

namespace {

constexpr uint8_t PAIRING_BUTTON_PIN = 0; // BOOT on most ESP32 boards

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

// Runs on the NimBLE host task: a product hands this to its display task.
void showPasskey(uint32_t passkey, void *) {
  Serial.printf("Enter %06lu on your phone or computer\n",
                static_cast<unsigned long>(passkey));
}

void pairingFinished(bool paired, void *) {
  Serial.println(paired ? "Paired" : "Pairing failed, try again");
}

void windowChanged(bool open, void *) {
  Serial.println(open ? "Ready to pair" : "Pairing window closed");
}

// Products forward these from their own server callbacks.
class ServerCallbacks final : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer *, NimBLEConnInfo &connection) override {
    server.onConnect(connection.getConnHandle());
  }
  void onDisconnect(NimBLEServer *, NimBLEConnInfo &connection,
                    int) override {
    server.onDisconnect(connection.getConnHandle());
    NimBLEDevice::startAdvertising();
  }
  uint32_t onPassKeyDisplay() override { return server.onPassKeyDisplay(); }
  void onConfirmPassKey(NimBLEConnInfo &connection, uint32_t pin) override {
    server.onConfirmPassKey(connection, pin);
  }
  void onAuthenticationComplete(NimBLEConnInfo &connection) override {
    server.onAuthenticationComplete(connection);
  }
} serverCallbacks;

} // namespace

void setup() {
  Serial.begin(115200);
  pinMode(PAIRING_BUTTON_PIN, INPUT_PULLUP);
  NimBLEDevice::init("RAD BLE Paired");
  auto *nimbleServer = NimBLEDevice::createServer();
  nimbleServer->setCallbacks(&serverCallbacks);
  radble::Config config = {
      .identity =
          {
              .deviceType = "EXAMPLE",
              .deviceName = "RAD BLE Paired",
              .serviceUuid = "522b443a-4558-414d-0001-420badbabe69",
              .firmwareVersion = "1.0.0",
              .build = "example",
              .partitionLayout = nullptr,
          },
      .capabilities = 0,
      .channels = radble::CHANNEL_NONE,
      .resources = nullptr,
      .resourceCount = 0,
      .callbacks =
          {
              .commandHandler = handleCommand,
              .snapshotHandler = snapshot,
              .otaDataHandler = nullptr,
              .otaSafetyHandler = nullptr,
              .leaseReleaseHandler = nullptr,
              .streamSafetyHandler = nullptr,
              .readSnapshotHandler = nullptr,
              .authorizeHandler = nullptr,
          },
      .context = nullptr,
  };
  config.security = radble::Security::Paired;
  config.pairing = {showPasskey, pairingFinished, windowChanged};
  if (!server.begin(nimbleServer, config))
    return;
  auto *advertising = NimBLEDevice::getAdvertising();
  advertising->addServiceUUID(server.serviceUuid());
  advertising->start();
}

void loop() {
  // Open the window from the button itself, never from a Bluetooth request.
  // One window per press.
  static uint32_t pressedAt = 0;
  static bool opened = false;
  if (digitalRead(PAIRING_BUTTON_PIN) == LOW) {
    if (pressedAt == 0)
      pressedAt = millis();
    else if (!opened && millis() - pressedAt > 1000)
      opened = server.openPairingWindow();
  } else {
    pressedAt = 0;
    opened = false;
  }
  delay(20);
}
