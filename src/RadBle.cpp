#include "RadBle.h"
#include "RadBleGuards.h"
#include "RadBleRequest.h"
#include "RadBleValue.h"

#include <Preferences.h>
#include <Update.h>
#include <WiFi.h>
#include <algorithm>
#include <ctype.h>
#include <esp_flash.h>
#include <esp_heap_caps.h>
#include <esp_ota_ops.h>
#include <esp_system.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/version.h>

// Development builds may define RADBLE_ALLOW_UNSIGNED_OTA=1 to let direct OTA
// install an image that comes without signed provenance. Never set it in a
// staging or production build profile.
#ifndef RADBLE_ALLOW_UNSIGNED_OTA
#define RADBLE_ALLOW_UNSIGNED_OTA 0
#endif

#if defined(CONFIG_NIMBLE_CPP_IDF)
#include "host/ble_hs.h"
#else
#include "nimble/nimble/host/include/host/ble_hs.h"
#endif

// NimBLE registers every Client Characteristic Configuration descriptor with
// one permission set. It is only declared in a private header.
extern "C" void ble_gatts_set_clt_cfg_perm_flags(uint8_t flags);

namespace radble {

static_assert(pairing::PROPERTY_READ == NIMBLE_PROPERTY::READ &&
                  pairing::PROPERTY_WRITE_NR == NIMBLE_PROPERTY::WRITE_NR &&
                  pairing::PROPERTY_WRITE == NIMBLE_PROPERTY::WRITE &&
                  pairing::PROPERTY_READ_ENC == NIMBLE_PROPERTY::READ_ENC &&
                  pairing::PROPERTY_READ_AUTHEN ==
                      NIMBLE_PROPERTY::READ_AUTHEN &&
                  pairing::PROPERTY_WRITE_ENC == NIMBLE_PROPERTY::WRITE_ENC &&
                  pairing::PROPERTY_WRITE_AUTHEN ==
                      NIMBLE_PROPERTY::WRITE_AUTHEN,
              "pairing property bits must match NimBLE");

uint16_t protectedProperties(uint16_t properties, Security security,
                             bool openRead) {
  return pairing::protect(properties, security, openRead);
}

namespace {

// mbedTLS 3 (ESP-IDF 5, Arduino 3) dropped the *_ret SHA-256 functions that
// mbedTLS 2 (ESP-IDF 4, Arduino 2) provides; both return int.
#if MBEDTLS_VERSION_MAJOR >= 3
int sha256Starts(mbedtls_sha256_context *context) {
  return mbedtls_sha256_starts(context, 0);
}
int sha256Update(mbedtls_sha256_context *context, const uint8_t *data,
                 size_t length) {
  return mbedtls_sha256_update(context, data, length);
}
int sha256Finish(mbedtls_sha256_context *context, uint8_t *digest) {
  return mbedtls_sha256_finish(context, digest);
}
#else
int sha256Starts(mbedtls_sha256_context *context) {
  return mbedtls_sha256_starts_ret(context, 0);
}
int sha256Update(mbedtls_sha256_context *context, const uint8_t *data,
                 size_t length) {
  return mbedtls_sha256_update_ret(context, data, length);
}
int sha256Finish(mbedtls_sha256_context *context, uint8_t *digest) {
  return mbedtls_sha256_finish_ret(context, digest);
}
#endif

bool sha256Digest(const uint8_t *data, size_t length, uint8_t *digest) {
  mbedtls_sha256_context context;
  mbedtls_sha256_init(&context);
  const bool ok = sha256Starts(&context) == 0 &&
                  sha256Update(&context, data, length) == 0 &&
                  sha256Finish(&context, digest) == 0;
  mbedtls_sha256_free(&context);
  return ok;
}

// provenance::SignatureVerifier for the device: ECDSA P-256 with SHA-256.
bool verifyEs256(const char *publicKeyPem, const uint8_t *message,
                 size_t length, const uint8_t *derSignature,
                 size_t derLength) {
  uint8_t digest[32];
  if (publicKeyPem == nullptr || !sha256Digest(message, length, digest))
    return false;
  mbedtls_pk_context key;
  mbedtls_pk_init(&key);
  int result = mbedtls_pk_parse_public_key(
      &key, reinterpret_cast<const unsigned char *>(publicKeyPem),
      strlen(publicKeyPem) + 1);
  if (result == 0 && !mbedtls_pk_can_do(&key, MBEDTLS_PK_ECDSA))
    result = -1;
  if (result == 0)
    result = mbedtls_pk_verify(&key, MBEDTLS_MD_SHA256, digest,
                               sizeof(digest), derSignature, derLength);
  mbedtls_pk_free(&key);
  return result == 0;
}

enum QueueKind : uint8_t {
  QUEUE_REQUEST = 0,
  QUEUE_DEVICE_NAME,
  QUEUE_BUTTON,
  QUEUE_ENCODER,
  QUEUE_INDICATOR,
  QUEUE_HAPTIC,
  QUEUE_AUDIO,
  QUEUE_DISPLAY,
  QUEUE_OTA_CONTROL,
  QUEUE_OTA_DATA,
};

const char *capabilityName(uint8_t bit) {
  static const char *names[] = {
      "button",   "encoder", "imu",          "power",     "analog",
      "magnetic", "motion",  "connectivity", "indicator", "haptic",
      "audio",    "display", "sensorStream",
  };
  return bit < sizeof(names) / sizeof(names[0]) ? names[bit] : "unknown";
}

// Messages from the NimBLE host task to the server task. Connects and
// disconnects are applied on the server task so that lease, OTA and stream
// state has one writer.
enum ControlKind : uint8_t {
  CONTROL_CONNECT = 1,
  CONTROL_DISCONNECT = 2,
};

class WriteCallbacks final : public NimBLECharacteristicCallbacks {
public:
  WriteCallbacks(Server *owner, uint8_t kind) : owner_(owner), kind_(kind) {}

  void onWrite(NimBLECharacteristic *characteristic,
               NimBLEConnInfo &connection) override {
    const auto value = characteristic->getValue();
    owner_->enqueue(kind_, connection.getConnHandle(), value.data(),
                    value.size());
    // NimBLE stores every write as the readable value before this callback
    // runs. Readers of the device name and OTA control characteristics expect
    // the device's own value, never the last client's bytes.
    owner_->restoreReadableValue(kind_, characteristic);
  }

private:
  Server *owner_;
  uint8_t kind_;
};

uint8_t queueKindForSurface(Surface surface) {
  switch (surface) {
  case Surface::Button:
    return QUEUE_BUTTON;
  case Surface::Encoder:
    return QUEUE_ENCODER;
  case Surface::Indicator:
    return QUEUE_INDICATOR;
  case Surface::Haptic:
    return QUEUE_HAPTIC;
  case Surface::Audio:
    return QUEUE_AUDIO;
  case Surface::Display:
    return QUEUE_DISPLAY;
  default:
    return QUEUE_REQUEST;
  }
}

const char *operationForKind(uint8_t kind) {
  switch (kind) {
  case QUEUE_DEVICE_NAME:
    return "setting.write";
  case QUEUE_BUTTON:
    return "input.emit";
  case QUEUE_ENCODER:
    return "encoder.set";
  case QUEUE_INDICATOR:
    return "indicator.set";
  case QUEUE_HAPTIC:
    return "haptic.set";
  case QUEUE_AUDIO:
    return "audio.set";
  case QUEUE_DISPLAY:
    return "display.set";
  case QUEUE_OTA_CONTROL:
    return "ota.control";
  default:
    return "";
  }
}

bool deadlinePassed(uint32_t now, uint32_t deadline) {
  return static_cast<int32_t>(now - deadline) >= 0;
}

uint16_t readU16(const uint8_t *value) {
  return static_cast<uint16_t>(value[0]) |
         (static_cast<uint16_t>(value[1]) << 8U);
}

uint32_t readU32(const uint8_t *value) {
  return static_cast<uint32_t>(value[0]) |
         (static_cast<uint32_t>(value[1]) << 8U) |
         (static_cast<uint32_t>(value[2]) << 16U) |
         (static_cast<uint32_t>(value[3]) << 24U);
}

uint32_t crc32(const uint8_t *data, size_t length) {
  uint32_t crc = 0xffffffffU;
  for (size_t index = 0; index < length; ++index) {
    crc ^= data[index];
    for (uint8_t bit = 0; bit < 8; ++bit)
      crc = (crc >> 1U) ^ (0xedb88320U & static_cast<uint32_t>(-(crc & 1U)));
  }
  return ~crc;
}

void writeU16(uint8_t *target, uint16_t value) {
  target[0] = static_cast<uint8_t>(value & 0xffU);
  target[1] = static_cast<uint8_t>((value >> 8U) & 0xffU);
}

void writeU32(uint8_t *target, uint32_t value) {
  target[0] = static_cast<uint8_t>(value & 0xffU);
  target[1] = static_cast<uint8_t>((value >> 8U) & 0xffU);
  target[2] = static_cast<uint8_t>((value >> 16U) & 0xffU);
  target[3] = static_cast<uint8_t>((value >> 24U) & 0xffU);
}

const char *surfaceName(Surface surface) {
  static const char *names[] = {
      "state",     "essential", "button",   "encoder", "imu",
      "power",     "analog",    "magnetic", "motion",  "connectivity",
      "indicator", "haptic",    "audio",    "display",
  };
  const size_t index = static_cast<size_t>(surface);
  return index < sizeof(names) / sizeof(names[0]) ? names[index] : "state";
}

bool validSha256(const String &value) {
  if (value.length() != 64)
    return false;
  for (size_t index = 0; index < value.length(); ++index)
    if (!isxdigit(static_cast<unsigned char>(value[index])))
      return false;
  return true;
}

String digestHex(const uint8_t *digest, size_t length) {
  static const char HEX_DIGITS[] = "0123456789abcdef";
  String output;
  output.reserve(length * 2);
  for (size_t index = 0; index < length; ++index) {
    output += HEX_DIGITS[digest[index] >> 4U];
    output += HEX_DIGITS[digest[index] & 0x0fU];
  }
  return output;
}

void restartAfterOta(void *) {
  vTaskDelay(pdMS_TO_TICKS(750));
  ESP.restart();
}

void characteristicUuid(const char *serviceUuid, const char *suffix,
                        char *output) {
  memcpy(output, serviceUuid, 36);
  memcpy(output + 19, suffix, 4);
  output[36] = '\0';
}

bool hasChannel(const Config &config, Channel channel) {
  return (config.channels & static_cast<ChannelMask>(channel)) != 0;
}

// A stop that runs without the control lease: the request is one of the two
// stops, and the product lists its path as writable.
bool offersStop(const Config &config, JsonVariantConst request) {
  if (!requestStopsMotion(request))
    return false;
  const String path = request["path"] | "";
  for (size_t index = 0; index < config.resourceCount; ++index)
    if (path == config.resources[index].path &&
        (config.resources[index].flags & RESOURCE_WRITABLE) != 0)
      return true;
  return false;
}

// In Security::Paired a characteristic the product created before begin()
// (legacy characteristics sharing a UUID) must already carry the protection
// the server would give it.
bool reusedCharacteristicProtected(const NimBLECharacteristic *characteristic,
                                   Security security, bool openRead = false) {
  if (characteristic == nullptr || security != Security::Paired)
    return true;
  const uint16_t properties = characteristic->getProperties();
  return (pairing::protect(properties, security, openRead) & ~properties) == 0;
}

bool rejectConfig(const char *reason) {
  Serial.printf("[RAD BLE] invalid config: %s\n", reason);
  return false;
}

// The lock the NimBLE host task holds while it copies a value into the answer
// to a read. It may be taken again by the task that holds it.
class ValueLock {
public:
  ValueLock() : state_(ble_npl_hw_enter_critical()) {}
  ~ValueLock() { ble_npl_hw_exit_critical(state_); }
  ValueLock(const ValueLock &) = delete;
  ValueLock &operator=(const ValueLock &) = delete;

private:
  uint32_t state_;
};

// NimBLE grows a value with realloc outside its lock. Values the server task
// rewrites get their full size once, here, so renewValue never has to grow
// them and no buffer moves under a read the host task is serving. `filler`
// must hold MAX_MESSAGE_BYTES bytes. Returns whether the value now has room
// for a whole message; a characteristic the product does not have counts as
// ready.
bool reserveValueCapacity(NimBLECharacteristic *characteristic,
                          const uint8_t *filler) {
  if (characteristic == nullptr)
    return true;
  const NimBLEAttValue current = characteristic->getValue();
  const size_t capacity =
      std::min<size_t>(MAX_MESSAGE_BYTES, current.max_size());
  characteristic->setValue(filler, capacity);
  const bool full = characteristic->getLength() == MAX_MESSAGE_BYTES;
  characteristic->setValue(current.data(), current.size());
  return full;
}

// op and path are client text: printable ASCII only and cut short, so a
// client cannot forge log lines (the rig reads health lines from serial).
// Out of line so the buffers are not on the stack under a product handler.
__attribute__((noinline)) void logRequest(uint16_t connection, uint32_t id,
                                          const String &operation,
                                          const char *path) {
  char operationLog[guard::LOG_FIELD_MAX_CHARS + 1];
  char pathLog[guard::LOG_FIELD_MAX_CHARS + 1];
  guard::logSafe(operation.c_str(), operation.length(), operationLog,
                 sizeof(operationLog));
  guard::logSafe(path, path == nullptr ? 0 : strlen(path), pathLog,
                 sizeof(pathLog));
  Serial.printf("[RAD BLE] request conn=%u id=%lu op=%s path=%s\n",
                connection, static_cast<unsigned long>(id), operationLog,
                pathLog);
}

// A request the product's handlers refused. `code` is the product's own.
__attribute__((noinline)) void logRefusal(uint16_t connection,
                                          const String &operation,
                                          const String &code) {
  char operationLog[guard::LOG_FIELD_MAX_CHARS + 1];
  guard::logSafe(operation.c_str(), operation.length(), operationLog,
                 sizeof(operationLog));
  Serial.printf("[RAD BLE] refused conn=%u op=%s code=%s\n", connection,
                operationLog, code.c_str());
}

#ifdef RADBLE_VERBOSE_LOG
constexpr bool VERBOSE_LOG = true;
#else
constexpr bool VERBOSE_LOG = false;
#endif

bool validateChannelCapability(const Config &config, Channel channel,
                               Capability capability, const char *name) {
  if (!hasChannel(config, channel) ||
      (config.capabilities & static_cast<uint32_t>(capability)) != 0)
    return true;
  Serial.printf(
      "[RAD BLE] invalid config: channel=%s requires matching capability\n",
      name);
  return false;
}

} // namespace

String loadDeviceName(const char *fallback) {
  const String defaultName = fallback == nullptr ? "RAD" : fallback;
  Preferences preferences;
  if (!preferences.begin("radble", true))
    return defaultName;
  const String value = preferences.getString("deviceName", defaultName);
  preferences.end();
  if (value.isEmpty())
    return defaultName;
  // Stored names went through the same checks when they were written; a value
  // that fails them now did not come from this library.
  if (guard::checkDeviceName(value.c_str(), value.length()) !=
      guard::NameCheck::Ok) {
    Serial.println("[RAD BLE] stored device name is invalid; using the default");
    return defaultName;
  }
  return value;
}

bool persistDeviceName(const String &name) {
  Preferences preferences;
  if (!preferences.begin("radble", false))
    return false;
  const bool stored =
      preferences.putString("deviceName", name) == name.length();
  preferences.end();
  return stored;
}

struct Server::QueueMessage {
  uint32_t session;
  uint8_t kind;
  // About the lease, sent by its holder before it ran out (see leaseHeld()).
  bool leaseRequest;
  uint16_t connectionHandle;
  uint16_t length;
  uint8_t data[MAX_MESSAGE_BYTES];
};

// What the "busy" answer to a request the main queue has no room for needs.
struct Server::RefusedMessage {
  uint32_t session;
  uint32_t requestId;
  uint16_t connectionHandle;
  uint8_t kind;
};

struct Server::ControlMessage {
  uint16_t connectionHandle;
  uint8_t kind;
};

// Room for a connect and a disconnect from every possible link.
static constexpr UBaseType_t CONTROL_QUEUE_DEPTH =
    2 * MYNEWT_VAL(BLE_MAX_CONNECTIONS) + 2;

// How often the product's values are read while a client is connected.
static constexpr uint32_t REFRESH_INTERVAL_MS = guard::TIMER_INTERVAL_MS;

Result Result::success(const String &resultJson) {
  return Result{true, "", "", resultJson};
}

Result Result::failure(const char *code, const char *message) {
  return Result{false, code, message, "{}"};
}

Server::Server() { stateSubscribers_.fill(BLE_HS_CONN_HANDLE_NONE); }

bool Server::begin(NimBLEServer *server, const Config &config) {
  if (begun_)
    return rejectConfig("begin() runs once per boot; restart to reinitialise");
  if (server == nullptr)
    return rejectConfig("server is required");
  if (config.callbacks.commandHandler == nullptr)
    return rejectConfig("callbacks.commandHandler is required");
  if (config.callbacks.snapshotHandler == nullptr)
    return rejectConfig("callbacks.snapshotHandler is required");
  if (config.identity.deviceType == nullptr)
    return rejectConfig("identity.deviceType is required");
  if (config.identity.serviceUuid == nullptr ||
      strlen(config.identity.serviceUuid) != 36 ||
      strncmp(config.identity.serviceUuid + 18, "-0001-", 6) != 0)
    return rejectConfig("identity.serviceUuid must use the RAD UUID shape");
  if (config.resourceCount > 0 && config.resources == nullptr)
    return rejectConfig("resources is required when resourceCount is nonzero");
  if (hasChannel(config, CHANNEL_FILESYSTEM_OTA) &&
      !hasChannel(config, CHANNEL_APPLICATION_OTA))
    return rejectConfig("filesystem OTA requires application OTA");
  if (config.queueDepth == 1 || config.queueDepth > 64)
    return rejectConfig("queueDepth must be 0 (default) or 2..64");
  if (!validateChannelCapability(config, CHANNEL_SENSOR_STREAM,
                                 CAP_SENSOR_STREAM, "sensorStream") ||
      !validateChannelCapability(config, CHANNEL_BUTTON, CAP_BUTTON,
                                 "button") ||
      !validateChannelCapability(config, CHANNEL_ENCODER, CAP_ENCODER,
                                 "encoder") ||
      !validateChannelCapability(config, CHANNEL_IMU, CAP_IMU, "imu") ||
      !validateChannelCapability(config, CHANNEL_POWER, CAP_POWER, "power") ||
      !validateChannelCapability(config, CHANNEL_ANALOG, CAP_ANALOG,
                                 "analog") ||
      !validateChannelCapability(config, CHANNEL_MAGNETIC, CAP_MAGNETIC,
                                 "magnetic") ||
      !validateChannelCapability(config, CHANNEL_MOTION, CAP_MOTION,
                                 "motion") ||
      !validateChannelCapability(config, CHANNEL_CONNECTIVITY, CAP_CONNECTIVITY,
                                 "connectivity") ||
      !validateChannelCapability(config, CHANNEL_INDICATOR, CAP_INDICATOR,
                                 "indicator") ||
      !validateChannelCapability(config, CHANNEL_HAPTIC, CAP_HAPTIC,
                                 "haptic") ||
      !validateChannelCapability(config, CHANNEL_AUDIO, CAP_AUDIO, "audio") ||
      !validateChannelCapability(config, CHANNEL_DISPLAY, CAP_DISPLAY,
                                 "display") ||
      !validateChannelCapability(config, CHANNEL_BATTERY, CAP_POWER, "battery"))
    return false;
#ifdef RADBLE_OMIT_SURFACE_CHARACTERISTICS
  constexpr ChannelMask surfaceChannels =
      CHANNEL_BUTTON | CHANNEL_ENCODER | CHANNEL_IMU | CHANNEL_POWER |
      CHANNEL_ANALOG | CHANNEL_MAGNETIC | CHANNEL_MOTION |
      CHANNEL_CONNECTIVITY | CHANNEL_INDICATOR | CHANNEL_HAPTIC |
      CHANNEL_AUDIO | CHANNEL_DISPLAY;
  if ((config.channels & surfaceChannels) != 0)
    return rejectConfig(
        "surface channels are disabled by RADBLE_OMIT_SURFACE_CHARACTERISTICS");
#endif

  // Characteristics and callbacks created below cannot be created twice.
  begun_ = true;
  server_ = server;
  config_ = config;
  if (config_.security == Security::Paired) {
    // Subscriptions need a paired link too: characteristic flags do not
    // protect their CCCDs. Applies to services registered after this call,
    // so begin() must run before advertising starts.
    ble_gatts_set_clt_cfg_perm_flags(BLE_ATT_F_READ | BLE_ATT_F_WRITE |
                                     BLE_ATT_F_WRITE_ENC |
                                     BLE_ATT_F_WRITE_AUTHEN);
    // Every protected attribute then needs an authenticated LE Secure
    // Connections key, and legacy pairing is refused.
    ble_hs_cfg.sm_sc_only = 1;
    applyPairingSecurity();
  }
  const Security security = config_.security;
  deviceName_ = loadDeviceName(config_.identity.deviceName == nullptr
                                   ? config_.identity.deviceType
                                   : config_.identity.deviceName);
  queueDepth_ =
      config_.queueDepth == 0 ? DEFAULT_QUEUE_DEPTH : config_.queueDepth;
  queue_ = xQueueCreate(queueDepth_, sizeof(QueueMessage));
  overflowQueue_ = xQueueCreate(queueDepth_, sizeof(RefusedMessage));
  controlQueue_ = xQueueCreate(CONTROL_QUEUE_DEPTH, sizeof(ControlMessage));
  wake_ = xSemaphoreCreateBinary();
  if (queue_ == nullptr || overflowQueue_ == nullptr ||
      controlQueue_ == nullptr || wake_ == nullptr) {
    freeQueues();
    return false;
  }

  service_ = server_->getServiceByUUID(config_.identity.serviceUuid);
  if (service_ == nullptr)
    service_ = server_->createService(config_.identity.serviceUuid);
  if (service_ == nullptr)
    return false;

  char characteristicUuidValue[37];
  characteristicUuid(config_.identity.serviceUuid,
                     PROTOCOL_INFO_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  protocolInfoCharacteristic_ =
      service_->getCharacteristic(characteristicUuidValue);
  if (protocolInfoCharacteristic_ == nullptr)
    protocolInfoCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue, NIMBLE_PROPERTY::READ, MAX_MESSAGE_BYTES);
  const String protocolInfoValue = protocolInfoJson();
  if (protocolInfoValue.length() > MAX_MESSAGE_BYTES)
    return false;
  protocolInfoCharacteristic_->setValue(protocolInfoValue.c_str());

  characteristicUuid(config_.identity.serviceUuid,
                     DEVICE_NAME_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  deviceNameCharacteristic_ =
      service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(deviceNameCharacteristic_, security, true))
    return rejectConfig("device name characteristic is not protected");
  if (deviceNameCharacteristic_ == nullptr) {
    deviceNameCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::WRITE |
                                NIMBLE_PROPERTY::NOTIFY,
                            security, true),
        MAX_MESSAGE_BYTES);
    deviceNameCharacteristic_->setCallbacks(
        new WriteCallbacks(this, QUEUE_DEVICE_NAME));
  }
  refreshDeviceNameCharacteristics(false);

  characteristicUuid(config_.identity.serviceUuid,
                     DEVICE_IDENTITY_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  deviceIdentityCharacteristic_ =
      service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(deviceIdentityCharacteristic_, security))
    return rejectConfig("device identity characteristic is not protected");
  if (deviceIdentityCharacteristic_ == nullptr)
    deviceIdentityCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ, security),
        MAX_MESSAGE_BYTES);
  deviceIdentityCharacteristic_->setValue(deviceIdentityJson().c_str());

  characteristicUuid(config_.identity.serviceUuid,
                     CATALOG_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
  auto *catalog = service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(catalog, security))
    return rejectConfig("catalog characteristic is not protected");
  if (catalog == nullptr)
    catalog = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ, security),
        MAX_MESSAGE_BYTES);
  const String firstCatalogPage = catalogPageJson(0, 1);
  if (firstCatalogPage.length() > MAX_MESSAGE_BYTES)
    return false;
  catalog->setValue(firstCatalogPage.c_str());

  characteristicUuid(config_.identity.serviceUuid,
                     REQUEST_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
  auto *request = service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(request, security))
    return rejectConfig("request characteristic is not protected");
  if (request == nullptr) {
    request = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR,
                            security),
        MAX_MESSAGE_BYTES);
    request->setCallbacks(new WriteCallbacks(this, QUEUE_REQUEST));
  }

  characteristicUuid(config_.identity.serviceUuid,
                     RESPONSE_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
  responseCharacteristic_ = service_->createCharacteristic(
      characteristicUuidValue,
      protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::INDICATE,
                          security),
      MAX_MESSAGE_BYTES);
  // NimBLE's readable value keeps its capacity when shortened. Reserve it
  // before serving traffic so later full readbacks cannot fail to grow.
  static constexpr char ready[] =
      R"({"v":1,"id":0,"stage":"completed","ok":true,"result":{"ready":true}})";
  memset(responseFrame_.bytes, ' ', MAX_MESSAGE_BYTES);
  memcpy(responseFrame_.bytes, ready, sizeof(ready) - 1);
  responseCharacteristic_->setValue(
      reinterpret_cast<const uint8_t *>(responseFrame_.bytes), MAX_MESSAGE_BYTES);
  if (responseCharacteristic_->getLength() != MAX_MESSAGE_BYTES)
    return false;
  responseCharacteristic_->setValue(ready);

  characteristicUuid(config_.identity.serviceUuid, EVENT_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  eventCharacteristic_ = service_->createCharacteristic(
      characteristicUuidValue,
      protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                          security),
      MAX_MESSAGE_BYTES);
  eventCharacteristic_->setValue(R"({"event":"ready"})");

  characteristicUuid(config_.identity.serviceUuid, STATE_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  surfaces_[static_cast<size_t>(Surface::State)] =
      service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(
          surfaces_[static_cast<size_t>(Surface::State)], security))
    return rejectConfig("state characteristic is not protected");
  if (surfaces_[static_cast<size_t>(Surface::State)] == nullptr)
    surfaces_[static_cast<size_t>(Surface::State)] =
        service_->createCharacteristic(
            characteristicUuidValue,
            protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                                security),
            MAX_MESSAGE_BYTES);

  // One stable, common subscription for the user-facing state that matters
  // most. Product adapters keep this compact and change-driven so clients do
  // not need to discover several category characteristics just to render a
  // useful live status view.
  characteristicUuid(config_.identity.serviceUuid,
                     ESSENTIAL_STATE_CHARACTERISTIC_SUFFIX,
                     characteristicUuidValue);
  surfaces_[static_cast<size_t>(Surface::Essential)] =
      service_->getCharacteristic(characteristicUuidValue);
  if (!reusedCharacteristicProtected(
          surfaces_[static_cast<size_t>(Surface::Essential)], security))
    return rejectConfig("essential state characteristic is not protected");
  if (surfaces_[static_cast<size_t>(Surface::Essential)] == nullptr)
    surfaces_[static_cast<size_t>(Surface::Essential)] =
        service_->createCharacteristic(
            characteristicUuidValue,
            protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                                security),
            MAX_MESSAGE_BYTES);

  if (hasChannel(config_, CHANNEL_SENSOR_STREAM)) {
    characteristicUuid(config_.identity.serviceUuid,
                       SENSOR_STREAM_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    streamCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                            security),
        MAX_MESSAGE_BYTES);
  }

#ifndef RADBLE_OMIT_SURFACE_CHARACTERISTICS
  if (hasChannel(config_, CHANNEL_BUTTON)) {
    characteristicUuid(config_.identity.serviceUuid,
                       BUTTON_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Button,
                                characteristicUuidValue, true);
  }
  if (hasChannel(config_, CHANNEL_ENCODER)) {
    characteristicUuid(config_.identity.serviceUuid,
                       ENCODER_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Encoder,
                                characteristicUuidValue, true);
  }
  if (hasChannel(config_, CHANNEL_IMU)) {
    characteristicUuid(config_.identity.serviceUuid, IMU_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Imu, characteristicUuidValue,
                                false);
  }
  if (hasChannel(config_, CHANNEL_POWER)) {
    characteristicUuid(config_.identity.serviceUuid,
                       POWER_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Power,
                                characteristicUuidValue, false);
  }
  if (hasChannel(config_, CHANNEL_ANALOG)) {
    characteristicUuid(config_.identity.serviceUuid,
                       ANALOG_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Analog,
                                characteristicUuidValue, false);
  }
  if (hasChannel(config_, CHANNEL_MAGNETIC)) {
    characteristicUuid(config_.identity.serviceUuid,
                       MAGNETIC_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Magnetic,
                                characteristicUuidValue, false);
  }
  if (hasChannel(config_, CHANNEL_MOTION)) {
    characteristicUuid(config_.identity.serviceUuid,
                       MOTION_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Motion,
                                characteristicUuidValue, false);
  }
  if (hasChannel(config_, CHANNEL_CONNECTIVITY)) {
    characteristicUuid(config_.identity.serviceUuid,
                       CONNECTIVITY_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Connectivity,
                                characteristicUuidValue, false);
  }
  if (hasChannel(config_, CHANNEL_INDICATOR)) {
    characteristicUuid(config_.identity.serviceUuid,
                       INDICATOR_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Indicator,
                                characteristicUuidValue, true);
  }
  if (hasChannel(config_, CHANNEL_HAPTIC)) {
    characteristicUuid(config_.identity.serviceUuid,
                       HAPTIC_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Haptic,
                                characteristicUuidValue, true);
  }
  if (hasChannel(config_, CHANNEL_AUDIO)) {
    characteristicUuid(config_.identity.serviceUuid,
                       AUDIO_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Audio,
                                characteristicUuidValue, true);
  }
  if (hasChannel(config_, CHANNEL_DISPLAY)) {
    characteristicUuid(config_.identity.serviceUuid,
                       DISPLAY_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    createSurfaceCharacteristic(service_, Surface::Display,
                                characteristicUuidValue, true);
  }
#endif

  if (hasChannel(config_, CHANNEL_APPLICATION_OTA)) {
    characteristicUuid(config_.identity.serviceUuid,
                       OTA_CONTROL_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    otaControlCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::WRITE |
                                NIMBLE_PROPERTY::INDICATE,
                            security),
        MAX_MESSAGE_BYTES);
    // Fixed from here on: the host task restores it after every write.
    otaControlValue_ =
        String("{\"available\":true,\"framing\":\"v1\","
               "\"chunkMax\":480,\"components\":[\"application\"") +
        (hasChannel(config_, CHANNEL_FILESYSTEM_OTA) ? ",\"filesystem\"]}"
                                                     : "]}");
    otaControlCharacteristic_->setValue(otaControlValue_.c_str());
    otaControlCharacteristic_->setCallbacks(
        new WriteCallbacks(this, QUEUE_OTA_CONTROL));

    characteristicUuid(config_.identity.serviceUuid,
                       OTA_DATA_CHARACTERISTIC_SUFFIX, characteristicUuidValue);
    auto *otaData = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR,
                            security),
        MAX_MESSAGE_BYTES);
    otaData->setCallbacks(new WriteCallbacks(this, QUEUE_OTA_DATA));

    characteristicUuid(config_.identity.serviceUuid,
                       OTA_STATUS_CHARACTERISTIC_SUFFIX,
                       characteristicUuidValue);
    otaStatusCharacteristic_ = service_->createCharacteristic(
        characteristicUuidValue,
        protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                            security),
        MAX_MESSAGE_BYTES);
    otaStatusCharacteristic_->setValue(R"({"stage":"idle","ok":true})");
  }

  auto *deviceInfo = server_->getServiceByUUID("180A");
  if (deviceInfo == nullptr)
    deviceInfo = server_->createService("180A");
  if (deviceInfo == nullptr)
    return false;
  if (deviceInfo->getCharacteristic("2A29") == nullptr)
    deviceInfo->createCharacteristic("2A29", NIMBLE_PROPERTY::READ)
        ->setValue("Research And Desire");
  if (deviceInfo->getCharacteristic("2A24") == nullptr)
    deviceInfo->createCharacteristic("2A24", NIMBLE_PROPERTY::READ)
        ->setValue(config_.identity.deviceType);
  if (deviceInfo->getCharacteristic("2A26") == nullptr)
    deviceInfo->createCharacteristic("2A26", NIMBLE_PROPERTY::READ)
        ->setValue(config_.identity.firmwareVersion == nullptr
                       ? "unknown"
                       : config_.identity.firmwareVersion);
  if (deviceInfo->getCharacteristic("2A25") == nullptr) {
    const uint64_t efuseMac = ESP.getEfuseMac();
    char serial[13];
    snprintf(serial, sizeof(serial), "%04lx%08lx",
             static_cast<unsigned long>((efuseMac >> 32) & 0xffffU),
             static_cast<unsigned long>(efuseMac & 0xffffffffU));
    deviceInfo
        ->createCharacteristic(
            "2A25", protectedProperties(NIMBLE_PROPERTY::READ, security))
        ->setValue(serial);
  }
  if (deviceInfo->getCharacteristic("2A27") == nullptr)
    deviceInfo->createCharacteristic("2A27", NIMBLE_PROPERTY::READ)
        ->setValue(String(ESP.getChipModel()) + " rev " +
                   String(ESP.getChipRevision()));
  if (deviceInfo->getCharacteristic("2A28") == nullptr)
    deviceInfo
        ->createCharacteristic(
            "2A28", protectedProperties(NIMBLE_PROPERTY::READ, security))
        ->setValue(config_.identity.build == nullptr ? "unknown"
                                                     : config_.identity.build);

  if (hasChannel(config_, CHANNEL_BATTERY)) {
    auto *batteryService = server_->getServiceByUUID("180F");
    if (batteryService == nullptr)
      batteryService = server_->createService("180F");
    if (batteryService == nullptr)
      return false;
    batteryCharacteristic_ = batteryService->getCharacteristic("2A19");
    if (batteryCharacteristic_ == nullptr) {
      batteryCharacteristic_ = batteryService->createCharacteristic(
          "2A19",
          protectedProperties(NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY,
                              security));
      uint8_t initialLevel = 0;
      batteryCharacteristic_->setValue(&initialLevel, 1);
    }
  }

  refreshSnapshots();

  // Full-size buffers for the values the server task rewrites (see
  // reserveValueCapacity). The response value was sized above. Optional
  // surface values stay as they are: they are small and reach their size
  // within the first refreshes, and reserving them costs about 0.5 KB each.
  memset(responseFrame_.bytes, ' ', MAX_MESSAGE_BYTES);
  const auto *filler = reinterpret_cast<const uint8_t *>(responseFrame_.bytes);
  bool roomForAll = true;
  for (NimBLECharacteristic *characteristic :
       {protocolInfoCharacteristic_, deviceNameCharacteristic_,
        deviceIdentityCharacteristic_, eventCharacteristic_,
        surfaces_[static_cast<size_t>(Surface::State)],
        surfaces_[static_cast<size_t>(Surface::Essential)],
        streamCharacteristic_, otaControlCharacteristic_,
        otaStatusCharacteristic_})
    roomForAll = reserveValueCapacity(characteristic, filler) && roomForAll;
  if (roomForAll)
    valueRoom_ = MAX_MESSAGE_BYTES;
  else
    Serial.println("[RAD BLE] warning: values did not get their full size; a "
                   "read during a refresh can be incomplete");

  const auto critical = ble_npl_hw_enter_critical();
  accepting_ = true;
  ble_npl_hw_exit_critical(critical);
  running_ = true;
  TaskHandle_t taskHandle = nullptr;
  taskStackBytes_ = config_.taskStackBytes == 0 ? DEFAULT_TASK_STACK_BYTES
                                                : config_.taskStackBytes;
  lowestStackHeadroom_ = taskStackBytes_;
  if (xTaskCreate(taskEntry, "rad-ble-v1", taskStackBytes_, this, 2,
                  &taskHandle) != pdPASS) {
    running_ = false;
    end();
    return false;
  }
  taskHandle_ = taskHandle;

  Serial.printf("[RAD BLE] v1 service ready for %s (%u resources)\n",
                config_.identity.deviceType,
                static_cast<unsigned>(config_.resourceCount));
  Serial.printf("[RAD BLE] security=%s pairings=%d\n",
                securityName(config_.security), pairingCount());
  Serial.printf("[RAD BLE] device name loaded name=\"%s\" source=%s\n",
                deviceName_.c_str(),
                deviceName_ == config_.identity.deviceType ? "default"
                                                           : "custom");
  Serial.printf(
      "[RAD BLE] identity manufacturer=\"Research and Desire\" "
      "website=https://www.researchanddesire.com model=%s firmware=%s "
      "hardware=%s flashSizeBytes=%u\n",
      config_.identity.deviceType,
      config_.identity.firmwareVersion == nullptr
          ? "unknown"
          : config_.identity.firmwareVersion,
      ESP.getChipModel(), static_cast<unsigned>(ESP.getFlashChipSize()));
  if (hasChannel(config_, CHANNEL_APPLICATION_OTA)) {
#if RADBLE_ALLOW_UNSIGNED_OTA
    Serial.println("[RAD BLE] warning: direct OTA accepts unsigned images "
                   "(RADBLE_ALLOW_UNSIGNED_OTA); development builds only");
#else
    Serial.printf("[RAD BLE] direct OTA installs only signed %s releases "
                  "(variant %s, track %s, downgrades %s)\n",
                  config_.otaVerification.deviceType == nullptr
                      ? config_.identity.deviceType
                      : config_.otaVerification.deviceType,
                  config_.otaVerification.hardwareVariant == nullptr
                      ? "any"
                      : config_.otaVerification.hardwareVariant,
                  config_.otaVerification.track == nullptr
                      ? "any"
                      : config_.otaVerification.track,
                  config_.otaVerification.allowDowngrade ? "allowed"
                                                         : "refused");
#endif
    if (config_.otaVerification.keys != nullptr &&
        config_.otaVerification.keyCount == 0)
      Serial.println("[RAD BLE] warning: otaVerification.keys is empty; "
                     "direct OTA refuses every release");
  }
  return true;
}

void Server::end() {
  running_ = false;
  const auto critical = ble_npl_hw_enter_critical();
  accepting_ = false;
  stateSubscribers_.fill(BLE_HS_CONN_HANDLE_NONE);
  responseSessions_.closeAll();
  ble_npl_hw_exit_critical(critical);
  releaseLeaseOutputs();
  // Called from a handler on the server task: the task leaves its loop after
  // this request. Its queues stay allocated; nothing else frees them safely.
  if (taskHandle_ != nullptr &&
      xTaskGetCurrentTaskHandle() == static_cast<TaskHandle_t>(taskHandle_))
    return;
  wakeTask();
  // A product handler (Wi-Fi scan, display work) can take a few seconds.
  const uint32_t deadline = millis() + 5000U;
  while (taskHandle_ != nullptr && !deadlinePassed(millis(), deadline))
    vTaskDelay(pdMS_TO_TICKS(10));
  if (taskHandle_ != nullptr) {
    // Last resort: the task may be holding a product lock. Say so loudly.
    Serial.println("[RAD BLE] server task did not stop within 5 s; deleting it");
    vTaskDelete(static_cast<TaskHandle_t>(taskHandle_));
    taskHandle_ = nullptr;
  }
  freeQueues();
}

void Server::freeQueues() {
  // Wait for host-task writers that passed the accepting_ check.
  for (uint8_t attempt = 0; attempt < 100; ++attempt) {
    const auto critical = ble_npl_hw_enter_critical();
    const bool idle = enqueueInFlight_ == 0;
    ble_npl_hw_exit_critical(critical);
    if (idle)
      break;
    vTaskDelay(pdMS_TO_TICKS(1));
  }
  const auto critical = ble_npl_hw_enter_critical();
  void *queues[] = {queue_, overflowQueue_, controlQueue_, wake_};
  queue_ = nullptr;
  overflowQueue_ = nullptr;
  controlQueue_ = nullptr;
  wake_ = nullptr;
  queueShares_.reset();
  ble_npl_hw_exit_critical(critical);
  for (void *queue : queues)
    if (queue != nullptr)
      vQueueDelete(static_cast<QueueHandle_t>(queue));
}

const char *Server::serviceUuid() const { return config_.identity.serviceUuid; }

NimBLECharacteristic *
Server::createSurfaceCharacteristic(NimBLEService *service, Surface surface,
                                    const char *uuid, bool writable) {
  uint16_t properties = NIMBLE_PROPERTY::READ | NIMBLE_PROPERTY::NOTIFY;
  if (writable)
    properties |= NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR;
  auto *characteristic = service->createCharacteristic(
      uuid, protectedProperties(properties, config_.security),
      MAX_MESSAGE_BYTES);
  characteristic->setValue("[]");
  if (writable)
    characteristic->setCallbacks(
        new WriteCallbacks(this, queueKindForSurface(surface)));
  surfaces_[static_cast<size_t>(surface)] = characteristic;
  return characteristic;
}

String Server::deviceNameJson() const {
  JsonDocument document;
  document["name"] = deviceName_;
  document["default"] = config_.identity.deviceType;
  document["custom"] = deviceName_ != config_.identity.deviceType;
  document["maxBytes"] = DEVICE_NAME_MAX_BYTES;
  String value;
  serializeJson(document, value);
  return value;
}

String Server::deviceIdentityJson() const {
  const uint64_t efuseMac = ESP.getEfuseMac();
  char serial[13];
  snprintf(serial, sizeof(serial), "%04lx%08lx",
           static_cast<unsigned long>((efuseMac >> 32) & 0xffffU),
           static_cast<unsigned long>(efuseMac & 0xffffffffU));
  JsonDocument document;
  document["manufacturer"] = "Research and Desire";
  document["website"] = "https://www.researchanddesire.com";
  document["model"] = config_.identity.deviceType;
  document["name"] = deviceName_;
  document["serial"] = serial;
  document["firmwareVersion"] = config_.identity.firmwareVersion == nullptr
                                    ? "unknown"
                                    : config_.identity.firmwareVersion;
  document["build"] =
      config_.identity.build == nullptr ? "unknown" : config_.identity.build;
  document["hardware"] = ESP.getChipModel();
  document["hardwareRevision"] = ESP.getChipRevision();
  document["flashSizeBytes"] = ESP.getFlashChipSize();
  String value;
  serializeJson(document, value);
  return value;
}

void Server::refreshDeviceNameCharacteristics(bool notify) {
  const String nameValue = deviceNameJson();
  const auto critical = ble_npl_hw_enter_critical();
  if (nameValue.length() < DEVICE_NAME_VALUE_BYTES) {
    memcpy(deviceNameValue_, nameValue.c_str(), nameValue.length());
    deviceNameValueLength_ = static_cast<uint16_t>(nameValue.length());
  } else {
    deviceNameValueLength_ = 0;
  }
  ble_npl_hw_exit_critical(critical);
  if (deviceNameCharacteristic_ != nullptr) {
    renewValue(deviceNameCharacteristic_, nameValue);
    if (notify)
      deviceNameCharacteristic_->notify();
  }
  if (protocolInfoCharacteristic_ != nullptr)
    renewValue(protocolInfoCharacteristic_, protocolInfoJson());
  if (deviceIdentityCharacteristic_ != nullptr)
    renewValue(deviceIdentityCharacteristic_, deviceIdentityJson());
}

void Server::restoreReadableValue(uint8_t kind,
                                  NimBLECharacteristic *characteristic) {
  if (characteristic == nullptr)
    return;
  if (kind == QUEUE_OTA_CONTROL && characteristic == otaControlCharacteristic_) {
    renewValue(characteristic, otaControlValue_);
    return;
  }
  if (kind != QUEUE_DEVICE_NAME || characteristic != deviceNameCharacteristic_)
    return;
  uint8_t value[DEVICE_NAME_VALUE_BYTES];
  const auto critical = ble_npl_hw_enter_critical();
  const uint16_t length = deviceNameValueLength_;
  memcpy(value, deviceNameValue_, length);
  ble_npl_hw_exit_critical(critical);
  if (length > 0)
    renewValue(characteristic, value, length);
}

// Replaces the name in the advertising data instead of appending another
// name field, which NimBLE's setName does. The scan response cannot be read
// back from NimBLE 2.4.0, so a product that keeps its name there rebuilds
// its advertising itself (the OSSM does on disconnect).
void Server::updateAdvertisedName() {
  auto *advertising = NimBLEDevice::getAdvertising();
  if (advertising == nullptr)
    return;
  NimBLEAdvertisementData data = advertising->getAdvertisementData();
  bool hadName = false;
  while (data.removeData(BLE_HS_ADV_TYPE_COMP_NAME) ||
         data.removeData(BLE_HS_ADV_TYPE_INCOMP_NAME))
    hadName = true;
  if (!hadName)
    return;
  // Flags, a 128-bit service UUID and a long name do not all fit in 31 bytes.
  // Advertise as much of the name as fits; connected clients read all of it.
  const size_t used = data.getPayload().size();
  const size_t room =
      used + 2 < BLE_HS_ADV_MAX_SZ ? BLE_HS_ADV_MAX_SZ - used - 2 : 0;
  const std::string name(deviceName_.c_str());
  if (room > 0)
    data.setName(name.substr(0, room), name.size() <= room);
  advertising->setAdvertisementData(data);
}

Result Server::handleDeviceName(JsonObjectConst request) {
  const String operation = request["op"] | "";
  if (operation == "setting.read")
    return Result::success(deviceNameJson());

  String requested;
  if (operation == "setting.reset") {
    requested = config_.identity.deviceType;
  } else {
    if (!request["args"]["value"].is<const char *>()) {
      Serial.println("[RAD BLE] device name rejected code=invalid_value "
                     "reason=missing_string");
      return Result::failure("invalid_value",
                             "Device name value must be a string");
    }
    requested = request["args"]["value"].as<const char *>();
    requested.trim();
    if (requested.isEmpty())
      requested = config_.identity.deviceType;
  }

  unsigned char badByte = 0;
  const guard::NameCheck check =
      guard::checkDeviceName(requested.c_str(), requested.length(), &badByte);
  if (check == guard::NameCheck::TooLong) {
    Serial.printf(
        "[RAD BLE] device name rejected code=invalid_value bytes=%u max=%u\n",
        static_cast<unsigned>(requested.length()),
        static_cast<unsigned>(DEVICE_NAME_MAX_BYTES));
    return Result::failure("invalid_value",
                           "Device name exceeds the 24-byte limit");
  }
  if (check != guard::NameCheck::Ok) {
    Serial.printf(
        "[RAD BLE] device name rejected code=invalid_value byte=%u\n",
        static_cast<unsigned>(badByte));
    return Result::failure("invalid_value",
                           "Device name allows letters, numbers, spaces, "
                           "dot, dash, and underscore");
  }

  const String previous = deviceName_;
  if (requested != previous) {
    const uint32_t now = millis();
    if (!renameLimiter_.allow(now)) {
      Serial.println("[RAD BLE] device name rejected code=busy reason=rate");
      return Result::failure("busy",
                             "The device name changed moments ago; try "
                             "again in a few seconds");
    }
    if (!persistDeviceName(requested)) {
      Serial.println("[RAD BLE] device name rejected code=storage_failed");
      return Result::failure("storage_failed",
                             "Could not persist the device name");
    }
    renameLimiter_.accepted(now);
    deviceName_ = requested;
    NimBLEDevice::setDeviceName(deviceName_.c_str());
    updateAdvertisedName();
    refreshDeviceNameCharacteristics(true);
    Serial.printf(
        "[RAD BLE] device name changed old=\"%s\" new=\"%s\" source=ble\n",
        previous.c_str(), deviceName_.c_str());

    JsonDocument event;
    event["event"] = "device.name.changed";
    event["name"] = deviceName_;
    String eventJson;
    serializeJson(event, eventJson);
    publishEvent(eventJson);
  }

  JsonDocument result;
  result["name"] = deviceName_;
  result["default"] = config_.identity.deviceType;
  result["custom"] = deviceName_ != config_.identity.deviceType;
  result["changed"] = deviceName_ != previous;
  result["maxBytes"] = DEVICE_NAME_MAX_BYTES;
  String resultJson;
  serializeJson(result, resultJson);
  return Result::success(resultJson);
}

bool Server::enqueue(uint8_t kind, uint16_t connectionHandle,
                     const uint8_t *data, size_t length) {
  if (data == nullptr || !fitsRequestQueue(length))
    return false;
  // With one client connected this is first come, first served. With several,
  // each client that does not hold the lease gets at most half of each queue
  // and the lease holder keeps the last free slot (guard::QueueShares).
  const size_t connections =
      server_ == nullptr ? 1 : server_->getConnectedCount();
  const bool leaseHolder = connectionHandle == leaseOwner_;
  const bool leaseRequest =
      leaseHolder && !deadlinePassed(millis(), leaseExpiresAt_) &&
      kind != QUEUE_OTA_DATA && isLeaseRequest(data, length);
  auto critical = ble_npl_hw_enter_critical();
  if (!accepting_ || queue_ == nullptr) {
    ble_npl_hw_exit_critical(critical);
    return false;
  }
  // end() does not free the queues while a writer is in flight.
  ++enqueueInFlight_;
  const auto mainQueue = static_cast<QueueHandle_t>(queue_);
  const auto overflowQueue = static_cast<QueueHandle_t>(overflowQueue_);
  ble_npl_hw_exit_critical(critical);

  const size_t mainFree = uxQueueSpacesAvailable(mainQueue);
  const size_t overflowFree = uxQueueSpacesAvailable(overflowQueue);
  critical = ble_npl_hw_enter_critical();
  const guard::Route route =
      queueShares_.admit(connectionHandle, leaseHolder, connections, mainFree,
                         overflowFree, queueDepth_);
  if (route == guard::Route::Drop)
    --enqueueInFlight_;
  const bool counted = leaseRequest && route == guard::Route::Main;
  if (counted)
    ++leaseRequests_;
  ble_npl_hw_exit_critical(critical);
  if (route == guard::Route::Drop)
    return false;

  const uint32_t session = responseSession(connectionHandle, true);
  bool queued = false;
  if (session && route == guard::Route::Main) {
    QueueMessage message{};
    message.session = session;
    message.kind = kind;
    message.leaseRequest = counted;
    message.connectionHandle = connectionHandle;
    message.length = static_cast<uint16_t>(length);
    memcpy(message.data, data, length);
    queued = xQueueSend(mainQueue, &message, 0) == pdTRUE;
  } else if (session) {
    const RefusedMessage message{
        session, kind == QUEUE_OTA_DATA ? 0U : requestId(data, length),
        connectionHandle, kind};
    queued = xQueueSend(overflowQueue, &message, 0) == pdTRUE;
  }
  if (queued)
    wakeTask();
  else if (counted)
    finishLeaseRequest();
  critical = ble_npl_hw_enter_critical();
  if (!queued)
    queueShares_.release(connectionHandle, route);
  --enqueueInFlight_;
  ble_npl_hw_exit_critical(critical);
  return queued;
}

void Server::releaseShare(uint16_t connectionHandle, guard::Route route) {
  const auto critical = ble_npl_hw_enter_critical();
  queueShares_.release(connectionHandle, route);
  ble_npl_hw_exit_critical(critical);
}

bool Server::postControl(uint16_t connectionHandle, uint8_t kind) {
  auto critical = ble_npl_hw_enter_critical();
  if (!accepting_ || controlQueue_ == nullptr) {
    ble_npl_hw_exit_critical(critical);
    return false;
  }
  ++enqueueInFlight_;
  void *target = controlQueue_;
  ble_npl_hw_exit_critical(critical);
  const ControlMessage message{connectionHandle, kind};
  const bool queued =
      xQueueSend(static_cast<QueueHandle_t>(target), &message, 0) == pdTRUE;
  if (queued)
    wakeTask();
  critical = ble_npl_hw_enter_critical();
  --enqueueInFlight_;
  ble_npl_hw_exit_critical(critical);
  return queued;
}

void Server::wakeTask() {
  if (wake_ != nullptr)
    xSemaphoreGive(static_cast<SemaphoreHandle_t>(wake_));
}

// From any task, for a deadline set outside the server task: it may be asleep
// for longer than that (idleTimeMs).
void Server::timersChanged() {
  auto critical = ble_npl_hw_enter_critical();
  const bool accepting = accepting_;
  if (accepting)
    ++enqueueInFlight_;
  ble_npl_hw_exit_critical(critical);
  if (!accepting)
    return;
  wakeTask();
  critical = ble_npl_hw_enter_critical();
  --enqueueInFlight_;
  ble_npl_hw_exit_critical(critical);
}

void Server::taskEntry(void *parameter) {
  static_cast<Server *>(parameter)->taskLoop();
}

void Server::taskLoop() {
  QueueMessage message{};
  while (running_) {
    bool handled = processControl();
    // Messages waiting when this pass began; bounds deferForLeaseHolder.
    size_t deferBudget =
        uxQueueMessagesWaiting(static_cast<QueueHandle_t>(queue_));
    while (running_ && xQueueReceive(static_cast<QueueHandle_t>(queue_),
                                     &message, 0) == pdTRUE) {
      if (deferForLeaseHolder(message, deferBudget))
        continue;
      releaseShare(message.connectionHandle, guard::Route::Main);
      // A disconnect that happened before this message is applied first.
      processControl();
      handled = true;
      if (message.session != responseSession(message.connectionHandle)) {
        if (message.leaseRequest)
          finishLeaseRequest();
        continue;
      }
      currentResponseSession_ = message.session;
      // A lease ends here or in runTimers(), never inside a request: the
      // product's stop needs the stack that handling one takes.
      expireLease();
      dispatch(message);
      if (message.leaseRequest)
        finishLeaseRequest();
      // Lease expiry, OTA resume expiry and snapshots must not wait for the
      // queue to drain: a busy queue would otherwise hold outputs past the
      // lease TTL.
      runTimers();
    }
    RefusedMessage refused{};
    while (running_ &&
           xQueueReceive(static_cast<QueueHandle_t>(overflowQueue_), &refused,
                         0) == pdTRUE) {
      releaseShare(refused.connectionHandle, guard::Route::Overflow);
      processControl();
      handled = true;
      if (refused.session != responseSession(refused.connectionHandle))
        continue;
      currentResponseSession_ = refused.session;
      if (refused.kind == QUEUE_OTA_DATA) {
        publishOtaStatus(
            R"({"stage":"failed","ok":false,"code":"busy","message":"BLE command queue is saturated"})");
        runTimers();
        continue;
      }
      // Writes to these characteristics also leave the client's bytes as the
      // readable value; put the device's own value back.
      if (refused.kind == QUEUE_DEVICE_NAME)
        refreshDeviceNameCharacteristics(false);
      else if (refused.kind == QUEUE_OTA_CONTROL)
        restoreReadableValue(QUEUE_OTA_CONTROL, otaControlCharacteristic_);
      if (!replayResponse(refused.connectionHandle, refused.requestId))
        sendStage(refused.connectionHandle, refused.requestId, "failed", false,
                  "busy", "BLE command queue is saturated", "{}", "", "");
      runTimers();
    }
    if (handled)
      checkStackHeadroom();
    runTimers();
    // After work, one tick for the tasks below this one; then sleep until the
    // next message or timer.
    if (handled)
      vTaskDelay(1);
    else
      xSemaphoreTake(static_cast<SemaphoreHandle_t>(wake_),
                     pdMS_TO_TICKS(idleTimeMs()));
  }
  processControl();
  taskHandle_ = nullptr;
  vTaskDelete(nullptr);
}

void Server::runTimers() {
  // A holder that went takes its lease along. Another client may have its
  // connection handle by now, and the old lease must not stop that one.
  processControl();
  expireLease();
  expireOtaResume();
  // onDisconnect only drops the owner; free the staged documents here, on
  // the task that writes them.
  if (otaDocumentsOwner_ == 0xffff &&
      (otaProvenanceTotal_ != 0 || otaManifestTotal_ != 0))
    clearOtaDocuments();
  servicePairing();
  // Snapshots are for clients. Rebuilding them four times a second with
  // nobody connected only allocated and freed memory (about 44 KB a second
  // on the OSSM). processControl refreshes them when a client connects.
  if ((server_ == nullptr || server_->getConnectedCount() > 0) &&
      millis() - lastRefreshAt_ >= REFRESH_INTERVAL_MS)
    refreshSnapshots();
  publishScheduledStream();
}

// Until the next timer of runTimers() that has to be on time. The others (the
// pairing window, the pairing and OTA resume deadlines) count in seconds and
// are looked at once per TIMER_INTERVAL_MS while one of them can run.
uint32_t Server::idleTimeMs() const {
  const uint32_t now = millis();
  const bool connected =
      server_ == nullptr || server_->getConnectedCount() > 0;
  uint32_t idle = guard::longestSleepMs(connected, pairingWindow_.isOpen(),
                                        otaActive_);
  if (connected)
    idle = guard::sleepUntil(now, lastRefreshAt_ + REFRESH_INTERVAL_MS, idle);
  if (leaseOwner_ != 0xffff)
    idle = guard::sleepUntil(now, leaseExpiresAt_, idle);
  if (streamActive_ && streamRateHz_ != 0)
    idle = guard::sleepUntil(now, nextStreamAt_, idle);
  // A deadline passed while runTimers() ran: come back on the next tick.
  return max<uint32_t>(idle, portTICK_PERIOD_MS);
}

// With more than one client connected, the lease holder's queued messages go
// ahead of everyone else's: a message from another client is moved to the
// back of the queue while the holder has messages waiting. The holder's own
// messages keep their order, and so do each other client's. `budget` caps
// the moves per pass.
bool Server::deferForLeaseHolder(const QueueMessage &message, size_t &budget) {
  const uint16_t holder = leaseOwner_;
  if (budget == 0 || holder == 0xffff ||
      message.connectionHandle == holder || server_ == nullptr ||
      server_->getConnectedCount() < 2)
    return false;
  --budget;
  const auto critical = ble_npl_hw_enter_critical();
  const bool holderWaiting = queueShares_.pendingMain(holder) > 0;
  ble_npl_hw_exit_critical(critical);
  return holderWaiting &&
         xQueueSendToBack(static_cast<QueueHandle_t>(queue_), &message, 0) ==
             pdTRUE;
}

bool Server::processControl() {
  if (controlQueue_ == nullptr)
    return false;
  ControlMessage control{};
  bool handled = false;
  while (xQueueReceive(static_cast<QueueHandle_t>(controlQueue_), &control,
                       0) == pdTRUE) {
    handled = true;
    if (control.kind == CONTROL_DISCONNECT)
      handleDisconnect(control.connectionHandle);
    else if (control.kind == CONTROL_CONNECT) {
      // The values a client reads were last refreshed while one was
      // connected (runTimers): bring them up to date for this one.
      refreshSnapshots();
      // Connection handles are not published: they identify clients to
      // every subscriber.
      publishEvent(R"({"event":"ble.connected"})");
    }
  }
  return handled;
}

void Server::checkStackHeadroom() {
  // ESP-IDF reports the high-water mark in bytes. Warn once per new low so a
  // handler that nearly overflows the task shows up before it crashes.
  const uint32_t headroom = uxTaskGetStackHighWaterMark(nullptr);
  if (headroom >= LOW_STACK_WARNING_BYTES || headroom >= lowestStackHeadroom_)
    return;
  lowestStackHeadroom_ = headroom;
  Serial.printf("[RAD BLE] warning: server task stack headroom %u of %u bytes\n",
                static_cast<unsigned>(headroom),
                static_cast<unsigned>(taskStackBytes_));
}

void Server::dispatch(const QueueMessage &message) {
  if (message.kind == QUEUE_OTA_DATA) {
    dispatchOtaData(message);
    return;
  }
  dispatchRequest(message);
  // The write that carried this request also replaced the readable value.
  // The host task already put it back; do it again here in case that raced
  // with a rename.
  if (message.kind == QUEUE_DEVICE_NAME)
    refreshDeviceNameCharacteristics(false);
  else if (message.kind == QUEUE_OTA_CONTROL)
    restoreReadableValue(QUEUE_OTA_CONTROL, otaControlCharacteristic_);
}

void Server::dispatchRequest(const QueueMessage &message) {
  // Handlers read the requesting connection through currentRequestConnection().
  struct RequestConnectionScope {
    uint16_t &slot;
    RequestConnectionScope(uint16_t &target, uint16_t handle) : slot(target) {
      slot = handle;
    }
    ~RequestConnectionScope() { slot = BLE_HS_CONN_HANDLE_NONE; }
  } requestConnectionScope(requestConnection_, message.connectionHandle);

  JsonDocument document;
  const RequestCheck check = parseRequestEnvelope(
      document, message.data, message.length, operationForKind(message.kind),
      message.kind == QUEUE_DEVICE_NAME, message.kind == QUEUE_OTA_CONTROL,
      esp_random(), PROTOCOL_VERSION);
  if (!check.ok) {
    sendStage(message.connectionHandle, check.id, "failed", false, check.code,
              check.message, "{}", "", "");
    return;
  }
  const uint32_t id = check.id;
  if (refuseUnpaired(message.connectionHandle, id))
    return;
  if (replayResponse(message.connectionHandle, id))
    return;
  String operation = document["op"] | "";

  if (operation == "catalog.list")
    operation = "catalog.read";
  if (operation == "system.capabilities")
    operation = "device.capabilities";
  if (operation == "state.request")
    operation = "target.set";
  if (operation == "output.set" || operation == "output.pulse" ||
      operation == "output.release") {
    const String path = document["path"] | "";
    if (operation == "output.release") {
      JsonObject args = document["args"].to<JsonObject>();
      args["pattern"] = "stop";
      args["value"] = 0;
      args["brightness"] = 0;
      args["r"] = 0;
      args["g"] = 0;
      args["b"] = 0;
      args["rgb565"] = 0;
    }
    if (path.startsWith("indicator."))
      operation = "indicator.set";
    else if (path.startsWith("haptic."))
      operation = "haptic.set";
    else if (path.startsWith("audio."))
      operation = "audio.set";
    else if (path.startsWith("display."))
      operation = "display.set";
  }
  document["op"] = operation;

  logRequest(message.connectionHandle, id, operation, document["path"] | "");
  Serial.printf("[RAD BLE] receipt id=%lu\n", static_cast<unsigned long>(id));

  if (refuseUnverified(message, id, operation, document, check.spelledOut))
    return;
  if (handleBuiltInRequest(message.connectionHandle, id, operation, document))
    return;
  dispatchToHandlers(message.connectionHandle, id, operation, document);
}

// Built-in operations answered by the server itself. Kept out of line so their
// temporaries are not on the stack while a product handler runs.
__attribute__((noinline)) bool
Server::handleBuiltInRequest(uint16_t connection, uint32_t id,
                             const String &operation, JsonDocument &document) {
  if (operation == "control.acquire") {
    const uint32_t now = millis();
    if (otaActive_ && otaOwner_ == connection) {
      sendStage(connection, id, "failed", false, "busy",
                "Renew the existing lease while OTA is active", "{}", "", "");
      return true;
    }
    // Also when that lease ran out just now: taskLoop() ends it first, with
    // its stop.
    if (leaseOwner_ != 0xffff && leaseOwner_ != connection) {
      sendStage(connection, id, "failed", false, "lease_conflict",
                "Another client owns the control lease", "{}", "", "");
      return true;
    }
    uint32_t ttlSeconds = document["args"]["ttl"] | 10U;
    ttlSeconds = constrain(ttlSeconds, 1U, 30U);
    const char *onExpiry = document["args"]["onExpiry"] | "";
    leaseStopsOnExpiry_ = strcmp(onExpiry, "stop") == 0 &&
                          config_.callbacks.leaseStopHandler != nullptr;
    leaseOwner_ = connection;
    leaseToken_ = esp_random();
    if (leaseToken_ == 0)
      leaseToken_ = 1;
    leaseExpiresAt_ = now + ttlSeconds * 1000U;
    char result[64];
    snprintf(result, sizeof(result), "{\"lease\":%lu,\"ttlMs\":%lu%s}",
             static_cast<unsigned long>(leaseToken_),
             static_cast<unsigned long>(ttlSeconds * 1000U),
             leaseStopsOnExpiry_ ? ",\"onExpiry\":\"stop\"" : "");
    sendStage(connection, id, "completed", true, "", "", result,
              currentStateName(), currentStateName());
    publishEvent("{\"event\":\"control.lease.acquired\",\"ttlMs\":" +
                 String(ttlSeconds * 1000U) + "}");
    return true;
  }

  if (operation == "control.renew") {
    const uint32_t token = document["lease"] | 0U;
    if (!hasValidLease(connection, token)) {
      sendStage(connection, id, "failed", false, "lease_required",
                "The control lease is missing or stale", "{}", "", "");
      return true;
    }
    uint32_t ttlSeconds = document["args"]["ttl"] | 10U;
    ttlSeconds = constrain(ttlSeconds, 1U, 30U);
    leaseExpiresAt_ = millis() + ttlSeconds * 1000U;
    char result[24];
    snprintf(result, sizeof(result), "{\"ttlMs\":%lu}",
             static_cast<unsigned long>(ttlSeconds * 1000U));
    sendStage(connection, id, "completed", true, "", "", result,
              currentStateName(), currentStateName());
    return true;
  }

  if (operation == "control.release") {
    const uint32_t token = document["lease"] | 0U;
    if (!hasValidLease(connection, token)) {
      sendStage(connection, id, "failed", false, "lease_required",
                "The control lease is missing or stale", "{}", "", "");
      return true;
    }
    if (otaActive_ && otaOwner_ == connection)
      abortOta("lease_released", "OTA stopped when its lease was released");
    streamActive_ = false;
    streamRateHz_ = 0;
    releaseLeaseOutputs();
    leaseOwner_ = 0xffff;
    leaseToken_ = 0;
    leaseExpiresAt_ = 0;
    sendStage(connection, id, "completed", true, "", "", "{}",
              currentStateName(), currentStateName());
    publishEvent(R"({"event":"control.lease.released"})");
    return true;
  }

  if (operation == "device.capabilities") {
    sendStage(connection, id, "completed", true, "", "",
              protocolInfoJson(true), "", "");
    return true;
  }

  if (operation == "ota.capabilities") {
    uint32_t flashSizeBytes = 0;
    if (esp_flash_get_physical_size(nullptr, &flashSizeBytes) != ESP_OK)
      flashSizeBytes = ESP.getFlashChipSize();
    const esp_partition_t *nextPartition =
        esp_ota_get_next_update_partition(nullptr);
    const uint32_t otaSlotSizeBytes =
        nextPartition == nullptr ? 0 : nextPartition->size;
    const String result =
        String("{\"direct\":") +
        (hasChannel(config_, CHANNEL_APPLICATION_OTA) ? "true" : "false") +
        ",\"network\":true,\"verified\":" +
        (RADBLE_ALLOW_UNSIGNED_OTA ? "false" : "true") +
        ",\"provenanceMaxBytes\":" + String(OTA_PROVENANCE_MAX_BYTES) +
        ",\"manifestMaxBytes\":" + String(OTA_MANIFEST_MAX_BYTES) +
        ",\"framing\":\"v1\",\"chunkMax\":480,"
        "\"flashSizeBytes\":" +
        String(flashSizeBytes) +
        ",\"otaSlotSizeBytes\":" + String(otaSlotSizeBytes) +
        ",\"partitionLayout\":\"" +
        (config_.identity.partitionLayout == nullptr
             ? "unknown"
             : config_.identity.partitionLayout) +
        "\","
        "\"components\":[\"application\"" +
        (hasChannel(config_, CHANNEL_FILESYSTEM_OTA) ? ",\"filesystem\"]}"
                                                     : "]}");
    sendStage(connection, id, "completed", true, "", "", result,
              currentStateName(), currentStateName());
    return true;
  }

  if (operation == "catalog.read") {
    size_t page = document["args"]["page"] | 0U;
    // A descriptor plus the correlated response envelope must fit in one
    // 509-byte ATT value. Verbose constraints make multi-item pages unsafe.
    const size_t pageSize = 1;
    sendStage(connection, id, "completed", true, "", "",
              catalogPageJson(page, pageSize), "", "");
    return true;
  }

  if (operation == "state.read") {
    const String state = stateSnapshotJson(
        config_.callbacks.snapshotHandler(Surface::State, config_.context));
    // The state is already present in result. Repeating it as stateBefore
    // and stateAfter can push a valid response beyond conservative ATT
    // payloads used by some centrals.
    sendStage(connection, id, "completed", true, "", "", state,
              "", "");
    return true;
  }

  if (operation == "sensor.read" &&
      String(document["path"] | "") == "essential.live") {
    const String essential =
        config_.callbacks.snapshotHandler(Surface::Essential, config_.context);
    sendStage(connection, id, "completed", true, "", "",
              essential, currentStateName(), currentStateName());
    return true;
  }

  if (operation == "wifi.status") {
    const String status = config_.callbacks.snapshotHandler(
        Surface::Connectivity, config_.context);
    sendStage(connection, id, "completed", true, "", "", status,
              currentStateName(), currentStateName());
    return true;
  }

  if (operation == "output.read") {
    Surface surface;
    const String path = document["path"] | "";
    bool readableOutput = false;
    for (size_t index = 0; index < config_.resourceCount; ++index) {
      const Resource &resource = config_.resources[index];
      if (path == resource.path && (resource.flags & RESOURCE_READABLE) != 0) {
        readableOutput = true;
        break;
      }
    }
    if (!readableOutput || !streamSurfaceFor(path, surface) ||
        (surface != Surface::Indicator && surface != Surface::Haptic &&
         surface != Surface::Audio && surface != Surface::Display)) {
      sendStage(connection, id, "failed", false, "unknown_path",
                "Output path is not readable", "{}", currentStateName(),
                currentStateName());
      return true;
    }
    const String value =
        config_.callbacks.snapshotHandler(surface, config_.context);
    sendStage(connection, id, "completed", true, "", "", value,
              currentStateName(), currentStateName());
    return true;
  }

  if (operation == "sensor.readMany") {
    const JsonArrayConst paths = document["args"]["paths"].as<JsonArrayConst>();
    if (paths.isNull() || paths.size() == 0 || paths.size() > 2) {
      sendStage(connection, id, "failed", false, "invalid_value",
                "paths must contain 1..2 entries", "{}", currentStateName(),
                currentStateName());
      return true;
    }
    JsonDocument combined;
    JsonArray values = combined["values"].to<JsonArray>();
    bool allOk = true;
    bool confidential = false;
    for (JsonVariantConst entry : paths) {
      if (!entry.is<const char *>()) {
        allOk = false;
        continue;
      }
      JsonDocument child;
      child["v"] = PROTOCOL_VERSION;
      child["id"] = id;
      child["op"] = "sensor.read";
      child["path"] = entry.as<const char *>();
      child["args"].to<JsonObject>();
      const Result item = config_.callbacks.commandHandler(
          child.as<JsonObjectConst>(), config_.context);
      confidential |= item.confidential;
      JsonObject output = values.add<JsonObject>();
      output["path"] = entry.as<const char *>();
      output["ok"] = item.ok;
      if (item.ok) {
        JsonDocument parsed;
        if (!deserializeJson(parsed, item.resultJson))
          output["result"] = parsed.as<JsonVariantConst>();
      } else {
        output["code"] = item.code;
        allOk = false;
      }
    }
    String result;
    serializeJson(combined, result);
    sendStage(connection, id, allOk ? "completed" : "failed",
              allOk, allOk ? "" : "unknown_path",
              allOk ? "" : "One or more sensor paths failed", result,
              currentStateName(), currentStateName(), confidential);
    return true;
  }

  if (operation == "stream.start" || operation == "stream.update" ||
      operation == "stream.stop") {
    const String before = currentStateName();
    if (streamCharacteristic_ == nullptr) {
      sendStage(connection, id, "failed", false, "unsupported",
                "Sensor streaming is unavailable", "{}", before, before);
      return true;
    }
    const uint32_t token = document["lease"] | 0U;
    if (!hasValidLease(connection, token)) {
      sendStage(connection, id, "failed", false, "lease_required",
                "Acquire a control lease first", "{}", before, before);
      return true;
    }
    sendStage(connection, id, "accepted", true, "", "", "{}",
              before, before);
    if (responseSession(connection) != currentResponseSession_)
      return true;
    const Result result = configureStream(document.as<JsonObjectConst>());
    sendStage(connection, id, result.ok ? "completed" : "failed",
              result.ok, result.code, result.message,
              result.resultJson, before, currentStateName());
    return true;
  }

  return false;
}

// State and lease gating, then the operation. The frame stays small: product
// handlers (state machine transitions, display, Wi-Fi) run below it on the
// server task's stack.
__attribute__((noinline)) void
Server::dispatchToHandlers(uint16_t connection, uint32_t id,
                           const String &operation, JsonDocument &document) {
  const String before = currentStateName();
  const String requiredState = document["ifState"] | "";
  if (!requiredState.isEmpty() && requiredState != before) {
    sendStage(connection, id, "failed", false, "invalid_state",
              "State precondition did not match", "{}", before, before);
    return;
  }

  if (!operationIsReadOnly(operation)) {
    const uint32_t token = document["lease"] | 0U;
    if (!hasValidLease(connection, token)) {
      if (!offersStop(config_, document.as<JsonVariantConst>())) {
        sendStage(connection, id, "failed", false, "lease_required",
                  "Acquire a control lease first", "{}", before, before);
        return;
      }
      // Whoever holds the lease keeps it. The product's handlers get no lease
      // rather than one that is stale or made up.
      document.remove("lease");
    }
    if (otaActive_ && !operation.startsWith("ota.")) {
      sendStage(connection, id, "failed", false, "busy",
                "Direct OTA owns the device", "{}", before, before);
      return;
    }
    if (refuseUnauthorized(connection, id, operation, document, before))
      return;
    sendStage(connection, id, "accepted", true, "", "", "{}",
              before, before);
    // A disconnect may have released this lease during indication retries.
    if (responseSession(connection) != currentResponseSession_)
      return;
  }

  activeOperation_ = operation;
  Result result;
  if (!runServerOperation(connection, operation, document, result))
    result = config_.callbacks.commandHandler(document.as<JsonObjectConst>(),
                                              config_.context);
  activeOperation_.clear();
  const String after = currentStateName();
  sendStage(connection, id, result.ok ? "completed" : "failed",
            result.ok, result.code, result.message,
            result.resultJson, before, after, result.confidential);
}

// OTA, Wi-Fi, restart and device-name operations the server implements.
// Returns false for operations the product's command handler serves.
__attribute__((noinline)) bool
Server::runServerOperation(uint16_t connection, const String &operation,
                           JsonDocument &document, Result &result) {
  const String otaTransport = document["args"]["transport"] | "ble";
  if (operation == "ota.begin" ||
      (operation == "ota.start" && otaTransport != "wifi"))
    result = beginOta(document.as<JsonObjectConst>(), connection);
  else if (operation == "ota.provenance" || operation == "ota.manifest")
    result = stageOtaDocument(document.as<JsonObjectConst>(), connection,
                              operation == "ota.manifest");
  else if (operation == "ota.resume") {
    // The resume key was returned only to the client that began the update.
    const uint32_t session = document["args"]["session"] | 0U;
    const uint32_t resumeKey = document["args"]["resumeKey"] | 0U;
    if (!otaActive_ || otaOwner_ != 0xffff || session != otaSession_ ||
        otaResumeKey_ == 0 || resumeKey != otaResumeKey_ ||
        otaResumeExpiresAt_ == 0 ||
        deadlinePassed(millis(), otaResumeExpiresAt_)) {
      result = Result::failure("invalid_session",
                               "No resumable OTA session matches");
    } else {
      otaOwner_ = connection;
      otaLeaseToken_ = document["lease"] | 0U;
      otaResumeExpiresAt_ = 0;
      result = Result::success("{\"session\":" + String(otaSession_) +
                               ",\"offset\":" + String(otaReceivedSize_) +
                               ",\"size\":" + String(otaExpectedSize_) +
                               ",\"component\":\"" + otaComponent_ + "\"}");
      publishOtaStatus("{\"stage\":\"resumed\",\"ok\":true,"
                       "\"result\":" +
                       result.resultJson + "}");
    }
  } else if (operation == "ota.finish")
    result =
        finishOta(document.as<JsonObjectConst>(), connection);
  else if (operation == "ota.abort") {
    abortOta("aborted", "OTA was cancelled", false);
    if (otaDocumentsOwner_ == connection)
      clearOtaDocuments();
    result = Result::success(R"({"aborted":true})");
  } else if (operation == "wifi.scan" || operation == "wifi.configure" ||
             operation == "wifi.connect" || operation == "wifi.forget") {
    result = handleWifi(document.as<JsonObjectConst>());
  } else if (operation == "system.restart") {
    if (config_.callbacks.otaSafetyHandler != nullptr)
      result =
          config_.callbacks.otaSafetyHandler(true, "restart", config_.context);
    else
      result = Result::success();
    if (result.ok && xTaskCreate(restartAfterOta, "rad-restart", 2048, nullptr,
                                 1, nullptr) != pdPASS) {
      if (config_.callbacks.otaSafetyHandler != nullptr)
        config_.callbacks.otaSafetyHandler(false, "restart", config_.context);
      result = Result::failure("busy", "Could not schedule restart");
    } else if (result.ok) {
      result = Result::success(R"({"requested":true})");
    }
  } else if (String(document["path"] | "") == "device.name" &&
             (operation == "setting.read" || operation == "setting.write" ||
              operation == "setting.reset")) {
    result = handleDeviceName(document.as<JsonObjectConst>());
  } else
    return false;
  return true;
}

void Server::dispatchOtaData(const QueueMessage &message) {
  if (config_.security == Security::Paired &&
      !connectionPaired(message.connectionHandle)) {
    // The OTA data characteristic needs a paired link; this only guards a
    // product that created it itself without protection.
    publishOtaStatus(
        R"({"stage":"failed","ok":false,"code":"pairing_required"})");
    return;
  }
  if (!hasChannel(config_, CHANNEL_APPLICATION_OTA)) {
    publishOtaStatus(
        R"({"stage":"failed","ok":false,"code":"ota_unavailable"})");
    return;
  }
  Result result;
  if (config_.callbacks.otaDataHandler != nullptr) {
    // A product's own OTA transfer gets frames only from the lease holder.
    if (message.connectionHandle != leaseOwner_ || !leaseHeld())
      result = Result::failure("lease_required",
                               "Hold the control lease to send OTA data");
    else
      result = config_.callbacks.otaDataHandler(message.data, message.length,
                                                config_.context);
  } else if (!otaActive_) {
    result = Result::failure("ota_not_started", "Begin an OTA session first");
  } else if (message.connectionHandle != otaOwner_ ||
             !hasValidLease(otaOwner_, otaLeaseToken_)) {
    result = Result::failure("lease_required", "The OTA control lease expired");
  } else if (message.length < OTA_FRAME_HEADER_BYTES) {
    result = Result::failure("invalid_frame", "OTA frame header is incomplete");
  } else {
    const uint32_t session = readU32(message.data);
    const uint32_t offset = readU32(message.data + 4);
    const uint16_t payloadLength = readU16(message.data + 8);
    const uint32_t expectedCrc = readU32(message.data + 10);
    const uint8_t *payload = message.data + OTA_FRAME_HEADER_BYTES;
    if (payloadLength > OTA_CHUNK_MAX_BYTES ||
        message.length != payloadLength + OTA_FRAME_HEADER_BYTES)
      result = Result::failure("invalid_frame", "OTA frame length is invalid");
    else if (session != otaSession_)
      result = Result::failure("invalid_session", "OTA session does not match");
    else if (offset != otaReceivedSize_)
      result =
          Result::failure("invalid_offset", "OTA frame offset does not match");
    else if (otaReceivedSize_ + payloadLength > otaExpectedSize_)
      result =
          Result::failure("image_too_large", "OTA data exceeds declared size");
    else if (crc32(payload, payloadLength) != expectedCrc)
      result = Result::failure("crc_mismatch", "OTA frame CRC32 did not match");
    else if ((otaUsesIdf_ &&
              esp_ota_write(otaHandle_, payload, payloadLength) != ESP_OK) ||
             (!otaUsesIdf_ && Update.write(const_cast<uint8_t *>(payload),
                                           payloadLength) != payloadLength)) {
      result = abortOta("write_failed", "Flash write failed", false);
    } else if (sha256Update(
                   static_cast<mbedtls_sha256_context *>(otaShaContext_),
                   payload, payloadLength) != 0) {
      result = abortOta("sha_failed", "Could not update SHA-256", false);
    } else {
      otaReceivedSize_ += payloadLength;
      result = Result::success("{\"session\":" + String(otaSession_) +
                               ",\"offset\":" + String(otaReceivedSize_) +
                               ",\"total\":" + String(otaExpectedSize_) + "}");
    }
  }
  JsonDocument status;
  status["stage"] = result.ok ? "progress" : "failed";
  status["ok"] = result.ok;
  if (!result.code.isEmpty())
    status["code"] = result.code;
  if (!result.message.isEmpty())
    status["message"] = result.message;
  if (!result.resultJson.isEmpty()) {
    JsonDocument value;
    if (!deserializeJson(value, result.resultJson))
      status["result"] = value.as<JsonVariantConst>();
  }
  String payload;
  serializeJson(status, payload);
  publishOtaStatus(payload);
}

void Server::clearOtaDocuments() {
  otaProvenance_ = String();
  otaManifest_ = String();
  otaProvenanceTotal_ = 0;
  otaManifestTotal_ = 0;
  otaDocumentsOwner_ = 0xffff;
}

// ota.provenance / ota.manifest: {offset, total, data}. Chunks arrive in
// order; offset 0 starts the document again. Both documents belong to the
// connection that sends them and are dropped when it disconnects.
Result Server::stageOtaDocument(JsonObjectConst request,
                                uint16_t connectionHandle, bool manifest) {
  if (!hasChannel(config_, CHANNEL_APPLICATION_OTA))
    return Result::failure("ota_unavailable", "Direct OTA is unavailable");
  if (otaActive_)
    return Result::failure("busy", "An OTA session is already active");
  JsonVariantConst args = request["args"];
  if (!args["offset"].is<uint32_t>() || !args["total"].is<uint32_t>() ||
      !args["data"].is<JsonString>())
    return Result::failure("invalid_args", "offset, total and data are required");
  const size_t limit =
      manifest ? OTA_MANIFEST_MAX_BYTES : OTA_PROVENANCE_MAX_BYTES;
  const size_t offset = args["offset"].as<uint32_t>();
  const size_t total = args["total"].as<uint32_t>();
  const JsonString data = args["data"].as<JsonString>();
  if (total == 0 || total > limit)
    return Result::failure("invalid_args", manifest
                                               ? "Manifest size is not allowed"
                                               : "Provenance size is not allowed");
  if (data.size() == 0 || offset > total || data.size() > total - offset ||
      strlen(data.c_str()) != data.size())
    return Result::failure("invalid_args", "Chunk data is invalid");

  if (otaDocumentsOwner_ != connectionHandle) {
    if (offset != 0)
      return Result::failure("invalid_offset", "Start the document at offset 0");
    clearOtaDocuments();
    otaDocumentsOwner_ = connectionHandle;
  }
  String &buffer = manifest ? otaManifest_ : otaProvenance_;
  size_t &expected = manifest ? otaManifestTotal_ : otaProvenanceTotal_;
  if (offset == 0) {
    buffer = String();
    expected = 0;
    if (!buffer.reserve(total))
      return Result::failure("out_of_memory", "Could not store the document");
    expected = total;
  } else if (total != expected || offset != buffer.length()) {
    return Result::failure("invalid_offset", "Document chunk is out of order");
  }
  if (!buffer.concat(data.c_str(), data.size()) ||
      buffer.length() != offset + data.size()) {
    buffer = String();
    expected = 0;
    return Result::failure("out_of_memory", "Could not store the document");
  }
  return Result::success(String("{\"document\":\"") +
                         (manifest ? "manifest" : "provenance") +
                         "\",\"received\":" + String(buffer.length()) +
                         ",\"total\":" + String(expected) + "}");
}

// Decides whether ota.begin may install this image: it must be the
// application, or an artifact in the manifest, of a release whose staged
// provenance a trusted key signed for this product and version. `verified`
// is false only for an unsigned image a development build allows.
__attribute__((noinline)) Result
Server::verifyOtaRelease(const String &component, size_t size,
                         const String &sha256, uint16_t connectionHandle,
                         bool &verified) {
  verified = false;
  const bool owned = otaDocumentsOwner_ == connectionHandle;
  if (!owned || otaProvenanceTotal_ == 0 ||
      otaProvenance_.length() != otaProvenanceTotal_) {
    if (RADBLE_ALLOW_UNSIGNED_OTA) {
      Serial.println("[RAD BLE] warning: installing an unsigned image");
      return Result::success();
    }
    return Result::failure("signature_required",
                           "Send the release provenance with ota.provenance "
                           "before ota.begin");
  }

  const OtaVerification &policy = config_.otaVerification;
  const OtaSigningKey *keys =
      policy.keys == nullptr ? RAD_FIRMWARE_SIGNING_KEYS : policy.keys;
  const size_t keyCount =
      policy.keys == nullptr ? RAD_FIRMWARE_SIGNING_KEY_COUNT : policy.keyCount;
  provenance::Claims claims;
  provenance::Check check =
      provenance::verifyToken(otaProvenance_.c_str(), otaProvenance_.length(),
                              keys, keyCount, verifyEs256, claims);
  String deviceType = policy.deviceType == nullptr
                          ? String(config_.identity.deviceType)
                          : String(policy.deviceType);
  deviceType.toLowerCase();
  if (check.ok)
    check = provenance::checkClaims(
        claims, {deviceType.c_str(), policy.hardwareVariant, policy.track,
                 config_.identity.firmwareVersion, policy.allowDowngrade});
  if (check.ok && component == "application") {
    check = provenance::checkApplication(claims, size, sha256.c_str());
  } else if (check.ok) {
    if (otaManifestTotal_ == 0 || otaManifest_.length() != otaManifestTotal_)
      return Result::failure("signature_required",
                             "Send the release manifest with ota.manifest "
                             "before ota.begin");
    uint8_t digest[32];
    if (!sha256Digest(reinterpret_cast<const uint8_t *>(otaManifest_.c_str()),
                      otaManifest_.length(), digest))
      return Result::failure("sha_failed", "Could not hash the manifest");
    check = provenance::checkManifestArtifact(
        claims, component.c_str(), otaManifest_.c_str(),
        otaManifest_.length(), digestHex(digest, sizeof(digest)).c_str(), size,
        sha256.c_str());
  }
  if (!check.ok)
    return Result::failure(check.code, check.message);

  if (config_.callbacks.otaVerifyHandler != nullptr) {
    OtaRelease release{};
    release.component = component.c_str();
    release.keyId = claims.keyId.c_str();
    release.track = claims.track.c_str();
    release.deviceType = claims.deviceType.c_str();
    release.hardwareVariant = claims.hardwareVariant.c_str();
    release.kind = claims.kind.c_str();
    release.version = claims.version.c_str();
    release.buildSha = claims.buildSha.c_str();
    release.sha256 = sha256.c_str();
    release.sizeBytes = size;
    release.provenance = otaProvenance_.c_str();
    const Result product =
        config_.callbacks.otaVerifyHandler(release, config_.context);
    if (!product.ok)
      return product;
  }
  Serial.printf("[RAD BLE] direct OTA release verified %s %s %s (%s)\n",
                claims.deviceType.c_str(), claims.version.c_str(),
                component.c_str(), claims.keyId.c_str());
  verified = true;
  return Result::success();
}

Result Server::beginOta(JsonObjectConst request, uint16_t connectionHandle) {
  if (!hasChannel(config_, CHANNEL_APPLICATION_OTA))
    return Result::failure("ota_unavailable", "Direct OTA is unavailable");
  if (otaActive_)
    return Result::failure("busy", "An OTA session is already active");

  const size_t size = request["args"]["size"] | 0U;
  const String component = request["args"]["component"] | "application";
  String sha256 = request["args"]["sha256"] | "";
  sha256.toLowerCase();
  if (size == 0 || !validSha256(sha256))
    return Result::failure("invalid_args",
                           "size and a SHA-256 digest are required");
  if (component != "application" &&
      !(component == "filesystem" &&
        hasChannel(config_, CHANNEL_FILESYSTEM_OTA)))
    return Result::failure("unsupported_partition",
                           "Direct OTA component is unavailable");

  // Verify the release before the safety handler stops anything or the
  // partition is erased.
  bool verified = false;
  const Result release =
      verifyOtaRelease(component, size, sha256, connectionHandle, verified);
  if (!release.ok) {
    Serial.printf("[RAD BLE] direct OTA refused code=%s\n",
                  release.code.c_str());
    return release;
  }

  if (config_.callbacks.otaSafetyHandler != nullptr) {
    const Result safety = config_.callbacks.otaSafetyHandler(
        true, component.c_str(), config_.context);
    if (!safety.ok)
      return safety;
  }
  bool updateStarted = false;
  if (component == "application") {
    otaPartition_ = esp_ota_get_next_update_partition(nullptr);
    otaUsesIdf_ = otaPartition_ != nullptr && size <= otaPartition_->size &&
                  esp_ota_begin(otaPartition_, size, &otaHandle_) == ESP_OK;
    updateStarted = otaUsesIdf_;
  } else {
    updateStarted = Update.begin(size, U_SPIFFS);
  }
  if (!updateStarted) {
    otaPartition_ = nullptr;
    otaHandle_ = 0;
    otaUsesIdf_ = false;
    if (config_.callbacks.otaSafetyHandler != nullptr)
      config_.callbacks.otaSafetyHandler(false, component.c_str(),
                                         config_.context);
    return Result::failure("begin_failed",
                           "OTA partition rejected the image size");
  }
  otaComponent_ = component;

  otaShaContext_ = malloc(sizeof(mbedtls_sha256_context));
  if (otaShaContext_ == nullptr) {
    if (otaUsesIdf_)
      esp_ota_abort(otaHandle_);
    else
      Update.abort();
    resetOta(true);
    return Result::failure("out_of_memory", "Could not create SHA-256 context");
  }
  auto *shaContext = static_cast<mbedtls_sha256_context *>(otaShaContext_);
  mbedtls_sha256_init(shaContext);
  if (sha256Starts(shaContext) != 0) {
    if (otaUsesIdf_)
      esp_ota_abort(otaHandle_);
    else
      Update.abort();
    resetOta(true);
    return Result::failure("sha_failed", "Could not initialize SHA-256");
  }

  otaActive_ = true;
  otaOwner_ = connectionHandle;
  otaSession_ = esp_random();
  if (otaSession_ == 0)
    otaSession_ = 1;
  otaLeaseToken_ = request["lease"] | 0U;
  otaExpectedSize_ = size;
  otaReceivedSize_ = 0;
  otaExpectedSha256_ = sha256;
  otaVerified_ = verified;
  clearOtaDocuments();
  otaResumeKey_ = esp_random();
  if (otaResumeKey_ == 0)
    otaResumeKey_ = 1;
  const String result =
      "{\"session\":" + String(otaSession_) +
      ",\"offset\":0,\"chunkMax\":480,\"size\":" + String(size) +
      ",\"component\":\"" + component + "\"";
  publishOtaStatus("{\"stage\":\"accepted\",\"ok\":true,\"result\":" + result +
                   "}}");
  Serial.printf("[RAD BLE] direct OTA session %u started (%u bytes)\n",
                static_cast<unsigned>(otaSession_), static_cast<unsigned>(size));
  // Only the owner learns the resume key; ota.resume requires it.
  return Result::success(result + ",\"resumeKey\":" + String(otaResumeKey_) +
                         "}");
}

Result Server::finishOta(JsonObjectConst request, uint16_t connectionHandle) {
  if (!otaActive_)
    return Result::failure("ota_not_started", "Begin an OTA session first");
  const uint32_t session = request["args"]["session"] | 0U;
  if (connectionHandle != otaOwner_ || session != otaSession_)
    return Result::failure("invalid_session", "OTA session does not match");
  if (otaReceivedSize_ != otaExpectedSize_)
    return Result::failure("incomplete_image", "OTA image is incomplete");

  uint8_t digest[32];
  if (sha256Finish(static_cast<mbedtls_sha256_context *>(otaShaContext_),
                   digest) != 0)
    return abortOta("sha_failed", "Could not finalize SHA-256", false);
  const String actualSha256 = digestHex(digest, sizeof(digest));
  if (actualSha256 != otaExpectedSha256_)
    return abortOta("sha_mismatch", "OTA image SHA-256 did not match", false);
  // ota.begin bound otaExpectedSha256_ to the signed release.
  if (!RADBLE_ALLOW_UNSIGNED_OTA && !otaVerified_)
    return abortOta("signature_required", "OTA image is not a verified release",
                    false);
  if (otaUsesIdf_) {
    const esp_ota_handle_t completedHandle = otaHandle_;
    otaHandle_ = 0;
    if (esp_ota_end(completedHandle) != ESP_OK ||
        esp_ota_set_boot_partition(otaPartition_) != ESP_OK) {
      return abortOta("verify_failed", "OTA image validation failed", false);
    }
  } else if (!Update.end(false)) {
    return abortOta("verify_failed", "OTA image validation failed", false);
  }

  const size_t completedSize = otaReceivedSize_;
  const String completedComponent = otaComponent_;
  resetOta(true);
  const String result = "{\"size\":" + String(completedSize) +
                        ",\"sha256\":\"" + actualSha256 +
                        "\",\"component\":\"" + completedComponent + "\"}";
  publishOtaStatus("{\"stage\":\"completed\",\"ok\":true,\"result\":" + result +
                   "}");
  xTaskCreate(restartAfterOta, "rad-ble-restart", 2048, nullptr, 1, nullptr);
  return Result::success(result);
}

Result Server::abortOta(const char *code, const char *message,
                        bool publishStatus) {
  const bool wasActive = otaActive_ || otaHandle_ != 0 || Update.isRunning() ||
                         otaShaContext_ != nullptr;
  if (otaHandle_ != 0)
    esp_ota_abort(otaHandle_);
  if (!otaUsesIdf_ && (otaActive_ || Update.isRunning()))
    Update.abort();
  resetOta(wasActive);
  if (publishStatus) {
    JsonDocument status;
    status["stage"] = "failed";
    status["ok"] = false;
    status["code"] = code;
    status["message"] = message;
    String payload;
    serializeJson(status, payload);
    publishOtaStatus(payload);
  }
  return Result::failure(code, message);
}

void Server::resetOta(bool restoreSafety) {
  if (otaShaContext_ != nullptr) {
    auto *shaContext = static_cast<mbedtls_sha256_context *>(otaShaContext_);
    mbedtls_sha256_free(shaContext);
    free(otaShaContext_);
    otaShaContext_ = nullptr;
  }
  otaActive_ = false;
  otaOwner_ = 0xffff;
  otaSession_ = 0;
  otaLeaseToken_ = 0;
  otaExpectedSize_ = 0;
  otaReceivedSize_ = 0;
  otaExpectedSha256_.clear();
  otaVerified_ = false;
  otaPartition_ = nullptr;
  otaHandle_ = 0;
  otaUsesIdf_ = false;
  otaResumeExpiresAt_ = 0;
  otaResumeKey_ = 0;
  if (restoreSafety && config_.callbacks.otaSafetyHandler != nullptr)
    config_.callbacks.otaSafetyHandler(false, otaComponent_.c_str(),
                                       config_.context);
  otaComponent_.clear();
}

bool Server::operationIsReadOnly(const String &operation) const {
  return guard::operationIsReadOnly(operation.c_str());
}

bool Server::streamSurfaceFor(const String &path, Surface &surface) const {
  String category = path;
  const int separator = category.indexOf('.');
  if (separator >= 0)
    category = category.substring(0, separator);
  if (category == "state")
    surface = Surface::State;
  else if (category == "essential")
    surface = Surface::Essential;
  else if (category == "button")
    surface = Surface::Button;
  else if (category == "encoder")
    surface = Surface::Encoder;
  else if (category == "imu")
    surface = Surface::Imu;
  else if (category == "power")
    surface = Surface::Power;
  else if (category == "analog")
    surface = Surface::Analog;
  else if (category == "magnetic")
    surface = Surface::Magnetic;
  else if (category == "motion")
    surface = Surface::Motion;
  else if (category == "lockbox" || category == "session")
    surface = Surface::Motion;
  else if (category == "connectivity")
    surface = Surface::Connectivity;
  else if (category == "indicator")
    surface = Surface::Indicator;
  else if (category == "haptic")
    surface = Surface::Haptic;
  else if (category == "audio")
    surface = Surface::Audio;
  else if (category == "display")
    surface = Surface::Display;
  else
    return false;
  // Product services may intentionally omit the optional convenience
  // characteristics (OSSM keeps legacy suffixes 3000/3010/4000). The
  // canonical stream characteristic still obtains samples through the
  // configured surface snapshot.
  return streamCharacteristic_ != nullptr ||
         surfaces_[static_cast<size_t>(surface)] != nullptr;
}

Result Server::configureStream(JsonObjectConst request) {
  const String operation = request["op"] | "";
  if (operation == "stream.stop") {
    const uint8_t stoppedId = streamId_;
    streamActive_ = false;
    streamRateHz_ = 0;
    return Result::success("{\"streamId\":" + String(stoppedId) +
                           ",\"stopped\":true}");
  }

  if (operation == "stream.update" && !streamActive_)
    return Result::failure("invalid_state", "No sensor stream is active");

  String path = request["path"] | "";
  if (path.isEmpty())
    path = request["args"]["path"] | "";
  Surface requestedSurface = streamSurface_;
  if (!path.isEmpty()) {
    bool catalogedStream = false;
    for (size_t index = 0; index < config_.resourceCount; ++index) {
      if (path == config_.resources[index].path &&
          (config_.resources[index].flags & RESOURCE_STREAMABLE) != 0) {
        catalogedStream = true;
        break;
      }
    }
    if (!catalogedStream || !streamSurfaceFor(path, requestedSurface))
      return Result::failure("unknown_path", "Path is not streamable");
  }
  if (operation == "stream.start" && path.isEmpty())
    return Result::failure("invalid_value", "A stream path is required");

  uint16_t rateHz = request["args"]["rateHz"] | streamRateHz_;
  if (rateHz == 0)
    rateHz = 10;
  rateHz =
      constrain(rateHz, static_cast<uint16_t>(1), static_cast<uint16_t>(100));
  if (config_.callbacks.streamSafetyHandler != nullptr) {
    const Result safety = config_.callbacks.streamSafetyHandler(
        path.c_str(), rateHz, config_.context);
    if (!safety.ok)
      return safety;
  }
  streamSurface_ = requestedSurface;
  streamRateHz_ = rateHz;
  streamBatchSize_ = 1;
  if (!streamActive_) {
    streamId_ = static_cast<uint8_t>((esp_random() % 255U) + 1U);
    streamSequence_ = 0;
    streamDropped_ = 0;
  }
  streamActive_ = true;
  nextStreamAt_ = millis();
  const String result = "{\"streamId\":" + String(streamId_) + ",\"path\":\"" +
                        path + "\",\"surface\":\"" +
                        surfaceName(streamSurface_) +
                        "\",\"rateHz\":" + String(streamRateHz_) +
                        ",\"batchSize\":1,\"encoding\":\"json-v1\"}";
  return Result::success(result);
}

Result Server::handleWifi(JsonObjectConst request) {
  if ((config_.capabilities & CAP_CONNECTIVITY) == 0)
    return Result::failure("unsupported", "Wi-Fi control is unavailable");
  const String operation = request["op"] | "";
  const JsonObjectConst args = request["args"].as<JsonObjectConst>();
  if (operation == "wifi.scan") {
    if (WiFi.scanComplete() == WIFI_SCAN_RUNNING)
      return Result::success(R"({"running":true})");
    WiFi.scanDelete();
    const bool staEnabled = WiFi.enableSTA(true);
    Serial.printf("[RAD BLE] wifi scan radio sta=%u mode=%u\n",
                  staEnabled ? 1U : 0U, static_cast<unsigned>(WiFi.getMode()));
    if (!staEnabled)
      return Result::failure("network_failed",
                             "Could not enable the Wi-Fi scan radio");
    const bool autoReconnect = WiFi.getAutoReconnect();
    WiFi.setAutoReconnect(false);
    WiFi.disconnect(false, false);
    vTaskDelay(pdMS_TO_TICKS(100));
    auto restoreWifi = [autoReconnect]() {
      WiFi.setAutoReconnect(autoReconnect);
      WiFi.reconnect();
    };

    constexpr size_t kMinimumScanBlockBytes = 6U * 1024U;
    constexpr uint8_t kLastWifiChannel = 13;
    String ssids[4];
    int32_t rssis[4] = {INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN};
    bool secure[4] = {false, false, false, false};
    size_t stored = 0;
    int total = 0;
    bool scanned = false;
    bool partial = false;
    bool memoryBlocked = false;

    for (uint8_t channel = 1; channel <= kLastWifiChannel; ++channel) {
      const size_t freeHeap = heap_caps_get_free_size(MALLOC_CAP_8BIT);
      const size_t largestBlock =
          heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
      Serial.printf("[RAD BLE] wifi scan preflight channel=%u free=%u "
                    "largest=%u minimum=%u\n",
                    static_cast<unsigned>(channel),
                    static_cast<unsigned>(freeHeap),
                    static_cast<unsigned>(largestBlock),
                    static_cast<unsigned>(kMinimumScanBlockBytes));
      if (largestBlock < kMinimumScanBlockBytes) {
        memoryBlocked = true;
        partial = scanned;
        break;
      }

      // Arduino allocates one result array when a scan completes. Scan
      // one channel at a time so that allocation stays bounded even on
      // memory-constrained ESP32 controllers.
      const int count = WiFi.scanNetworks(false, true, false, 120, channel);
      if (count == WIFI_SCAN_FAILED)
        continue;
      scanned = true;
      total += count;
      for (int index = 0; index < count; ++index) {
        const int32_t rssi = WiFi.RSSI(index);
        size_t slot = stored;
        if (stored < 4) {
          ++stored;
        } else {
          slot = 0;
          for (size_t candidate = 1; candidate < 4; ++candidate) {
            if (rssis[candidate] < rssis[slot])
              slot = candidate;
          }
          if (rssi <= rssis[slot])
            continue;
        }
        ssids[slot] = WiFi.SSID(index);
        rssis[slot] = rssi;
        secure[slot] = WiFi.encryptionType(index) != WIFI_AUTH_OPEN;
      }
      WiFi.scanDelete();
    }
    if (!scanned) {
      restoreWifi();
      return Result::failure(
          memoryBlocked ? "resource_unavailable" : "network_failed",
          memoryBlocked ? "Wi-Fi scan requires a larger contiguous heap block"
                        : "Could not complete Wi-Fi scan");
    }

    JsonDocument document;
    document["running"] = false;
    document["count"] = total;
    if (partial)
      document["partial"] = true;
    JsonArray networks = document["networks"].to<JsonArray>();
    for (size_t index = 0; index < stored; ++index) {
      JsonObject network = networks.add<JsonObject>();
      network["ssid"] = ssids[index];
      network["rssi"] = rssis[index];
      network["secure"] = secure[index];
    }
    String output;
    serializeJson(document, output);
    restoreWifi();
    return Result::success(output);
  }
  if (operation == "wifi.forget") {
    if (!WiFi.disconnect(true, true))
      return Result::failure("storage_failed",
                             "Could not forget Wi-Fi credentials");
    return Result::success(R"({"forgotten":true})");
  }
  const String ssid = args["ssid"] | "";
  const String password = args["password"] | "";
  if (ssid.isEmpty() || ssid.length() > 32 || password.length() > 63)
    return Result::failure("invalid_value",
                           "Wi-Fi credential lengths are invalid");
  WiFi.begin(ssid.c_str(), password.c_str());
  return Result::success(R"({"requested":true})");
}

// A lease past its end stays until the renewal its holder sent in time has had
// its turn, however long the requests before it take. So does a lease its
// holder gives back in time. No other request holds up the end: a client that
// went quiet can't put off its stop with the requests it left behind.
bool Server::leaseHeld() const {
  return leaseOwner_ != 0xffff &&
         (leaseRequests_ != 0 || !deadlinePassed(millis(), leaseExpiresAt_));
}

void Server::finishLeaseRequest() {
  const auto critical = ble_npl_hw_enter_critical();
  --leaseRequests_;
  ble_npl_hw_exit_critical(critical);
}

bool Server::hasValidLease(uint16_t connectionHandle, uint32_t token) const {
  return leaseOwner_ == connectionHandle && token != 0 &&
         token == leaseToken_ && leaseHeld();
}

void Server::expireLease() {
  if (leaseOwner_ != 0xffff && !leaseHeld()) {
    if (otaActive_ && otaOwner_ == leaseOwner_)
      abortOta("lease_expired", "The OTA control lease expired");
    streamActive_ = false;
    streamRateHz_ = 0;
    releaseLeaseOutputs();
    if (leaseStopsOnExpiry_)
      config_.callbacks.leaseStopHandler(leaseOwner_, config_.context);
    leaseOwner_ = 0xffff;
    leaseToken_ = 0;
    leaseExpiresAt_ = 0;
    publishEvent(R"({"event":"control.lease.expired"})");
  }
}

void Server::releaseLeaseOutputs() {
  if (config_.callbacks.leaseReleaseHandler != nullptr)
    config_.callbacks.leaseReleaseHandler(config_.context);
}

void Server::expireOtaResume() {
  if (otaActive_ && otaOwner_ == 0xffff && otaResumeExpiresAt_ != 0 &&
      deadlinePassed(millis(), otaResumeExpiresAt_))
    abortOta("resume_timeout", "The OTA resume window expired");
}

// Runs on the NimBLE host task. The event is published by the server task.
void Server::onConnect(uint16_t connectionHandle) {
  {
    const auto critical = ble_npl_hw_enter_critical();
    connections_.add(connectionHandle, millis());
    ble_npl_hw_exit_critical(critical);
  }
  if (!postControl(connectionHandle, CONTROL_CONNECT) && running_)
    Serial.println("[RAD BLE] connect event dropped: control queue full");
}

// Runs on the NimBLE host task. Queued requests from this connection are
// discarded at once (their session closes here) and the lease holder's
// outputs stop at once; the lease, OTA and stream state is then changed on
// the server task, which may be inside a handler for this connection now.
void Server::onDisconnect(uint16_t connectionHandle) {
  const auto critical = ble_npl_hw_enter_critical();
  responseSessions_.close(connectionHandle);
  ble_npl_hw_exit_critical(critical);
  {
    const auto pairingCritical = ble_npl_hw_enter_critical();
    const auto seen = connections_.snapshot();
    connections_.remove(connectionHandle);
    ble_npl_hw_exit_critical(pairingCritical);
    // A code on screen belonged to this connection when no other unpaired
    // connection could have asked for it.
    if (config_.security == Security::Paired &&
        pairingWindow_.passkeyShown() &&
        decltype(connections_)::otherUnpaired(
            seen, connectionHandle,
            [this](uint16_t handle) { return connectionPaired(handle); }) ==
            0) {
      pairingWindow_.clearPasskey();
      Serial.println("[RAD BLE] pairing ended: client disconnected");
      if (config_.pairing.pairingFinished != nullptr)
        config_.pairing.pairingFinished(false, config_.context);
    }
  }
  onStateSubscribe(connectionHandle, 0);
  // The server task frees the staged documents (runTimers).
  if (otaDocumentsOwner_ == connectionHandle)
    otaDocumentsOwner_ = 0xffff;
  if (leaseOwner_ == connectionHandle)
    releaseLeaseOutputs();
  if (postControl(connectionHandle, CONTROL_DISCONNECT))
    return;
  // No server task to hand over to (not started, stopped, or the control
  // queue is full): apply it here, as earlier versions always did.
  handleDisconnect(connectionHandle);
}

void Server::handleDisconnect(uint16_t connectionHandle) {
  if (otaActive_ && otaOwner_ == connectionHandle) {
    otaOwner_ = 0xffff;
    otaLeaseToken_ = 0;
    otaResumeExpiresAt_ = millis() + 60000U;
    // The resume key went only to the owner; the session number is not
    // published here.
    publishOtaStatus("{\"stage\":\"paused\",\"ok\":true,"
                     "\"result\":{\"offset\":" +
                     String(otaReceivedSize_) + ",\"resumeTtlMs\":60000}}");
  }
  if (leaseOwner_ == connectionHandle) {
    // Again on this task: a handler that was running for this connection
    // when it dropped may have set outputs after the host task stopped them.
    streamActive_ = false;
    streamRateHz_ = 0;
    releaseLeaseOutputs();
    leaseOwner_ = 0xffff;
    leaseToken_ = 0;
    leaseExpiresAt_ = 0;
  }
  // The next client must not read this client's last reply.
  if (responseValueConnection_ == connectionHandle)
    resetResponseValue();
}

void Server::resetResponseValue() {
  static constexpr char ready[] =
      R"({"v":1,"id":0,"stage":"completed","ok":true,"result":{"ready":true}})";
  responseValueConnection_ = BLE_HS_CONN_HANDLE_NONE;
  if (responseCharacteristic_ != nullptr)
    renewValue(responseCharacteristic_,
               reinterpret_cast<const uint8_t *>(ready), sizeof(ready) - 1);
}

void Server::onStateSubscribe(uint16_t connectionHandle, uint16_t subValue) {
  if (config_.callbacks.readSnapshotHandler == nullptr ||
      connectionHandle == BLE_HS_CONN_HANDLE_NONE)
    return;
  // State notifications go to each subscriber directly, past NimBLE's own
  // subscription check, so only a paired link may subscribe.
  if ((subValue & 1U) != 0 && config_.security == Security::Paired &&
      !connectionPaired(connectionHandle))
    subValue = 0;
  const auto critical = ble_npl_hw_enter_critical();
  for (auto &handle : stateSubscribers_)
    if (handle == connectionHandle)
      handle = BLE_HS_CONN_HANDLE_NONE;
  if (subValue & 1U) {
    for (auto &handle : stateSubscribers_)
      if (handle == BLE_HS_CONN_HANDLE_NONE) {
        handle = connectionHandle;
        break;
      }
  }
  ble_npl_hw_exit_critical(critical);
}

void Server::publishStateNotification(const String &payload) {
  auto *characteristic = surfaces_[static_cast<size_t>(Surface::State)];
  if (characteristic == nullptr || server_ == nullptr ||
      server_->getConnectedCount() == 0 || characteristic->getHandle() == 0 ||
      payload.isEmpty() || payload.length() > MAX_MESSAGE_BYTES)
    return;
  const auto critical = ble_npl_hw_enter_critical();
  const auto subscribers = stateSubscribers_;
  ble_npl_hw_exit_critical(critical);
  for (const auto handle : subscribers)
    if (handle != BLE_HS_CONN_HANDLE_NONE)
      characteristic->notify(reinterpret_cast<const uint8_t *>(payload.c_str()),
                             payload.length(), handle);
}

// Stores a value clients may be reading at this moment. After begin(), use
// this or value::renew for every value; never NimBLE's own setValue (see
// RadBleValue.h).
void Server::renewValue(NimBLECharacteristic *characteristic,
                        const uint8_t *data, size_t length) {
  value::renew<ValueLock>(*characteristic, data, length, valueRoom_);
}

void Server::renewValue(NimBLECharacteristic *characteristic,
                        const String &text) {
  renewValue(characteristic, reinterpret_cast<const uint8_t *>(text.c_str()),
             text.length());
}

// A text longer than a message can't be stored or sent, so clients keep the
// one before. The log says so, because nothing else does.
bool Server::fitsMessage(size_t slot, const char *name, size_t length) {
  if (length <= MAX_MESSAGE_BYTES)
    return true;
  if (oversizeLog_.newLongest(slot, length))
    Serial.printf("[RAD BLE] warning: %s not sent, %u bytes are more than the "
                  "%u of a message\n",
                  name, static_cast<unsigned>(length),
                  static_cast<unsigned>(MAX_MESSAGE_BYTES));
  return false;
}

void Server::publishEvent(const String &eventJson) {
  if (eventCharacteristic_ == nullptr ||
      !fitsMessage(EVENT_LOG_SLOT, "event", eventJson.length()))
    return;
  renewValue(eventCharacteristic_, eventJson);
  eventCharacteristic_->notify();
  if (VERBOSE_LOG)
    Serial.printf("[RAD BLE] event %s\n", eventJson.c_str());
}

void Server::publishStream(const uint8_t *data, size_t length) {
  if (streamCharacteristic_ == nullptr || data == nullptr ||
      length > MAX_MESSAGE_BYTES)
    return;
  renewValue(streamCharacteristic_, data, length);
  streamCharacteristic_->notify();
}

void Server::publishOtaStatus(const String &statusJson) {
  if (otaStatusCharacteristic_ == nullptr ||
      !fitsMessage(OTA_STATUS_LOG_SLOT, "ota status", statusJson.length()))
    return;
  renewValue(otaStatusCharacteristic_, statusJson);
  otaStatusCharacteristic_->notify();
  // Status text is built by this library (no client text, no resume key).
  // Per-frame progress is left out: one line per 480-byte frame keeps the
  // UART busy on the task that serves stop and lease commands.
  if (VERBOSE_LOG || !statusJson.startsWith(R"({"stage":"progress")"))
    Serial.printf("[RAD BLE] ota %s\n", statusJson.c_str());
}

void Server::refreshSnapshots() {
  lastRefreshAt_ = millis();
  for (size_t index = 0; index < static_cast<size_t>(Surface::Count); ++index) {
    auto *characteristic = surfaces_[index];
    if (characteristic == nullptr)
      continue;
    const String deviceValue = config_.callbacks.snapshotHandler(
        static_cast<Surface>(index), config_.context);
    if (deviceValue.isEmpty())
      continue;
    if (index == static_cast<size_t>(Surface::State)) {
      refreshState(characteristic, deviceValue);
      continue;
    }
    if (!fitsMessage(index, surfaceName(static_cast<Surface>(index)),
                     deviceValue.length()))
      continue;
    const auto previous = characteristic->getValue();
    if (previous.size() == deviceValue.length() &&
        memcmp(previous.data(), deviceValue.c_str(), deviceValue.length()) == 0)
      continue;
    value::renew<ValueLock>(
        *characteristic, reinterpret_cast<const uint8_t *>(deviceValue.c_str()),
        deviceValue.length(), previous.capacity());
    if (server_ != nullptr && server_->getConnectedCount() > 0 &&
        characteristic->getHandle() != 0)
      characteristic->notify();

    if (index == static_cast<size_t>(Surface::Power) &&
        batteryCharacteristic_ != nullptr) {
      JsonDocument power;
      if (!deserializeJson(power, deviceValue)) {
        int percent = 0;
        if (!power["percent"].isNull())
          percent = power["percent"].as<int>();
        else if (!power["batteryPercent"].isNull())
          percent = power["batteryPercent"].as<int>();
        percent = constrain(percent, 0, 100);
        const uint8_t level = static_cast<uint8_t>(percent);
        const auto prior = batteryCharacteristic_->getValue();
        if (prior.size() != 1 || prior[0] != level) {
          value::renew<ValueLock>(*batteryCharacteristic_, &level, 1,
                                  prior.capacity());
          if (server_ != nullptr && server_->getConnectedCount() > 0 &&
              batteryCharacteristic_->getHandle() != 0)
            batteryCharacteristic_->notify();
        }
      }
    }
  }
}

// The value clients read and the notification carry a clock and the time left
// on the lease, so they differ every time they are built. They are built when
// the product's state or the lease changed, and once per heartbeat.
void Server::refreshState(NimBLECharacteristic *characteristic,
                          const String &deviceValue) {
  const bool changed = deviceValue != lastDeviceStateSnapshot_;
  if (changed) {
    String previousState;
    String nextState;
    JsonDocument previous;
    JsonDocument next;
    if (!deserializeJson(previous, lastDeviceStateSnapshot_))
      previousState = previous["state"] | "";
    if (!deserializeJson(next, deviceValue))
      nextState = next["state"] | "";
    ++stateSequence_;
    lastDeviceStateSnapshot_ = deviceValue;
    if (!previousState.isEmpty() && previousState != nextState) {
      JsonDocument event;
      event["event"] = "state.changed";
      event["stateBefore"] = previousState;
      event["stateAfter"] = nextState;
      event["sequence"] = stateSequence_;
      String eventPayload;
      serializeJson(event, eventPayload);
      publishEvent(eventPayload);
    }
  }

  const bool separateRead = config_.callbacks.readSnapshotHandler != nullptr;
  String readState;
  if (separateRead) {
    readState = config_.callbacks.readSnapshotHandler(Surface::State,
                                                      config_.context);
    if (readState.isEmpty())
      return;
  }
  const uint32_t readHash =
      guard::textHash(readState.c_str(), readState.length());
  if (!stateRefresh_.due(millis(), changed, leaseHeld(), readHash))
    return;

  constexpr size_t slot = static_cast<size_t>(Surface::State);
  const String value = stateSnapshotJson(deviceValue);
  if (!fitsMessage(slot, "state", value.length()))
    return;
  if (separateRead) {
    readState = stateSnapshotJson(readState);
    if (!fitsMessage(slot, "state", readState.length()))
      return;
  }
  renewValue(characteristic, separateRead ? readState : value);
  if (server_ == nullptr || server_->getConnectedCount() == 0 ||
      characteristic->getHandle() == 0)
    return;
  if (separateRead)
    publishStateNotification(value);
  else
    characteristic->notify();
}

void Server::publishScheduledStream() {
  if (!streamActive_ || streamCharacteristic_ == nullptr ||
      streamRateHz_ == 0 || !deadlinePassed(millis(), nextStreamAt_))
    return;
  const uint32_t interval = max(10U, 1000U / streamRateHz_);
  nextStreamAt_ = millis() + interval;
  const String sample =
      config_.callbacks.snapshotHandler(streamSurface_, config_.context);
  if (sample.isEmpty() ||
      sample.length() + STREAM_HEADER_BYTES > MAX_MESSAGE_BYTES) {
    ++streamDropped_;
    return;
  }
  uint8_t frame[MAX_MESSAGE_BYTES]{};
  frame[0] = PROTOCOL_VERSION;
  frame[1] = streamId_;
  writeU16(frame + 2, 1U); // bit 0: UTF-8 JSON payload
  writeU16(frame + 4, 1U);
  writeU16(frame + 6, static_cast<uint16_t>(sample.length()));
  writeU32(frame + 8, streamSequence_++);
  writeU32(frame + 12, millis());
  writeU32(frame + 16, streamDropped_);
  memcpy(frame + STREAM_HEADER_BYTES, sample.c_str(), sample.length());
  renewValue(streamCharacteristic_, frame,
             STREAM_HEADER_BYTES + sample.length());
  if (!streamCharacteristic_->notify())
    ++streamDropped_;
}

String Server::stateSnapshotJson(const String &deviceSnapshot) {
  JsonDocument device;
  JsonDocument output;
  if (!deserializeJson(device, deviceSnapshot)) {
    const JsonObjectConst object = device.as<JsonObjectConst>();
    for (JsonPairConst pair : object)
      output[pair.key()] = pair.value();
    if (output["state"].isNull())
      output["state"] = "unknown";
  } else {
    output["state"] = "unknown";
  }
  output["v"] = PROTOCOL_VERSION;
  output["sequence"] = stateSequence_;
  output["uptimeMs"] = millis();
  output["activeOperation"] = activeOperation_;
  // Whether a lease is held, not by which connection: state goes to every
  // subscriber.
  JsonObject lease = output["lease"].to<JsonObject>();
  lease["active"] = leaseHeld();
  if (lease["active"].as<bool>()) {
    const uint32_t now = millis();
    lease["expiresInMs"] =
        deadlinePassed(now, leaseExpiresAt_) ? 0U : leaseExpiresAt_ - now;
  }
  String value;
  serializeJson(output, value);
  return value;
}

String Server::currentStateName() const {
  const String snapshot =
      config_.callbacks.snapshotHandler(Surface::State, config_.context);
  JsonDocument document;
  if (deserializeJson(document, snapshot) == DeserializationError::Ok)
    return document["state"] | "";
  return "";
}

String Server::protocolInfoJson(bool compact) const {
  JsonDocument document;
  document["protocol"] = "rad-ble";
  document["version"] = PROTOCOL_VERSION;
  document["libraryVersion"] = LIBRARY_VERSION;
  document["deviceType"] = config_.identity.deviceType;
  document["serviceUuid"] = config_.identity.serviceUuid;
  document["security"] = securityName(config_.security);
  document["directOta"] = hasChannel(config_, CHANNEL_APPLICATION_OTA);
  document["directFilesystemOta"] = hasChannel(config_, CHANNEL_FILESYSTEM_OTA);
  document["channels"] = config_.channels;
  if (!compact) {
    // Name, firmware, build, hardware, and flash size live on the dedicated
    // Device Identity characteristic. Keeping duplicate identity fields out of
    // Protocol Info guarantees the complete document fits in one ATT value.
    document["maxMtu"] = 512;
    document["maxMessageBytes"] = MAX_MESSAGE_BYTES;
    document["stateHeartbeatMs"] = guard::STATE_HEARTBEAT_MS;
    document["essentialState"] = "2010";
    document["otaResumeTtlMs"] = 60000;
    document["streamHeaderBytes"] = STREAM_HEADER_BYTES;
  }
  uint32_t capabilityHash = 2166136261U;
  for (size_t index = 0; index < config_.resourceCount; ++index) {
    const Resource &resource = config_.resources[index];
    for (const char *cursor = resource.path; cursor != nullptr && *cursor;
         ++cursor) {
      capabilityHash ^= static_cast<uint8_t>(*cursor);
      capabilityHash *= 16777619U;
    }
    capabilityHash ^= resource.flags;
    capabilityHash *= 16777619U;
  }
  char hash[9];
  snprintf(hash, sizeof(hash), "%08lx",
           static_cast<unsigned long>(capabilityHash));
  document["capabilityHash"] = hash;
  JsonArray capabilities = document["capabilities"].to<JsonArray>();
  for (uint8_t bit = 0; bit < 13; ++bit) {
    if (config_.capabilities & (1UL << bit))
      capabilities.add(capabilityName(bit));
  }
  String output;
  serializeJson(document, output);
  return output;
}

String Server::catalogPageJson(size_t page, size_t pageSize) const {
  JsonDocument document;
  document["page"] = page;
  document["pageSize"] = pageSize;
  document["total"] = config_.resourceCount;
  document["pages"] = (config_.resourceCount + pageSize - 1) / pageSize;
  JsonArray resources = document["resources"].to<JsonArray>();
  const size_t begin = page * pageSize;
  const size_t end = min(begin + pageSize, config_.resourceCount);
  for (size_t index = begin; index < end; ++index) {
    const Resource &resource = config_.resources[index];
    JsonObject item = resources.add<JsonObject>();
    item["id"] = resource.id;
    item["path"] = resource.path;
    item["category"] = resource.category;
    item["type"] = resource.valueType;
    if (resource.units != nullptr && resource.units[0] != '\0')
      item["units"] = resource.units;
    item["readable"] = (resource.flags & RESOURCE_READABLE) != 0;
    item["writable"] = (resource.flags & RESOURCE_WRITABLE) != 0;
    item["streamable"] = (resource.flags & RESOURCE_STREAMABLE) != 0;
    item["persistent"] = (resource.flags & RESOURCE_PERSISTENT) != 0;
    item["leaseRequired"] = (resource.flags & RESOURCE_LEASE_REQUIRED) != 0;
    item["safetyCritical"] = (resource.flags & RESOURCE_SAFETY_CRITICAL) != 0;
    item["available"] = (resource.flags & RESOURCE_AVAILABLE) != 0;
    if (resource.constraintsJson != nullptr &&
        resource.constraintsJson[0] != '\0') {
      JsonDocument constraints;
      if (!deserializeJson(constraints, resource.constraintsJson))
        item["constraints"] = constraints.as<JsonVariantConst>();
    }
  }
  String output;
  serializeJson(document, output);
  return output;
}

uint32_t Server::responseSession(uint16_t handle, bool create) {
  const auto critical = ble_npl_hw_enter_critical();
  const auto session = responseSessions_.get(handle, create);
  ble_npl_hw_exit_critical(critical);
  return session;
}

bool Server::replayResponse(uint16_t handle, uint32_t id) {
  const String *cached = responseCache_.lookup(currentResponseSession_, id);
  if (!cached) return false;
  if (cached->isEmpty()) {
    response::encode(responseFrame_, {id, "failed", false, "resource_unavailable",
                                     "Original response unavailable", "", "", ""});
    sendSerialized(handle, responseFrame_.bytes);
  } else {
    sendSerialized(handle, *cached);
  }
  return true;
}

void Server::sendStage(uint16_t handle, uint32_t id, const char *stage, bool ok,
                       response::Text code, response::Text message,
                       response::Text result, response::Text before,
                       response::Text after, bool confidential) {
  const char *wireError = response::encode(
      responseFrame_, {id, stage, ok, code, message, result, before, after});
  // "accepted" is informational; under back-pressure it gives way first.
  sendSerialized(handle, responseFrame_.bytes, strcmp(stage, "accepted") == 0,
                 confidential);
  if (strcmp(stage, "completed") == 0 || strcmp(stage, "failed") == 0) {
    // No other request is dispatched by this task during indication retries.
    // Give the transport its first chance at memory before retaining a copy.
    if (id && !responseCache_.lookup(currentResponseSession_, id))
      responseCache_.remember(currentResponseSession_, id, responseFrame_,
                              !confidential);
    const char *wireCode = wireError ? wireError : code.data;
    if (!wireCode || !wireCode[0])
      wireCode = ok ? "ok" : "";
    Serial.printf("[RAD BLE] terminal id=%lu stage=%s ok=%u code=%s\n",
                  static_cast<unsigned long>(id), wireError ? "failed" : stage,
                  !wireError && ok ? 1U : 0U, wireCode);
  }
}

#ifdef RADBLE_VERBOSE_LOG
// Full responses only in verbose builds, with lease tokens, resume keys and
// keys a product hands over masked: serial logs end up in pull requests and
// support cases.
__attribute__((noinline)) static void logResponse(response::Text payload) {
  char redacted[MAX_MESSAGE_BYTES + 1];
  guard::redactSecrets(payload.data, payload.size, redacted, sizeof(redacted));
  Serial.printf("[RAD BLE] response %s\n", redacted);
}
#endif

void Server::sendSerialized(uint16_t connectionHandle, response::Text payload,
                            bool optional, bool confidential) {
  if (!responseCharacteristic_ || responseSession(connectionHandle) != currentResponseSession_)
    return;
  const auto *bytes = reinterpret_cast<const uint8_t *>(payload.data);
  // Every paired client can read the response value; a confidential response
  // goes out as an indication to its own connection only.
  if (confidential) {
    resetResponseValue();
  } else {
    renewValue(responseCharacteristic_, bytes, payload.size);
    responseValueConnection_ = connectionHandle;
  }
  // NimBLE permits only one outstanding indication per connection. A
  // mutation can emit accepted and completed back-to-back, and independent
  // clients may pipeline requests, so wait briefly for the preceding
  // acknowledgement instead of silently dropping the correlated result.
  // The wait is bounded (guard::indicationAttempts): a connection that let a
  // response time out gets one attempt until it confirms again, so a client
  // that stops confirming cannot hold this task for long.
  const uint32_t session = currentResponseSession_;
  const uint16_t attempts =
      guard::indicationAttempts(optional, stalledSessions_.contains(session));
  bool delivered = false;
  for (uint16_t attempt = 0; attempt < attempts; ++attempt) {
    if (responseSession(connectionHandle) != session) return;
    if (responseCharacteristic_->indicate(bytes, payload.size, connectionHandle)) {
      delivered = true;
      break;
    }
    if (attempt + 1 < attempts)
      vTaskDelay(pdMS_TO_TICKS(guard::INDICATION_RETRY_MS));
  }
  if (delivered) {
    stalledSessions_.clear(session);
  } else {
    stalledSessions_.mark(session);
    Serial.printf("[RAD BLE] response delivery %s for connection %u\n",
                  optional ? "skipped" : "timed out", connectionHandle);
  }
#ifdef RADBLE_VERBOSE_LOG
  logResponse(payload);
#endif
}

// Pairing (Security::Paired). The window, the code on screen and the grace
// period follow RadBlePairing.h; this applies them to NimBLE.

bool Server::connectionPaired(uint16_t connectionHandle) const {
  if (connectionHandle == BLE_HS_CONN_HANDLE_NONE)
    return false;
  ble_gap_conn_desc description{};
  if (ble_gap_conn_find(connectionHandle, &description) != 0)
    return false;
  return pairing::isPaired(
      {description.sec_state.encrypted == 1,
       description.sec_state.authenticated == 1,
       description.sec_state.bonded == 1,
       static_cast<uint8_t>(description.sec_state.key_size)});
}

// NimBLE reads these at each pairing request. Inside the window the device
// displays a code for the client to type (passkey entry) and keeps the
// result. Outside it the device has no input or output, so a pairing can only
// be Just Works: unauthenticated, never allowed near a protected
// characteristic, and not bonded.
void Server::applyPairingSecurity() {
  if (config_.security != Security::Paired || centralPairing_)
    return;
  const bool open = pairingWindow_.isOpen();
  NimBLEDevice::setSecurityAuth(open, true, true);
  NimBLEDevice::setSecurityIOCap(open ? BLE_HS_IO_DISPLAY_ONLY
                                      : BLE_HS_IO_NO_INPUT_OUTPUT);
}

bool Server::openPairingWindow(uint32_t durationMs) {
  if (config_.security != Security::Paired)
    return false;
  const uint32_t duration = durationMs != 0 ? durationMs
                            : config_.pairingWindowMs != 0
                                ? config_.pairingWindowMs
                                : DEFAULT_PAIRING_WINDOW_MS;
  {
    const auto critical = ble_npl_hw_enter_critical();
    pairingWindow_.open(millis(), duration);
    ble_npl_hw_exit_critical(critical);
  }
  timersChanged();
  applyPairingSecurity();
  Serial.printf("[RAD BLE] pairing window open for %lu s (pairings=%d)\n",
                static_cast<unsigned long>(duration / 1000U), pairingCount());
  if (config_.pairing.windowChanged != nullptr)
    config_.pairing.windowChanged(true, config_.context);
  return true;
}

void Server::closePairingWindow() {
  bool wasOpen;
  {
    const auto critical = ble_npl_hw_enter_critical();
    wasOpen = pairingWindow_.isOpen();
    pairingWindow_.close();
    ble_npl_hw_exit_critical(critical);
  }
  if (!wasOpen)
    return;
  applyPairingSecurity();
  Serial.println("[RAD BLE] pairing window closed");
  if (config_.pairing.windowChanged != nullptr)
    config_.pairing.windowChanged(false, config_.context);
}

bool Server::pairingWindowOpen() const { return pairingWindow_.isOpen(); }

// Removes one peer's bond, or every bond when peer is null, with advertising
// paused (pairing::removeBonds) and started again if it was on. A product
// that scans as a central stops its scan first: the library does not own it.
bool Server::removeBonds(const NimBLEAddress *peer) {
  NimBLEAdvertising *advertising = NimBLEDevice::getAdvertising();
  const bool resume = advertising != nullptr && advertising->isAdvertising();
  const bool removed = pairing::removeBonds(
      [advertising] {
        if (advertising != nullptr && advertising->isAdvertising())
          advertising->stop();
      },
      [peer] {
        return peer == nullptr ? NimBLEDevice::deleteAllBonds()
                               : NimBLEDevice::deleteBond(*peer);
      },
      [] { delay(20); });
  if (resume && !advertising->isAdvertising())
    advertising->start();
  return removed;
}

bool Server::forgetAllPairings() {
  const bool removed = removeBonds(nullptr);
  Serial.printf("[RAD BLE] pairings forgotten ok=%u remaining=%d\n",
                removed ? 1U : 0U, pairingCount());
  return removed;
}

int Server::pairingCount() const { return NimBLEDevice::getNumBonds(); }

uint32_t Server::onPassKeyDisplay() {
  const uint32_t code = pairing::passkey([] { return esp_random(); });
  const uint32_t now = millis();
  bool show;
  {
    const auto critical = ble_npl_hw_enter_critical();
    show = config_.security == Security::Paired &&
           pairingWindow_.acceptsPairing(now);
    if (show)
      pairingWindow_.notePasskeyShown();
    ble_npl_hw_exit_critical(critical);
  }
  // Outside a window, or once its time is up, no code is shown, so a pairing
  // that asks for one fails.
  if (!show)
    return code;
#ifdef RADBLE_LOG_PASSKEY
  // Test builds only: lets bench automation pair over a serial cable.
  Serial.printf("[RAD BLE] pairing code %06lu\n",
                static_cast<unsigned long>(code));
#else
  Serial.println("[RAD BLE] pairing code shown");
#endif
  if (config_.pairing.showPasskey != nullptr)
    config_.pairing.showPasskey(code, config_.context);
  return code;
}

void Server::onConfirmPassKey(NimBLEConnInfo &connection, uint32_t) {
  // Numeric comparison is never offered (the device has no yes/no input in
  // the pairing parameters); refuse it rather than NimBLE's auto-accept.
  NimBLEDevice::injectConfirmPasskey(connection, false);
}

void Server::onAuthenticationComplete(NimBLEConnInfo &connection) {
  if (config_.security != Security::Paired)
    return;
  const pairing::LinkSecurity link{connection.isEncrypted(),
                                   connection.isAuthenticated(),
                                   connection.isBonded(),
                                   connection.getSecKeySize()};
  bool shown;
  {
    const auto critical = ble_npl_hw_enter_critical();
    shown = pairingWindow_.passkeyShown();
    ble_npl_hw_exit_critical(critical);
  }
  const pairing::AuthenticationDecision decision =
      pairing::decideAuthentication(config_.security, link, shown);
  Serial.printf("[RAD BLE] link security conn=%u encrypted=%u "
                "authenticated=%u bonded=%u key=%u\n",
                connection.getConnHandle(), link.encrypted ? 1U : 0U,
                link.authenticated ? 1U : 0U, link.bonded ? 1U : 0U,
                static_cast<unsigned>(link.keySize));
  if (decision.deleteBond) {
    const NimBLEAddress peer = connection.getIdAddress();
    if (!removeBonds(&peer))
      Serial.printf("[RAD BLE] could not remove the unauthenticated bond "
                    "conn=%u\n",
                    connection.getConnHandle());
  }
  if (decision.drop && server_ != nullptr)
    server_->disconnect(connection.getConnHandle());
  if (decision.reportFailed) {
    const auto critical = ble_npl_hw_enter_critical();
    pairingWindow_.clearPasskey();
    ble_npl_hw_exit_critical(critical);
    Serial.println("[RAD BLE] pairing failed");
    if (config_.pairing.pairingFinished != nullptr)
      config_.pairing.pairingFinished(false, config_.context);
  }
  if (decision.reportPaired) {
    Serial.printf("[RAD BLE] paired conn=%u pairings=%d\n",
                  connection.getConnHandle(), pairingCount());
    if (config_.pairing.pairingFinished != nullptr)
      config_.pairing.pairingFinished(true, config_.context);
    // One pairing per window: a second client needs another press.
    closePairingWindow();
  }
}

void Server::beginCentralPairing() {
  centralPairing_ = true;
  // The peripheral shows a code and the user types it here.
  NimBLEDevice::setSecurityAuth(true, true, true);
  NimBLEDevice::setSecurityIOCap(BLE_HS_IO_KEYBOARD_ONLY);
}

void Server::endCentralPairing() {
  centralPairing_ = false;
  if (config_.security == Security::Paired) {
    applyPairingSecurity();
    return;
  }
  // An open server never pairs as a peripheral.
  NimBLEDevice::setSecurityAuth(false, false, false);
  NimBLEDevice::setSecurityIOCap(BLE_HS_IO_NO_INPUT_OUTPUT);
}

void Server::servicePairing() {
  if (config_.security != Security::Paired)
    return;
  const uint32_t now = millis();
  bool expired;
  bool held;
  {
    const auto critical = ble_npl_hw_enter_critical();
    expired = pairingWindow_.expire(now);
    held = pairingWindow_.takeHoldNotice(now);
    ble_npl_hw_exit_critical(critical);
  }
  // The code on screen stays up until that pairing ends; no other starts.
  if (held)
    Serial.println("[RAD BLE] pairing window time is up; finishing the "
                   "pairing in progress");
  if (expired) {
    applyPairingSecurity();
    Serial.println("[RAD BLE] pairing window timed out");
    if (config_.pairing.windowChanged != nullptr)
      config_.pairing.windowChanged(false, config_.context);
  }

  decltype(connections_)::Snapshot seen;
  {
    const auto critical = ble_npl_hw_enter_critical();
    seen = connections_.snapshot();
    ble_npl_hw_exit_critical(critical);
  }
  for (const auto &entry : seen) {
    if (!decltype(connections_)::graceExpired(entry, now,
                                              UNPAIRED_CONNECTION_GRACE_MS) ||
        connectionPaired(entry.handle))
      continue;
    {
      const auto critical = ble_npl_hw_enter_critical();
      connections_.markDropRequested(entry.handle);
      ble_npl_hw_exit_critical(critical);
    }
    Serial.printf("[RAD BLE] dropping conn=%u: not paired after %lu s\n",
                  entry.handle,
                  static_cast<unsigned long>(UNPAIRED_CONNECTION_GRACE_MS /
                                             1000U));
    if (server_ != nullptr)
      server_->disconnect(entry.handle);
  }
}

// Every request needs a paired link in Security::Paired. Protected
// characteristics already refuse other links; this also covers a product
// characteristic that feeds the server without protection.
bool Server::refuseUnpaired(uint16_t connection, uint32_t id) {
  if (config_.security != Security::Paired)
    return false;
  const char *code =
      pairing::requestRefusal(config_.security, connectionPaired(connection));
  if (code == nullptr)
    return false;
  sendStage(connection, id, "failed", false, code,
            "Pair with the device first", "{}", "", "");
  return true;
}

// The product's requestVerifyHandler on every request that is not a read, out
// of line so its temporaries are not on the frame that runs the request.
__attribute__((noinline)) bool
Server::refuseUnverified(const QueueMessage &message, uint32_t id,
                         const String &operation, JsonDocument &document,
                         bool spelledOut) {
  if (config_.callbacks.requestVerifyHandler == nullptr ||
      !guard::requestNeedsVerification(operation.c_str()))
    return false;
  const uint16_t connection = message.connectionHandle;
  const RequestMessage request{connection,
                               id,
                               operation.c_str(),
                               document["path"] | "",
                               spelledOut,
                               connectionPaired(connection),
                               message.data,
                               message.length};
  const Result verdict =
      config_.callbacks.requestVerifyHandler(request, config_.context);
  if (verdict.ok)
    return false;
  logRefusal(connection, operation, verdict.code);
  sendStage(connection, id, "failed", false,
            verdict.code.isEmpty() ? "unauthorized" : verdict.code,
            verdict.message, "{}", "", "");
  return true;
}

// The product's authorizeHandler, out of line so its Result is not on the
// frame that runs the product's command handler.
__attribute__((noinline)) bool
Server::refuseUnauthorized(uint16_t connection, uint32_t id,
                           const String &operation, JsonDocument &document,
                           const String &before) {
  if (config_.callbacks.authorizeHandler == nullptr)
    return false;
  const String path = document["path"] | "";
  const AccessRequest request{connection, operation.c_str(), path.c_str(),
                              document["lease"] | 0U,
                              connectionPaired(connection)};
  const Result verdict =
      config_.callbacks.authorizeHandler(request, config_.context);
  if (verdict.ok)
    return false;
  logRefusal(connection, operation, verdict.code);
  sendStage(connection, id, "failed", false,
            verdict.code.isEmpty() ? "unauthorized" : verdict.code,
            verdict.message, "{}", before, before);
  return true;
}

} // namespace radble
