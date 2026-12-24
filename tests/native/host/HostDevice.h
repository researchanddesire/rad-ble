#pragma once

// What src/RadBle.cpp uses of Arduino, FreeRTOS, NimBLE and ESP-IDF, so that
// tests/native can run the real server on a computer. tests/test_native.py
// gives every device header the server includes this file as its content.
//
// There are no threads and no real time. host::runServerTask() runs the server
// task until it would sleep, and host::nowMs moves only when a test moves it or
// the server waits. Flash, Wi-Fi and direct OTA answer "not available".

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

// ---------------------------------------------------------------------------
// Arduino

class String {
public:
  String(const char *text = "") : text_(text == nullptr ? "" : text) {}
  explicit String(char value) : text_(1, value) {}
  template <class Number, class = std::enable_if_t<std::is_arithmetic<Number>::value>>
  explicit String(Number value) : text_(std::to_string(value)) {}

  const char *c_str() const { return text_.c_str(); }
  size_t length() const { return text_.size(); }
  bool isEmpty() const { return text_.empty(); }
  char operator[](size_t index) const { return text_[index]; }
  bool startsWith(const char *text) const { return text_.rfind(text, 0) == 0; }
  int indexOf(const char *text) const {
    const size_t at = text_.find(text);
    return at == std::string::npos ? -1 : static_cast<int>(at);
  }
  int indexOf(char value) const { return indexOf(std::string(1, value).c_str()); }
  String substring(size_t from, size_t to = std::string::npos) const {
    return from >= text_.size() ? String()
                                : String(text_.substr(from, to - from).c_str());
  }

  bool concat(const char *text) { return concat(text, std::strlen(text)); }
  bool concat(const char *text, size_t length) {
    text_.append(text, length);
    return true;
  }
  String &operator+=(const String &text) { text_ += text.text_; return *this; }
  String &operator+=(const char *text) { text_ += text; return *this; }
  String &operator+=(char value) { text_ += value; return *this; }
  bool reserve(size_t size) {
    text_.reserve(size);
    return true;
  }
  void remove(size_t from) { text_.erase(std::min(from, text_.size())); }
  void clear() { text_.clear(); }
  void trim() {
    const auto space = [](unsigned char value) { return std::isspace(value) != 0; };
    while (!text_.empty() && space(text_.back())) text_.pop_back();
    while (!text_.empty() && space(text_.front())) text_.erase(0, 1);
  }
  void toLowerCase() {
    for (char &value : text_)
      value = static_cast<char>(std::tolower(static_cast<unsigned char>(value)));
  }

  friend String operator+(String left, const String &right) { return left += right; }
  friend bool operator==(const String &left, const String &right) {
    return left.text_ == right.text_;
  }
  friend bool operator!=(const String &left, const String &right) {
    return !(left == right);
  }

private:
  std::string text_;
};

namespace host {

inline uint32_t nowMs = 1000;
// Everything the server printed, for a failing test to show.
inline std::string log;

struct Serial {
  __attribute__((format(printf, 2, 3))) void printf(const char *format, ...) {
    char line[1024];
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    log += line;
  }
  void println(const char *line) { log += std::string(line) + "\n"; }
};

} // namespace host

inline host::Serial Serial;
inline uint32_t millis() { return host::nowMs; }
inline void delay(uint32_t ms) { host::nowMs += ms; }
inline uint32_t esp_random() {
  static uint32_t value = 0x5eed;
  return value = value * 1103515245U + 12345U;
}
template <class Value, class Low, class High>
Value constrain(Value value, Low low, High high) {
  return value < low ? static_cast<Value>(low)
                     : value > high ? static_cast<Value>(high) : value;
}
using std::max;
using std::min;

// ---------------------------------------------------------------------------
// FreeRTOS

using BaseType_t = int;
using UBaseType_t = unsigned;
using TickType_t = uint32_t;
inline constexpr BaseType_t pdTRUE = 1, pdFALSE = 0, pdPASS = 1;
inline constexpr TickType_t portTICK_PERIOD_MS = 1;
inline constexpr TickType_t pdMS_TO_TICKS(uint32_t ms) { return ms; }

namespace host {

struct Queue {
  size_t depth;
  size_t itemSize;
  std::deque<std::vector<uint8_t>> items;
};

// Thrown where the server task would sleep or end; leaves runServerTask().
struct Asleep {};

struct Task {
  void (*run)(void *) = nullptr;
  void *parameter = nullptr;
  bool running = false;
};
inline Task serverTask;

inline void runServerTask() {
  serverTask.running = true;
  try {
    serverTask.run(serverTask.parameter);
  } catch (const Asleep &) {
  }
  serverTask.running = false;
}

} // namespace host

using QueueHandle_t = host::Queue *;
using SemaphoreHandle_t = host::Queue *;
using TaskHandle_t = host::Task *;

inline QueueHandle_t xQueueCreate(UBaseType_t depth, UBaseType_t itemSize) {
  return new host::Queue{depth, itemSize, {}};
}
inline void vQueueDelete(QueueHandle_t queue) { delete queue; }
inline BaseType_t xQueueSend(QueueHandle_t queue, const void *item, TickType_t) {
  if (queue->items.size() >= queue->depth) return pdFALSE;
  const auto *bytes = static_cast<const uint8_t *>(item);
  queue->items.emplace_back(bytes, bytes + queue->itemSize);
  return pdTRUE;
}
inline BaseType_t xQueueSendToBack(QueueHandle_t queue, const void *item,
                                   TickType_t wait) {
  return xQueueSend(queue, item, wait);
}
inline BaseType_t xQueueReceive(QueueHandle_t queue, void *item, TickType_t) {
  if (queue->items.empty()) return pdFALSE;
  std::memcpy(item, queue->items.front().data(), queue->itemSize);
  queue->items.pop_front();
  return pdTRUE;
}
inline UBaseType_t uxQueueMessagesWaiting(QueueHandle_t queue) {
  return static_cast<UBaseType_t>(queue->items.size());
}
inline UBaseType_t uxQueueSpacesAvailable(QueueHandle_t queue) {
  return static_cast<UBaseType_t>(queue->depth - queue->items.size());
}
inline SemaphoreHandle_t xSemaphoreCreateBinary() { return xQueueCreate(1, 0); }
inline BaseType_t xSemaphoreGive(SemaphoreHandle_t semaphore) {
  return xQueueSend(semaphore, "", 0);
}
// Only the server task waits here: for its next message or timer.
inline BaseType_t xSemaphoreTake(SemaphoreHandle_t semaphore, TickType_t) {
  if (semaphore->items.empty()) throw host::Asleep{};
  semaphore->items.clear();
  return pdTRUE;
}

inline BaseType_t xTaskCreate(void (*run)(void *), const char *, uint32_t,
                              void *parameter, UBaseType_t, TaskHandle_t *task) {
  host::serverTask = {run, parameter, false};
  if (task != nullptr) *task = &host::serverTask;
  return pdPASS;
}
inline void vTaskDelete(TaskHandle_t) { throw host::Asleep{}; }
// While another task waits, the server task runs.
inline void vTaskDelay(TickType_t ticks) {
  host::nowMs += ticks;
  if (!host::serverTask.running) host::runServerTask();
}
inline TaskHandle_t xTaskGetCurrentTaskHandle() { return nullptr; }
inline UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t) { return 8192; }

// ---------------------------------------------------------------------------
// NimBLE

#define MYNEWT_VAL(name) MYNEWT_VAL_##name
#define MYNEWT_VAL_BLE_MAX_CONNECTIONS 4

inline constexpr uint16_t BLE_HS_CONN_HANDLE_NONE = 0xffff;
inline constexpr uint8_t BLE_HS_IO_DISPLAY_ONLY = 0, BLE_HS_IO_KEYBOARD_ONLY = 2,
                         BLE_HS_IO_NO_INPUT_OUTPUT = 3;
inline constexpr uint8_t BLE_ATT_F_READ = 0x01, BLE_ATT_F_WRITE = 0x02,
                         BLE_ATT_F_WRITE_ENC = 0x10, BLE_ATT_F_WRITE_AUTHEN = 0x20;
inline constexpr uint8_t BLE_HS_ADV_TYPE_INCOMP_NAME = 0x08,
                         BLE_HS_ADV_TYPE_COMP_NAME = 0x09;
inline constexpr size_t BLE_HS_ADV_MAX_SZ = 31;

namespace NIMBLE_PROPERTY {
enum : uint32_t {
  READ = 0x0002, WRITE_NR = 0x0004, WRITE = 0x0008, NOTIFY = 0x0010,
  INDICATE = 0x0020, READ_ENC = 0x0200, READ_AUTHEN = 0x0400,
  WRITE_ENC = 0x1000, WRITE_AUTHEN = 0x2000,
};
}

namespace host {

// A connected client. `paired` is what NimBLE reports about its link.
struct Client {
  bool paired = false;
};
inline std::map<uint16_t, Client> clients;

// An answer (indication) or a notification a client received.
struct Received {
  uint16_t connection;
  std::string json;
};
inline std::vector<Received> answers;
inline std::vector<std::string> notifications;

// NimBLE's lock, and the values stored without it while a client was connected:
// a read at that moment can find them half written.
inline int lockDepth = 0;
inline std::vector<std::string> storedWithoutLock;

} // namespace host

inline uint32_t ble_npl_hw_enter_critical() {
  ++host::lockDepth;
  return 0;
}
inline void ble_npl_hw_exit_critical(uint32_t) { --host::lockDepth; }
extern "C" inline void ble_gatts_set_clt_cfg_perm_flags(uint8_t) {}
struct ble_hs_cfg_type { unsigned sm_sc_only; };
inline ble_hs_cfg_type ble_hs_cfg;

struct ble_gap_conn_desc {
  struct { unsigned encrypted, authenticated, bonded, key_size; } sec_state;
};
inline int ble_gap_conn_find(uint16_t handle, ble_gap_conn_desc *description) {
  const auto client = host::clients.find(handle);
  if (client == host::clients.end()) return 7; // BLE_HS_ENOTCONN
  const unsigned paired = client->second.paired ? 1 : 0;
  description->sec_state = {paired, paired, paired, 16 * paired};
  return 0;
}

class NimBLEAddress {
public:
  std::string toString() const { return "00:00:00:00:00:00"; }
};

class NimBLEConnInfo {
public:
  explicit NimBLEConnInfo(uint16_t handle) : handle_(handle) {}
  uint16_t getConnHandle() const { return handle_; }
  NimBLEAddress getIdAddress() const { return {}; }
  bool isEncrypted() const { return paired(); }
  bool isAuthenticated() const { return paired(); }
  bool isBonded() const { return paired(); }
  uint8_t getSecKeySize() const { return paired() ? 16 : 0; }

private:
  bool paired() const { return host::clients[handle_].paired; }
  uint16_t handle_;
};

class NimBLEAttValue {
public:
  NimBLEAttValue(std::string value, size_t capacity)
      : value_(std::move(value)), capacity_(capacity) {}
  const uint8_t *data() const {
    return reinterpret_cast<const uint8_t *>(value_.data());
  }
  size_t size() const { return value_.size(); }
  size_t max_size() const { return 512; }
  size_t capacity() const { return capacity_; }
  uint8_t operator[](size_t index) const { return data()[index]; }

private:
  std::string value_;
  size_t capacity_;
};

class NimBLECharacteristic;
class NimBLECharacteristicCallbacks {
public:
  virtual ~NimBLECharacteristicCallbacks() = default;
  virtual void onWrite(NimBLECharacteristic *, NimBLEConnInfo &) {}
};

class NimBLECharacteristic {
public:
  explicit NimBLECharacteristic(uint32_t properties) : properties_(properties) {}
  uint32_t getProperties() const { return properties_; }
  uint16_t getHandle() const { return 1; }
  void setCallbacks(NimBLECharacteristicCallbacks *callbacks) {
    callbacks_.reset(callbacks);
  }
  void setValue(const uint8_t *data, size_t length) {
    store({reinterpret_cast<const char *>(data), length});
  }
  void setValue(const char *text) { store(text); }
  void setValue(const String &text) { store(text.c_str()); }
  NimBLEAttValue getValue() const { return {value_, capacity_}; }
  size_t getLength() const { return value_.size(); }

  bool indicate(const uint8_t *data, size_t length, uint16_t connection) {
    if (host::clients.count(connection) == 0) return false;
    host::answers.push_back(
        {connection, std::string(reinterpret_cast<const char *>(data), length)});
    return true;
  }
  bool notify(const uint8_t *data, size_t length,
              uint16_t = BLE_HS_CONN_HANDLE_NONE) {
    host::notifications.emplace_back(reinterpret_cast<const char *>(data), length);
    return true;
  }
  bool notify() {
    host::notifications.push_back(value_);
    return true;
  }

  // A client writes this characteristic, as NimBLE's host task delivers it.
  void clientWrites(uint16_t connection, const std::string &value) {
    value_ = value;
    NimBLEConnInfo info(connection);
    if (callbacks_ != nullptr) callbacks_->onWrite(this, info);
  }

private:
  // As NimBLEAttValue: empties itself first, and stays empty when the text is
  // longer than 512 bytes.
  void store(const std::string &value) {
    if (host::lockDepth == 0 && !host::clients.empty())
      host::storedWithoutLock.push_back(value);
    value_.clear();
    if (value.size() > 512) return;
    value_ = value;
    capacity_ = std::max(capacity_, value.size());
  }

  uint32_t properties_;
  std::string value_;
  size_t capacity_ = 20;
  std::unique_ptr<NimBLECharacteristicCallbacks> callbacks_;
};

class NimBLEService {
public:
  NimBLECharacteristic *getCharacteristic(const char *uuid) {
    const auto found = characteristics_.find(uuid);
    return found == characteristics_.end() ? nullptr : found->second.get();
  }
  NimBLECharacteristic *createCharacteristic(const char *uuid, uint32_t properties,
                                             size_t = 512) {
    auto &slot = characteristics_[uuid];
    slot = std::make_unique<NimBLECharacteristic>(properties);
    return slot.get();
  }

private:
  std::map<std::string, std::unique_ptr<NimBLECharacteristic>> characteristics_;
};

class NimBLEServer {
public:
  NimBLEService *getServiceByUUID(const char *uuid) {
    const auto found = services_.find(uuid);
    return found == services_.end() ? nullptr : found->second.get();
  }
  NimBLEService *createService(const char *uuid) {
    auto &slot = services_[uuid];
    slot = std::make_unique<NimBLEService>();
    return slot.get();
  }
  size_t getConnectedCount() const { return host::clients.size(); }
  void disconnect(uint16_t connection) { host::clients.erase(connection); }

private:
  std::map<std::string, std::unique_ptr<NimBLEService>> services_;
};

class NimBLEAdvertisementData {
public:
  bool removeData(uint8_t) { return false; }
  std::vector<uint8_t> getPayload() const { return {}; }
  void setName(const std::string &, bool) {}
};

class NimBLEAdvertising {
public:
  bool isAdvertising() const { return false; }
  void start() {}
  void stop() {}
  NimBLEAdvertisementData getAdvertisementData() const { return {}; }
  void setAdvertisementData(const NimBLEAdvertisementData &) {}
};

class NimBLEDevice {
public:
  static void setSecurityAuth(bool, bool, bool) {}
  static void setSecurityIOCap(uint8_t) {}
  static void setDeviceName(const std::string &) {}
  static void injectConfirmPasskey(const NimBLEConnInfo &, bool) {}
  static NimBLEAdvertising *getAdvertising() { return nullptr; }
  static int getNumBonds() { return 0; }
  static bool deleteBond(const NimBLEAddress &) { return false; }
  static bool deleteAllBonds() { return false; }
};

// ---------------------------------------------------------------------------
// Flash, Wi-Fi and OTA: not available

class Preferences {
public:
  bool begin(const char *, bool readOnly) { return !readOnly; }
  void end() {}
  String getString(const char *, const String &fallback) { return fallback; }
  size_t putString(const char *, const String &value) { return value.length(); }
};

using esp_err_t = int;
inline constexpr esp_err_t ESP_OK = 0, ESP_FAIL = -1;
inline constexpr uint32_t MALLOC_CAP_8BIT = 4;
inline size_t heap_caps_get_free_size(uint32_t) { return 0; }
inline size_t heap_caps_get_largest_free_block(uint32_t) { return 0; }
inline esp_err_t esp_flash_get_physical_size(void *, uint32_t *) { return ESP_FAIL; }

struct esp_partition_t { uint32_t size; };
using esp_ota_handle_t = uint32_t;
inline const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *) {
  return nullptr;
}
inline esp_err_t esp_ota_begin(const esp_partition_t *, size_t, esp_ota_handle_t *) {
  return ESP_FAIL;
}
inline esp_err_t esp_ota_write(esp_ota_handle_t, const void *, size_t) { return ESP_FAIL; }
inline esp_err_t esp_ota_end(esp_ota_handle_t) { return ESP_FAIL; }
inline esp_err_t esp_ota_abort(esp_ota_handle_t) { return ESP_OK; }
inline esp_err_t esp_ota_set_boot_partition(const esp_partition_t *) { return ESP_FAIL; }

namespace host {

struct Esp {
  uint32_t getFlashChipSize() const { return 4U * 1024U * 1024U; }
  const char *getChipModel() const { return "host"; }
  int getChipRevision() const { return 0; }
  uint64_t getEfuseMac() const { return 0; }
  void restart() {}
};

struct Update {
  bool begin(size_t, int) { return false; }
  size_t write(uint8_t *, size_t) { return 0; }
  bool end(bool) { return false; }
  void abort() {}
  bool isRunning() const { return false; }
};

struct WiFi {
  int scanComplete() const { return -2; }
  void scanDelete() {}
  int scanNetworks(bool, bool, bool, uint32_t, uint8_t) { return -2; }
  bool enableSTA(bool) { return false; }
  int getMode() const { return 0; }
  bool getAutoReconnect() const { return false; }
  void setAutoReconnect(bool) {}
  bool disconnect(bool, bool) { return false; }
  bool reconnect() { return false; }
  void begin(const char *, const char *) {}
  String SSID(int) const { return ""; }
  int32_t RSSI(int) const { return 0; }
  int encryptionType(int) const { return 0; }
};

} // namespace host

inline host::Esp ESP;
inline host::Update Update;
inline host::WiFi WiFi;
inline constexpr int U_SPIFFS = 100;
inline constexpr int WIFI_SCAN_RUNNING = -1, WIFI_SCAN_FAILED = -2, WIFI_AUTH_OPEN = 0;

// ---------------------------------------------------------------------------
// mbedTLS: no digest and no signature verifies

#define MBEDTLS_VERSION_MAJOR 3
struct mbedtls_sha256_context {};
inline void mbedtls_sha256_init(mbedtls_sha256_context *) {}
inline void mbedtls_sha256_free(mbedtls_sha256_context *) {}
inline int mbedtls_sha256_starts(mbedtls_sha256_context *, int) { return -1; }
inline int mbedtls_sha256_update(mbedtls_sha256_context *, const uint8_t *, size_t) {
  return -1;
}
inline int mbedtls_sha256_finish(mbedtls_sha256_context *, uint8_t *) { return -1; }

struct mbedtls_pk_context {};
enum { MBEDTLS_PK_ECDSA, MBEDTLS_MD_SHA256 };
inline void mbedtls_pk_init(mbedtls_pk_context *) {}
inline void mbedtls_pk_free(mbedtls_pk_context *) {}
inline int mbedtls_pk_parse_public_key(mbedtls_pk_context *, const uint8_t *, size_t) {
  return -1;
}
inline int mbedtls_pk_can_do(mbedtls_pk_context *, int) { return 0; }
inline int mbedtls_pk_verify(mbedtls_pk_context *, int, const uint8_t *, size_t,
                             const uint8_t *, size_t) {
  return -1;
}
