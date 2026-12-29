#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include <NimBLEDevice.h>
#include <esp_ota_ops.h>

#include "RadBleOtaProvenance.h"
#include "RadBleGuards.h"
#include "RadBlePairing.h"
#include "RadBleProtocol.generated.h"
#include "RadBleResponse.h"

// Defined when this library offers Security::Paired, for product build guards.
#define RADBLE_HAS_PAIRING 1

#include <array>
#include <cstddef>
#include <cstdint>

namespace radble {

String loadDeviceName(const char *fallback);
bool persistDeviceName(const String &name);

enum class Surface : uint8_t {
  State,
  Essential,
  Button,
  Encoder,
  Imu,
  Power,
  Analog,
  Magnetic,
  Motion,
  Connectivity,
  Indicator,
  Haptic,
  Audio,
  Display,
  Count,
};

enum Capability : uint32_t {
  CAP_BUTTON = 1UL << 0,
  CAP_ENCODER = 1UL << 1,
  CAP_IMU = 1UL << 2,
  CAP_POWER = 1UL << 3,
  CAP_ANALOG = 1UL << 4,
  CAP_MAGNETIC = 1UL << 5,
  CAP_MOTION = 1UL << 6,
  CAP_CONNECTIVITY = 1UL << 7,
  CAP_INDICATOR = 1UL << 8,
  CAP_HAPTIC = 1UL << 9,
  CAP_AUDIO = 1UL << 10,
  CAP_DISPLAY = 1UL << 11,
  CAP_SENSOR_STREAM = 1UL << 12,
};

// Controls which optional GATT channels are created. Capabilities describe
// what a device can do; channels describe how that functionality is exposed.
enum Channel : uint32_t {
  CHANNEL_NONE = 0,
  CHANNEL_SENSOR_STREAM = 1UL << 0,
  CHANNEL_BUTTON = 1UL << 1,
  CHANNEL_ENCODER = 1UL << 2,
  CHANNEL_IMU = 1UL << 3,
  CHANNEL_POWER = 1UL << 4,
  CHANNEL_ANALOG = 1UL << 5,
  CHANNEL_MAGNETIC = 1UL << 6,
  CHANNEL_MOTION = 1UL << 7,
  CHANNEL_CONNECTIVITY = 1UL << 8,
  CHANNEL_INDICATOR = 1UL << 9,
  CHANNEL_HAPTIC = 1UL << 10,
  CHANNEL_AUDIO = 1UL << 11,
  CHANNEL_DISPLAY = 1UL << 12,
  CHANNEL_BATTERY = 1UL << 13,
  CHANNEL_APPLICATION_OTA = 1UL << 14,
  CHANNEL_FILESYSTEM_OTA = 1UL << 15,
};

using ChannelMask = uint32_t;

enum ResourceFlag : uint16_t {
  RESOURCE_READABLE = 1U << 0,
  RESOURCE_WRITABLE = 1U << 1,
  RESOURCE_STREAMABLE = 1U << 2,
  RESOURCE_PERSISTENT = 1U << 3,
  RESOURCE_LEASE_REQUIRED = 1U << 4,
  RESOURCE_SAFETY_CRITICAL = 1U << 5,
  RESOURCE_AVAILABLE = 1U << 6,
  RESOURCE_EXPERIMENTAL = 1U << 7,
};

struct Resource {
  const char *id;
  const char *path;
  const char *category;
  const char *valueType;
  const char *units;
  uint16_t flags;
  const char *constraintsJson;
};

struct Result {
  bool ok;
  String code;
  String message;
  String resultJson;
  // The result is for the requesting connection alone (a key the product hands
  // over once): it is only indicated to it, never left in the readable response
  // value, and not kept for a repeated request id, which gets
  // "resource_unavailable" instead.
  bool confidential = false;

  static Result success(const String &resultJson = "{}");
  static Result failure(const char *code, const char *message);
};

using CommandHandler = Result (*)(JsonObjectConst request, void *context);
using SnapshotHandler = String (*)(Surface surface, void *context);
// Replaces the built-in direct OTA receiver. Called only for frames written by
// the connection that holds an unexpired control lease.
using OtaDataHandler = Result (*)(const uint8_t *data, size_t length,
                                  void *context);
using OtaSafetyHandler = Result (*)(bool starting, const char *component,
                                    void *context);
using LeaseReleaseHandler = void (*)(void *context);
// The lease of a client that took it with "onExpiry":"stop" ran out: stop the
// motion as when that client's connection drops. Runs on the server task, once
// per lease, after leaseReleaseHandler and never while a request is handled.
using LeaseStopHandler = void (*)(uint16_t connection, void *context);
using StreamSafetyHandler = Result (*)(const char *path, uint16_t rateHz,
                                       void *context);
// leaseReleaseHandler must be safe to call more than once and from two tasks:
// it runs on the NimBLE host task as soon as the lease holder disconnects, and
// again on the server task once that disconnect has been processed.

// A signed release that direct OTA is about to install. Pointers are valid
// only during the OtaVerifyHandler call.
struct OtaRelease {
  const char *component;        // "application" or "filesystem"
  const char *keyId;            // provenance key that signed the release
  const char *track;            // "main" or "staging"
  const char *deviceType;
  const char *hardwareVariant;  // empty when the provenance names none
  const char *kind;             // "firmware" or "migration"
  const char *version;
  const char *buildSha;
  const char *sha256;           // of the image being written
  size_t sizeBytes;
  const char *provenance;       // the compact JWS, e.g. to keep as pending
};

// Called at ota.begin after the library has verified the release signature,
// device type, variant and version, before the product's otaSafetyHandler.
// Return a failure to refuse the release.
using OtaVerifyHandler = Result (*)(const OtaRelease &release, void *context);

// An operation that needs the control lease, about to run, or a stop without it
// (README "Stopping without the lease").
struct AccessRequest {
  uint16_t connection;
  const char *operation;
  const char *path;     // empty when the request has none
  uint32_t lease;       // 0 when the client does not hold it
  // The link is encrypted with a key from passkey pairing (always false in
  // Security::Open, where nothing pairs).
  bool paired;
};
// Return Result::success() to let the operation run, or a failure (its code
// and message go back to the client).
using AuthorizeHandler = Result (*)(const AccessRequest &request,
                                    void *context);

// A request that is not a read, as the client wrote it, before the server acts
// on it. The pointers are valid only during the call.
struct RequestMessage {
  uint16_t connection;
  uint32_t id;
  const char *operation;  // as it will run: "state.request" is "target.set"
  const char *path;       // empty when the request has none
  // The client wrote id, op and path itself, and the bytes are one JSON object
  // with nothing after it. When false the server filled in at least one of them
  // (from the characteristic written, or a random id), or not every byte belongs
  // to the request, so the bytes do not say what will run. A signed request
  // needs this.
  bool spelledOut;
  // The link is encrypted with a key from passkey pairing.
  bool paired;
  const uint8_t *data;    // the exact bytes written, not terminated
  size_t length;
};
// Return Result::success() to let the request go on (the lease, state and
// authorizeHandler checks still follow), or a failure to refuse it (its code
// and message go back to the client).
using RequestVerifyHandler = Result (*)(const RequestMessage &request,
                                        void *context);

// Pairing callbacks run on the NimBLE host task: keep them short and hand
// drawing to the product's own UI task.
// A client started pairing inside the window: show this code, zero-padded to
// six digits, until pairingFinished or windowChanged(false).
using PasskeyHandler = void (*)(uint32_t passkey, void *context);
// The pairing the code was shown for ended; paired is false when the code was
// wrong, the client cancelled or the pairing could not be authenticated.
using PairingResultHandler = void (*)(bool paired, void *context);
// The pairing window opened or closed (time out, success or closePairingWindow).
using PairingWindowHandler = void (*)(bool open, void *context);

struct PairingCallbacks {
  PasskeyHandler showPasskey;
  PairingResultHandler pairingFinished;
  PairingWindowHandler windowChanged;
};

// Characteristic properties for a product's own characteristics (legacy
// services that share the device): in Security::Paired, reads and writes then
// need a paired link. Pass openRead to leave reads open.
uint16_t protectedProperties(uint16_t properties, Security security,
                             bool openRead = false);

struct Identity {
  const char *deviceType;
  const char *deviceName;
  const char *serviceUuid;
  const char *firmwareVersion;
  const char *build;
  // Stable identifier for the partition table compiled into the image.
  // Runtime flash capacity is always read from the ESP itself.
  const char *partitionLayout;
};

struct Callbacks {
  CommandHandler commandHandler;
  SnapshotHandler snapshotHandler;
  OtaDataHandler otaDataHandler;
  OtaSafetyHandler otaSafetyHandler;
  LeaseReleaseHandler leaseReleaseHandler;
  StreamSafetyHandler streamSafetyHandler;
  // Optional full State read value; snapshotHandler still supplies compact notifications.
  SnapshotHandler readSnapshotHandler;
  // Optional extra check on a verified direct OTA release.
  OtaVerifyHandler otaVerifyHandler;
  // Optional: consulted before every operation that needs the control lease,
  // the server's own Wi-Fi, device name, restart and OTA operations included,
  // and before a stop without it.
  AuthorizeHandler authorizeHandler;
  // Optional: sees the exact bytes of every request that is not a read, for a
  // product that accepts only signed requests. Runs once per request, before
  // the lease operations (control.acquire included) and before
  // authorizeHandler. A repeated id the server still remembers gets the first
  // answer again and does not come here a second time.
  RequestVerifyHandler requestVerifyHandler;
  // Optional: lets a client ask that the motion stops when its lease runs out.
  LeaseStopHandler leaseStopHandler;
};

// Which releases direct OTA installs. Every image must come with the signed
// provenance of a release for this product (see README "Direct OTA"). The
// defaults need no product code: the R+D release keys and the identity's
// device type.
struct OtaVerification {
  // Trusted provenance keys; null uses RAD_FIRMWARE_SIGNING_KEYS.
  const OtaSigningKey *keys = nullptr;
  size_t keyCount = 0;
  // Provenance deviceType to accept; null uses identity.deviceType
  // (compared without case: "OSSM" accepts "ossm").
  const char *deviceType = nullptr;
  // Provenance hardwareVariant to accept ("v1", "v2", "r2", "r8",
  // "default"); null accepts any variant of the device type.
  const char *hardwareVariant = nullptr;
  // Release track to accept ("main" or "staging"); null accepts releases of
  // either key. A production build that sets "main" cannot be moved to the
  // staging track over Bluetooth.
  const char *track = nullptr;
  // Install signed releases older than identity.firmwareVersion. Off: an
  // older release can lack fixes the running one has.
  bool allowDowngrade = false;
};

// Stack of the server task when Config::taskStackBytes is 0. Device handlers
// (target.set, input.emit, ...) run on this task, so products whose handlers
// do heavy work (state machine transitions, display, Wi-Fi) size it up.
inline constexpr uint32_t DEFAULT_TASK_STACK_BYTES = 12288;
// The server task logs a warning when its remaining stack drops below this.
inline constexpr uint32_t LOW_STACK_WARNING_BYTES = 1536;
// Entries in each of the two request queues when Config::queueDepth is 0.
// Each entry holds one MAX_MESSAGE_BYTES message (about 520 bytes).
inline constexpr uint8_t DEFAULT_QUEUE_DEPTH = 16;

struct Config {
  Identity identity;
  uint32_t capabilities;
  ChannelMask channels;
  const Resource *resources;
  size_t resourceCount;
  Callbacks callbacks;
  void *context;
  uint32_t taskStackBytes = 0;  // 0 = DEFAULT_TASK_STACK_BYTES
  OtaVerification otaVerification{};
  uint8_t queueDepth = 0;       // 0 = DEFAULT_QUEUE_DEPTH, otherwise 2..64
  // Security::Paired requires passkey pairing (see README "Pairing").
  Security security = Security::Open;
  PairingCallbacks pairing{};
  uint32_t pairingWindowMs = 0;  // 0 = DEFAULT_PAIRING_WINDOW_MS
};

class Server {
public:
  Server();

  // Runs once per boot; a second call is refused. Restart to reinitialise.
  bool begin(NimBLEServer *server, const Config &config);
  // Stops the server task and frees its queues. Call before NimBLE deinit.
  void end();
  void onConnect(uint16_t connectionHandle);
  void onDisconnect(uint16_t connectionHandle);
  void onStateSubscribe(uint16_t connectionHandle, uint16_t subValue);
  const char *serviceUuid() const;
  // The connection whose request is being handled. Valid inside the command
  // handler (and other request callbacks) on the server task; outside a
  // request it is BLE_HS_CONN_HANDLE_NONE.
  uint16_t currentRequestConnection() const { return requestConnection_; }

  // Pairing (Security::Paired). Open the window only from a physical action
  // on the product (a real button or encoder press), never from a Bluetooth
  // request such as input.emit. Returns false in Security::Open.
  bool openPairingWindow(uint32_t durationMs = 0);
  void closePairingWindow();
  bool pairingWindowOpen() const;
  // Removes every bond, pausing advertising while it does (NimBLE refuses
  // while advertising or scanning; a central stops its own scan first).
  // Clients must also forget the device in their own Bluetooth settings
  // before they can pair again.
  bool forgetAllPairings();
  int pairingCount() const;
  // The link is encrypted with a key from passkey pairing.
  bool connectionPaired(uint16_t connectionHandle) const;
  Security security() const { return config_.security; }

  // Forward these from the product's NimBLEServerCallbacks, like onConnect.
  uint32_t onPassKeyDisplay();
  void onConfirmPassKey(NimBLEConnInfo &connection, uint32_t passkey);
  void onAuthenticationComplete(NimBLEConnInfo &connection);

  // NimBLE keeps one set of pairing parameters for both roles. A product that
  // also pairs as a central (the RADR with an OSSM) wraps the client's
  // secureConnection() in a CentralPairingScope.
  void beginCentralPairing();
  void endCentralPairing();

  void publishStateNotification(const String &payload);
  void publishEvent(const String &eventJson);
  void publishStream(const uint8_t *data, size_t length);
  void publishOtaStatus(const String &statusJson);

  // Public only for the fixed NimBLE callback shims. Device code should use
  // the typed handlers configured in begin().
  bool enqueue(uint8_t kind, uint16_t connectionHandle, const uint8_t *data,
               size_t length);
  void restoreReadableValue(uint8_t kind, NimBLECharacteristic *characteristic);

private:
  struct QueueMessage;
  struct RefusedMessage;
  struct ControlMessage;
  static void taskEntry(void *parameter);
  void taskLoop();
  bool processControl();
  void handleDisconnect(uint16_t connectionHandle);
  bool postControl(uint16_t connectionHandle, uint8_t kind);
  bool deferForLeaseHolder(const QueueMessage &message, size_t &budget);
  void releaseShare(uint16_t connectionHandle, guard::Route route);
  void runTimers();
  uint32_t idleTimeMs() const;
  void wakeTask();
  void timersChanged();
  void freeQueues();
  void checkStackHeadroom();
  void dispatch(const QueueMessage &message);
  void dispatchRequest(const QueueMessage &message);
  bool handleBuiltInRequest(uint16_t connection, uint32_t id,
                            const String &operation, JsonDocument &document);
  void dispatchToHandlers(uint16_t connection, uint32_t id,
                          const String &operation, JsonDocument &document);
  bool runServerOperation(uint16_t connection, const String &operation,
                          JsonDocument &document, Result &result);
  void dispatchOtaData(const QueueMessage &message);
  Result handleDeviceName(JsonObjectConst request);
  void refreshDeviceNameCharacteristics(bool notify);
  void updateAdvertisedName();
  void resetResponseValue();
  String deviceNameJson() const;
  String deviceIdentityJson() const;
  Result beginOta(JsonObjectConst request, uint16_t connectionHandle);
  Result stageOtaDocument(JsonObjectConst request, uint16_t connectionHandle,
                          bool manifest);
  Result verifyOtaRelease(const String &component, size_t size,
                          const String &sha256, uint16_t connectionHandle,
                          bool &verified);
  void clearOtaDocuments();
  Result finishOta(JsonObjectConst request, uint16_t connectionHandle);
  Result abortOta(const char *code, const char *message,
                  bool publishStatus = true);
  void resetOta(bool restoreSafety);
  void refreshSnapshots();
  void refreshState(NimBLECharacteristic *characteristic,
                    const String &deviceValue);
  void renewValue(NimBLECharacteristic *characteristic, const String &text);
  void renewValue(NimBLECharacteristic *characteristic, const uint8_t *data,
                  size_t length);
  bool fitsMessage(size_t slot, const char *name, size_t length);
  void publishScheduledStream();
  bool leaseHeld() const;
  void expireLease();
  void finishLeaseRequest();
  void releaseLeaseOutputs();
  void expireOtaResume();

  String protocolInfoJson(bool compact = false) const;
  String catalogPageJson(size_t page, size_t pageSize) const;
  String stateSnapshotJson(const String &deviceSnapshot);
  String currentStateName() const;
  Result configureStream(JsonObjectConst request);
  Result handleWifi(JsonObjectConst request);
  bool streamSurfaceFor(const String &path, Surface &surface) const;
  uint32_t responseSession(uint16_t handle, bool create = false);
  bool replayResponse(uint16_t handle, uint32_t id);
  void sendStage(uint16_t handle, uint32_t id, const char *stage,
                 bool ok, response::Text code, response::Text message,
                 response::Text result, response::Text before,
                 response::Text after, bool confidential = false);
  void sendSerialized(uint16_t handle, response::Text payload,
                      bool optional = false, bool confidential = false);
  bool hasValidLease(uint16_t connectionHandle, uint32_t token) const;
  bool refuseUnpaired(uint16_t connection, uint32_t id);
  bool refuseUnverified(const QueueMessage &message, uint32_t id,
                        const String &operation, JsonDocument &document,
                        bool spelledOut);
  bool refuseUnauthorized(uint16_t connection, uint32_t id,
                          const String &operation, JsonDocument &document,
                          const String &before);
  void applyPairingSecurity();
  bool removeBonds(const NimBLEAddress *peer);
  void servicePairing();
  bool operationIsReadOnly(const String &operation) const;
  NimBLECharacteristic *createSurfaceCharacteristic(NimBLEService *service,
                                                    Surface surface,
                                                    const char *uuid,
                                                    bool writable);

  Config config_{};
  NimBLEServer *server_ = nullptr;
  NimBLEService *service_ = nullptr;
  NimBLECharacteristic *protocolInfoCharacteristic_ = nullptr;
  NimBLECharacteristic *deviceNameCharacteristic_ = nullptr;
  NimBLECharacteristic *deviceIdentityCharacteristic_ = nullptr;
  NimBLECharacteristic *responseCharacteristic_ = nullptr;
  NimBLECharacteristic *eventCharacteristic_ = nullptr;
  NimBLECharacteristic *streamCharacteristic_ = nullptr;
  NimBLECharacteristic *otaStatusCharacteristic_ = nullptr;
  NimBLECharacteristic *otaControlCharacteristic_ = nullptr;
  NimBLECharacteristic *batteryCharacteristic_ = nullptr;
  NimBLECharacteristic *surfaces_[static_cast<size_t>(Surface::Count)]{};
  std::array<uint16_t, MYNEWT_VAL(BLE_MAX_CONNECTIONS)> stateSubscribers_;
  // Bytes every value passed to renewValue can hold without growing: 0 until
  // begin() has reserved them, then all of a message.
  size_t valueRoom_ = 0;
  // One slot for each surface, then one for events and one for OTA status.
  static constexpr size_t EVENT_LOG_SLOT = static_cast<size_t>(Surface::Count);
  static constexpr size_t OTA_STATUS_LOG_SLOT = EVENT_LOG_SLOT + 1;
  guard::OversizeLog<OTA_STATUS_LOG_SLOT + 1> oversizeLog_;
  void *queue_ = nullptr;
  void *overflowQueue_ = nullptr;
  void *controlQueue_ = nullptr;
  // Given after every post to a queue; the server task sleeps on it.
  void *wake_ = nullptr;
  uint8_t queueDepth_ = DEFAULT_QUEUE_DEPTH;
  bool begun_ = false;
  // Host-task writers in flight; end() waits for them before freeing queues.
  // Guarded, like queueShares_, by the NimBLE critical section.
  bool accepting_ = false;
  uint8_t enqueueInFlight_ = 0;
  guard::QueueShares<2 * MYNEWT_VAL(BLE_MAX_CONNECTIONS) + 2> queueShares_;
  guard::StalledSessions<MYNEWT_VAL(BLE_MAX_CONNECTIONS) + 1> stalledSessions_;
  // Connection whose response is the readable value of the response
  // characteristic. It is reset when that connection goes away.
  uint16_t responseValueConnection_ = BLE_HS_CONN_HANDLE_NONE;
  void *volatile taskHandle_ = nullptr;
  uint16_t requestConnection_ = BLE_HS_CONN_HANDLE_NONE;
  uint32_t taskStackBytes_ = DEFAULT_TASK_STACK_BYTES;
  uint32_t lowestStackHeadroom_ = DEFAULT_TASK_STACK_BYTES;
  volatile bool running_ = false;
  uint16_t leaseOwner_ = 0xffff;
  uint32_t leaseToken_ = 0;
  uint32_t leaseExpiresAt_ = 0;
  bool leaseStopsOnExpiry_ = false;
  // Requests of the holder about its lease that arrived before the end and
  // still wait or are being handled (see leaseHeld()). Changed, like
  // queueShares_, in the NimBLE critical section.
  uint16_t leaseRequests_ = 0;
  static constexpr size_t RESPONSE_CACHE_SIZE = 4;
  response::Sessions<MYNEWT_VAL(BLE_MAX_CONNECTIONS)> responseSessions_;
  uint32_t currentResponseSession_ = 0;
  response::Frame responseFrame_;
  response::Cache<String, RESPONSE_CACHE_SIZE> responseCache_;
  uint32_t lastRefreshAt_ = 0;
  guard::StateRefresh stateRefresh_;
  uint32_t stateSequence_ = 0;
  String lastDeviceStateSnapshot_;
  String deviceName_;
  // Canonical device-name value, restored after any write to that
  // characteristic. Written by the server task, read by the host task.
  static constexpr size_t DEVICE_NAME_VALUE_BYTES = 160;
  char deviceNameValue_[DEVICE_NAME_VALUE_BYTES]{};
  uint16_t deviceNameValueLength_ = 0;
  guard::RenameLimiter renameLimiter_;
  String otaControlValue_;
  String activeOperation_;
  bool streamActive_ = false;
  Surface streamSurface_ = Surface::State;
  uint8_t streamId_ = 0;
  uint16_t streamRateHz_ = 0;
  uint16_t streamBatchSize_ = 1;
  uint32_t streamSequence_ = 0;
  uint32_t streamDropped_ = 0;
  uint32_t nextStreamAt_ = 0;
  bool otaActive_ = false;
  uint16_t otaOwner_ = 0xffff;
  uint32_t otaSession_ = 0;
  uint32_t otaLeaseToken_ = 0;
  size_t otaExpectedSize_ = 0;
  size_t otaReceivedSize_ = 0;
  String otaExpectedSha256_;
  String otaComponent_;
  const esp_partition_t *otaPartition_ = nullptr;
  esp_ota_handle_t otaHandle_ = 0;
  bool otaUsesIdf_ = false;
  void *otaShaContext_ = nullptr;
  uint32_t otaResumeExpiresAt_ = 0;
  // Signed provenance and manifest for the next ota.begin, staged in chunks
  // by the connection in otaDocumentsOwner_ (cleared by onDisconnect).
  String otaProvenance_;
  String otaManifest_;
  size_t otaProvenanceTotal_ = 0;
  size_t otaManifestTotal_ = 0;
  volatile uint16_t otaDocumentsOwner_ = 0xffff;
  bool otaVerified_ = false;
  uint32_t otaResumeKey_ = 0;
  pairing::Window pairingWindow_;
  pairing::Connections<MYNEWT_VAL(BLE_MAX_CONNECTIONS)> connections_;
  bool centralPairing_ = false;
};

// Keyboard-only pairing parameters while a central pairs with a peripheral
// that shows a code (the user types it into the central), restored after.
class CentralPairingScope {
public:
  explicit CentralPairingScope(Server &server) : server_(server) {
    server_.beginCentralPairing();
  }
  ~CentralPairingScope() { server_.endCentralPairing(); }
  CentralPairingScope(const CentralPairingScope &) = delete;
  CentralPairingScope &operator=(const CentralPairingScope &) = delete;

private:
  Server &server_;
};

} // namespace radble
