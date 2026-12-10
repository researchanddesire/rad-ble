# RadBLE

RadBLE is the shared ESP32 implementation and machine-readable contract for the Research and Desire BLE Control Protocol v1. It gives OSSM, RADR, DTT, and LKBX one wire language while keeping product behavior in each firmware repository.

## PlatformIO

Pin a full commit hash in `lib_deps`, and note which release it is:

```ini
lib_deps =
    ; RadBLE 1.2.2
    https://github.com/researchanddesire/rad-ble.git#2d15eb4dd02adcab59d24cac3ea4543b14498bfb
```

A tag can be moved after you pin it; a commit hash cannot.

The library requires Arduino on ESP32, NimBLE-Arduino 2.4.0, and ArduinoJson 7.4 or newer.

## Device integration

Every server declares identity, capabilities, enabled optional GATT channels, resources, and callbacks. Core protocol, catalog, name, identity, request, response, state, essential-state, and event characteristics are always available. Everything else is opt-in through `Config::channels`.

```cpp
const radble::Config config = {
    .identity = {
        .deviceType = "EXAMPLE",
        .deviceName = "EXAMPLE",
        .serviceUuid = "522b443a-4558-414d-0001-420badbabe69",
        .firmwareVersion = "1.0.0",
        .build = "release",
        .partitionLayout = nullptr,
    },
    .capabilities = radble::CAP_BUTTON | radble::CAP_SENSOR_STREAM,
    .channels = radble::CHANNEL_BUTTON | radble::CHANNEL_SENSOR_STREAM,
    .resources = resources,
    .resourceCount = resourceCount,
    .callbacks = {
        .commandHandler = handleCommand,
        .snapshotHandler = snapshot,
        .otaDataHandler = nullptr,
        .otaSafetyHandler = nullptr,
        .leaseReleaseHandler = nullptr,
        .streamSafetyHandler = nullptr,
    },
    .context = nullptr,
};
```

Invalid combinations are rejected during `Server::begin` with a specific `[RAD BLE] invalid config:` serial message. A channel that represents a capability must have the matching capability bit; filesystem OTA requires application OTA.

`Server::begin` runs once per boot and refuses a second call. `Server::end`
stops the server task (waiting up to 5 s for a running handler) and frees its
queues; call it before `NimBLEDevice::deinit`, then restart to bring Bluetooth
back.

Forward the NimBLE server callbacks to the RAD BLE server. This is required:
on disconnect the server stops the lease holder's outputs, pauses a direct
OTA session and discards that connection's queued requests.

```cpp
class ServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer *, NimBLEConnInfo &connection) override {
    radBleServer.onConnect(connection.getConnHandle());
  }
  void onDisconnect(NimBLEServer *server, NimBLEConnInfo &connection,
                    int) override {
    radBleServer.onDisconnect(connection.getConnHandle());
    server->startAdvertising();
  }
};
```

`leaseReleaseHandler` must be safe to call more than once and from two tasks.
When the lease holder disconnects it runs on the NimBLE host task straight
away, so outputs stop even if the server task is busy, and again on the server
task once the disconnect has been processed. Lease expiry and
`control.release` call it on the server task.

Products sharing State with a legacy read contract may set the optional
`callbacks.readSnapshotHandler`. It is called only for `Surface::State`; its
full JSON receives the usual state metadata and is stored for GATT reads.
`snapshotHandler` continues to supply compact notifications and `state.read`
responses. Forward the State characteristic's `onSubscribe` callback to
`server.onStateSubscribe(connectionHandle, subValue)` and all disconnects to
`server.onDisconnect(connectionHandle)`. Use `server.publishStateNotification`
for additional State notifications: it sends only to subscribed connections and
never replaces the stored read value. Other asynchronous writers must not put
partial JSON or command acknowledgments in that characteristic. Products that
leave `readSnapshotHandler` unset retain the existing behavior.

Device handlers (`target.set`, `input.emit`, setting writes) run on the
`rad-ble-v1` server task. Its stack is 12288 bytes unless `.taskStackBytes`
is set. A product whose handlers run state machine transitions, display or
Wi-Fi work inline should either hand that work to its own task or raise the
stack. The task logs `[RAD BLE] warning: server task stack headroom N of M
bytes` once per new low below 1536 bytes, so near-overflows show up in logs.

Each of the two request queues holds `Config::queueDepth` messages (default
16, about 520 bytes each). With one client connected they are first come,
first served. With several, a client that does not hold the control lease may
fill at most half of each queue, the lease holder keeps the last free slot,
and the lease holder's queued requests are handled before other clients'.
Lease expiry is checked after every request, and a client that stops
confirming indications gets one delivery attempt per response until it
confirms again, so neither can hold the server task for long.

Serial logging is terse by default: one `request` line (operation and path,
printable ASCII, cut at 48 characters) and one `terminal` line per request,
OTA status changes, and warnings. Build with `-D RADBLE_VERBOSE_LOG` to also
print every response (lease tokens and resume keys masked), event and OTA
progress frame.

Device names are 1 to 24 letters, digits, spaces, dots, dashes and
underscores, also when loaded from NVS. A name can change at most once every
10 seconds; a rename replaces the name in the advertising data (shortened if
the advertisement has no room for all of it) instead of adding a second one.
A product that keeps its name in the scan response rebuilds its advertising
itself.

Inside a request callback, `server.currentRequestConnection()` returns the
connection handle that sent the request, for example to track which central
last commanded motion. Outside a request it is `BLE_HS_CONN_HANDLE_NONE`.

## Direct OTA

`CHANNEL_APPLICATION_OTA` (and `CHANNEL_FILESYSTEM_OTA`) let a client write a
firmware image over Bluetooth. The library installs only signed releases: the
same signed provenance (`rad-fw-prov+jws`, ES256) that every firmware
release workflow publishes beside its artifacts. A product that sets its own
`callbacks.otaDataHandler` replaces this receiver and gets OTA data frames only
from the connection holding the control lease; it must do its own checks.

A client sends, after `control.acquire` and before `ota.begin`:

1. `ota.provenance` with the release's compact JWS (the `provenance` value
   of `provenance.json`, or the firmware API's `provenance`), in chunks:
   `{"op":"ota.provenance","lease":L,"args":{"offset":0,"total":928,"data":"eyJ..."}}`.
   Chunks arrive in order; `offset` 0 starts again. Keep each request within
   `maxMessageBytes` (509); about 380 characters of data per chunk fits.
2. For a `filesystem` image only, `ota.manifest` with the release's
   `manifest.json`, byte for byte (final newline included), in the same way.
3. `ota.begin` with the image's `size` and `sha256` as before.

`ota.begin` refuses before it stops the product or erases a partition unless:

- a trusted key signed the provenance (`signature_required`,
  `signature_invalid`);
- the release is for this device type and, if the product names them,
  hardware variant and track, and the image is that release's application or an installable
  manifest artifact of the component (`release_mismatch`);
- the release is not older than `identity.firmwareVersion`
  (`downgrade_refused`).

`ota.finish` still checks the image's SHA-256, which `ota.begin` bound to the
signed release. The staged documents belong to the sending connection and
are dropped on disconnect, `ota.abort` and a successful `ota.begin`.
`ota.capabilities` reports `"verified":true` and the document limits
(`provenanceMaxBytes`, `manifestMaxBytes`).

Products need no code for this. `Config::otaVerification` defaults to the
R+D production and staging keys (`RAD_FIRMWARE_SIGNING_KEYS`, the keys of
`FirmwareProvenance.h`) and to `identity.deviceType` in lower case. Name the
hardware variant so another variant's release is refused, and the build's
own release track so a production build cannot be moved to staging:

```cpp
.otaVerification = {.hardwareVariant = "v2", .track = "main"},
```

`examples/DirectOtaServer` shows a complete configuration.
`allowDowngrade` installs older signed releases. The optional
`callbacks.otaVerifyHandler` sees each verified release (including the
provenance token, for example to keep it as pending provenance) and can
refuse it. A development build profile may define
`RADBLE_ALLOW_UNSIGNED_OTA=1` to install an image sent without provenance;
never set it in a staging or production profile.

Request envelope parsing lives in `src/RadBleRequest.h` and release
verification in `src/RadBleOtaProvenance.h`; both have host tests in
`tests/native` (the provenance suite links OpenSSL). Run them with `ARDUINOJSON_INCLUDE=<dir with ArduinoJson.h>
python3 -m unittest discover -s tests`; CI downloads the header and checks its
SHA-256 (`.github/ci/fetch-arduinojson.sh`).

CI and release workflows pin every action to a commit, install PlatformIO only
from hashed requirements (`.github/ci/requirements.txt`, regenerated from
`requirements.in` with `uv pip compile --generate-hashes`) and pin the ESP32
platforms and ArduinoJson. A `v*` tag publishes a release only if it points at
a commit on `main` and matches the version in `library.json`; the release
carries a `SHA256SUMS` file.

## Protocol contract

[`protocol/rad-ble-v1.json`](protocol/rad-ble-v1.json) is authoritative for product service UUIDs, characteristic suffixes and properties, operations, error codes, and size limits. Generated C++ and TypeScript constants keep firmware and clients aligned.

Regenerate or verify the checked-in C++ header:

```sh
python3 scripts/generate_protocol.py
python3 scripts/generate_protocol.py --check
```

Generate a TypeScript module for a client repository:

```sh
python3 scripts/generate_protocol.py --typescript /path/to/ble.generated.ts
```

## Compatibility

Releases follow semantic versioning. Protocol-compatible additions use a minor release; breaking C++ or wire changes use a major release. Firmware consumers pin the full commit hash of a release, not the tag name.
