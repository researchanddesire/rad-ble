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

The library requires Arduino on ESP32, NimBLE-Arduino 2.6.0, and ArduinoJson 7.4.3 or newer.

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

NimBLE stops advertising when a client connects, so this server takes one
client at a time. A product that several clients use together also starts
advertising in `onConnect` while it has room for another connection. It should
run `Security::Paired`: anyone nearby can join an open server.

`leaseReleaseHandler` must be safe to call more than once and from two tasks.
When the lease holder disconnects it runs on the NimBLE host task straight
away, so outputs stop even if the server task is busy, and again on the server
task once the disconnect has been processed. Lease expiry and
`control.release` call it on the server task.

Products sharing State with a legacy read contract may set the optional
`callbacks.readSnapshotHandler`. It is called only for `Surface::State`; its
full JSON receives the usual state metadata and is stored for GATT reads.
`snapshotHandler` continues to supply compact notifications and `state.read`
responses. Both handlers are called every 250 ms while a client is connected;
the State value is stored and notified when the state or the lease changed,
and once a second otherwise (`stateHeartbeatMs`). Forward the State characteristic's `onSubscribe` callback to
`server.onStateSubscribe(connectionHandle, subValue)` and all disconnects to
`server.onDisconnect(connectionHandle)`. Use `server.publishStateNotification`
for additional State notifications: it sends only to subscribed connections and
never replaces the stored read value. Other asynchronous writers must not put
partial JSON or command acknowledgments in that characteristic. Products that
leave `readSnapshotHandler` unset retain the existing behavior.

The server renews every value in one step: an answer holds the text before or
the new one, never an empty or a half-written one. NimBLE's own `setValue`
does not do that, so a product must not call it on a RAD BLE characteristic
from its own tasks while clients are connected. A client whose MTU is too
small for the whole text reads it in parts, and each part comes from the value
of that moment.

A text longer than `maxMessageBytes` (509) is neither stored nor sent, and
clients keep the one before. The log then says `[RAD BLE] warning: state not
sent, N bytes are more than the 509 of a message`, once per new longest text.

Device handlers (`target.set`, `input.emit`, setting writes) run on the
`rad-ble-v1` server task. Its stack is 12288 bytes unless `.taskStackBytes`
is set. A product whose handlers run state machine transitions, display or
Wi-Fi work inline should either hand that work to its own task or raise the
stack. The task logs `[RAD BLE] warning: server task stack headroom N of M
bytes` once per new low below 1536 bytes, so near-overflows show up in logs.

The request queue holds `Config::queueDepth` messages (default 16, about 520
bytes each). A request it has no room for is answered `busy`; a second queue
of the same depth keeps what that answer needs (12 bytes each). With one
client connected both are first come, first served. With several, a client that does not hold the control lease may
fill at most half of each queue, the lease holder keeps the last free slot,
and the lease holder's queued requests are handled before other clients'.
A client that stops confirming indications gets one delivery attempt per
response until it confirms again, so it cannot hold the server task for long.

Lease expiry is checked between all requests. A renewal that the holder sent
before the end still counts, however long it waited behind slower requests:
the lease stays until the renewal has had its turn. The same goes for a
`control.release` or a new `control.acquire` from the holder. No other request
holds up the end: the request that is running is finished, and what the holder
left in the queue behind it is refused with `lease_required`.

Serial logging is terse by default: one `request` line (operation and path,
printable ASCII, cut at 48 characters) and one `terminal` line per request,
OTA status changes, and warnings. Build with `-D RADBLE_VERBOSE_LOG` to also
print every response (lease tokens, resume keys and `"key"` strings masked),
event and OTA progress frame.

Device names are 1 to 24 letters, digits, spaces, dots, dashes and
underscores, also when loaded from NVS. A name can change at most once every
10 seconds; a rename replaces the name in the advertising data (shortened if
the advertisement has no room for all of it) instead of adding a second one.
A product that keeps its name in the scan response rebuilds its advertising
itself.

Inside a request callback, `server.currentRequestConnection()` returns the
connection handle that sent the request, for example to track which central
last commanded motion. Outside a request it is `BLE_HS_CONN_HANDLE_NONE`.

### Stopping without the lease

Two requests stop a machine for every connected client, also while another
client holds the control lease:

```json
{"v":1,"id":7,"op":"target.set","path":"target.emergencyStop"}
{"v":1,"id":8,"op":"setting.write","path":"motion.speed","args":{"value":0}}
```

The lease stays with its holder, and every other command still needs it. Only
the number 0 counts as a speed of zero. A second client can connect only while
the product still advertises (see `ServerCallbacks` above).

This applies to a product that lists the path as writable. Its
`target.emergencyStop` must stop the motion whatever the machine is doing,
homing included; list it without `RESOURCE_LEASE_REQUIRED`. The command handler
gets the request without a `lease` when the sender does not hold it.

A stop still passes the other checks (pairing in `Security::Paired`,
`requestVerifyHandler`, `ifState`, `authorizeHandler`) and runs after the lease
holder's queued requests. It is dropped when its sender disconnects before that.
A client that is answered `busy` sends it again with a new `id`. Older firmware
answers `lease_required`.

### Stopping when the lease runs out

A machine keeps running when the lease of its controller runs out, so that a
phone in a pocket does not end a session. A client whose machine must not run on
without it, such as a page that may freeze, says so when it takes the lease:

```json
{"v":1,"id":9,"op":"control.acquire","args":{"ttl":5,"onExpiry":"stop"}}
```

When this lease runs out, `Callbacks::leaseStopHandler` stops the motion as the
product does when that client's connection drops. `control.renew` keeps the
setting, and `control.release` stops nothing by itself. The answer repeats
`"onExpiry":"stop"` only when the device will do it: a product without the
handler and older firmware leave it out. The handler runs on the server task,
never while a request is handled.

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

Request envelope parsing lives in `src/RadBleRequest.h`, the renewal of values
in `src/RadBleValue.h` and release verification in
`src/RadBleOtaProvenance.h`; all have host tests in
`tests/native` (the provenance suite links OpenSSL). Run them with `ARDUINOJSON_INCLUDE=<dir with ArduinoJson.h>
python3 -m unittest discover -s tests`; CI downloads the header and checks its
SHA-256 (`.github/ci/fetch-arduinojson.sh`).

CI and release workflows pin every action to a commit, install PlatformIO only
from hashed requirements (`.github/ci/requirements.txt`, regenerated from
`requirements.in` with `uv pip compile --generate-hashes`) and pin the ESP32
platforms and ArduinoJson. A `v*` tag publishes a release only if it points at
a commit on `main` and matches the version in `library.json`; the release
carries a `SHA256SUMS` file.

## Pairing

`Config::security` chooses how the server protects its characteristics.
`Security::Open` (the default) needs no pairing. `Security::Paired` requires
LE Secure Connections passkey pairing with bonding: a client pairs only while
the product's pairing window is open, by typing the six-digit code the product
shows. A paired client reconnects later without the window.

In `Security::Paired`:

- Every characteristic needs an encrypted link with a key from that pairing,
  except Protocol Info, reading the Device Name, and the Device Information
  manufacturer, model, firmware and hardware fields. Subscriptions need it too.
  Clients should read a protected characteristic (Device Identity) right after
  connecting: that is what makes the phone or computer ask for the code.
  Writes without response never start pairing.
- Requests from an unpaired link are refused with `pairing_required`, and a
  link that has not paired within 60 seconds is dropped, so a client that
  connects and stays connected cannot keep the owner out.
- Outside the window the device offers no way to enter a code, so a pairing
  can only be unauthenticated; the server deletes its bond and drops it.
- Protocol Info reports `"security":"paired"`. Clients that accept only
  `"open"` refuse such a device, so release client support for `"paired"`
  and `pairing_required` before a product turns it on.

Integrating it:

```cpp
config.security = radble::Security::Paired;
config.pairing = {showPasskey, pairingFinished, windowChanged};
```

- Call `server.openPairingWindow()` (default 2 minutes, or
  `Config::pairingWindowMs`) only from a physical action on the product: a real
  button or encoder press, or a setup page the user opened with them. Never
  open it from a Bluetooth request such as `input.emit`, which can drive the
  same state machine events as the buttons. The window closes after one
  successful pairing. If its time runs out while a code is on screen, it stays
  open for that one pairing until it pairs, fails or its client disconnects
  (at most 35 seconds more, `PAIRING_FINISH_GRACE_MS`), so the product can
  show the result; no new code is shown once the time is up.
- `pairing.showPasskey(code, context)` runs when a client starts pairing
  inside the window. Draw the code zero-padded to six digits until
  `pairingFinished` or `windowChanged(false)`. These callbacks run on the
  NimBLE host task: hand the drawing to the product's UI task.
- Forward `onPassKeyDisplay`, `onConfirmPassKey` and `onAuthenticationComplete`
  from the product's `NimBLEServerCallbacks` to the server, as with
  `onConnect` and `onDisconnect`. Do not call `NimBLEDevice::setSecurityPasskey`:
  the server supplies a fresh code for every pairing.
- Create the product's own characteristics (legacy services sharing the
  device) with `radble::protectedProperties(properties, config.security)`
  before `begin()`. `begin()` refuses a characteristic it reuses (request,
  state, ...) that lacks the protection.
- Offer "forget Bluetooth devices" with `server.forgetAllPairings()`, and tell
  the user to remove the device from their phone's or computer's Bluetooth
  settings as well: iOS, macOS and Windows cannot pair again until they do.
  NimBLE will not remove a bond while the device advertises or scans, so the
  server pauses advertising around the removal and restarts it; a product
  that scans as a central stops its scan first.
- NimBLE stores 3 bonds by default and replaces the oldest when full. Raise it
  with `-D CONFIG_BT_NIMBLE_MAX_BONDS=4` and keep `CONFIG_BT_NIMBLE_MAX_CCCDS`
  at least bonds times subscribable characteristics.
- Pairing runs P-256 on the NimBLE host task; measure its stack high-water
  mark on the product.
- Define `RADBLE_LOG_PASSKEY` only in test builds: it prints the code on
  serial so bench automation can pair.

Pairing from a Windows bench script (WinRT custom pairing, for example over a
Bleak connection):

- Run it in the logged-in desktop session. From a service or an SSH session,
  `PairAsync` returns `Failed` at once without reaching the device.
- Ask for `DevicePairingKinds.ProvidePin` only, with protection level
  `EncryptionAndAuthentication`, and answer the request with
  `args.accept_with_pin(code)` (Python WinRT projection).
- Open the window on the device first; outside it Windows can only get an
  unauthenticated pairing, which the device refuses.
- A failed connection attempt can leave Windows holding the link, and the
  device then stops advertising until it drops.

A product that also pairs as a central (the RADR with an OSSM) wraps the
client's `secureConnection()` in `radble::CentralPairingScope scope(server);`:
NimBLE has one set of pairing parameters for both roles, and the scope makes
the central keyboard-only (the user types the peripheral's code) and restores
the server's afterwards. Answer the client's `onPassKeyEntry` with
`NimBLEDevice::injectPassKey`, and override NimBLE's client defaults that
inject 123456 and accept any numeric comparison.

`Callbacks::authorizeHandler` (optional, both modes) runs before every
operation that needs the control lease, including the server's own Wi-Fi,
device name, restart and OTA operations, and before a stop sent without it
(`lease` is then 0). It receives the connection,
operation, path, lease and whether the link is paired; a failure it returns
goes back to the client. Products use it to refuse operations by state or to
ask for consent on the device.

`Callbacks::requestVerifyHandler` (optional, both modes) is for a product that
takes only signed requests. It sees the exact bytes of every request that is
not a read, before the server acts on it, so also before `control.acquire`,
`control.renew` and `control.release`, which never reach `authorizeHandler`. A
failure it returns goes back to the client. `RequestMessage::spelledOut` is
false when the server had to fill in the request's `id`, `op` or `path`, and
when the message is not one object in standard JSON with nothing after it: what
runs is then not what the client wrote, or not all of it, so refuse such a
request when it is signed. The server answers an `id` it still remembers with its first answer and
does not ask again; it remembers four, so a product that must never act twice
keeps its own record of the ids it accepted.

A handler that hands out a secret once sets `Result::confidential`. The result
then goes only to the requesting connection, as an indication: it is not left
in the response characteristic, which every paired client can read, and a
repeated `id` gets `resource_unavailable` instead of the secret. The same holds
for a `sensor.readMany` that such a result is part of.

`examples/PairedServer` shows the whole integration.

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

### Lockbox owner protocol

[`protocol/lkbx-owner-v1.json`](protocol/lkbx-owner-v1.json) describes how an
app becomes the owner of a Lockbox and controls it with signed requests: the
labels and prefixes, paths, actions, field types and limits, errors, and test
vectors. A Lockbox offers it only when its firmware says so: other firmware
answers `unknown_path` to a read of `owner.claim`.

An owner is an app that holds a 32-byte key. The box makes the key after
someone pressed its button and hands it over once:

1. Pair with the box, take the lease and write `owner.claim` with the app's
   name. Read `owner.claim` once a second until its `state` is `ready`; that
   answer carries the key as text.
2. Read `owner.challenge` and send `owner.confirm`, signed. Only then does the
   box keep the key.

From then on the box takes signed requests only. Every request that is not a
read ends in a signature over its own bytes and the challenge of the
connection:

```text
key id      = first 8 bytes of HMAC-SHA256(key, "lkbx-owner-id-v1"), lowercase hex
command key = HMAC-SHA256(key, "lkbx-owner-cmd-v1")
head        = the request without its closing brace
signature   = base64url(HMAC-SHA256(command key,
                "o1.cmd." + key id + "." + challenge + "." + head))
request     = head + ',"sig":"' + signature + '"}'
```

The app can keep the key on its server and let the phone pass on challenges,
requests and answers. `owner.status` answers such a server with a status signed
over its nonce, so it does not have to trust the phone. Three checks are the
server's own:

- It signs over a challenge only when the text matches the `pattern` of the
  contract. The vectors contain some that it has to refuse (`badChallenges`).
- It makes the key id from its own key, and never signs over the `kid` that
  came with a challenge.
- It makes every nonce itself and takes one answer to it, within two minutes.

A signature does not hide anything: the phone reads every request it carries,
the duration of a session too, also when the box does not show it.

To try it, use
[`examples/LockboxOwnerApp`](examples/LockboxOwnerApp/lockbox_owner_app.py): one
Python file that claims a box, offers a lock, reads the signed status and opens
the box, from the command line of a laptop. Its class `OwnerKey` is the part
that can live on a server.

`tests/test_lkbx_owner.py` rebuilds the vectors and is a complete example of
both signatures. The vectors' key is public: never put it in a box.

## Compatibility

Releases follow semantic versioning. Protocol-compatible additions use a minor release; breaking C++ or wire changes use a major release. Firmware consumers pin the full commit hash of a release, not the tag name.
