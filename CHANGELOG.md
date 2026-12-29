# Changelog

## 2.0.0 - Unreleased

- Require NimBLE-Arduino 2.6.0 (was 2.4.0) and ArduinoJson 7.4.3 or newer. NimBLE 2.5 and 2.6 fix remote attribute reads that span several mbufs, a NULL dereference and use-after-free when a peer's version information arrives, a host timer released while still in use, a use-after-free in `whiteListRemove` and an attribute value that lost its capacity after a failed reallocation, and no longer start a data length exchange with a peer that does not support it. A `NimBLEClient` now retries a failed connection establishment twice by default (`setConnectRetries`). CI builds the examples on espressif32 6.13.0 and pioarduino 55.03.313, as the products do.
- Breaking: direct OTA installs only signed releases. Before `ota.begin` the client sends the release's signed provenance with the new `ota.provenance` operation (and, for a filesystem image, the release manifest with `ota.manifest`). `ota.begin` checks the signature against the R+D release keys, the device type, the optional hardware variant and track, that the image is the release's own artifact, and that the release is not older than the running firmware, before the product's safety handler runs or a partition is erased. New error codes: `signature_required`, `signature_invalid`, `release_mismatch`, `downgrade_refused`. See "Direct OTA" in the README.
- Add `Config::otaVerification` (trusted keys, device type, hardware variant, track, downgrades) and the optional `callbacks.otaVerifyHandler`. The defaults need no product code.
- `ota.capabilities` reports `"verified"` from the build and the provenance and manifest size limits.
- Development builds may define `RADBLE_ALLOW_UNSIGNED_OTA=1` to install images without provenance.
- Add `Config::security`. `Security::Open` (the default) keeps today's behaviour. `Security::Paired` requires LE Secure Connections passkey pairing with bonding: the device shows a six-digit code and the client types it, only while a pairing window the product opened from a physical action is open. Every characteristic except Protocol Info, the Device Name read and the public Device Information fields then needs a paired link, subscriptions included; requests from an unpaired link are refused with `pairing_required`, and a link that has not paired within 60 seconds is dropped. Protocol Info reports `"security":"paired"`. See "Pairing" in the README.
- Add `Server::openPairingWindow`, `closePairingWindow`, `forgetAllPairings`, `pairingCount`, `connectionPaired`, the `onPassKeyDisplay`, `onConfirmPassKey` and `onAuthenticationComplete` forwards, `Config::pairing` callbacks, `protectedProperties()` for a product's own characteristics, `CentralPairingScope` for products that also pair as a central, and the `RADBLE_HAS_PAIRING` macro.
- A pairing window whose time runs out while a code is on screen stays open for that pairing until it pairs, fails or its client disconnects, at most `PAIRING_FINISH_GRACE_MS` (35 s) more, and no new code is shown after the time is up. Before, the window closed on time, the product took the code off screen, and a pairing finished a moment later was kept without `pairingFinished` being called.
- Add the optional `authorizeHandler` callback, consulted before every operation that needs the control lease (the server's own Wi-Fi, device name, restart and OTA operations included) with the connection's paired state. A failure it returns is sent to the client.
- Add `"onExpiry":"stop"` to the arguments of `control.acquire` and the optional `leaseStopHandler` callback. When a lease taken this way runs out, the product stops the motion as when that client's connection drops. The answer repeats the argument when the product has the callback. Without the argument nothing changes. See "Stopping when the lease runs out" in the README.
- Add the `pairing_required` and `unauthorized` error codes and the manifest's `security` section (`RAD_BLE_SECURITY_MODES` in generated TypeScript).
- Add the optional `requestVerifyHandler` callback for products that take only signed requests. It sees the exact bytes of every request that is not a read before the server acts on it, the lease operations included. `RequestMessage::spelledOut` tells whether the client wrote `id`, `op` and `path` itself, in one JSON object with nothing after it. Without the callback nothing changes.
- Add `Result::confidential` for a secret a handler hands over once: the response is indicated to the requesting connection only, is not left in the readable response value, and is not kept for a repeated request id. This also holds inside a `sensor.readMany`.
- Add `protocol/lkbx-owner-v1.json`, the owner key and signed commands of the Lockbox, with test vectors. See "Lockbox owner protocol" in the README. New error codes: `challenge_expired`, `owner_exists`, `request_replayed`.
- Add `examples/LockboxOwnerApp`, an owner app for a laptop in one Python file.

Hardening (no wire format changes for existing clients except where noted):

- **Queue fairness.** Lease expiry, OTA resume expiry, snapshots and streams are serviced after every request, not only once both queues are empty. With more than one client connected, a client that does not hold the lease may fill at most half of each request queue, the last free slot is kept for the lease holder, and the lease holder's queued requests are handled first. With one client nothing changes.
- **Bounded indication waits.** An `accepted` stage waits at most about 250 ms for the previous indication to be confirmed (it is dropped first when a client falls behind) and a terminal stage about 1 s. A connection that lets a response time out gets a single attempt per response until it confirms again, so a client that stops confirming holds the server task for about a second instead of up to a minute.
- **`Config::queueDepth`** sizes both request queues (default 16), replacing source patches that changed the queue length.
- **Disconnects are applied on the server task.** `onDisconnect` still stops the lease holder's outputs at once on the NimBLE host task, then hands the lease, OTA and stream changes to the server task, which also calls `leaseReleaseHandler` again after any handler that was running for that connection. `leaseReleaseHandler` must tolerate being called twice and from both tasks (it already was called from both).
- **Readable values stay the device's own.** A write to the device name or OTA control characteristic no longer leaves the written bytes as the value the next client reads. The response characteristic is reset when the connection whose reply it holds disconnects.
- **OTA resume needs the resume key.** `ota.begin` returns `resumeKey`, and `ota.resume` must send it as `args.resumeKey` with the session. The paused status no longer includes the session number.
- **No connection handles in broadcasts.** `ble.connected` events and the state snapshot's `lease` object no longer carry connection handles (`lease.owner` is gone; `lease.active` and `lease.expiresInMs` remain).
- **Serial logs.** `op` and `path` are logged as printable ASCII, cut at 48 characters. Responses, events and OTA progress frames are printed only with `-D RADBLE_VERBOSE_LOG`, with lease tokens, resume keys and the text of every `"key"` masked. The `receipt`, `request` and `terminal` lines and OTA status changes are unchanged.
- **Custom OTA data handler.** A product `otaDataHandler` receives OTA data frames only from the connection holding an unexpired lease; others get `lease_required`. No product sets one today.
- **Lease gating by allowlist.** Only `setting.read`, `sensor.read`, `state.read`, `catalog.read`, `output.read`, `sensor.readMany`, `wifi.status` and `ota.capabilities` run without a lease. Other operations that end in `.read`, including ones a product adds later, now need the lease.
- **A renewal sent in time counts.** A `control.renew` that the lease holder sent before its lease ran out keeps the lease until it is handled, and so do `control.release` and a new `control.acquire`. Before, a renewal that waited behind a request longer than the rest of the lease was refused with `lease_required`. No other request holds up the end of a lease.
- **A lease ends between two requests.** `leaseReleaseHandler`, the new `leaseStopHandler` and the abort of a direct OTA no longer run inside a `control.acquire`, on top of the parsed request. A lost connection is applied before its lease can run out, so a new client with the same connection handle is not taken for the old one.
- **Stops need no lease.** `target.set` on `target.emergencyStop` and `setting.write` of 0 on `motion.speed` run for every connected client, also while another client holds the lease. The holder keeps it. Before, a remote was refused with `lease_required` and could not stop a machine that a phone controlled. Only a product that lists the path as writable is affected. The manifest lists both as `stopsWithoutLease`. See "Stopping without the lease" in the README.
- **Device names.** A name loaded from NVS gets the same checks as one written over Bluetooth. Accepted renames are limited to one every 10 seconds (`busy` otherwise) and replace the name in the advertising data instead of appending a second name field.
- **Lifecycle.** `begin()` refuses a second call. `end()` waits up to 5 s for the server task to stop and then frees the request queues (about 9 KB with the default depth).
- **Snapshots only for clients.** The surface values (state, essential state and the optional surfaces) are refreshed every 250 ms only while a client is connected, and once when one connects. With no client they were rebuilt all the time for nobody (about 44 KB a second allocated and freed on the OSSM). A read in the first few milliseconds of a connection can still return the value from the previous connection.
- **State only when it changed.** The State value and its notification are built when the product's state, the state for readers or the lease changed, and once a second as the documented heartbeat. They carry a clock, so until now every 250 ms refresh counted as a change: each subscriber got four notifications a second.
- **A server task that sleeps.** The task waits for a request, a connection change or its next timer instead of looking every 20 ms. A request is handled at once. With no client connected the task wakes 4 times a second instead of 50, and only every 10 seconds when no pairing window is open and no update is unfinished, so a product on battery can sleep until its next advertisement. Streams keep the requested rate up to 100 Hz; the polling had capped them at 50.
- **Smaller overflow queue.** A request that is only answered `busy` keeps 12 bytes instead of about 520: 4 KB less internal RAM at a queue depth of 8, 8 KB at 16.
- **Value buffers.** Values the server task rewrites (protocol info, device name, identity, event, state, essential state, stream, OTA control and status) are sized to the full 509 bytes in `begin()`, so NimBLE never reallocates them while a read is served. This uses up to about 3 KB more heap.
- **Values renewed in one step.** A read that arrived just while the server renewed a value could get an empty answer, or the text before with a zero as its first byte: NimBLE's `setValue` empties the value before it takes its lock. The server now stores under that lock, so an answer holds the text before or the new one. Only an optional surface that outgrows every text before it is still stored the old way, because its buffer has to grow.
- **Texts too long for a message.** A state, surface, event or OTA status text longer than 509 bytes is not stored or sent, and the log now says so, once per new longest text. Until now a state or surface was left out without a word, and an event or OTA status emptied its value and sent an empty notification.
- `scripts/generate_protocol.py` rejects manifest values that could break out of a C++ literal.
- The examples forward connects and disconnects, and the README says this is required, recommends pinning a full commit hash rather than a tag, and documents the above.

## 1.2.2 - 2026-11-26

- Keep command acknowledgements correlated under memory pressure, including lease renewals and stop commands. Duplicate requests retain their place in the four-reply cache even if the original reply cannot be copied.

## 1.2.1 - 2026-11-23

- Cut the server task stack used while a product handler runs by about 2.3 KB. `dispatchRequest` was one 3.3 KB frame (every operation's temporaries) that stayed live under the product's command handler. Built-in operations, gating and server-implemented operations now run in separate out-of-line functions, and the frame above a product handler is about 1 KB. An OSSM staging build had overflowed the 12 KB default during Wi-Fi Setup and menu transitions (measured peak 12320 bytes); with this it has about 2 KB of headroom without a bigger stack.

## 1.2.0 - 2026-11-23

- Add `Server::currentRequestConnection()`: the connection whose request the command handler is serving, so products can tell which central commanded what.
- Move request envelope parsing into `RadBleRequest.h` (`parseRequestEnvelope`, `fitsRequestQueue`), host-compiled and tested in `tests/native` with AddressSanitizer and UBSan: malformed, truncated, binary, deeply nested, non-object and oversized input.
- Reject a protocol version that is not the integer 1. Previously `"v": 257` wrapped to 1 and was accepted. Also reject non-string `op` and non-object JSON with a clear message.
- Report the correct `libraryVersion`. 1.1.0 still reported 1.0.0; a test now ties `library.json` to the manifest.

## 1.1.0 - 2026-11-23

- Add the optional `readSnapshotHandler` callback: full state reads stay complete while state notifications stay compact (first shipped untagged in OSSM firmware).
- Add `Config::taskStackBytes` to size the server task stack for products whose handlers do heavy work. 0 keeps the 12288-byte default.
- Log a warning when the server task's remaining stack drops below 1536 bytes, once per new low, so a handler that nearly overflows shows up before it crashes.
- Build with mbedTLS 3 (ESP-IDF 5, Arduino 3) as well as mbedTLS 2: the OTA SHA-256 calls no longer use the removed `*_ret` functions.

## 1.0.0 - 2026-07-28

- Publish the shared RAD BLE v1 server implementation.
- Add an authoritative JSON protocol manifest and generated constants.
- Add explicit optional channel selection and configuration validation.
- Preserve device-specific resource catalogs and callbacks in product firmware.
