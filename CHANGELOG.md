# Changelog

## 2.0.0 - Unreleased

- Breaking: direct OTA installs only signed releases. Before `ota.begin` the client sends the release's signed provenance with the new `ota.provenance` operation (and, for a filesystem image, the release manifest with `ota.manifest`). `ota.begin` checks the signature against the R+D release keys, the device type, the optional hardware variant and track, that the image is the release's own artifact, and that the release is not older than the running firmware, before the product's safety handler runs or a partition is erased. New error codes: `signature_required`, `signature_invalid`, `release_mismatch`, `downgrade_refused`. See "Direct OTA" in the README.
- Add `Config::otaVerification` (trusted keys, device type, hardware variant, track, downgrades) and the optional `callbacks.otaVerifyHandler`. The defaults need no product code.
- `ota.capabilities` reports `"verified"` from the build and the provenance and manifest size limits.
- Development builds may define `RADBLE_ALLOW_UNSIGNED_OTA=1` to install images without provenance.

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
