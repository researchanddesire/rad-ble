#pragma once

// Signed release checks for direct (Bluetooth) OTA. Pure: depends only on
// ArduinoJson and the C++ standard library, so tests/native builds it with a
// host compiler. The ECDSA verification itself is passed in
// (SignatureVerifier): mbedTLS on the device, OpenSSL in the host tests.
//
// A release is installable when its provenance is a compact JWS
// (typ "rad-fw-prov+jws", alg ES256) signed by a trusted key, its claims name
// this product, and the image being written is the one the claims describe:
// the application by applicationSha256/applicationSizeBytes, other components
// through the release manifest whose SHA-256 the claims carry.

#include <ArduinoJson.h>

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace radble {

// A key whose signature makes a release installable. `track` is the release
// track that key signs ("main" or "staging"); a release signed by it must
// claim that track.
struct OtaSigningKey {
  const char *keyId;
  const char *track;
  const char *publicKeyPem;
};

// The Research and Desire firmware provenance keys, the same keys every
// firmware repository's FirmwareProvenance.h trusts and its release workflow
// signs with. Used when Config::otaVerification.keys is null.
inline constexpr OtaSigningKey RAD_FIRMWARE_SIGNING_KEYS[] = {
    {"rd-fw-production-2026-08-01", "main",
     "-----BEGIN PUBLIC KEY-----\n"
     "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaXWHINx1VmUw0eMf5xCX5T5w24IZ\n"
     "9K31OGTOy/s37oE7lbPyJanjrVq2u4DOqGLWc6YgSTwekFKO8VXq+GW9Cw==\n"
     "-----END PUBLIC KEY-----\n"},
    {"rd-fw-staging-2026-08-01", "staging",
     "-----BEGIN PUBLIC KEY-----\n"
     "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYb/VGPjyRATcddhxhnNs6IZYPSVM\n"
     "7GKJFcCpnZgNEYj4z7N897PnOo/KMfyhE5xny9Kl5nJDxEDw0P12xkj75w==\n"
     "-----END PUBLIC KEY-----\n"},
};
inline constexpr size_t RAD_FIRMWARE_SIGNING_KEY_COUNT =
    sizeof(RAD_FIRMWARE_SIGNING_KEYS) / sizeof(RAD_FIRMWARE_SIGNING_KEYS[0]);

namespace provenance {

inline constexpr char TOKEN_TYPE[] = "rad-fw-prov+jws";
inline constexpr char SCHEMA[] = "rad.firmware.provenance.v1";
inline constexpr char ISSUER[] = "research-and-desire";

// Verifies an ECDSA P-256 / SHA-256 signature (ASN.1 DER) over `message`
// with the PEM public key.
using SignatureVerifier = bool (*)(const char *publicKeyPem,
                                   const uint8_t *message, size_t length,
                                   const uint8_t *derSignature,
                                   size_t derLength);

struct Check {
  bool ok;
  const char *code;
  const char *message;
};

inline Check passed() { return {true, nullptr, nullptr}; }
inline Check failed(const char *code, const char *message) {
  return {false, code, message};
}

struct Claims {
  std::string keyId;
  std::string track;
  std::string deviceType;
  std::string hardwareVariant;
  std::string kind;
  std::string version;
  std::string buildSha;
  std::string manifestSha256;
  std::string applicationSha256;
  uint32_t applicationSizeBytes = 0;
};

// What this product accepts. `deviceType` is required; a null
// `hardwareVariant` or `track` accepts any. `runningVersion` is the firmware
// version the product runs now.
struct Expectation {
  const char *deviceType;
  const char *hardwareVariant;
  const char *track;
  const char *runningVersion;
  bool allowDowngrade;
};

// Unpadded base64url (RFC 7515). Rejects '+', '/', '=', whitespace and
// lengths no encoder produces.
inline bool decodeBase64Url(const char *data, size_t length,
                            std::vector<uint8_t> &output) {
  output.clear();
  if (data == nullptr || length == 0 || length % 4 == 1)
    return false;
  output.reserve(length * 3 / 4);
  uint32_t buffer = 0;
  int bits = 0;
  for (size_t index = 0; index < length; ++index) {
    const char character = data[index];
    int value;
    if (character >= 'A' && character <= 'Z')
      value = character - 'A';
    else if (character >= 'a' && character <= 'z')
      value = character - 'a' + 26;
    else if (character >= '0' && character <= '9')
      value = character - '0' + 52;
    else if (character == '-')
      value = 62;
    else if (character == '_')
      value = 63;
    else
      return false;
    buffer = (buffer << 6) | static_cast<uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output.push_back(static_cast<uint8_t>((buffer >> bits) & 0xffU));
    }
  }
  // Leftover bits must be zero, or two encodings decode to the same bytes.
  return (buffer & ((1U << bits) - 1U)) == 0;
}

inline void appendDerInteger(std::vector<uint8_t> &output,
                             const uint8_t *value) {
  size_t start = 0;
  while (start < 31 && value[start] == 0)
    ++start;
  const bool prefixZero = (value[start] & 0x80U) != 0;
  output.push_back(0x02);
  output.push_back(static_cast<uint8_t>(32 - start + (prefixZero ? 1 : 0)));
  if (prefixZero)
    output.push_back(0x00);
  output.insert(output.end(), value + start, value + 32);
}

// JWS ES256 signatures are r || s (64 bytes); mbedTLS and OpenSSL take DER.
inline bool p1363ToDer(const std::vector<uint8_t> &signature,
                       std::vector<uint8_t> &der) {
  der.clear();
  if (signature.size() != 64)
    return false;
  std::vector<uint8_t> body;
  appendDerInteger(body, signature.data());
  appendDerInteger(body, signature.data() + 32);
  der.push_back(0x30);
  der.push_back(static_cast<uint8_t>(body.size()));
  der.insert(der.end(), body.begin(), body.end());
  return true;
}

inline bool isLowerHexDigest(const std::string &value) {
  if (value.size() != 64)
    return false;
  for (const char character : value)
    if (!((character >= '0' && character <= '9') ||
          (character >= 'a' && character <= 'f')))
      return false;
  return true;
}

inline bool equalsIgnoreCase(const std::string &left, const char *right) {
  if (right == nullptr || left.size() != std::strlen(right))
    return false;
  for (size_t index = 0; index < left.size(); ++index)
    if (std::tolower(static_cast<unsigned char>(left[index])) !=
        std::tolower(static_cast<unsigned char>(right[index])))
      return false;
  return true;
}

// Reads a string claim. Missing or non-string claims leave `output` empty.
inline void readString(JsonVariantConst value, std::string &output) {
  output = value.is<const char *>() ? value.as<const char *>() : "";
}

// Checks the JWS structure, header and signature, then reads the claims.
// Does not decide whether this product may install the release: see
// checkClaims and the check* functions for the component.
inline Check verifyToken(const char *token, size_t length,
                         const OtaSigningKey *keys, size_t keyCount,
                         SignatureVerifier verify, Claims &claims) {
  claims = Claims{};
  if (token == nullptr || length == 0 || verify == nullptr || keys == nullptr ||
      keyCount == 0)
    return failed("signature_required", "No signed release provenance");
  const char *end = token + length;
  const char *first = static_cast<const char *>(std::memchr(token, '.', length));
  const char *second =
      first == nullptr
          ? nullptr
          : static_cast<const char *>(
                std::memchr(first + 1, '.', static_cast<size_t>(end - first - 1)));
  if (first == nullptr || second == nullptr ||
      std::memchr(second + 1, '.', static_cast<size_t>(end - second - 1)) !=
          nullptr)
    return failed("signature_invalid", "Provenance is not a compact JWS");

  std::vector<uint8_t> headerBytes, payloadBytes, signature, der;
  if (!decodeBase64Url(token, static_cast<size_t>(first - token),
                       headerBytes) ||
      !decodeBase64Url(first + 1, static_cast<size_t>(second - first - 1),
                       payloadBytes) ||
      !decodeBase64Url(second + 1, static_cast<size_t>(end - second - 1),
                       signature) ||
      !p1363ToDer(signature, der))
    return failed("signature_invalid", "Provenance encoding is invalid");

  JsonDocument header;
  if (deserializeJson(header, headerBytes.data(), headerBytes.size()) !=
          DeserializationError::Ok ||
      !header.is<JsonObject>())
    return failed("signature_invalid", "Provenance header is invalid");
  const char *algorithm = header["alg"] | "";
  const char *type = header["typ"] | "";
  const char *keyId = header["kid"] | "";
  if (std::strcmp(algorithm, "ES256") != 0 ||
      std::strcmp(type, TOKEN_TYPE) != 0 || !header["crit"].isNull())
    return failed("signature_invalid", "Provenance header is not supported");

  const OtaSigningKey *key = nullptr;
  for (size_t index = 0; index < keyCount; ++index)
    if (keys[index].keyId != nullptr && keys[index].publicKeyPem != nullptr &&
        std::strcmp(keys[index].keyId, keyId) == 0) {
      key = &keys[index];
      break;
    }
  if (key == nullptr)
    return failed("signature_invalid", "Provenance key is not trusted");
  if (!verify(key->publicKeyPem, reinterpret_cast<const uint8_t *>(token),
              static_cast<size_t>(second - token), der.data(), der.size()))
    return failed("signature_invalid", "Provenance signature is invalid");

  JsonDocument payload;
  if (deserializeJson(payload, payloadBytes.data(), payloadBytes.size()) !=
          DeserializationError::Ok ||
      !payload.is<JsonObject>())
    return failed("signature_invalid", "Provenance claims are invalid");
  const char *schema = payload["schema"] | "";
  const char *issuer = payload["issuer"] | "";
  if (std::strcmp(schema, SCHEMA) != 0 || std::strcmp(issuer, ISSUER) != 0)
    return failed("signature_invalid", "Provenance schema is not supported");

  claims.keyId = key->keyId;
  readString(payload["track"], claims.track);
  readString(payload["deviceType"], claims.deviceType);
  readString(payload["hardwareVariant"], claims.hardwareVariant);
  readString(payload["kind"], claims.kind);
  readString(payload["version"], claims.version);
  readString(payload["buildSha"], claims.buildSha);
  readString(payload["manifestSha256"], claims.manifestSha256);
  readString(payload["applicationSha256"], claims.applicationSha256);
  claims.applicationSizeBytes =
      payload["applicationSizeBytes"].is<uint32_t>()
          ? payload["applicationSizeBytes"].as<uint32_t>()
          : 0;
  if (key->track == nullptr || claims.track != key->track)
    return failed("signature_invalid",
                  "Provenance track does not match its key");
  if (claims.deviceType.empty() || claims.version.empty() ||
      !isLowerHexDigest(claims.applicationSha256) ||
      claims.applicationSizeBytes == 0)
    return failed("signature_invalid", "Provenance claims are incomplete");
  return passed();
}

// Compares dotted numeric versions ("1.0.79", "v1.21.62"). A suffix after
// '-' or '+' is ignored. Returns false when either version cannot be read.
inline bool compareVersions(const char *left, const char *right, int &result) {
  struct Parsed {
    uint32_t parts[4] = {0, 0, 0, 0};
  };
  const auto parse = [](const char *text, Parsed &parsed) {
    if (text == nullptr)
      return false;
    if (*text == 'v' || *text == 'V')
      ++text;
    size_t count = 0;
    while (true) {
      if (count == 4 || *text < '0' || *text > '9')
        return false;
      uint64_t value = 0;
      size_t digits = 0;
      while (*text >= '0' && *text <= '9') {
        value = value * 10U + static_cast<uint64_t>(*text - '0');
        if (++digits > 9)
          return false;
        ++text;
      }
      parsed.parts[count++] = static_cast<uint32_t>(value);
      if (*text == '.') {
        ++text;
        continue;
      }
      return *text == '\0' || *text == '-' || *text == '+';
    }
  };
  Parsed a, b;
  if (!parse(left, a) || !parse(right, b))
    return false;
  result = 0;
  for (size_t index = 0; index < 4 && result == 0; ++index)
    if (a.parts[index] != b.parts[index])
      result = a.parts[index] < b.parts[index] ? -1 : 1;
  return true;
}

// Decides whether this product may install the signed release at all.
inline Check checkClaims(const Claims &claims,
                         const Expectation &expectation) {
  if (expectation.deviceType == nullptr ||
      !equalsIgnoreCase(claims.deviceType, expectation.deviceType))
    return failed("release_mismatch", "Release is for another device type");
  if (expectation.hardwareVariant != nullptr &&
      !equalsIgnoreCase(claims.hardwareVariant, expectation.hardwareVariant))
    return failed("release_mismatch",
                  "Release is for another hardware variant");
  if (expectation.track != nullptr && claims.track != expectation.track)
    return failed("release_mismatch", "Release is for another track");
  if (expectation.allowDowngrade)
    return passed();
  int order = 0;
  if (!compareVersions(claims.version.c_str(), expectation.runningVersion,
                       order))
    return failed("downgrade_refused", "Release version cannot be compared");
  if (order < 0)
    return failed("downgrade_refused",
                  "Release is older than the running firmware");
  return passed();
}

// The application image must be the one the claims sign.
inline Check checkApplication(const Claims &claims, size_t sizeBytes,
                              const char *sha256) {
  if (sha256 == nullptr || claims.applicationSizeBytes != sizeBytes ||
      claims.applicationSha256 != sha256)
    return failed("release_mismatch",
                  "Image is not the signed release's application");
  return passed();
}

// Any other component must be listed in the release manifest, whose SHA-256
// (`manifestSha256`, computed by the caller over `manifest`) the claims sign.
inline Check checkManifestArtifact(const Claims &claims, const char *role,
                                   const char *manifest, size_t manifestLength,
                                   const char *manifestSha256,
                                   size_t sizeBytes, const char *sha256) {
  if (manifest == nullptr || manifestLength == 0 || manifestSha256 == nullptr)
    return failed("signature_required", "No release manifest");
  if (!isLowerHexDigest(claims.manifestSha256) ||
      claims.manifestSha256 != manifestSha256)
    return failed("release_mismatch",
                  "Manifest is not the signed release's manifest");
  JsonDocument document;
  if (deserializeJson(document, manifest, manifestLength) !=
          DeserializationError::Ok ||
      !document.is<JsonObject>())
    return failed("release_mismatch", "Manifest is invalid");
  // The digest already binds the manifest to the claims; these catch a
  // release whose manifest and provenance were published inconsistently.
  const char *deviceType = document["deviceType"] | "";
  const char *version = document["version"] | "";
  const char *track = document["track"] | "";
  if (claims.deviceType != deviceType || claims.version != version ||
      claims.track != track)
    return failed("release_mismatch", "Manifest does not match the release");
  size_t matches = 0;
  bool listed = false;
  for (JsonObjectConst artifact : document["artifacts"].as<JsonArrayConst>()) {
    const char *artifactRole = artifact["role"] | "";
    if (role == nullptr || std::strcmp(artifactRole, role) != 0)
      continue;
    ++matches;
    const char *artifactSha256 = artifact["sha256"] | "";
    listed = sha256 != nullptr && artifact["sizeBytes"].is<uint32_t>() &&
             artifact["sizeBytes"].as<uint32_t>() == sizeBytes &&
             std::strcmp(artifactSha256, sha256) == 0 &&
             (artifact["installable"] | false);
  }
  if (matches != 1 || !listed)
    return failed("release_mismatch",
                  "Image is not an installable artifact of the release");
  return passed();
}

}  // namespace provenance
}  // namespace radble
