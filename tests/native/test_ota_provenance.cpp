// Host-compiled tests for direct OTA release verification
// (src/RadBleOtaProvenance.h). Signatures are made and checked with OpenSSL
// and a P-256 key generated for this run; the RADR 1.0.79 vector is a
// published production release (public storage objects).
// Build: c++ -std=c++17 -I src -I <dir with ArduinoJson.h>
//        tests/native/test_ota_provenance.cpp -lcrypto

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <openssl/bio.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>

#include "RadBleOtaProvenance.h"

using radble::OtaSigningKey;
using radble::RAD_FIRMWARE_SIGNING_KEY_COUNT;
using radble::RAD_FIRMWARE_SIGNING_KEYS;
namespace provenance = radble::provenance;

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

bool hasCode(const provenance::Check &check, const char *code) {
  return !check.ok && check.code != nullptr && std::strcmp(check.code, code) == 0;
}

std::string base64Url(const std::string &bytes) {
  static const char ALPHABET[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string output;
  uint32_t buffer = 0;
  int bits = 0;
  for (unsigned char byte : bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      output.push_back(ALPHABET[(buffer >> bits) & 0x3f]);
    }
  }
  if (bits > 0) output.push_back(ALPHABET[(buffer << (6 - bits)) & 0x3f]);
  return output;
}

std::string sha256Hex(const std::string &bytes) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(),
         digest);
  static const char HEX[] = "0123456789abcdef";
  std::string output;
  for (unsigned char byte : digest) {
    output.push_back(HEX[byte >> 4]);
    output.push_back(HEX[byte & 0x0f]);
  }
  return output;
}

// provenance::SignatureVerifier backed by OpenSSL.
bool opensslVerify(const char *publicKeyPem, const uint8_t *message,
                   size_t length, const uint8_t *derSignature,
                   size_t derLength) {
  BIO *bio = BIO_new_mem_buf(publicKeyPem, -1);
  EVP_PKEY *key = bio == nullptr ? nullptr
                                 : PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (key == nullptr) return false;
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  const bool ok =
      context != nullptr &&
      EVP_DigestVerifyInit(context, nullptr, EVP_sha256(), nullptr, key) == 1 &&
      EVP_DigestVerify(context, derSignature, derLength, message, length) == 1;
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  return ok;
}

struct TestKey {
  EVP_PKEY *key = nullptr;
  std::string pem;

  TestKey() {
    key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(bio, key);
    char *data = nullptr;
    const long length = BIO_get_mem_data(bio, &data);
    pem.assign(data, static_cast<size_t>(length));
    BIO_free(bio);
  }
  ~TestKey() { EVP_PKEY_free(key); }
  TestKey(const TestKey &) = delete;
  TestKey &operator=(const TestKey &) = delete;

  // JWS ES256 signature (r || s) over `input`.
  std::string sign(const std::string &input) const {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    size_t length = 0;
    EVP_DigestSignInit(context, nullptr, EVP_sha256(), nullptr, key);
    EVP_DigestSign(context, nullptr, &length,
                   reinterpret_cast<const unsigned char *>(input.data()),
                   input.size());
    std::vector<unsigned char> der(length);
    EVP_DigestSign(context, der.data(), &length,
                   reinterpret_cast<const unsigned char *>(input.data()),
                   input.size());
    EVP_MD_CTX_free(context);
    const unsigned char *cursor = der.data();
    ECDSA_SIG *signature = d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(length));
    const BIGNUM *r = nullptr;
    const BIGNUM *s = nullptr;
    ECDSA_SIG_get0(signature, &r, &s);
    unsigned char raw[64];
    BN_bn2binpad(r, raw, 32);
    BN_bn2binpad(s, raw + 32, 32);
    ECDSA_SIG_free(signature);
    return std::string(reinterpret_cast<char *>(raw), sizeof(raw));
  }
};

const char *DEFAULT_HEADER =
    R"({"alg":"ES256","kid":"test-main","typ":"rad-fw-prov+jws"})";

std::string claimsJson(const std::string &overrides = "") {
  std::string json =
      R"({"applicationSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",)"
      R"("applicationSizeBytes":1234,"buildSha":"0123456789abcdef0123456789abcdef01234567",)"
      R"("deviceType":"ossm","hardwareVariant":"v2","issuedAt":"2026-12-10T00:00:00Z",)"
      R"("issuer":"research-and-desire","kind":"firmware",)"
      R"("manifestSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",)"
      R"("schema":"rad.firmware.provenance.v1","track":"main","version":"1.0.79")";
  if (!overrides.empty()) json += "," + overrides;
  return json + "}";
}

std::string token(const TestKey &key, const std::string &header,
                  const std::string &claims) {
  const std::string input = base64Url(header) + "." + base64Url(claims);
  return input + "." + base64Url(key.sign(input));
}

provenance::Check verify(const std::string &value, const OtaSigningKey *keys,
                         size_t count, provenance::Claims &claims) {
  return provenance::verifyToken(value.data(), value.size(), keys, count,
                                 opensslVerify, claims);
}

void testValidTokenReadsClaims(const TestKey &key, const OtaSigningKey *keys) {
  provenance::Claims claims;
  const provenance::Check check =
      verify(token(key, DEFAULT_HEADER, claimsJson()), keys, 2, claims);
  EXPECT(check.ok);
  EXPECT(claims.keyId == "test-main");
  EXPECT(claims.track == "main");
  EXPECT(claims.deviceType == "ossm");
  EXPECT(claims.hardwareVariant == "v2");
  EXPECT(claims.kind == "firmware");
  EXPECT(claims.version == "1.0.79");
  EXPECT(claims.applicationSizeBytes == 1234);
  EXPECT(claims.applicationSha256 == std::string(64, 'a'));
  EXPECT(claims.manifestSha256 == std::string(64, 'b'));
}

void testManySignaturesVerify(const TestKey &key, const OtaSigningKey *keys) {
  // r and s with leading zero bytes or a high bit exercise p1363ToDer.
  for (int index = 0; index < 300; ++index) {
    provenance::Claims claims;
    const std::string value = token(
        key, DEFAULT_HEADER,
        claimsJson(R"("nonce":)" + std::to_string(index)));
    EXPECT(verify(value, keys, 2, claims).ok);
  }
}

void testSignatureFailures(const TestKey &key, const TestKey &other,
                           const OtaSigningKey *keys) {
  provenance::Claims claims;
  const std::string good = token(key, DEFAULT_HEADER, claimsJson());

  // Signed by an untrusted key under a trusted key id.
  EXPECT(hasCode(verify(token(other, DEFAULT_HEADER, claimsJson()), keys, 2,
                        claims),
                 "signature_invalid"));
  // Claims changed after signing.
  const size_t first = good.find('.');
  const size_t second = good.find('.', first + 1);
  const std::string changed = good.substr(0, first + 1) +
                              base64Url(claimsJson(R"("extra":1)")) +
                              good.substr(second);
  EXPECT(hasCode(verify(changed, keys, 2, claims), "signature_invalid"));
  // Signature bit flipped.
  std::string flipped = good;
  flipped[flipped.size() - 5] = flipped[flipped.size() - 5] == 'A' ? 'B' : 'A';
  EXPECT(hasCode(verify(flipped, keys, 2, claims), "signature_invalid"));
  // Unknown key id.
  EXPECT(hasCode(verify(token(key,
                              R"({"alg":"ES256","kid":"nobody","typ":"rad-fw-prov+jws"})",
                              claimsJson()),
                        keys, 2, claims),
                 "signature_invalid"));
  // Other algorithms, types and critical extensions.
  EXPECT(hasCode(verify(token(key,
                              R"({"alg":"none","kid":"test-main","typ":"rad-fw-prov+jws"})",
                              claimsJson()),
                        keys, 2, claims),
                 "signature_invalid"));
  EXPECT(hasCode(verify(token(key,
                              R"({"alg":"HS256","kid":"test-main","typ":"rad-fw-prov+jws"})",
                              claimsJson()),
                        keys, 2, claims),
                 "signature_invalid"));
  EXPECT(hasCode(verify(token(key,
                              R"({"alg":"ES256","kid":"test-main","typ":"JWT"})",
                              claimsJson()),
                        keys, 2, claims),
                 "signature_invalid"));
  EXPECT(hasCode(verify(token(key,
                              R"({"alg":"ES256","crit":["x"],"kid":"test-main","typ":"rad-fw-prov+jws"})",
                              claimsJson()),
                        keys, 2, claims),
                 "signature_invalid"));
  // No keys, or no verifier.
  EXPECT(hasCode(verify(good, keys, 0, claims), "signature_required"));
  EXPECT(hasCode(provenance::verifyToken(good.data(), good.size(), keys, 2,
                                         nullptr, claims),
                 "signature_required"));
}

void testClaimFailures(const TestKey &key, const OtaSigningKey *keys) {
  provenance::Claims claims;
  const auto rejectedClaims = [&](const std::string &json) {
    return hasCode(verify(token(key, DEFAULT_HEADER, json), keys, 2, claims),
                   "signature_invalid");
  };
  // A release must claim the track of the key that signed it.
  std::string stagingClaims = claimsJson();
  stagingClaims.replace(stagingClaims.find(R"("track":"main")"), 14,
                        R"("track":"staging")");
  EXPECT(rejectedClaims(stagingClaims));
  std::string schema = claimsJson();
  schema.replace(schema.find("provenance.v1"), 13, "provenance.v2");
  EXPECT(rejectedClaims(schema));
  std::string issuer = claimsJson();
  issuer.replace(issuer.find("research-and-desire"), 19, "someone-else-entirely");
  EXPECT(rejectedClaims(issuer));
  std::string noSize = claimsJson();
  noSize.replace(noSize.find("1234"), 4, "0");
  EXPECT(rejectedClaims(noSize));
  std::string upperDigest = claimsJson();
  upperDigest.replace(upperDigest.find(std::string(64, 'a')), 64,
                      std::string(64, 'A'));
  EXPECT(rejectedClaims(upperDigest));
  EXPECT(rejectedClaims("[]"));
  EXPECT(rejectedClaims("not json"));

  // A staging key signs staging releases.
  const std::string stagingHeader =
      R"({"alg":"ES256","kid":"test-staging","typ":"rad-fw-prov+jws"})";
  EXPECT(verify(token(key, stagingHeader, stagingClaims), keys, 2, claims).ok);
  EXPECT(claims.track == "staging");
  EXPECT(hasCode(verify(token(key, stagingHeader, claimsJson()), keys, 2, claims),
                 "signature_invalid"));
}

void testMalformedTokens(const TestKey &key, const OtaSigningKey *keys) {
  provenance::Claims claims;
  const std::string good = token(key, DEFAULT_HEADER, claimsJson());
  const char *bad[] = {"", ".", "..", "a.b", "a.b.c.d", "...", "x.y.z"};
  for (const char *value : bad)
    EXPECT(!verify(value, keys, 2, claims).ok);
  EXPECT(!verify(good + ".", keys, 2, claims).ok);
  EXPECT(!verify(good + "=", keys, 2, claims).ok);
  EXPECT(!verify("." + good, keys, 2, claims).ok);
  std::string plus = good;
  plus[3] = '+';
  EXPECT(!verify(plus, keys, 2, claims).ok);
  // Every prefix and a NUL anywhere fail without reading past the length.
  for (size_t length = 0; length < good.size(); ++length) {
    const std::string prefix = good.substr(0, length);
    std::vector<char> exact(prefix.begin(), prefix.end());
    EXPECT(!provenance::verifyToken(exact.data(), exact.size(), keys, 2,
                                    opensslVerify, claims)
                .ok);
  }
  for (size_t index = 0; index < good.size(); index += 7) {
    std::string withNul = good;
    withNul[index] = '\0';
    EXPECT(!verify(withNul, keys, 2, claims).ok);
  }
  // 63- and 65-byte signatures.
  const size_t last = good.rfind('.');
  const std::string input = good.substr(0, last);
  const std::string raw = key.sign(input);
  EXPECT(!verify(input + "." + base64Url(raw.substr(0, 63)), keys, 2, claims).ok);
  EXPECT(!verify(input + "." + base64Url(raw + "x"), keys, 2, claims).ok);
}

void testBase64Url() {
  std::vector<uint8_t> output;
  EXPECT(provenance::decodeBase64Url("TWFu", 4, output));
  EXPECT(output.size() == 3 && output[0] == 'M' && output[2] == 'n');
  EXPECT(provenance::decodeBase64Url("TWE", 3, output));
  EXPECT(output.size() == 2);
  EXPECT(!provenance::decodeBase64Url("TWF", 3, output));  // stray bits
  EXPECT(!provenance::decodeBase64Url("T", 1, output));
  EXPECT(!provenance::decodeBase64Url("TW=", 3, output));
  EXPECT(!provenance::decodeBase64Url("TW/u", 4, output));
  EXPECT(!provenance::decodeBase64Url("", 0, output));
}

void testVersionComparison() {
  int order = 9;
  EXPECT(provenance::compareVersions("1.0.10", "1.0.9", order) && order == 1);
  EXPECT(provenance::compareVersions("1.0.9", "1.0.10", order) && order == -1);
  EXPECT(provenance::compareVersions("v1.2", "1.2.0", order) && order == 0);
  EXPECT(provenance::compareVersions("1.21.62", "1.21.62", order) && order == 0);
  EXPECT(provenance::compareVersions("1.2.3-rc.1", "1.2.3", order) && order == 0);
  EXPECT(provenance::compareVersions("2", "1.99.99", order) && order == 1);
  const char *invalid[] = {"", "dev", "1..2", "1.2.", ".1", "1.a",
                           "1.2.3.4.5", "1234567890.0", "1.2 ", "-1"};
  for (const char *value : invalid)
    EXPECT(!provenance::compareVersions(value, "1.0.0", order));
  EXPECT(!provenance::compareVersions("1.0.0", nullptr, order));
}

void testClaimPolicy() {
  provenance::Claims claims;
  claims.deviceType = "ossm";
  claims.hardwareVariant = "v2";
  claims.version = "1.0.79";
  claims.track = "main";
  const auto check = [&](const char *deviceType, const char *variant,
                         const char *running, bool allowDowngrade,
                         const char *track = nullptr) {
    return provenance::checkClaims(
        claims, {deviceType, variant, track, running, allowDowngrade});
  };
  EXPECT(check("ossm", nullptr, "1.0.79", false, "main").ok);
  EXPECT(hasCode(check("ossm", nullptr, "1.0.79", false, "staging"),
                 "release_mismatch"));
  EXPECT(check("ossm", "v2", "1.0.79", false).ok);
  EXPECT(check("OSSM", nullptr, "1.0.78", false).ok);
  EXPECT(hasCode(check("lkbx", nullptr, "1.0.78", false), "release_mismatch"));
  EXPECT(hasCode(check(nullptr, nullptr, "1.0.78", false), "release_mismatch"));
  EXPECT(hasCode(check("ossm", "v1", "1.0.78", false), "release_mismatch"));
  EXPECT(hasCode(check("ossm", nullptr, "1.0.80", false), "downgrade_refused"));
  EXPECT(hasCode(check("ossm", nullptr, "dev", false), "downgrade_refused"));
  EXPECT(hasCode(check("ossm", nullptr, nullptr, false), "downgrade_refused"));
  EXPECT(check("ossm", nullptr, "1.0.80", true).ok);
  claims.hardwareVariant.clear();
  EXPECT(hasCode(check("ossm", "v2", "1.0.78", false), "release_mismatch"));
  EXPECT(check("ossm", nullptr, "1.0.78", false).ok);
}

void testApplicationBinding() {
  provenance::Claims claims;
  claims.applicationSha256 = std::string(64, 'a');
  claims.applicationSizeBytes = 1234;
  EXPECT(provenance::checkApplication(claims, 1234, std::string(64, 'a').c_str()).ok);
  EXPECT(hasCode(provenance::checkApplication(claims, 1235,
                                              std::string(64, 'a').c_str()),
                 "release_mismatch"));
  EXPECT(hasCode(provenance::checkApplication(claims, 1234,
                                              std::string(64, 'b').c_str()),
                 "release_mismatch"));
  EXPECT(hasCode(provenance::checkApplication(claims, 1234, nullptr),
                 "release_mismatch"));
}

// RADR 1.0.79, production track, as published (provenance.json and
// manifest.json under radr-firmware/releases/1.0.79/8eb4d43...). The manifest
// is hashed byte for byte, final newline included.
const char *RADR_TOKEN =
    "eyJhbGciOiJFUzI1NiIsImtpZCI6InJkLWZ3LXByb2R1Y3Rpb24tMjAyNi0wOC0wMSIsInR5cCI6InJhZC1mdy1wcm92K2p3cyJ9."
    "eyJhcHBsaWNhdGlvblNoYTI1NiI6Ijk3MDY0MmU5OWE3NjkyOWZiODY3NzkxMzc4NDZiNzJiMGVkZTk4MGNlYWNiNmM4ZDg3NDE2"
    "MzZjNDMyOGExODYiLCJhcHBsaWNhdGlvblNpemVCeXRlcyI6MjMzMzk4NCwiYnVpbGRTaGEiOiI4ZWI0ZDQzN2U1OTI5YmE2MThh"
    "M2ZkZmJiZjdhN2ZjN2UwMjkyOWE0IiwiZGV2aWNlVHlwZSI6InJhZHIiLCJoYXJkd2FyZVZhcmlhbnQiOiJkZWZhdWx0IiwiaXNz"
    "dWVkQXQiOiIyMDI2LTEyLTA5VDExOjIzOjQ2LjE3NzEwOFoiLCJpc3N1ZXIiOiJyZXNlYXJjaC1hbmQtZGVzaXJlIiwia2luZCI6"
    "ImZpcm13YXJlIiwibWFuaWZlc3RTaGEyNTYiOiJlNWVlYjVlMjc2YWQ0ZjFmNjVmZDZjMTNkNGYxM2NlZmUzMjgyMjQyZmVhNDlk"
    "NzgyMzc3MjNjZjZhZWIwOGQ4IiwicnVudGltZUltYWdlU2hhMjU2IjoiNzg4Y2M0MWY4Yjk3MDJiN2RiMmZjMmFkYmRhYTZkNDEw"
    "MmNiNzI2MzNmOTVkN2E1MzFlOGMxYTk1Nzg3ODNlMyIsInNjaGVtYSI6InJhZC5maXJtd2FyZS5wcm92ZW5hbmNlLnYxIiwidHJh"
    "Y2siOiJtYWluIiwidmVyc2lvbiI6IjEuMC43OSJ9."
    "h3jrNl0Crh0rRvc2Mb8oJlY9qK3uOOU160y3co8tTwxwSk5McaCZ3R6PlDZUO2QxKX2SNLKss9prWoLPx7l3eA";

const char *RADR_MANIFEST =
    R"({"artifacts":[{"filename":"littlefs.bin","installOrder":1,"installable":true,"role":"filesystem",)"
    R"("sha256":"8fa00503642abbdb4fc19ef2e0b78b6f98b5ab5b8f987a5a3d4b06b9a9128834","sizeBytes":3538944},)"
    R"({"filename":"firmware.bin","installOrder":2,"installable":true,"role":"application",)"
    R"("sha256":"970642e99a76929fb86779137846b72b0ede980ceacb6c8d8741636c4328a186","sizeBytes":2333984},)"
    R"({"filename":"bootloader.bin","installOrder":3,"installable":false,"role":"bootloader",)"
    R"("sha256":"31b3c1be45dc5a76aa85c82540d6787b675e711eaf11021a5eea7e36f469c6de","sizeBytes":19968},)"
    R"({"filename":"partitions.bin","installOrder":4,"installable":false,"role":"partitions",)"
    R"("sha256":"bd0f7954aca2ef7d925ee21aaa1f3dc8822d1d6ce5cbbd26a135e5886bfff6ce","sizeBytes":3072},)"
    R"({"filename":"web-installer.bin","installOrder":5,"installable":false,"role":"web-installer",)"
    R"("sha256":"09e02459d8759b2d844dbcbd35d6cab2de0ec4a060d2f3773bdb73fc637daf74","sizeBytes":16711680}],)"
    R"("buildSha":"8eb4d437e5929ba618a3fdfbbf7a7fc7e02929a4","deviceType":"radr","protocolVersion":1,)"
    R"("track":"main","version":"1.0.79"})"
    "\n";

void testPublishedRelease() {
  provenance::Claims claims;
  const std::string value = RADR_TOKEN;
  EXPECT(verify(value, RAD_FIRMWARE_SIGNING_KEYS, RAD_FIRMWARE_SIGNING_KEY_COUNT,
                claims)
             .ok);
  EXPECT(claims.keyId == "rd-fw-production-2026-08-01");
  EXPECT(claims.deviceType == "radr");
  EXPECT(claims.hardwareVariant == "default");
  EXPECT(provenance::checkClaims(claims, {"radr", "default", "main", "1.0.78", false}).ok);
  EXPECT(hasCode(provenance::checkClaims(claims, {"ossm", nullptr, nullptr, "1.0.78", false}),
                 "release_mismatch"));
  EXPECT(hasCode(provenance::checkClaims(claims, {"radr", nullptr, nullptr, "1.0.80", false}),
                 "downgrade_refused"));
  EXPECT(provenance::checkApplication(
             claims, 2333984,
             "970642e99a76929fb86779137846b72b0ede980ceacb6c8d8741636c4328a186")
             .ok);

  const std::string manifest = RADR_MANIFEST;
  const std::string digest = sha256Hex(manifest);
  EXPECT(digest == claims.manifestSha256);
  const char *filesystem =
      "8fa00503642abbdb4fc19ef2e0b78b6f98b5ab5b8f987a5a3d4b06b9a9128834";
  EXPECT(provenance::checkManifestArtifact(claims, "filesystem", manifest.data(),
                                           manifest.size(), digest.c_str(),
                                           3538944, filesystem)
             .ok);
  EXPECT(hasCode(provenance::checkManifestArtifact(
                     claims, "filesystem", manifest.data(), manifest.size(),
                     digest.c_str(), 3538945, filesystem),
                 "release_mismatch"));
  // Listed but not installable.
  EXPECT(hasCode(provenance::checkManifestArtifact(
                     claims, "bootloader", manifest.data(), manifest.size(),
                     digest.c_str(), 19968,
                     "31b3c1be45dc5a76aa85c82540d6787b675e711eaf11021a5eea7e36f469c6de"),
                 "release_mismatch"));
  // Another manifest, with its own correct digest, is not the release's.
  std::string other = manifest;
  other.replace(other.find("3538944"), 7, "3538945");
  EXPECT(hasCode(provenance::checkManifestArtifact(
                     claims, "filesystem", other.data(), other.size(),
                     sha256Hex(other).c_str(), 3538945, filesystem),
                 "release_mismatch"));
  EXPECT(hasCode(provenance::checkManifestArtifact(claims, "filesystem", nullptr,
                                                   0, digest.c_str(), 3538944,
                                                   filesystem),
                 "signature_required"));

  // The production key does not sign staging releases, and only a trusted
  // key list verifies.
  const OtaSigningKey stagingOnly[] = {RAD_FIRMWARE_SIGNING_KEYS[1]};
  EXPECT(hasCode(verify(value, stagingOnly, 1, claims), "signature_invalid"));
}

void testManifestEdgeCases(const TestKey &key, const OtaSigningKey *keys) {
  const auto releaseWithManifest = [&](const std::string &manifest,
                                       provenance::Claims &claims) {
    std::string json = claimsJson();
    json.replace(json.find(std::string(64, 'b')), 64, sha256Hex(manifest));
    return verify(token(key, DEFAULT_HEADER, json), keys, 2, claims).ok;
  };
  const std::string sha(64, 'c');
  const auto check = [&](const std::string &manifest) {
    provenance::Claims claims;
    EXPECT(releaseWithManifest(manifest, claims));
    const std::string digest = sha256Hex(manifest);
    return provenance::checkManifestArtifact(claims, "filesystem",
                                             manifest.data(), manifest.size(),
                                             digest.c_str(), 10, sha.c_str());
  };
  const std::string entry =
      R"({"role":"filesystem","installable":true,"sizeBytes":10,"sha256":")" +
      sha + R"("})";
  const std::string head =
      R"({"deviceType":"ossm","track":"main","version":"1.0.79","artifacts":[)";
  EXPECT(check(head + entry + "]}").ok);
  // Two filesystem entries are ambiguous.
  EXPECT(hasCode(check(head + entry + "," + entry + "]}"), "release_mismatch"));
  EXPECT(hasCode(check(head + "]}"), "release_mismatch"));
  EXPECT(hasCode(check(R"({"deviceType":"lkbx","track":"main","version":"1.0.79","artifacts":[)" +
                       entry + "]}"),
                 "release_mismatch"));
  EXPECT(hasCode(check(R"({"deviceType":"ossm","track":"main","version":"1.0.70","artifacts":[)" +
                       entry + "]}"),
                 "release_mismatch"));
  EXPECT(hasCode(check("[]"), "release_mismatch"));
  EXPECT(hasCode(check("{"), "release_mismatch"));
}

}  // namespace

int main() {
  TestKey key;
  TestKey other;
  const OtaSigningKey keys[] = {
      {"test-main", "main", key.pem.c_str()},
      {"test-staging", "staging", key.pem.c_str()},
  };
  testValidTokenReadsClaims(key, keys);
  testManySignaturesVerify(key, keys);
  testSignatureFailures(key, other, keys);
  testClaimFailures(key, keys);
  testMalformedTokens(key, keys);
  testBase64Url();
  testVersionComparison();
  testClaimPolicy();
  testApplicationBinding();
  testPublishedRelease();
  testManifestEdgeCases(key, keys);
  if (failures != 0) {
    std::fprintf(stderr, "%d OTA provenance check(s) failed\n", failures);
    return 1;
  }
  std::puts("OTA provenance tests passed");
  return 0;
}
