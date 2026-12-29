import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((ROOT / "protocol" / "rad-ble-v1.json").read_text())

    def test_service_uuids_are_unique_rad_uuids(self):
        values = list(self.data["services"].values())
        self.assertEqual(len(values), len(set(values)))
        for value in values:
            self.assertRegex(value, r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
            self.assertIn("-0001-", value)

    def test_characteristic_suffixes_are_unique(self):
        suffixes = [item["suffix"] for item in self.data["characteristics"].values()]
        self.assertEqual(len(suffixes), len(set(suffixes)))
        for suffix in suffixes:
            self.assertRegex(suffix, r"^[0-9a-f]{4}$")

    def test_required_characteristics_have_no_channel_gate(self):
        for name, item in self.data["characteristics"].items():
            if item["required"]:
                self.assertNotIn("channel", item, name)
            else:
                self.assertIn("channel", item, name)

    def test_security_modes_match_the_library(self):
        # RadBlePairing.h securityName() reports these in Protocol Info.
        self.assertEqual(self.data["security"]["modes"], ["open", "paired"])
        header = (ROOT / "src" / "RadBlePairing.h").read_text()
        for mode in self.data["security"]["modes"]:
            self.assertIn(f'"{mode}"', header)
        self.assertIn("pairing_required", self.data["errors"])
        self.assertIn("unauthorized", self.data["errors"])

    def test_operations_and_errors_are_unique(self):
        operations = list(self.data["operations"].values())
        self.assertEqual(len(operations), len(set(operations)))
        self.assertEqual(len(self.data["errors"]), len(set(self.data["errors"])))
        self.assertEqual(self.data["errors"], sorted(self.data["errors"]))


if __name__ == "__main__":
    unittest.main()


class ReleaseVersionTests(unittest.TestCase):
    def test_library_json_matches_reported_library_version(self):
        # Devices report libraryVersion (generated from the manifest) on the
        # wire; it must match the published package version.
        root = Path(__file__).resolve().parents[1]
        package = json.loads((root / "library.json").read_text())
        manifest = json.loads((root / "protocol" / "rad-ble-v1.json").read_text())
        self.assertEqual(package["version"], manifest["libraryVersion"])


class SigningKeyTests(unittest.TestCase):
    # SHA-256 of each public key's DER, as pinned by the firmware release
    # workflows (PROVENANCE_KEYS in .github/scripts/publish_immutable_firmware.py
    # of every firmware repository).
    FINGERPRINTS = {
        "rd-fw-production-2026-08-01": ("main", "13f51408cd35f7925d9405e1b04d4e6ebdb57d2149f0eae522caaf3fc4d3aed6"),
        "rd-fw-staging-2026-08-01": ("staging", "35fb9c22de8d69e3a1bb999c69f110b53b4879cd884af10b92cc137013b1c2cc"),
    }

    def test_built_in_keys_match_the_release_signing_keys(self):
        import base64
        import hashlib

        source = (Path(__file__).resolve().parents[1] / "src" / "RadBleOtaProvenance.h").read_text()
        block = source.split("RAD_FIRMWARE_SIGNING_KEYS[] = {", 1)[1].split("};", 1)[0]
        entries = re.findall(
            r'\{"([^"]+)", "([^"]+)",\s*((?:"[^"]*"\s*)+)\}', block)
        found = {}
        for key_id, track, pem_literals in entries:
            pem = "".join(re.findall(r'"([^"]*)"', pem_literals)).replace("\\n", "\n")
            body = pem.split("-----BEGIN PUBLIC KEY-----", 1)[1].split("-----END PUBLIC KEY-----", 1)[0]
            der = base64.b64decode("".join(body.split()))
            found[key_id] = (track, hashlib.sha256(der).hexdigest())
        self.assertEqual(found, self.FINGERPRINTS)
