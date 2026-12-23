"""Checks protocol/lkbx-owner-v1.json against itself and against RAD BLE v1.

The vectors are rebuilt here from the owner key with Python's hmac. The Lockbox
firmware checks the same file with its own code.
"""
import base64
import hashlib
import hmac
import itertools
import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OWNER = json.loads((ROOT / "protocol" / "lkbx-owner-v1.json").read_text())
MANIFEST = json.loads((ROOT / "protocol" / "rad-ble-v1.json").read_text())
MAX_MESSAGE_BYTES = MANIFEST["limits"]["maxMessageBytes"]


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def from_base64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def check_field(name: str, field: dict, value) -> None:
    kinds = {"string": str, "integer": int, "boolean": bool}
    if value is None:
        assert "null" in field["type"], name
        return
    kind = kinds[field["type"].split("|")[0]]
    assert type(value) is kind, f"{name}: {value!r}"
    if kind is int:
        assert field.get("min", 0) <= value <= field.get("max", 2**53), name
    if kind is str:
        size = len(value.encode())
        assert field.get("minBytes", 0) <= size <= field.get("maxBytes", size), name
        assert re.fullmatch(field.get("pattern", ".*"), value), name
        assert value in field.get("values", {value: ""}), name


class LockboxOwnerProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = OWNER["vectors"]
        cls.limits = OWNER["limits"]
        cls.key = bytes.fromhex(cls.vectors["ownerKeyHex"])
        cls.key_id = mac(cls.key, OWNER["ownerKey"]["idLabel"])[
            : cls.limits["keyIdBytes"]].hex()
        cls.command_key = mac(cls.key, OWNER["ownerKey"]["commandLabel"])
        cls.status_key = mac(cls.key, OWNER["ownerKey"]["statusLabel"])

    def test_keys(self):
        self.assertEqual(len(self.key), self.limits["keyBytes"])
        self.assertEqual(self.vectors["keyId"], self.key_id)
        self.assertEqual(self.vectors["commandKeyHex"], self.command_key.hex())
        self.assertEqual(self.vectors["statusKeyHex"], self.status_key.hex())
        self.assertEqual(
            self.vectors["ownerKeyText"],
            f'{OWNER["ownerKey"]["textPrefix"]}.{self.key_id}.{base64url(self.key)}')
        self.assertEqual(len(from_base64url(self.vectors["challenge"])),
                         self.limits["challengeBytes"])

    def test_signed_commands(self):
        prefix = OWNER["signing"]["commandPrefix"]
        field = OWNER["signing"]["signatureField"]
        for vector in self.vectors["commands"]:
            with self.subTest(vector["name"]):
                request = vector["request"]
                body = json.loads(request)
                signature = body.pop(field)
                head = compact(body)[:-1]
                self.assertEqual(request, f'{head},"{field}":"{signature}"}}')
                self.assertEqual(signature, base64url(mac(
                    self.command_key,
                    f'{prefix}.{self.key_id}.{self.vectors["challenge"]}.{head}')))
                self.assertEqual(len(request.encode()) - len(head.encode()),
                                 self.limits["signatureTailBytes"])
                self.assertLessEqual(len(request.encode()), MAX_MESSAGE_BYTES)
                for name in ("id", "op", "path"):
                    self.assertIn(name, body)
                self.check_request(body)

    def test_a_signer_checks_the_challenge(self):
        """A challenge becomes part of the signed text as it came. So the contract
        says what one looks like, as it does for the nonce of a status, and that
        nothing else is signed."""
        nonce = OWNER["status"]["args"]["nonce"]["pattern"]
        challenge = OWNER["challenge"]["result"]["challenge"]
        self.assertIsInstance(challenge, dict, "no pattern to check it with")
        self.assertEqual(challenge["pattern"], nonce)
        self.assertTrue(re.fullmatch(nonce, self.vectors["challenge"]))
        self.assertTrue(any("challenge" in rule and "refuse" in rule
                            for rule in OWNER["signing"]["rules"]),
                        "no rule tells the signer to refuse any other text")
        for bad in self.vectors["badChallenges"]:
            with self.subTest(bad["name"]):
                self.assertFalse(re.fullmatch(nonce, bad["challenge"]))
        self.assertTrue(any("key id" in rule and "signer's own" in rule
                            for rule in OWNER["signing"]["rules"]),
                        "no rule tells the signer to use its own key id")

    def check_request(self, body):
        self.assertIn(body["op"], MANIFEST["operations"].values())
        if body["op"] == "control.acquire":
            return
        path = next(item for item in OWNER["paths"].values()
                    if item["path"] == body["path"])
        self.assertTrue(path["signed"])
        self.assertIn(body["op"], path["operations"])
        self.assertIn("lease", body)
        if body["path"] != OWNER["paths"]["SESSION"]["path"]:
            return
        args = dict(body["args"])
        check_field("sessionId", OWNER["session"]["sessionId"], args.pop("sessionId"))
        fields = OWNER["session"]["actions"][args.pop("action")]["fields"]
        self.assertLessEqual({name for name, field in fields.items()
                              if field.get("required")}, set(args))
        for name, value in args.items():
            check_field(name, fields[name], value)
        if args.get("emergencyUnlock") is False:
            self.assertLessEqual(args["duration"], self.limits["lockedInDurationMaxMs"])

    def test_every_action_with_fields_has_a_vector(self):
        signed = {json.loads(vector["request"])["args"].get("action")
                  for vector in self.vectors["commands"]
                  if "args" in json.loads(vector["request"])}
        for name, action in OWNER["session"]["actions"].items():
            if action["fields"]:
                self.assertIn(name, signed)

    def test_largest_offer_uses_every_field(self):
        largest = max(self.vectors["commands"], key=lambda v: len(v["request"]))
        args = json.loads(largest["request"])["args"]
        self.assertEqual(set(args) - {"action", "sessionId"},
                         set(OWNER["session"]["actions"]["offer"]["fields"]))

    def signed_status(self, nonce, status):
        payload = base64url(compact(status).encode())
        signature = base64url(mac(
            self.status_key,
            f'{OWNER["signing"]["statusPrefix"]}.{self.key_id}.{nonce}.{payload}'))
        return compact({"kid": self.key_id, "s": payload, "sig": signature})

    def test_signed_statuses(self):
        fields = OWNER["status"]["fields"]
        for vector in self.vectors["statuses"]:
            with self.subTest(vector["name"]):
                status = json.loads(vector["status"])
                check_field("nonce", OWNER["status"]["args"]["nonce"], vector["nonce"])
                self.assertEqual(compact(status), vector["status"])
                self.assertEqual(vector["result"],
                                 self.signed_status(vector["nonce"], status))
                self.assertEqual(list(status), list(fields))
                for name, value in status.items():
                    check_field(name, fields[name], value)

    def test_every_status_fits_one_response(self):
        fields = OWNER["status"]["fields"]
        nonce = self.vectors["statuses"][0]["nonce"]
        for state, end in itertools.product(fields["state"]["values"],
                                            fields["end"]["values"]):
            if state in ("offered", "locked", "break", "ready") and end:
                continue  # the session in the status has not ended
            running = state in ("offered", "locked", "break", "ready")
            result = self.signed_status(nonce, {
                "state": state, "sessionId": "s" * self.limits["sessionIdMaxChars"],
                "paddle": False, "backplate": False,
                "left": self.limits["durationMaxMs"] if running else None,
                "emergency": "off", "clock": False, "event": 2**32 - 1, "end": end})
            # The Lockbox's longest state name has 31 characters.
            response = compact({
                "v": 1, "id": 2**32 - 1, "stage": "completed", "ok": True,
                "code": "ok", "stateBefore": "s" * 32, "stateAfter": "s" * 32,
                "result": json.loads(result)})
            self.assertLessEqual(len(response), MAX_MESSAGE_BYTES, (state, end))

    def test_limits_agree_with_the_fields(self):
        limits = self.limits
        offer = OWNER["session"]["actions"]["offer"]["fields"]
        set_time = OWNER["session"]["actions"]["setTime"]["fields"]
        for field in (offer["duration"], set_time["duration"]):
            self.assertEqual((field["min"], field["max"]),
                             (limits["durationMinMs"], limits["durationMaxMs"]))
        self.assertEqual((offer["breakMax"]["min"], offer["breakMax"]["max"]),
                         (limits["breakMinMs"], limits["breakMaxMs"]))
        self.assertLessEqual(offer["breakMax"]["min"], offer["breakMax"]["default"])
        self.assertLessEqual(offer["breakMax"]["default"], offer["breakMax"]["max"])
        self.assertEqual(offer["breakRegularity"]["max"], limits["breakRegularityMaxMs"])
        for field in (OWNER["claim"]["write"]["args"]["name"], offer["lockName"],
                      offer["requestedBy"]):
            self.assertEqual(field["maxBytes"], limits["nameMaxBytes"])
        self.assertIn(f'{{1,{limits["sessionIdMaxChars"]}}}',
                      OWNER["session"]["sessionId"]["pattern"])
        self.assertEqual(OWNER["claim"]["write"]["result"]["expiresInMs"],
                         limits["claimTimeoutMs"])
        self.assertEqual(OWNER["challenge"]["result"]["ttlMs"], limits["challengeTtlMs"])

    def test_a_field_has_a_default_or_must_be_there(self):
        """Otherwise nobody could tell what the box does without it."""
        for name, action in OWNER["session"]["actions"].items():
            for field, rule in action["fields"].items():
                if (name, field) == ("setTime", "emergencyUnlock"):
                    continue  # without it nothing changes
                self.assertNotEqual("default" in rule, rule.get("required", False),
                                    (name, field))

    def test_names_match_rad_ble(self):
        self.assertEqual(OWNER["transport"]["manifest"], "rad-ble-v1.json")
        self.assertIn(OWNER["transport"]["service"], MANIFEST["services"])
        self.assertIn(OWNER["transport"]["security"], MANIFEST["security"]["modes"])
        self.assertLessEqual(set(OWNER["errors"]), set(MANIFEST["errors"]))
        paths = [item["path"] for item in OWNER["paths"].values()]
        self.assertEqual(len(paths), len(set(paths)))
        for item in OWNER["paths"].values():
            self.assertLessEqual(set(item["operations"]),
                                 set(MANIFEST["operations"].values()))
            # What is signed changes the box, and reads are never signed.
            for operation in item["operations"]:
                if operation.endswith(".read"):
                    self.assertFalse(item["signed"])


class ACombinedReadTest(unittest.TestCase):
    def test_a_confidential_answer_stays_confidential(self):
        """Also when it is read together with others (sensor.readMany). The
        answer to owner.claim is one."""
        source = (ROOT / "src" / "RadBle.cpp").read_text()
        start = source.index('if (operation == "sensor.readMany")')
        body = source[start:source.index("return true;\n  }\n", source.index(
            "serializeJson(combined, result);", start))]
        self.assertIn("item.confidential", body)


if __name__ == "__main__":
    unittest.main()
