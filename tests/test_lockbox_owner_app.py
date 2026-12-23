"""Runs examples/LockboxOwnerApp against the vectors and against a stand-in box.

The stand-in is written from protocol/lkbx-owner-v1.json alone and is strict
where the contract is: signatures over the exact bytes, rising ids, one
challenge at a time, a lease for every change.
"""
import asyncio
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


class BleakError(Exception):
    pass


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "lockbox_owner_app", ROOT / "examples" / "LockboxOwnerApp" / "lockbox_owner_app.py")
app = importlib.util.module_from_spec(spec)
with mock.patch.dict(sys.modules, {  # The tests need no Bluetooth.
        "bleak": types.SimpleNamespace(BleakClient=None, BleakScanner=None),
        "bleak.exc": types.SimpleNamespace(BleakError=BleakError)}):
    spec.loader.exec_module(app)
VECTORS = app.OWNER["vectors"]
MAX_MESSAGE_BYTES = app.RAD_BLE["limits"]["maxMessageBytes"]


class StandInBox:
    """A Lockbox behind what the app uses of a Bleak client."""

    address = "C2:00:00:00:00:01"

    def __init__(self, answer="ready"):
        self.answer_to_claim = answer
        self.key = VECTORS["ownerKeyText"]
        self.signer = app.OwnerKey(self.key)
        self.claim = "open"
        self.reads_of_claim = 0
        self.challenge = None
        self.challenges = 0
        self.lease = 0
        self.last_id = 0
        self.requests = []
        self.status = {
            "state": "open", "sessionId": "", "paddle": False, "backplate": True,
            "left": None, "emergency": "on", "clock": True, "event": 0, "end": ""}

    async def start_notify(self, uuid, callback):
        assert uuid == "522b443a-4c4b-4258-1100-420badbabe69"
        self.indicate = callback
        self.last_id, self.challenge = 0, None

    async def disconnect(self):
        self.indicate = None

    async def write_gatt_char(self, uuid, data, response):
        assert uuid == "522b443a-4c4b-4258-1000-420badbabe69" and response
        assert len(data) <= MAX_MESSAGE_BYTES
        request = json.loads(data)
        assert request["id"] > self.last_id, "every request has its own, higher id"
        self.last_id = request["id"]
        self.requests.append(request)
        self.say(request, "accepted", True)
        try:
            result = self.handle(request, data.decode())
            self.say(request, "completed", True, code="ok", result=result)
        except app.Refused as refused:
            self.say(request, "failed", False, code=str(refused))

    def say(self, request, stage, ok, **more):
        message = {"v": 1, "id": request["id"], "stage": stage, "ok": ok, **more}
        asyncio.get_running_loop().call_soon(
            self.indicate, None, bytearray(app.compact(message).encode()))

    def handle(self, request, text):
        operation, path, args = request["op"], request["path"], request.get("args", {})
        if operation == "sensor.read":
            return {"owner.claim": self.read_claim, "owner.challenge": self.new_challenge,
                    "owner.status": self.signed_status}[path](**args)
        if self.claim in ("ready", "owned"):
            self.check_signature(request, text)
        if operation == "control.acquire":
            self.lease += 1
            return {"lease": self.lease, "ttlMs": args["ttl"] * 1000}
        if request.get("lease") != self.lease:
            raise app.Refused("lease_required")
        if path == "owner.claim":
            self.claim, self.name = "waiting", args["name"]
            return {"state": "waiting", "expiresInMs": 60000}
        if path == "owner.confirm":
            self.claim = "owned"
            return {"state": "owned", "kid": self.signer.key_id}
        if path == "owner.release":
            self.claim = "open"
            return {"state": "open"}
        return self.session(**args)

    def check_signature(self, request, text):
        if "sig" not in request:
            raise app.Refused("signature_required")
        if self.challenge is None:
            raise app.Refused("challenge_expired")
        head = text[: -app.LIMITS["signatureTailBytes"]]
        if text != self.signer.sign(self.challenge, json.loads(head + "}")):
            raise app.Refused("signature_invalid")

    def read_claim(self):
        self.reads_of_claim += 1
        if self.claim == "waiting" and self.reads_of_claim > 2:
            self.claim = self.answer_to_claim
            if self.claim == "ready":
                return {"v": 1, "state": "ready", "key": self.key}
        return {"v": 1, "state": self.claim}

    def new_challenge(self):
        self.challenges += 1
        self.challenge = VECTORS["challenge"][:-1] + "AEIMQUYcgk"[self.challenges]
        return {"v": 1, "kid": self.signer.key_id, "challenge": self.challenge, "ttlMs": 120000}

    def signed_status(self, nonce):
        payload = app.base64url(app.compact(self.status).encode())
        text = f'{app.OWNER["signing"]["statusPrefix"]}.{self.signer.key_id}.{nonce}.{payload}'
        return {"kid": self.signer.key_id, "s": payload,
                "sig": app.base64url(app.mac(self.signer._status_key, text))}

    def session(self, action, sessionId, **fields):
        known = app.OWNER["session"]["actions"][action]["fields"]
        required = {name for name, field in known.items() if field.get("required")}
        if not required <= set(fields) <= set(known):
            raise app.Refused("invalid_value")
        if action == "offer":
            self.offer = fields
            self.status.update(state="offered", sessionId=sessionId, left=fields["duration"], end="")
        elif sessionId != self.status["sessionId"]:
            raise app.Refused("invalid_state")
        elif action == "setTime":
            self.status["left"] = fields["duration"]
        else:
            self.status.update({
                "break": {"state": "break", "paddle": False},
                "breakEnd": {"state": "locked", "paddle": True},
                "unlock": {"state": "open", "paddle": False, "left": None, "end": "owner"},
            }[action])
        return {"sessionId": sessionId, "changed": True}

    def accept(self):
        self.status.update(state="locked", paddle=True)


class OwnerKeyTests(unittest.TestCase):
    def setUp(self):
        self.key = app.OwnerKey(VECTORS["ownerKeyText"])

    def test_signs_every_command_as_the_vectors_do(self):
        for vector in VECTORS["commands"]:
            with self.subTest(vector["name"]):
                request = json.loads(vector["request"])
                del request["sig"]
                self.assertEqual(self.key.sign(VECTORS["challenge"], request), vector["request"])

    def test_signs_nothing_that_is_not_a_challenge(self):
        for bad in VECTORS["badChallenges"]:
            with self.subTest(bad["name"]), self.assertRaises(ValueError):
                self.key.sign(bad["challenge"], {"v": 1, "id": 1, "op": "x", "path": ""})

    def test_opens_a_status_once_and_only_for_its_own_question(self):
        for vector in VECTORS["statuses"]:
            nonce, answer = vector["nonce"], json.loads(vector["result"])
            with self.subTest(vector["name"]), mock.patch.object(app.time, "monotonic") as clock:
                clock.return_value = 1000.0
                with self.assertRaises(ValueError):  # Nobody asked.
                    self.key.open_status(nonce, answer)
                self.key._nonces[nonce] = 1000.0
                self.assertEqual(self.key.open_status(nonce, answer), json.loads(vector["status"]))
                with self.assertRaises(ValueError):  # The same answer again.
                    self.key.open_status(nonce, answer)
                self.key._nonces[nonce] = 1000.0
                with self.assertRaises(ValueError):  # Not what the box signed.
                    self.key.open_status(nonce, {**answer, "sig": answer["sig"][::-1]})
                self.key._nonces[nonce] = 1000.0
                clock.return_value = 1121.0
                with self.assertRaises(ValueError):  # Two minutes later.
                    self.key.open_status(nonce, answer)

    def test_takes_only_an_owner_key(self):
        prefix, key_id, key = VECTORS["ownerKeyText"].split(".")
        for text in (f"LKBX2.{key_id}.{key}", f"{prefix}.{key_id[::-1]}.{key}",
                     f"{prefix}.{key_id}.{key[:-4]}"):
            with self.subTest(text), self.assertRaises(ValueError):
                app.OwnerKey(text)


class LockboxOwnerAppTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.key_file = Path(folder.name) / "key.txt"
        self.box = StandInBox()
        quick = mock.patch.object(app.asyncio, "sleep", mock.AsyncMock())
        quick.start()
        self.addCleanup(quick.stop)

    async def run_app(self, *line):
        """One start of the program, which is one connection. Returns what it printed."""
        said, self.connect = io.StringIO(), mock.AsyncMock(return_value=self.box)
        with contextlib.redirect_stdout(said), mock.patch.object(app, "connect", self.connect):
            await app.run(app.command_line().parse_args(["--key", str(self.key_file), *line]))
        self.assertIsNone(self.box.indicate, "the connection is closed")
        return said.getvalue()

    async def refused(self, *line):
        with self.assertRaises(SystemExit) as stopped:
            await self.run_app(*line)
        return str(stopped.exception)

    async def test_from_the_claim_to_the_release(self):
        await self.run_app("claim", "Demo app")
        self.assertEqual((self.box.claim, self.box.name), ("owned", "Demo app"))
        self.assertEqual(self.key_file.read_text().split(),
                         [VECTORS["ownerKeyText"], self.box.address])
        self.assertEqual(self.key_file.stat().st_mode & 0o077, 0)

        await self.run_app("offer", "60", "breakEnabled=true", "lockName=Long lock")
        self.assertEqual(self.box.offer, {
            "duration": 3_600_000, "emergencyUnlock": True, "breakEnabled": True,
            "lockName": "Long lock"})
        self.box.accept()
        self.assertIn('"locked"  The owner\'s session is running.', await self.run_app("status"))
        self.assertIn("5400000", await self.run_app("time", "90"))
        self.assertIn('"break"', await self.run_app("break"))
        self.assertIn('"locked"', await self.run_app("break-end"))
        self.assertIn('"owner"  The owner unlocked it', await self.run_app("unlock"))

        await self.run_app("release")
        self.assertEqual(self.box.claim, "open")
        self.assertFalse(self.key_file.exists())

    async def test_every_command_goes_to_the_box_of_the_key(self):
        await self.run_app("claim", "Demo app")
        self.connect.assert_awaited_once_with(None)
        await self.run_app("status")
        self.connect.assert_awaited_once_with(self.box.address)
        self.key_file.unlink()
        self.box = StandInBox()
        self.box.address = "C2:00:00:00:00:02"
        said = await self.run_app("claim", "Demo app", "--address", self.box.address)
        self.connect.assert_awaited_once_with(self.box.address)
        self.assertIn(self.box.address, said)

    async def test_a_challenge_that_ran_out_is_read_again(self):
        await self.run_app("claim", "Demo app")
        lockbox = app.Lockbox(self.box, app.OwnerKey(VECTORS["ownerKeyText"]))
        await lockbox.open()
        await lockbox.session("offer", "one", duration=60_000, emergencyUnlock=True)
        self.box.challenge, before = None, self.box.challenges
        await lockbox.session("unlock", "one")
        self.assertEqual(self.box.challenges, before + 1)
        self.assertEqual(self.box.status["state"], "open")

    async def test_nobody_allowed_it(self):
        for answer in ("refused", "expired"):
            with self.subTest(answer):
                self.box = StandInBox(answer)
                said = await self.refused("claim", "Demo app")
                self.assertIn(app.OWNER["claim"]["read"]["states"][answer], said)
                self.assertFalse(self.key_file.exists())

    async def test_a_key_the_box_did_not_take_is_not_kept(self):
        with mock.patch.object(app.Lockbox, "confirm", side_effect=app.Refused("storage_failed")):
            self.assertIn("storage_failed", await self.refused("claim", "Demo app"))
        self.assertFalse(self.key_file.exists())
        self.box = StandInBox()
        with mock.patch.object(app.Lockbox, "confirm", side_effect=asyncio.TimeoutError):
            await self.refused("claim", "Demo app")
        self.assertTrue(self.key_file.exists(), "the box may have stored it")

    async def test_says_what_is_missing(self):
        self.assertIn("claim the box first", await self.refused("status"))
        with mock.patch.object(self.box, "handle", side_effect=app.Refused("unknown_path")):
            self.assertIn("does not offer", await self.refused("claim", "Demo app"))
        with mock.patch.object(self.box, "write_gatt_char", side_effect=BleakError("no access")):
            self.assertIn("no access. The box talks only to a computer that is paired",
                          await self.refused("claim", "Demo app"))

    async def test_tries_again_when_a_connection_breaks_off(self):
        client = mock.Mock(connect=mock.AsyncMock(side_effect=[BleakError(), OSError(), None]))
        found, known = mock.AsyncMock(return_value="any box"), mock.AsyncMock(return_value="mine")
        scanner = mock.Mock(find_device_by_filter=found, find_device_by_address=known)
        with mock.patch.object(app, "BleakScanner", scanner), \
                mock.patch.object(app, "BleakClient", mock.Mock(return_value=client)) as opened:
            self.assertIs(await app.connect(None), client)
            self.assertEqual({call.args[0] for call in opened.call_args_list}, {"any box"})
            client.connect.side_effect = None
            await app.connect(self.box.address)
            self.assertEqual(opened.call_args.args[0], "mine")
            self.assertEqual(known.await_args.args[0], self.box.address)
            client.connect.side_effect = BleakError
            with self.assertRaises(BleakError):
                await app.connect(None)
        wanted = found.await_args.args[0]
        self.assertTrue(wanted(None, mock.Mock(service_uuids=[app.SERVICE])))
        self.assertFalse(wanted(None, mock.Mock(service_uuids=["1800"])))

    async def test_a_key_is_never_written_over(self):
        self.key_file.write_text("the key of another box")
        with self.assertRaises(FileExistsError):
            app.store(self.key_file, VECTORS["ownerKeyText"], self.box.address)
        self.assertEqual(self.key_file.read_text(), "the key of another box")

    def test_only_fields_of_the_contract(self):
        self.assertEqual(app.offer_fields(["breakMax=600000", "requestedBy=A=B"]),
                         {"breakMax": 600000, "requestedBy": "A=B"})
        with self.assertRaises(SystemExit):
            app.offer_fields(["colour=red"])


if __name__ == "__main__":
    unittest.main()
