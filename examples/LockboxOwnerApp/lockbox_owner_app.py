#!/usr/bin/env python3
"""An example app that owns a Lockbox and locks it over Bluetooth, from a laptop.

It speaks protocol/lkbx-owner-v1.json. It needs Python 3.10 or newer, Bleak (pip
install bleak) and a Lockbox whose firmware offers that protocol: see "Owner" in
software/firmware/lib/LockboxSecurity/README.md of researchanddesire/lkbx.

Pair the computer with the box first: choose Settings > Bluetooth Pairing on the
box, add the box in the Bluetooth settings of the computer and type the code
that the box shows. Then:

    python lockbox_owner_app.py claim "Demo app"   somebody allows it on the box
    python lockbox_owner_app.py offer 60           minutes; the wearer accepts on the box
    python lockbox_owner_app.py status
    python lockbox_owner_app.py time 90            90 minutes left from now on
    python lockbox_owner_app.py break
    python lockbox_owner_app.py break-end
    python lockbox_owner_app.py unlock
    python lockbox_owner_app.py release            the box has no owner any more

An offer takes the other fields of the contract as well, for example
offer 60 breakEnabled=true lockName="Long lock".

claim stores the owner key in lockbox-owner-key.txt, and the address of the box,
so that every other command reaches the same box. Whoever has that key can lock
and open the box, so a real app keeps it where it keeps its passwords.
"""
import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

PROTOCOL = Path(__file__).resolve().parents[2] / "protocol"
OWNER = json.loads((PROTOCOL / "lkbx-owner-v1.json").read_text())
RAD_BLE = json.loads((PROTOCOL / "rad-ble-v1.json").read_text())
LIMITS = OWNER["limits"]
SERVICE = RAD_BLE["services"]["LKBX"]


def characteristic(name: str) -> str:
    """The service's UUID with the characteristic's own fourth group."""
    groups = SERVICE.split("-")
    groups[3] = RAD_BLE["characteristics"][name]["suffix"]
    return "-".join(groups)


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def from_base64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class OwnerKey:
    """Everything that needs the key.

    An app can leave this part to its server. The phone then only carries
    challenges, signed requests and signed answers, and never sees the key again.
    """

    def __init__(self, text: str):
        prefix, key_id, encoded = text.strip().split(".")
        key, rules = from_base64url(encoded), OWNER["ownerKey"]
        # The key id is always the signer's own, never one that came with a message.
        self.key_id = mac(key, rules["idLabel"])[: LIMITS["keyIdBytes"]].hex()
        if (prefix, len(key), key_id) != (
                rules["textPrefix"], LIMITS["keyBytes"], self.key_id):
            raise ValueError("not an owner key")
        self._command_key = mac(key, rules["commandLabel"])
        self._status_key = mac(key, rules["statusLabel"])
        self._nonces: dict[str, float] = {}

    def sign(self, challenge: str, request: dict) -> str:
        """The request as text, ready to send, with the signature at its end."""
        # The challenge becomes part of what is signed, so nothing else may pass for one.
        if not re.fullmatch(OWNER["challenge"]["result"]["challenge"]["pattern"], challenge):
            raise ValueError("not a challenge")
        head = compact(request)[:-1]
        prefix = OWNER["signing"]["commandPrefix"]
        signature = mac(self._command_key, f"{prefix}.{self.key_id}.{challenge}.{head}")
        return f'{head},"{OWNER["signing"]["signatureField"]}":"{base64url(signature)}"}}'

    def new_nonce(self) -> str:
        nonce = base64url(os.urandom(LIMITS["nonceBytes"]))
        self._nonces[nonce] = time.monotonic()
        return nonce

    def open_status(self, nonce: str, answer: dict) -> dict:
        """What the box does, if it signed this answer for this nonce just now."""
        asked = self._nonces.pop(nonce, None)
        if asked is None or time.monotonic() - asked > LIMITS["challengeTtlMs"] / 1000:
            raise ValueError("an answer to no question of ours, or a late one")
        prefix = OWNER["signing"]["statusPrefix"]
        signature = mac(self._status_key, f'{prefix}.{self.key_id}.{nonce}.{answer["s"]}')
        if not hmac.compare_digest(base64url(signature), answer["sig"]):
            raise ValueError("this box did not sign the status")
        return json.loads(from_base64url(answer["s"]))


class Refused(Exception):
    """The box said no, with one of the contract's error codes or an answer to the claim."""


class Lockbox:
    """One connection to a box, over a Bleak client that is connected."""

    def __init__(self, client, key: OwnerKey | None = None):
        self.client = client
        self.key = key
        self._last_id = 0
        self._lease = 0
        self._challenge: str | None = None
        self._waiting: dict[int, asyncio.Future] = {}

    async def open(self):
        await self.client.start_notify(characteristic("RESPONSE"), self._received)

    def _received(self, _, data):
        message = json.loads(bytes(data))
        waiting = self._waiting.get(message.get("id"))
        # "accepted" may come first: the box is at work and the answer follows.
        if waiting and not waiting.done() and message["stage"] in ("completed", "failed"):
            waiting.set_result(message)

    def _request(self, operation: str, path: str, args: dict | None, lease: bool) -> dict:
        self._last_id += 1  # The box answers a repeated id with its first answer.
        request = {"v": 1, "id": self._last_id, "op": operation, "path": path}
        if lease:
            request["lease"] = self._lease
        if args is not None:
            request["args"] = args
        return request

    async def _send(self, number: int, text: str) -> dict:
        waiting = self._waiting[number] = asyncio.get_running_loop().create_future()
        try:
            await self.client.write_gatt_char(
                characteristic("REQUEST"), text.encode(), response=True)
            message = await asyncio.wait_for(waiting, 10)
        finally:
            del self._waiting[number]
        if not message["ok"]:
            raise Refused(message["code"])
        return message.get("result") or {}

    async def _plain(self, operation, path="", args=None, lease=False) -> dict:
        request = self._request(operation, path, args, lease)
        return await self._send(request["id"], compact(request))

    async def _signed(self, operation, path="", args=None, lease=False) -> dict:
        for last_try in (False, True):
            if self._challenge is None:
                self._challenge = (await self.read("CHALLENGE"))["challenge"]
            request = self._request(operation, path, args, lease)
            try:
                return await self._send(request["id"], self.key.sign(self._challenge, request))
            except Refused as refused:
                if str(refused) != "challenge_expired" or last_try:
                    raise
                self._challenge = None

    async def read(self, path: str, **args) -> dict:
        """Reads are never signed."""
        return await self._plain("sensor.read", OWNER["paths"][path]["path"], args)

    async def _change(self, operation: str, path: str, args: dict | None = None) -> dict:
        """Everything else needs the control lease, and from the claim on a signature."""
        send = self._signed if self.key else self._plain
        self._lease = (await send("control.acquire", args={"ttl": 30}))["lease"]
        return await send(operation, OWNER["paths"][path]["path"], args, lease=True)

    async def claim(self, name: str) -> str:
        """Asks the people at the box. Returns the key when somebody presses Allow."""
        await self._change("setting.write", "CLAIM", {"name": name})
        while (answer := await self.read("CLAIM"))["state"] == "waiting":
            await asyncio.sleep(1)
        if answer["state"] != "ready":
            raise Refused(answer["state"])
        self.key = OwnerKey(answer["key"])
        return answer["key"]

    async def confirm(self):
        """Proves that the key has arrived and is stored. Until then the box has no owner."""
        await self._change("setting.write", "CONFIRM")

    async def release(self):
        await self._change("setting.write", "RELEASE")

    async def session(self, action: str, session_id: str, **fields) -> dict:
        return await self._change(
            "session.apply", "SESSION", {"action": action, "sessionId": session_id, **fields})

    async def status(self) -> dict:
        """The one answer that proves something: signed by the box, for this question."""
        nonce = self.key.new_nonce()
        return self.key.open_status(nonce, await self.read("STATUS", nonce=nonce))


def offer_fields(pairs: list[str]) -> dict:
    """name=value pairs from the command line, for the fields the contract lists."""
    known, fields = OWNER["session"]["actions"]["offer"]["fields"], {}
    for pair in pairs:
        name, _, value = pair.partition("=")
        if name not in known:
            sys.exit(f"An offer has no field {name}. It has {', '.join(known)}.")
        fields[name] = value if known[name]["type"] == "string" else json.loads(value)
    return fields


def store(path: Path, key: str, address: str):
    """Never over another key, and for this user alone."""
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        file.write(f"{key}\n{address}\n")


def show(status: dict):
    fields = OWNER["status"]["fields"]
    for name, value in status.items():
        meaning = fields.get(name, {}).get("values", {}).get(value, "") if value else ""
        print(f"{name:>10}  {compact(value)}  {meaning}".rstrip())


async def carry_out(box: Lockbox, options) -> None:
    if options.command == "claim":
        address = box.client.address
        print(f'The Lockbox {address} asks now whether "{options.name}" may control it.')
        store(options.key, await box.claim(options.name), address)
        try:
            await box.confirm()
        except Refused:
            options.key.unlink()  # Without an answer the box may have taken it: keep it then.
            raise
        print(f"This app owns the box. Its key is in {options.key}.")
    elif options.command == "release":
        await box.release()
        options.key.unlink()
        print("The box has no owner any more.")
    elif options.command == "status":
        show(await box.status())
    elif options.command == "offer":
        fields = {"emergencyUnlock": True, **offer_fields(options.field)}
        await box.session("offer", str(uuid.uuid4()), duration=options.minutes * 60_000, **fields)
        print("The wearer accepts or declines on the box, within five minutes.")
    else:
        session_id = (await box.status())["sessionId"]
        if options.command == "time":
            await box.session("setTime", session_id, duration=options.minutes * 60_000)
        else:
            action = {"break": "break", "break-end": "breakEnd", "unlock": "unlock"}
            await box.session(action[options.command], session_id)
        show(await box.status())


async def connect(address: str | None) -> BleakClient:
    if address:
        found = await BleakScanner.find_device_by_address(address, timeout=20)
    else:
        found = await BleakScanner.find_device_by_filter(
            lambda _, heard: SERVICE in heard.service_uuids, timeout=20)
    if found is None:
        sys.exit("No Lockbox in reach. A box that is asleep, or in use by another "
                 "phone, does not show up: press one of its buttons.")
    for last_try in (False, False, True):
        client = BleakClient(found, timeout=20)
        try:
            await client.connect()
            return client
        except (BleakError, OSError, asyncio.TimeoutError):  # Not every attempt gets through.
            if last_try:
                raise


def meaning(code: str) -> str:
    if code == "unknown_path":
        return "The firmware of this box does not offer the owner protocol."
    return OWNER["errors"].get(code) or OWNER["claim"]["read"]["states"].get(code, "")


async def run(options):
    if options.command == "claim":
        if options.key.exists():
            sys.exit(f"{options.key} holds the key of a box already.")
        key, address = None, options.address
    elif not options.key.exists():
        sys.exit(f"There is no key in {options.key}: claim the box first.")
    else:
        text, address = options.key.read_text().split()
        key = OwnerKey(text)
    client = await connect(address)
    try:
        box = Lockbox(client, key)
        await box.open()
        await carry_out(box, options)
    except Refused as refused:
        sys.exit(f"The box says no: {refused}. {meaning(str(refused))}".rstrip())
    except asyncio.TimeoutError:
        sys.exit("The box did not answer.")
    except BleakError as error:
        sys.exit(f"Bluetooth: {error}. The box talks only to a computer that is paired with it.")
    finally:
        await client.disconnect()


def command_line() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--key", type=Path, default=Path("lockbox-owner-key.txt"),
                        help="the file with the owner key and the address of the box")
    commands = parser.add_subparsers(dest="command", required=True)
    claim = commands.add_parser("claim")
    claim.add_argument("name", help="the app, as the box shows it")
    claim.add_argument("--address", help="the box to claim when there are several in reach")
    offer = commands.add_parser("offer")
    offer.add_argument("minutes", type=int)
    offer.add_argument("field", nargs="*", help="name=value, a field of the contract")
    commands.add_parser("time").add_argument("minutes", type=int)
    for name in ("status", "break", "break-end", "unlock", "release"):
        commands.add_parser(name)
    return parser


if __name__ == "__main__":
    asyncio.run(run(command_line().parse_args()))
