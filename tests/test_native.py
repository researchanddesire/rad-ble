"""Builds and runs the host-compiled C++ tests in tests/native.

They need ArduinoJson. Set ARDUINOJSON_INCLUDE to a directory containing
ArduinoJson.h (CI downloads the single-header release). Without it, the tests
are skipped locally; CI sets it, so they always run there. The OTA provenance
suite also links OpenSSL (libssl-dev) to make and check signatures. The server
suite runs src/RadBle.cpp itself, with native/host/HostDevice.h in the place of
every device header.
"""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NATIVE = ROOT / "tests" / "native"
SERVER_FLAGS = [str(ROOT / "src" / "RadBle.cpp"), "-I", str(NATIVE / "host"),
                "-DARDUINOJSON_ENABLE_ARDUINO_STRING=1"]
# What a suite needs besides its own source.
EXTRA_FLAGS = {
    "test_ota_provenance": ["-lcrypto"],
    "test_server": SERVER_FLAGS,
    "test_server_values": SERVER_FLAGS,
}
# The device headers src/RadBle.cpp includes.
DEVICE_HEADERS = """
    Arduino.h NimBLEDevice.h Preferences.h Update.h WiFi.h esp_flash.h
    esp_heap_caps.h esp_ota_ops.h esp_system.h freertos/FreeRTOS.h
    freertos/queue.h freertos/task.h mbedtls/pk.h mbedtls/sha256.h
    mbedtls/version.h nimble/nimble/host/include/host/ble_hs.h
""".split()


class NativeTests(unittest.TestCase):
    def test_native_suites(self):
        include = os.environ.get("ARDUINOJSON_INCLUDE")
        compiler = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
        if not include or compiler is None:
            self.skipTest("set ARDUINOJSON_INCLUDE and install a C++ compiler to run native tests")
        sources = sorted(NATIVE.glob("test_*.cpp"))
        self.assertTrue(sources, "no native test sources found")
        with tempfile.TemporaryDirectory() as build:
            device = pathlib.Path(build) / "device"
            for name in DEVICE_HEADERS:
                (device / name).parent.mkdir(parents=True, exist_ok=True)
                (device / name).write_text('#include "HostDevice.h"\n')
            for source in sources:
                binary = pathlib.Path(build) / source.stem
                compiled = subprocess.run(
                    [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                     "-fsanitize=address,undefined", "-g",
                     "-I", str(ROOT / "src"), "-I", include, "-I", str(device),
                     str(source), str(ROOT / "src" / "RadBleResponse.cpp"),
                     "-o", str(binary), *EXTRA_FLAGS.get(source.stem, [])],
                    capture_output=True, text=True)
                self.assertEqual(compiled.returncode, 0, compiled.stderr)
                ran = subprocess.run([str(binary)], cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
