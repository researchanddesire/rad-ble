import copy
import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_generator():
    spec = importlib.util.spec_from_file_location(
        "generate_protocol", ROOT / "scripts" / "generate_protocol.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator = load_generator()
        cls.manifest = json.loads((ROOT / "protocol" / "rad-ble-v1.json").read_text())

    def mutated(self, change):
        data = copy.deepcopy(self.manifest)
        change(data)
        return data

    def test_checked_in_manifest_generates(self):
        header = self.generator.cpp_header(self.manifest)
        self.assertIn("LIBRARY_VERSION", header)

    def test_rejects_text_that_could_escape_a_literal(self):
        cases = {
            "libraryVersion": lambda d: d.update(libraryVersion='1.0.0"; int x = 1; //'),
            "service uuid": lambda d: d["services"].update(
                {next(iter(d["services"])): 'abc\\"'}
            ),
            "service name": lambda d: d["services"].update({"BAD NAME": "x"}),
            "suffix": lambda d: next(iter(d["characteristics"].values())).update(
                suffix='20"0'
            ),
            "limit": lambda d: d["limits"].update(maxMessageBytes="509; evil()"),
            "protocolVersion": lambda d: d.update(protocolVersion=True),
        }
        for label, change in cases.items():
            with self.subTest(label), self.assertRaises(SystemExit):
                self.generator.cpp_header(self.mutated(change))


if __name__ == "__main__":
    unittest.main()
