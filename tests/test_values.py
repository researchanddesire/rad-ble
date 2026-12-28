"""Values clients read must be renewed in one step (src/RadBleValue.h).

NimBLE's own setValue leaves a value empty for a moment. Only code that runs
before the server answers anybody may call it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SET_UP = {"begin", "reserveValueCapacity", "createSurfaceCharacteristic"}


class ValueTests(unittest.TestCase):
    def test_only_set_up_code_uses_nimbles_own_set_value(self):
        function = None
        callers = set()
        for line in (ROOT / "src" / "RadBle.cpp").read_text().splitlines():
            # Definitions start in the first column: `bool Server::begin(`.
            definition = re.match(r"[A-Za-z][^(]*?(\w+)\(", line)
            if definition:
                function = definition[1]
            if re.search(r"\bsetValue\(", line):
                callers.add(function)
        self.assertEqual(callers, SET_UP)


if __name__ == "__main__":
    unittest.main()
