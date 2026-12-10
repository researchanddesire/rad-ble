#!/usr/bin/env bash
# Downloads the ArduinoJson single header the native tests compile against and
# checks it against the recorded SHA-256. Prints the include directory.
set -euo pipefail

version="7.4.3"
sha256="ab5fbb8268b846b5f4bc5a5fee11bb2c96f7b8b846f5bef6540afb6a9cc76a5b"
dir="${1:?usage: fetch-arduinojson.sh <directory>}"

mkdir -p "$dir"
curl -sSfL -o "$dir/ArduinoJson.h" \
  "https://github.com/bblanchon/ArduinoJson/releases/download/v${version}/ArduinoJson-v${version}.h"
echo "${sha256}  $dir/ArduinoJson.h" | sha256sum -c - >&2
echo "$dir"
