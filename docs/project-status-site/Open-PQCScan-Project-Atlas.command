#!/bin/zsh
set -eu
atlas_directory="$(cd -- "$(dirname -- "$0")" && pwd)"
exec python3 "$atlas_directory/serve.py" --open
