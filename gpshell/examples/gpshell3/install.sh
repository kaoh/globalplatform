#!/bin/sh
exec python3 "$(dirname "$0")/smoke-test.py" --scp 03 "$@" --flow install
