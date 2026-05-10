#!/bin/bash
cd "$(dirname "$0")"
exec /opt/homebrew/bin/python3.12 disk_analyzer.py "$@"
