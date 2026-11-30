"""The retired macOS Swift updater must not be packaged.

The screensaver's signed-feed check is a separate path and is not covered here.
This script never enables scheduling, never contacts the network and never installs anything.
"""
import sys
from pathlib import Path

helper = Path(sys.argv[1])
if helper.exists():
    sys.stderr.write(f"retired updater binary must not be packaged: {helper}\n")
    sys.exit(1)
print("Retired macOS updater binary is absent.")
