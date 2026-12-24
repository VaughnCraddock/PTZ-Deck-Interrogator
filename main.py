"""PTZ Deck Interrogator entry point.

No arguments  -> the GUI.
--selftest / --decode -> headless modes (see interrogator.cli).
"""

import sys

from interrogator.cli import main as cli_main

if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(cli_main(sys.argv[1:]))
    from interrogator.app import run_gui
    run_gui()
