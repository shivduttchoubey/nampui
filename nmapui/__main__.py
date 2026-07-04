"""Entry point: python -m nmapui  or  nmapui (after pip install)"""
import argparse
import sys

from . import __version__
from . import storage


def main():
    parser = argparse.ArgumentParser(
        prog="nmapui",
        description="A modern, learnable GUI for nmap.",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit.")
    parser.add_argument("--reset-config", action="store_true",
                         help="Reset saved settings to defaults and exit.")
    parser.add_argument("--config-dir", action="store_true",
                         help="Print the directory where settings/history are stored, and exit.")
    args = parser.parse_args()

    if args.version:
        print(f"nmapui {__version__}")
        return

    if args.config_dir:
        print(storage.storage_location())
        return

    if args.reset_config:
        ok = storage.reset_settings()
        print("Settings reset to defaults." if ok else "Failed to reset settings.")
        return

    try:
        from .gui import NmapX
    except ImportError as e:
        print(f"Failed to start nmapui GUI: {e}", file=sys.stderr)
        print("Make sure tkinter is installed (it ships with most Python installs; "
              "on Linux you may need `sudo apt install python3-tk`).", file=sys.stderr)
        sys.exit(1)

    app = NmapX()
    app.mainloop()


if __name__ == "__main__":
    main()
