"""Perform SMB diagnostic tets in logical, sequential order to pinpoint
connectivity, name resolution, and SMB negotiation issues.
"""

import argparse
import logging
import os
import sys

from pathlib import Path

from .diag.tcp import test_tcp
from .log_config import initialize_logger

__version__ = '0.0.0-dev'


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="smbdiag", description=__doc__)
    p.add_argument("host", help="server hostname or IP")
    p.add_argument("-p", "--port", type=int, default=445, help="TCP port (default: %(default)s)")
    p.add_argument("-t", "--timeout", type=float, default=3.0, help="per-connection timeout in seconds (default: %(default)s)")
    p.add_argument("-v", "--verbose", action="store_true", help="show debug output on console")
    return p.parse_args(argv)

def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    log_file = Path("~/.smbdiag/smbdiag.log").expanduser()

    try:
        os.makedirs(log_file.parent, exist_ok=True)
    except OSError as ex:
        print(f"Failed to create logging directory {log_file.parent} ({ex})", file=sys.stderr)
    else:
        log = initialize_logger("smbdiag", log_file, verbose=args.verbose)
        log.info("Logs initialized. Saving log files to %s", log_file)

    rc = 0 if test_tcp(args.host, args.port, args.timeout) else 1

    return rc

if __name__ == '__main__':
    raise SystemExit(main())
