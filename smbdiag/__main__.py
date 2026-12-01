"""Perform SMB diagnostic tets in logical, sequential order to pinpoint
connectivity, name resolution, and SMB negotiation issues.
"""

import argparse
import logging
import math
import os
import sys
from getpass import getpass

from pathlib import Path

from .diag.smb import AuthContext, test_smb, test_smb_windows
from .diag.tcp import test_tcp
from .log_config import initialize_logger

__version__ = '0.0.0-dev'


def _positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as ex:
        raise argparse.ArgumentTypeError("timeout must be a number") from ex
    if not math.isfinite(timeout) or timeout <= 0:
        raise argparse.ArgumentTypeError("timeout must be a finite number greater than zero")
    return timeout


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="smbdiag", description=__doc__)
    p.add_argument("host", help="server hostname or IP")
    p.add_argument("-p", "--port", type=int, default=445, help="TCP port (default: %(default)s)")
    p.add_argument(
        "-t", "--timeout",
        type=_positive_timeout,
        default=5.0,
        help="connection/setup timeout in seconds (default: %(default)s)",
    )
    p.add_argument(
        "--share-path",
        help=r"optional UNC destination to test, such as \\server\share\folder",
    )
    p.add_argument(
        "--smb-stack",
        choices=("smbprotocol", "windows"),
        default="smbprotocol",
        help="SMB implementation to use with --share-path (default: %(default)s)",
    )
    p.add_argument(
        "-u",
        "--username",
        help="username for smbprotocol authentication; prompts for its password",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="show debug output on console")
    args = p.parse_args(argv)

    if args.smb_stack == "windows" and not args.share_path:
        p.error("--smb-stack windows requires --share-path")
    if args.username is not None:
        if not args.share_path:
            p.error("--username requires --share-path")
        if args.smb_stack == "windows":
            p.error("--username is for smbprotocol; Windows uses the current logon")
        if not args.username.strip():
            p.error("--username must not be empty")
    return args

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

    tcp_ok = test_tcp(args.host, args.port, args.timeout)
    smb_ok = True
    if args.share_path:
        if args.smb_stack == "windows":
            if args.port != 445:
                logging.getLogger(__name__).warning(
                    "The native Windows SMB stack uses port 445; --port applies "
                    "only to TCP testing"
                )
            smb_ok = test_smb_windows(args.share_path, timeout=args.timeout)
        else:
            auth = AuthContext()
            if args.username is not None:
                try:
                    password = getpass(f"Password for {args.username}: ")
                except EOFError:
                    logging.getLogger(__name__).error(
                        "No password was provided at the prompt"
                    )
                    return 1
                auth = AuthContext(username=args.username, password=password)

            smb_ok = test_smb(
                args.host,
                args.share_path,
                auth,
                port=args.port,
                timeout=args.timeout,
            )

    return 0 if tcp_ok and smb_ok else 1

if __name__ == '__main__':
    raise SystemExit(main())
