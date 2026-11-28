"""Perform TCP connectivity testing
"""

import errno
import logging
import socket
import time

log = logging.getLogger(__name__)

def test_tcp(host: str, port: int = 445, timeout: int = 3) -> bool:
    found_conn = False

    try:
        addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as ex:
        log.error("Name resolution failure: %s", ex)
        return False

    for sockaddr in addrs:
        ok = False
        fam, socktype, proto, _, addr = sockaddr
        fam_label = "IPv4" if fam == socket.AF_INET else "IPv6"
        target = f"{addr[0]}:{addr[1]}"
        start = time.perf_counter()

        try:
            with socket.socket(fam, socktype, proto) as s:
                s.settimeout(timeout)
                s.connect(addr)
                log.info("Created %s socket and connected to %s", fam_label, target)
            ok, status = True, "open"
        except ConnectionRefusedError as ex:
            status = f"connection refused ({ex.strerror})"
        except TimeoutError as ex:
            status = "timed out" if ex.errno is None else f"OS level timeout ({ex.strerror})"
        except OSError as ex:
            name = errno.errorcode.get(ex.errno, ex.errno)
            status = f"failed: {name} ({ex.strerror})"
        else:
            status = "open"

        elapsed = (time.perf_counter() - start) * 1000
        log.log(
            logging.INFO if ok else logging.ERROR,
            "%s %s: %s (%.0f ms)",
            fam_label, target, status, elapsed
        )
        found_conn = found_conn or ok

    return found_conn
