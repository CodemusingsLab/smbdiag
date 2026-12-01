"""Perform SMB session, share-access, and write-permission diagnostics."""

import errno
import json
import logging
import math
import os
import platform
import stat as file_stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Literal

from smbclient import open_file, register_session, remove, stat
from smbprotocol import Dialects
from smbprotocol.exceptions import SMBException
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

log = logging.getLogger(__name__)

AuthProtocol = Literal["negotiate", "ntlm", "kerberos"]


def _validate_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than zero")


@dataclass
class AuthContext:
    """Authentication settings for an SMB session."""

    auth_protocol: AuthProtocol = "negotiate"
    username: str | None = None
    password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.auth_protocol not in ("negotiate", "ntlm", "kerberos"):
            raise ValueError(
                "auth_protocol must be 'negotiate', 'ntlm', or 'kerberos'"
            )


def _log_failure(stage: str, exc: Exception) -> None:
    """Log a concise user-facing failure and detailed exception data."""
    error_number = getattr(exc, "errno", None)
    if error_number is None:
        error_details = f"{type(exc).__name__}: {exc}"
    else:
        error_name = errno.errorcode.get(error_number, error_number)
        error_details = f"{type(exc).__name__} [{error_name}]: {exc}"

    status = getattr(exc, "status", None)
    if status is not None:
        error_details += f" (SMB status: {status})"

    log.error("%s failed: %s", stage, error_details)
    log.debug(
        "%s exception details",
        stage,
        exc_info=(type(exc), exc, exc.__traceback__),
    )


def authenticate_smb(
    host: str,
    auth: AuthContext,
    port: int = 445,
    timeout: float = 5.0,
) -> Session:
    """Create or reuse an SMB session using the requested authentication.

    ``timeout`` bounds the initial SMB transport connection and negotiation.
    """
    _validate_timeout(timeout)

    log.info(
        "Establishing SMB session to %s:%d using %s authentication",
        host,
        port,
        auth.auth_protocol,
    )
    started = time.perf_counter()
    try:
        session = register_session(
            host,
            username=auth.username,
            password=auth.password,
            port=port,
            connection_timeout=timeout,
            auth_protocol=auth.auth_protocol,
        )
    except (OSError, SMBException) as exc:
        _log_failure("SMB session authentication", exc)
        raise

    log.info("SMB session established to %s:%d", host, port)
    log.debug(
        "SMB session setup completed in %.0f ms (session_id=%s, auth_protocol=%s)",
        (time.perf_counter() - started) * 1000,
        session.session_id,
        auth.auth_protocol,
    )
    return session


def _share_root_and_server_path(destination: str) -> tuple[str, str]:
    path = PureWindowsPath(destination)
    if not path.drive.startswith("\\\\") or not path.root:
        raise ValueError(
            r"share_path must be a UNC path, for example \\server\share"
        )

    return path.drive, str(path)


def _log_windows_smb_details(share_root: str, timeout: float) -> None:
    """Log Windows SMB client settings and active connection details if available."""
    script_path = Path(__file__).with_name("windows_smb_details.ps1")
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(script_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.debug("Unable to query Windows SMB client details: %s", exc)
        return

    if result.returncode:
        log.debug(
            "Windows SMB detail query exited with code %d: %s",
            result.returncode,
            result.stderr.strip(),
        )
        return

    try:
        details = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        log.debug(
            "Unable to parse Windows SMB detail query output: %s; stderr=%s",
            exc,
            result.stderr.strip(),
        )
        return

    if not isinstance(details, dict):
        log.debug("Windows SMB detail query returned unexpected JSON: %r", details)
        return

    log.debug(
        "Windows SMB client configuration: %s",
        details.get("ClientConfiguration"),
    )

    connections = details.get("Connections", [])
    if isinstance(connections, dict):
        connections = [connections]
    elif connections is None:
        connections = []
    elif not isinstance(connections, list):
        log.debug("Windows SMB connections returned unexpected data: %r", connections)
        return

    matching_connections = []
    for connection in connections:
        if not isinstance(connection, dict):
            log.debug("Skipping unexpected Windows SMB connection data: %r", connection)
            continue
        log.debug("Active Windows SMB connection: %s", connection)
        connection_root = (
            "\\\\"
            + str(connection.get("ServerName", ""))
            + "\\"
            + str(connection.get("ShareName", ""))
        )
        if connection_root.casefold() == share_root.casefold():
            matching_connections.append(connection)

    if matching_connections:
        log.info("Windows SMB tree connection to %s: active", share_root)
    else:
        log.debug("No active Windows SMB tree connection found for %s", share_root)


def _log_windows_failure(stage: str, exc: OSError) -> None:
    winerror = getattr(exc, "winerror", None)
    if winerror is None:
        log.error("%s failed: %s", stage, exc)
    else:
        log.error("%s failed: %s (Windows error %d)", stage, exc, winerror)
    log.debug(
        "%s exception details",
        stage,
        exc_info=(type(exc), exc, exc.__traceback__),
    )


def test_smb_windows(share_path: str, timeout: float = 5.0) -> bool:
    """Test a UNC destination through the native Windows SMB redirector.

    Uses the current Windows logon and any existing Windows SMB credentials,
    as File Explorer does. If the destination is a directory, creates and
    removes a UUID-named temporary file to test write access. ``timeout``
    applies to the supplemental PowerShell diagnostic query; Windows controls
    the timeout for native UNC file operations.
    """
    _validate_timeout(timeout)

    if os.name != "nt":
        log.error("Windows-native SMB diagnostics are only available on Windows")
        return False

    try:
        share_root, destination = _share_root_and_server_path(share_path)
    except ValueError as exc:
        _log_failure("SMB destination validation", exc)
        return False

    log.info("Testing %s through the native Windows SMB stack", destination)
    log.debug(
        "Windows environment: platform=%s, version=%s, user=%s\\%s",
        platform.platform(),
        sys.getwindowsversion(),
        os.environ.get("USERDOMAIN", ""),
        os.environ.get("USERNAME", ""),
    )

    try:
        access_started = time.perf_counter()
        destination_stat = os.stat(destination)
    except OSError as exc:
        _log_windows_failure(f"Access to SMB destination {destination}", exc)
        _log_windows_smb_details(share_root, timeout)
        return False

    is_directory = file_stat.S_ISDIR(destination_stat.st_mode)
    destination_type = "directory" if is_directory else "file"
    log.info(
        "Windows SMB access to %s: succeeded (%s)",
        destination,
        destination_type,
    )
    log.debug(
        "Native UNC access completed in %.0f ms (mode=%#o, size=%d, "
        "attributes=%#x, modified=%s)",
        (time.perf_counter() - access_started) * 1000,
        destination_stat.st_mode,
        destination_stat.st_size,
        getattr(destination_stat, "st_file_attributes", 0),
        time.ctime(destination_stat.st_mtime),
    )

    result = True
    if is_directory:
        test_path = str(
            PureWindowsPath(destination) / f"smbdiag-{uuid.uuid4().hex}.tmp"
        )
        file_created = False
        write_started = time.perf_counter()
        try:
            with open(test_path, "xb") as test_file:
                file_created = True
                test_file.write(b"smbdiag write permission test\n")
        except OSError as exc:
            _log_windows_failure(f"Temporary file write in {destination}", exc)
            result = False
        else:
            log.info("Windows SMB temporary file write in %s: succeeded", destination)
            log.debug(
                "Temporary test file created in %.0f ms: %s",
                (time.perf_counter() - write_started) * 1000,
                test_path,
            )

        if file_created:
            try:
                os.remove(test_path)
            except OSError as exc:
                _log_windows_failure(f"Removing temporary file {test_path}", exc)
                result = False
            else:
                log.debug("Removed temporary Windows SMB test file %s", test_path)

    _log_windows_smb_details(share_root, timeout)
    return result


def _log_negotiated_details(session: Session) -> None:
    connection = session.connection
    dialect = connection.dialect
    dialect_name = next(
        (
            name
            for name, value in vars(Dialects).items()
            if name.startswith("SMB_") and value == dialect
        ),
        "unknown",
    )

    log.debug(
        "Negotiated SMB details: dialect=%s (0x%04x), server=%s:%d, "
        "max_read=%s, max_write=%s, max_transact=%s, "
        "server_security_mode=%s, server_capabilities=%s, "
        "encryption_supported=%s, cipher=%s",
        dialect_name,
        dialect,
        connection.server_name,
        connection.port,
        connection.max_read_size,
        connection.max_write_size,
        connection.max_transact_size,
        connection.server_security_mode,
        connection.server_capabilities,
        connection.supports_encryption,
        connection.cipher_id,
    )


def test_smb(
    host: str,
    share_path: str,
    auth: AuthContext,
    port: int = 445,
    timeout: float = 5.0,
) -> bool:
    """Test SMB authentication, share access, and directory write permission.

    ``share_path`` must be a UNC path to a share or an item within it.
    Returns ``True`` when authentication and access succeed, and when a
    directory destination also permits creation and removal of a test file.
    ``timeout`` bounds initial SMB connection and negotiation setup.
    """
    _validate_timeout(timeout)

    try:
        share_root, destination = _share_root_and_server_path(share_path)
    except ValueError as exc:
        _log_failure("SMB destination validation", exc)
        return False

    try:
        session = authenticate_smb(host, auth, port, timeout)
    except (OSError, SMBException):
        return False

    _log_negotiated_details(session)

    tree = TreeConnect(session, share_root)
    tree_started = time.perf_counter()
    try:
        tree.connect()
    except (OSError, SMBException) as exc:
        _log_failure(f"Tree connect to {share_root}", exc)
        return False
    else:
        log.info("Tree connect to %s: succeeded", share_root)
        log.debug(
            "Tree connect completed in %.0f ms (tree_id=%s, dfs=%s, "
            "continuous_availability=%s, encryption=%s)",
            (time.perf_counter() - tree_started) * 1000,
            tree.tree_connect_id,
            tree.is_dfs_share,
            tree.is_ca_share,
            tree.encrypt_data,
        )

    try:
        access_started = time.perf_counter()
        destination_stat = stat(
            destination,
            port=port,
            connection_timeout=timeout,
        )
    except (OSError, SMBException) as exc:
        _log_failure(f"Access to SMB destination {destination}", exc)
        result = False
    else:
        is_directory = file_stat.S_ISDIR(destination_stat.st_mode)
        destination_type = "directory" if is_directory else "file"
        log.info(
            "Access to SMB destination %s: succeeded (%s)",
            destination,
            destination_type,
        )
        log.debug(
            "Destination access completed in %.0f ms (mode=%#o, size=%d, "
            "attributes=%#x)",
            (time.perf_counter() - access_started) * 1000,
            destination_stat.st_mode,
            destination_stat.st_size,
            destination_stat.st_file_attributes,
        )
        result = True

        if is_directory:
            destination_root = destination.rstrip("\\")
            test_path = f"{destination_root}\\smbdiag-{uuid.uuid4().hex}.tmp"
            file_created = False
            write_started = time.perf_counter()
            try:
                with open_file(
                    test_path,
                    mode="xb",
                    port=port,
                    connection_timeout=timeout,
                ) as test_file:
                    file_created = True
                    test_file.write(b"smbdiag write permission test\n")
            except (OSError, SMBException) as exc:
                _log_failure(f"Temporary file write in {destination}", exc)
                result = False
            else:
                log.info("Temporary file write in %s: succeeded", destination)
                log.debug(
                    "Temporary test file created in %.0f ms: %s",
                    (time.perf_counter() - write_started) * 1000,
                    test_path,
                )

            if file_created:
                try:
                    remove(test_path, port=port, connection_timeout=timeout)
                except (OSError, SMBException) as exc:
                    _log_failure(f"Removing temporary file {test_path}", exc)
                    result = False
                else:
                    log.debug("Removed temporary test file %s", test_path)

    try:
        tree.disconnect()
    except (OSError, SMBException) as exc:
        _log_failure(f"Disconnecting tree {share_root}", exc)
        result = False

    return result
