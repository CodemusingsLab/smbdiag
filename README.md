# SMBdiag

Get detailed, thorough diagnostic messaging for SMB connectivity and permissions.

Run the TCP diagnostic and optionally test an SMB destination:

```shell
python -m smbdiag server --share-path '\\server\share\folder'
```

By default, SMB checks use `smbprotocol` with negotiate authentication. On
Windows, select the native SMB redirector (using the current Windows logon) with:

```shell
python -m smbdiag server --share-path '\\server\share\folder' --smb-stack windows
```

Use `--timeout` to set the connection/setup timeout; it defaults to 5 seconds.
