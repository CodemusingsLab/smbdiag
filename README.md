# SMBdiag

Get detailed, thorough diagnostic messaging for SMB connectivity and permissions.

Run the TCP diagnostic and optionally test an SMB destination.

The log files will always be saved to a `.smbdiag` directory in your home folder.

## Installation

The primary usecase will typically be Windows testing. However, you can build a
Python `venv` in Linux environments as well.

### Windows

We are still in the pre-release phase, but you can just go to the latest
pre-release in the
[releases](https://github.com/CodemusingsLab/smbdiag/releases) and grab the
Windows binary package.

### Linux and development environments

For Linux, checkout the latest pre-release source tree and navigate into the
`smbdiag` folder.

```shell
python -m venv .venv && source .venv/bin/activate
```

Install dependencies:

```shell
pip3 install -r requirements.txt
```

Once installed, you can simply run `run.py` as a shortcut for `python -m smbdiag
...`. When running the Windows release, simply invoke the `smbdiag.exe` binary.

## Examples

```shell
python -m smbdiag server --share-path '\\server\share\folder'
```

By default, SMB checks use `smbprotocol` with negotiate authentication. On
Windows, select the native SMB redirector (using the current Windows logon) with:

```shell
python -m smbdiag server --share-path '\\server\share\folder' --smb-stack windows
```

For `smbprotocol` authentication with explicit credentials, provide a username;
the password is requested interactively without echoing:

```shell
python -m smbdiag server --share-path '\\server\share\folder' --username 'DOMAIN\user'
```

## Native Windows SMB redirector testing

Note that when using the native Windows SMB redirector, it is somewhat analogous
to using File Explorer to read/create files.

Just like with File Explorer, it inherits the authentication context of the
currently logged in user. If you'd like to test a service account that's used
by, say, a printer, you'd need to run this tool as the service account.

Assuming the service account has the ability to complete interactive login at
your test workstation, one option is to simply log in to that account at your
workstation before running the tool.

Another option would be using a command like:

```shell
runas /netonly /user:DOMAIN\account cmd
```

You should be prompted for the service account's credentials after running. This
will allow using the service account's credentials for network connections while
still running under your current account.

Use `--timeout` to set the connection/setup timeout; it defaults to 5 seconds.
