"""The web console's connection to the daemon (spec §11 "和常驻进程说话", revision 70).

Short requests over the same local IPC the hooks use, each with the console key that the daemon
wrote into ``console.key`` when it started. The key is read again for every request: a restarted
daemon has a new one, and then also no longer knows this console, which answers ``gone``.
"""

from __future__ import annotations

from typing import Any

from boundkeep import paths, protocol
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc.endpoint import EndpointError, read_endpoint

__all__ = ["DaemonLink", "LinkError"]

_MAX_KEY_BYTES = 256


class LinkError(Exception):
    """The daemon could not be asked (the message is for the user)."""


class DaemonLink:
    def __init__(self, home: str | None = None, *, timeout_s: float = 3.0) -> None:
        self._home = home
        self._timeout_s = timeout_s
        self.ident = ""  # the console id the daemon gave us

    def call(self, op: str, **fields: Any) -> dict[str, Any]:
        """One operation of ``daemon.webconsole`` (by name). Raises ``LinkError``."""
        try:
            with open(paths.console_key_file(self._home), "rb") as handle:
                key = handle.read(_MAX_KEY_BYTES).decode("ascii").strip()
            endpoint = read_endpoint(paths.endpoint_file(self._home))
        except FileNotFoundError:
            raise LinkError("the daemon is not running (start it with 'boundkeep serve')") from None
        except (OSError, UnicodeDecodeError):
            raise LinkError("the console key cannot be read") from None
        except EndpointError as exc:
            raise LinkError(str(exc)) from None
        body = {"key": key, "op": op, "console": self.ident, **fields}
        request_id = protocol.new_request_id()
        try:
            line = protocol.encode_request(protocol.EVENT_CONSOLE, body, request_id)
            raw = ipc_client.call(endpoint, line, timeout_s=self._timeout_s)
            response = protocol.decode_response(raw, request_id)
        except (ipc_client.IpcError, protocol.ProtocolError) as exc:
            raise LinkError(f"the daemon did not answer ({exc})") from None
        if not response.ok or response.data is None:
            raise LinkError(
                f"the daemon refused ({response.detail or response.error or 'no data'}); an older "
                "daemon does not know the web console, restart it with 'boundkeep serve'"
            )
        return response.data

    def open(self, port: int) -> dict[str, Any]:
        self.ident = ""
        state = self.call("open", port=port)
        ident = state.get("console")
        if not isinstance(ident, str) or not ident:
            raise LinkError("the daemon did not open a console")
        self.ident = ident
        return state
