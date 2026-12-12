"""Test-only network guard, also installed in CLI subprocesses by sitecustomize."""

import ipaddress
import sys

_installed = False


def install() -> None:
    global _installed
    if _installed:
        return
    _installed = True

    def audit(event: str, args: tuple[object, ...]) -> None:
        if event == "socket.getaddrinfo":
            host = args[0]
        elif event in {"socket.connect", "socket.sendto"}:
            address = args[1] if event == "socket.connect" else args[-1]
            if not isinstance(address, tuple):
                raise RuntimeError("Test network guard blocked a non-IP connection")
            host = address[0]
        else:
            return
        if isinstance(host, bytes):
            host = host.decode("ascii", errors="replace")
        if str(host).lower() == "localhost":
            return
        try:
            if ipaddress.ip_address(str(host)).is_loopback:
                return
        except ValueError:
            pass
        raise RuntimeError("Test network guard blocked a non-loopback connection")

    sys.addaudithook(audit)
