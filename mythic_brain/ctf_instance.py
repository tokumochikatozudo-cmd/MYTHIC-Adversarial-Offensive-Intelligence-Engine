"""Shared validation for an operator-pinned CTF instance endpoint.

Challenge identity is stable; a spawned instance endpoint is dynamic. The
operator-supplied endpoint is included in the immutable task contract and its
approval digest before any network activity is possible.
"""

from __future__ import annotations

import ipaddress


class CTFInstanceError(ValueError):
    """A CTF instance endpoint is not a single valid public IPv4/TCP target."""


def validate_ctf_endpoint(host: object, port: object) -> tuple[str, int]:
    if not isinstance(host, str) or not host or host.strip() != host:
        raise CTFInstanceError("CTF endpoint host must be a literal IPv4 address")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise CTFInstanceError("CTF endpoint must be a literal IP address") from exc
    if (
        not isinstance(address, ipaddress.IPv4Address)
        or not address.is_global
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise CTFInstanceError(
            "CTF endpoint must be one public IPv4 address and one valid TCP port"
        )
    return str(address), port


def endpoint_from_contract(inputs: dict[str, object]) -> dict[str, object]:
    raw_port = inputs.get("port")
    if not isinstance(raw_port, str) or not raw_port.isdigit():
        raise CTFInstanceError("CTF contract port must be a decimal TCP port")
    host, port = validate_ctf_endpoint(inputs.get("host"), int(raw_port))
    return {"host": host, "port": port, "protocol": "TCP"}
