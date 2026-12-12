"""Discover public SSH host keys without sending login credentials."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import os
from contextlib import suppress

from cryptography.hazmat.primitives import serialization
from pydantic import BaseModel, Field


class HostTarget(BaseModel):
    ip: str = Field(max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)


class HostConfirmation(HostTarget):
    token: str = Field(min_length=1, max_length=65536)


class HostKeyConflict(Exception):
    """The saved key changed while confirmation was open."""


def public_target(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Укажите публичный IP вашего VPS")
    if isinstance(address, ipaddress.IPv6Address) and (address.sixtofour or address.teredo):
        raise ValueError("IPv6 transition addresses are not supported")
    return str(address)


def validate_host_key(ip: str, port: int, line: str) -> str:
    expected = ip if port == 22 else f"[{ip}]:{port}"
    fields = line.strip().split()
    if len(line) > 8192 or len(line.strip().splitlines()) != 1 or len(fields) != 3:
        raise ValueError("Invalid SSH host key")
    if fields[0] != expected:
        raise ValueError("SSH host key does not match the VPS address")
    serialization.load_ssh_public_key(" ".join(fields[1:]).encode())
    return " ".join(fields)


def fingerprint(line: str) -> str:
    raw = base64.b64decode(line.split()[2], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


async def scan_host_key(ip: str, port: int) -> str:
    public_target(ip)
    process = await asyncio.create_subprocess_exec(
        "ssh-keyscan",
        "-T",
        "5",
        "-p",
        str(port),
        "-t",
        "ed25519,ecdsa,rsa",
        ip,
        env={k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "LANG", "LC_ALL"}},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        async with asyncio.timeout(9):
            assert process.stdout is not None
            output = bytearray()
            while chunk := await process.stdout.read(4096):
                output.extend(chunk)
                if len(output) > 32768:
                    raise ValueError("SSH server returned too much data")
            await process.wait()
        keys = []
        for line in output.decode("ascii", errors="replace").splitlines():
            if line.startswith("#"):
                continue
            with suppress(ValueError, TypeError):
                keys.append(validate_host_key(ip, port, line))
        if not keys:
            raise ValueError(
                "Не удалось получить ключ VPS. Проверьте IP, SSH-порт и доступность SSH."
            )
        rank = {"ssh-ed25519": 0, "ecdsa-sha2-nistp256": 1, "ssh-rsa": 2}
        return min(keys, key=lambda line: rank.get(line.split()[1], 3))
    except TimeoutError:
        raise ValueError("VPS не ответил по SSH. Проверьте адрес и порт.") from None
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
        await process.wait()
