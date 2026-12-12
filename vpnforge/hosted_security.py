"""Validate untrusted hosted deployment inputs before contacting a VPS."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from cryptography.hazmat.primitives import serialization

from vpnforge.models import DeployRequest


def reject_templates(value: Any) -> None:
    if isinstance(value, str) and any(x in value for x in ("{{", "{%", "{#")):
        raise ValueError("Ansible template expressions are not permitted")
    if isinstance(value, dict):
        for k, v in value.items():
            reject_templates(k)
            reject_templates(v)
    if isinstance(value, list):
        for item in value:
            reject_templates(item)


def validate_connection(req: DeployRequest, key: bytes | None, known_hosts: str) -> None:
    address = ipaddress.ip_address(req.ip)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Укажите публичный IP вашего VPS")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", req.ssh_user):
        raise ValueError("Invalid SSH user")
    if req.ssh_private_key_path:
        raise ValueError("Загрузите SSH-ключ файлом: локальные пути на сервере недоступны")
    reject_templates(req.model_dump(mode="json"))
    if key:
        if len(key) > 65536:
            raise ValueError("SSH key is too large")
        try:
            if key.startswith(b"-----BEGIN OPENSSH"):
                serialization.load_ssh_private_key(key, password=None)
            else:
                serialization.load_pem_private_key(key, password=None)
        except (ValueError, TypeError) as exc:
            raise ValueError("Нужен корректный SSH-ключ без парольной фразы") from exc
    elif not req.ssh_password:
        raise ValueError("Загрузите SSH-ключ или введите SSH-пароль")
    # Pin a verified host key; never trust ssh-keyscan on first connection automatically.
    expected = req.ip if req.ssh_port == 22 else f"[{req.ip}]:{req.ssh_port}"
    lines = known_hosts.strip().splitlines()
    if len(lines) != 1 or len(known_hosts) > 8192:
        raise ValueError("Добавьте одну проверенную строку known_hosts для VPS")
    fields = lines[0].split()
    if len(fields) < 3 or fields[0] != expected:
        raise ValueError(f"known_hosts должен начинаться с {expected}")
    try:
        serialization.load_ssh_public_key(" ".join(fields[1:3]).encode())
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid SSH host public key") from exc
