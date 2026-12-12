"""Validate untrusted hosted deployment inputs before contacting a VPS."""

from __future__ import annotations

import re
from typing import Any

from cryptography.hazmat.primitives import serialization

from vpnforge.models import DeployRequest
from vpnforge.ssh_trust import public_target, validate_host_key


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
    public_target(req.ip)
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
    if not known_hosts:
        raise ValueError("Подтвердите ключ сервера перед первым подключением")
    validate_host_key(req.ip, req.ssh_port, known_hosts)
