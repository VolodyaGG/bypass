"""SSH host discovery uses fake subprocesses; never contacts an external VPS."""

import asyncio
import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from vpnforge import ssh_trust


def key(ip="1.2.3.4"):
    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    )
    return ip + " " + raw.decode()


def test_validation_and_fingerprint():
    line = key()
    raw = base64.b64decode(line.split()[2])
    assert ssh_trust.fingerprint(line) == "SHA256:" + base64.b64encode(
        hashlib.sha256(raw).digest()
    ).decode().rstrip("=")
    assert ssh_trust.validate_host_key("1.2.3.4", 22, line) == line
    assert ssh_trust.validate_host_key("1.2.3.4", 2222, key("[1.2.3.4]:2222"))
    for malformed in [key("5.6.7.8"), line + "\n" + line, "invalid", "1.2.3.4 ssh-ed25519 invalid"]:
        with pytest.raises(ValueError):
            ssh_trust.validate_host_key("1.2.3.4", 22, malformed)


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.1", "::1", "224.0.0.1", "not-an-ip", "2002:7f00:1::"]
)
def test_reject_unsafe_scan_targets(address):
    with pytest.raises(ValueError):
        ssh_trust.public_target(address)


async def test_scan_is_bounded_and_never_uses_login_credentials(monkeypatch):
    line = key()

    class Process:
        returncode = None
        stdout = asyncio.StreamReader()

        def kill(self):
            self.returncode = -9

        async def wait(self):
            if self.returncode is None:
                self.returncode = 0

    process = Process()
    process.stdout.feed_data(("# comment\n" + line + "\n").encode())
    process.stdout.feed_eof()

    async def spawn(*args, **kwargs):
        assert args == ("ssh-keyscan", "-T", "5", "-p", "22", "-t", "ed25519,ecdsa,rsa", "1.2.3.4")
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    assert await ssh_trust.scan_host_key("1.2.3.4", 22) == line


@pytest.mark.parametrize("data", [b"", b"invalid data\n", b"x" * 32769])
async def test_empty_invalid_or_excessive_output_is_rejected(monkeypatch, data):
    class Process:
        returncode = None
        stdout = asyncio.StreamReader()

        def kill(self):
            self.returncode = -9

        async def wait(self):
            self.returncode = self.returncode or 0

    process = Process()
    process.stdout.feed_data(data)
    process.stdout.feed_eof()

    async def spawn(*args, **kwargs):
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(ValueError):
        await ssh_trust.scan_host_key("1.2.3.4", 22)
    assert process.returncode is not None


async def test_cancel_stops_the_scanner(monkeypatch):
    ready = asyncio.Event()

    class Process:
        returncode = None
        stdout = asyncio.StreamReader()

        def kill(self):
            self.returncode = -9

        async def wait(self):
            return self.returncode

    process = Process()

    async def spawn(*args, **kwargs):
        ready.set()
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    task = asyncio.create_task(ssh_trust.scan_host_key("1.2.3.4", 22))
    await ready.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert process.returncode == -9


async def test_scanner_waits_for_complete_streamed_key(monkeypatch):
    line = key()

    class Process:
        returncode = None
        stdout = asyncio.StreamReader()

        def kill(self):
            self.returncode = -9

        async def wait(self):
            self.returncode = self.returncode or 0

    process = Process()

    async def finish_output():
        await asyncio.sleep(0)
        process.stdout.feed_data(line[30:].encode() + b"\n")
        process.stdout.feed_eof()

    async def spawn(*args, **kwargs):
        process.stdout.feed_data(line[:30].encode())
        process.output_task = asyncio.create_task(finish_output())
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    assert await ssh_trust.scan_host_key("1.2.3.4", 22) == line
