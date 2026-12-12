"""FastAPI control plane and local web UI for bypass."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from cryptography.fernet import InvalidToken
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sse_starlette.sse import EventSourceResponse

from vpnforge import (
    cert_validator,
    config_builder,
    crypto_utils,
    demo_deploy,
    inventory_builder,
    ssh_trust,
    sub_builder,
)
from vpnforge.ansible_runner import AnsibleError, AnsibleRunner
from vpnforge.cert_validator import CertError
from vpnforge.client_manager import (
    ClientConflict,
    ClientError,
    ClientManager,
    ClientNotFound,
)
from vpnforge.config import Settings, get_settings
from vpnforge.dns_manager import CFAuthError, CFError, CFZoneNotFound, CloudflareDNS
from vpnforge.hosted_security import reject_templates, validate_connection
from vpnforge.local_auth import MIN_PASSWORD_LENGTH, SESSION_COOKIE, SESSION_SECONDS, LocalAuth
from vpnforge.models import (
    CertInfo,
    CertState,
    Client,
    ClientCreateRequest,
    ClientPatchRequest,
    ClientRotateRequest,
    DeployRequest,
    DnsUpsertRequest,
    Hysteria2Config,
    RealityConfig,
    Secrets,
    SecretsIpRequest,
    VPSConnection,
    normalize_acme_domain,
)
from vpnforge.openflux_manager import OpenFluxError, build_client_command, parse_session_b64
from vpnforge.platform_store import TERMINAL, LeaseLost, PlatformBusy, PlatformStore
from vpnforge.postgres_auth import AuthDatabaseUnavailable, PostgresAuth
from vpnforge.repository import SecretsRepository
from vpnforge.secrets_store import SecretsError, SecretsInvalid, SecretsNotFound, SecretsStore

logger = logging.getLogger("vpnforge")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = PROJECT_ROOT / "ansible" / "deploy.yml"
WEB_DIR = PROJECT_ROOT / "vpnforge" / "web"

P = ParamSpec("P")
T = TypeVar("T")

CfFactory = Callable[[str], CloudflareDNS]


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _error_body(code: str, message: str, status: int) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message}},
    )


# ---------- jobs ----------


@dataclass
class DeployJob:
    job_id: str
    owner: str = ""
    status: str = "pending"
    history: list[dict[str, str]] = field(default_factory=list)
    error: str | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    _queues: list[asyncio.Queue[dict[str, str] | None]] = field(default_factory=list)
    demo_task: asyncio.Task[None] | None = None

    def emit(self, event: str, data: str) -> None:
        if event == "log" and len(self.history) >= 1000:
            return
        data = data[:2000] if event == "log" else data
        payload = json.dumps({"line": data}, ensure_ascii=False) if event == "log" else data
        item = {"id": str(len(self.history) + 1), "event": event, "data": payload}
        self.history.append(item)
        for q in list(self._queues):
            q.put_nowait(item)

    def finish(self, status: str, error: str | None = None) -> None:
        if self.done.is_set():
            return
        self.status = status
        self.error = error
        self.emit("done", json.dumps({"status": status, "error": error}))
        self.done.set()
        for q in list(self._queues):
            q.put_nowait(None)

    def subscribe(self, after_id: int = 0) -> asyncio.Queue[dict[str, str] | None]:
        q: asyncio.Queue[dict[str, str] | None] = asyncio.Queue()
        for item in self.history[after_id:]:
            q.put_nowait(item)
        if self.done.is_set():
            q.put_nowait(None)
        else:
            self._queues.append(q)
        return q

    def unsubscribe(self, queue: asyncio.Queue[dict[str, str] | None]) -> None:
        if queue in self._queues:
            self._queues.remove(queue)


# ---------- app factory ----------


class AppContext:
    def __init__(
        self,
        settings: Settings,
        store: SecretsStore,
        clients: ClientManager,
        runner: AnsibleRunner,
        cf_factory: CfFactory,
    ) -> None:
        self.settings = settings
        self._store = store
        self._clients = clients
        self.platform: PlatformStore | None = None
        self.owner: ContextVar[str] = ContextVar("owner", default="")
        self.job_context: ContextVar[str | None] = ContextVar("job", default=None)
        self.worker = uuid.uuid4().hex
        self.runner = runner
        self.cf_factory = cf_factory
        self.jobs: dict[str, DeployJob] = {}

    @property
    def store(self) -> SecretsRepository:
        if self.platform is None:
            return self._store
        if not self.owner.get():
            raise ApiError("auth_required", "Authentication required", 401)
        return self.platform.scoped(self.owner.get(), self.job_context.get())

    @property
    def clients(self) -> ClientManager:
        return ClientManager(self.store) if self.platform else self._clients


def create_app(
    *,
    settings: Settings | None = None,
    store: SecretsStore | None = None,
    runner: AnsibleRunner | None = None,
    cf_factory: CfFactory | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    public_mode = settings.public_demo or settings.hosted
    demo_only = settings.public_demo and not settings.hosted
    store = store or SecretsStore(settings.secrets_dir)
    clients = ClientManager(store)
    runner = runner or AnsibleRunner(
        PROJECT_ROOT,
        ansible_bin=settings.ansible_bin,
        timeout=float(settings.ansible_timeout),
        hosted=settings.hosted,
    )
    cf_factory = cf_factory or (lambda token: CloudflareDNS(token))
    ctx = AppContext(settings, store, clients, runner, cf_factory)

    app = FastAPI(title="bypass", docs_url=None, redoc_url=None)
    app.state.ctx = ctx

    # Mount static files
    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")

    # Setup templates
    templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))

    @app.exception_handler(ApiError)
    async def _api_err(_request: Request, exc: ApiError) -> JSONResponse:
        return _error_body(exc.code, exc.message, exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return _error_body(
            "validation_error", "Invalid request" if settings.hosted else str(exc.errors()), 422
        )

    @app.exception_handler(AuthDatabaseUnavailable)
    async def _auth_unavailable(_request: Request, _exc: AuthDatabaseUnavailable) -> JSONResponse:
        return _error_body(
            "auth_database_unavailable", "База профилей временно недоступна. Повторите позже.", 503
        )

    @app.exception_handler(SecretsNotFound)
    async def _secrets_nf(_request: Request, exc: SecretsNotFound) -> JSONResponse:
        return _error_body("secrets_not_found", str(exc), 404)

    @app.exception_handler(SecretsInvalid)
    async def _secrets_inv(_request: Request, exc: SecretsInvalid) -> JSONResponse:
        return _error_body("secrets_invalid", str(exc), 400)

    @app.exception_handler(SecretsError)
    async def _secrets_err(_request: Request, exc: SecretsError) -> JSONResponse:
        return _error_body("secrets_error", str(exc), 400)

    @app.exception_handler(ClientNotFound)
    async def _client_nf(_request: Request, exc: ClientNotFound) -> JSONResponse:
        return _error_body("client_not_found", str(exc), 404)

    @app.exception_handler(ClientConflict)
    async def _client_cf(_request: Request, exc: ClientConflict) -> JSONResponse:
        return _error_body("client_conflict", str(exc), 409)

    @app.exception_handler(ClientError)
    async def _client_err(_request: Request, exc: ClientError) -> JSONResponse:
        return _error_body("client_error", str(exc), 400)

    @app.exception_handler(CertError)
    async def _cert_err(_request: Request, exc: CertError) -> JSONResponse:
        return _error_body("cert_error", str(exc), 400)

    @app.exception_handler(CFAuthError)
    async def _cf_auth(_request: Request, exc: CFAuthError) -> JSONResponse:
        return _error_body("cf_auth", str(exc), 401)

    @app.exception_handler(CFZoneNotFound)
    async def _cf_zone(_request: Request, exc: CFZoneNotFound) -> JSONResponse:
        return _error_body("cf_zone_not_found", str(exc), 404)

    @app.exception_handler(CFError)
    async def _cf_err(_request: Request, exc: CFError) -> JSONResponse:
        return _error_body("cf_error", str(exc), 400)

    @app.exception_handler(OpenFluxError)
    async def _of_err(_request: Request, exc: OpenFluxError) -> JSONResponse:
        return _error_body("openflux_error", str(exc), 400)

    database_url = settings.database_url.get_secret_value()
    if settings.require_database and not database_url:
        raise ValueError("A persistent authentication DATABASE_URL is required")
    auth = (
        PostgresAuth(database_url, migration_url=settings.database_url_unpooled.get_secret_value())
        if database_url
        else LocalAuth(settings.data_dir / "auth")
    )
    if settings.hosted:
        if not isinstance(auth, PostgresAuth):
            raise ValueError("Hosted mode requires PostgreSQL")
        ctx.platform = PlatformStore(auth, settings.secrets_encryption_key.get_secret_value())

    @app.exception_handler(PlatformBusy)
    async def _platform_busy(_request: Request, exc: PlatformBusy) -> JSONResponse:
        return _error_body("deployment_busy", str(exc), 409)

    password_lock = asyncio.Lock()
    login_attempts: dict[str, list[float]] = {}
    host_checks: dict[str, list[float]] = {}
    scan_slots = asyncio.Semaphore(2)
    if public_mode:
        settings.public_host = settings.public_host or os.environ.get(
            "RENDER_EXTERNAL_HOSTNAME", ""
        )
        password = settings.demo_password.get_secret_value()
        if not settings.public_host or (demo_only and not 8 <= len(password) <= 128):
            raise ValueError(
                "Public demo requires PUBLIC_HOST and DEMO_PASSWORD (8–128 characters)"
            )
        if not 2 <= len(settings.demo_profile) <= 40 or not settings.demo_profile.isprintable():
            raise ValueError("Invalid demo profile")
        if demo_only and not auth.configured():
            initial_session = auth.create_account(settings.demo_profile, password)
            if initial_session:
                auth.sign_out(initial_session)

    @app.middleware("http")
    async def public_demo_boundary(request: Request, call_next):  # type: ignore[no-untyped-def]
        if public_mode:
            if request.url.hostname != settings.public_host:
                return _error_body("invalid_host", "Invalid host", 400)
            path = request.url.path
            allowed_api = path in {"/api/health", "/api/version", "/api/deploy/demo"} or bool(
                re.fullmatch(r"/api/deploy/(stream|cancel)/[a-f0-9]{32}", path)
            )
            if demo_only and path.startswith("/api/") and not allowed_api:
                return _error_body("demo_only", "Публичная версия поддерживает учебное демо.", 403)
            if request.method in {"POST", "PATCH"}:
                if settings.hosted and "content-length" not in request.headers:
                    return _error_body("length_required", "Content-Length required", 411)
                try:
                    too_large = int(request.headers.get("content-length", "0")) > (
                        262144 if settings.hosted else 65536
                    )
                except ValueError:
                    too_large = True
                if too_large:
                    return _error_body("request_too_large", "Request too large", 413)
            if path in {"/login", "/register"} and request.method == "POST":
                now = time.monotonic()
                # Bound memory as well as per-client password hashing work.
                for key in list(login_attempts):
                    login_attempts[key] = [t for t in login_attempts[key] if now - t < 60]
                    if not login_attempts[key]:
                        del login_attempts[key]
                key = request.client.host if request.client else "unknown"
                attempts = login_attempts.setdefault(key, [])
                if len(attempts) >= 10 or len(login_attempts) > 1000:
                    return _error_body("rate_limited", "Повторите вход через минуту.", 429)
                attempts.append(now)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def check_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.url.netloc}"
        if request.headers.get("sec-fetch-site") == "cross-site" or (
            origin is not None and origin != expected
        ):
            raise ApiError("cross_origin", "Запрос с другого сайта отклонён.", 403)

    async def require_session(request: Request) -> None:
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            check_origin(request)
        request.state.profile = await run_in_threadpool(
            auth.profile_for, request.cookies.get(SESSION_COOKIE, "")
        )
        if request.state.profile is None:
            raise ApiError("auth_required", "Войдите в bypass.", 401)
        ctx.owner.set(request.state.profile)

    private = APIRouter(dependencies=[Depends(require_session)])

    async def render_login(
        request: Request, *, error: str = "", status: int = 200, profile: str = ""
    ) -> Response:
        setup = not await run_in_threadpool(auth.configured) or (
            public_mode and request.url.path == "/register"
        )
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "setup": setup,
                "public_demo": public_mode,
                "hosted": settings.hosted,
                "persistent_auth": bool(database_url),
                "error": error,
                "profile": profile,
                "min_password_length": MIN_PASSWORD_LENGTH,
            },
            status_code=status,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> Response:
        profile = await run_in_threadpool(auth.profile_for, request.cookies.get(SESSION_COOKIE, ""))
        if profile is None:
            return RedirectResponse("/login", status_code=303)
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "profile": profile,
                "public_demo": demo_only,
                "hosted": settings.hosted,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> Response:
        if (
            await run_in_threadpool(auth.profile_for, request.cookies.get(SESSION_COOKIE, ""))
            is not None
        ):
            return RedirectResponse("/", status_code=303)
        return await render_login(request)

    @app.get("/register", response_class=HTMLResponse)
    async def register_page(request: Request) -> Response:
        if (
            await run_in_threadpool(auth.profile_for, request.cookies.get(SESSION_COOKIE, ""))
            is not None
        ):
            return RedirectResponse("/", status_code=303)
        if not public_mode and await run_in_threadpool(auth.configured):
            return await render_login(
                request, error="Локальный профиль уже создан. Войдите с паролем."
            )
        return await render_login(request)

    @app.post("/register", response_class=HTMLResponse)
    @app.post("/login", response_class=HTMLResponse)
    async def login(
        request: Request,
        profile: str = Form(default=""),
        password: str = Form(default=""),
        confirmation: str = Form(default=""),
        setup: bool = Form(default=False),
    ) -> Response:
        check_origin(request)
        setup = setup or request.url.path == "/register"
        profile = profile.strip()
        if not 2 <= len(profile) <= 40 or not profile.isprintable():
            return await render_login(request, error="Введите имя от 2 до 40 символов.", status=422)
        if not MIN_PASSWORD_LENGTH <= len(password) <= 128:
            return await render_login(
                request,
                error=f"Введите пароль от {MIN_PASSWORD_LENGTH} до 128 символов.",
                status=422,
                profile=profile,
            )

        async with password_lock:
            if setup and public_mode and request.url.path != "/register":
                raise ApiError("setup_disabled", "Тестовый профиль уже настроен.", 403)
            if setup:
                if not public_mode and (
                    request.url.hostname not in {"127.0.0.1", "localhost", "::1"}
                    or request.client is None
                    or request.client.host not in {"127.0.0.1", "::1"}
                ):
                    raise ApiError("setup_local_only", "Откройте bypass через localhost.", 403)
                if not public_mode and await run_in_threadpool(auth.configured):
                    return await render_login(
                        request, error="Профиль уже создан. Войдите с паролем.", status=409
                    )
                if password != confirmation:
                    return await render_login(
                        request, error="Пароли не совпадают.", status=422, profile=profile
                    )
                register = auth.register_account if public_mode else auth.create_account
                token = await run_in_threadpool(register, profile, password)
                if token is None:
                    return await render_login(
                        request,
                        error="Имя занято или достигнут лимит профилей. Попробуйте другое имя.",
                        status=409,
                        profile=profile,
                    )
            else:
                token = await run_in_threadpool(auth.sign_in, profile, password)
                if token is None:
                    return await render_login(
                        request, error="Неверное имя или пароль.", status=401, profile=profile
                    )

        await run_in_threadpool(auth.sign_out, request.cookies.get(SESSION_COOKIE, ""))
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="strict",
            max_age=SESSION_SECONDS,
        )
        return response

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        check_origin(request)
        await run_in_threadpool(auth.sign_out, request.cookies.get(SESSION_COOKIE, ""))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE)
        return response

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/version")
    async def version() -> dict[str, str]:
        return {
            "commit": os.environ.get("RENDER_GIT_COMMIT")
            or os.environ.get("BYPASS_RELEASE", "local")
        }

    async def storage_call(fn: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        if settings.hosted:
            return await run_in_threadpool(fn, *args, **kwargs)
        return fn(*args, **kwargs)

    @private.get("/api/servers")
    async def servers_list() -> list[str]:
        return await storage_call(ctx.store.list_ips)

    @private.get("/api/jobs")
    async def jobs_list(request: Request) -> list[dict[str, Any]]:
        if ctx.platform:
            return await run_in_threadpool(ctx.platform.jobs, request.state.profile)
        return [{"job_id": j.job_id, "status": j.status} for j in ctx.jobs.values()]

    @private.post("/api/cert/validate")
    async def cert_validate(
        fullchain: UploadFile = File(...),
        privkey: UploadFile = File(...),
        domain: str | None = Form(default=None),
    ) -> CertInfo:
        fc = await fullchain.read()
        pk = await privkey.read()
        return cert_validator.validate_cert_bytes(fc, pk, domain)

    @private.post("/api/dns/upsert")
    async def dns_upsert(body: DnsUpsertRequest) -> dict[str, str]:
        token = body.api_token or ("" if settings.hosted else ctx.settings.cf_api_token)
        if not token:
            raise ApiError("cf_auth", "Cloudflare API token is empty", 401)
        cf = ctx.cf_factory(token)
        fqdn = body.fqdn.strip().lower().rstrip(".")
        zone_id = body.zone_id or (
            cf.resolve_zone_id(body.root_domain)
            if body.root_domain
            else cf.resolve_zone_for_hostname(fqdn)
        )
        record_id = cf.upsert_a_record(zone_id, fqdn, body.ip)
        return {"zone_id": zone_id, "record_id": record_id}

    @private.post("/api/secrets/load")
    async def secrets_load(body: SecretsIpRequest) -> Secrets:
        return await storage_call(ctx.store.load, body.ip)

    @private.post("/api/secrets/export")
    async def secrets_export(body: SecretsIpRequest) -> Response:
        raw = await storage_call(ctx.store.export, body.ip)
        return Response(
            content=raw,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{body.ip}.json"'},
        )

    @private.post("/api/secrets/import")
    async def secrets_import(
        ip: str = Form(...),
        file: UploadFile = File(...),
    ) -> Secrets:
        raw = await file.read()
        return await storage_call(ctx.store.import_, ip, raw)

    @private.get("/api/clients")
    async def clients_list(ip: str = Query(...)) -> list[Client]:
        if not await storage_call(ctx.store.exists, ip):
            return []
        return await storage_call(ctx.clients.list_clients, ip)

    @private.post("/api/clients")
    async def clients_add(body: ClientCreateRequest) -> Client:
        return await storage_call(ctx.clients.add_client, body.ip, body.label)

    @private.patch("/api/clients/{client_id}")
    async def clients_patch(client_id: str, body: ClientPatchRequest) -> Client:
        if body.label is None and body.disabled is None:
            raise ApiError("validation_error", "label or disabled is required", 422)
        client: Client | None = None
        if body.label is not None:
            client = await storage_call(ctx.clients.rename_client, body.ip, client_id, body.label)
        if body.disabled is True:
            client = await storage_call(ctx.clients.disable_client, body.ip, client_id)
        elif body.disabled is False:
            client = await storage_call(ctx.clients.enable_client, body.ip, client_id)
        assert client is not None
        return client

    @private.delete("/api/clients/{client_id}")
    async def clients_delete(client_id: str, ip: str = Query(...)) -> dict[str, bool]:
        await storage_call(ctx.clients.remove_client, ip, client_id)
        return {"ok": True}

    @private.post("/api/clients/rotate")
    async def clients_rotate(body: ClientRotateRequest) -> list[Client]:
        return await storage_call(ctx.clients.rotate_all, body.ip)

    @app.exception_handler(ssh_trust.HostKeyConflict)
    async def host_key_conflict(_request: Request, exc: ssh_trust.HostKeyConflict) -> JSONResponse:
        return _error_body("host_key_conflict", str(exc), 409)

    @private.post("/api/ssh/inspect")
    async def inspect_ssh(body: ssh_trust.HostTarget, request: Request) -> dict[str, Any]:
        platform = ctx.platform
        if platform is None:
            raise ApiError("hosted_only", "SSH discovery is available in hosted mode", 400)
        try:
            body.ip = ssh_trust.public_target(body.ip)
        except ValueError as exc:
            raise ApiError("validation_error", str(exc), 422) from exc
        now = time.monotonic()
        for owner in list(host_checks):
            host_checks[owner] = [t for t in host_checks[owner] if now - t < 60]
            if not host_checks[owner]:
                del host_checks[owner]
        attempts = host_checks.setdefault(request.state.profile, [])
        if len(attempts) >= 6 or len(host_checks) > 1000:
            raise ApiError("rate_limited", "Повторите проверку SSH через минуту.", 429)
        attempts.append(now)
        try:
            async with asyncio.timeout(12):
                async with scan_slots:
                    line = await ssh_trust.scan_host_key(body.ip, body.ssh_port)
        except (ValueError, OSError, TimeoutError) as exc:
            message = (
                str(exc)
                if isinstance(exc, ValueError)
                else "Проверка SSH недоступна. Повторите позже."
            )
            raise ApiError("ssh_unavailable", message, 422) from None
        previous = await run_in_threadpool(
            platform.host_key, request.state.profile, body.ip, body.ssh_port
        )
        matches = previous == line
        token = (
            platform.seal(
                request.state.profile,
                f"ssh-proof:{body.ip}:{body.ssh_port}",
                {"line": line, "previous": previous},
            ).decode()
            if not matches
            else None
        )
        return {
            "fingerprint": ssh_trust.fingerprint(line),
            "needs_confirmation": not matches,
            "changed": previous is not None and not matches,
            "token": token,
            "previous_fingerprint": ssh_trust.fingerprint(previous) if previous else None,
        }

    @private.post("/api/ssh/confirm")
    async def confirm_ssh(body: ssh_trust.HostConfirmation, request: Request) -> dict[str, bool]:
        platform = ctx.platform
        if platform is None:
            raise ApiError("hosted_only", "SSH discovery is available in hosted mode", 400)
        try:
            body.ip = ssh_trust.public_target(body.ip)
            platform.cipher.decrypt(body.token.encode(), ttl=300)
            proof = platform.unseal(
                request.state.profile, f"ssh-proof:{body.ip}:{body.ssh_port}", body.token.encode()
            )
            line = ssh_trust.validate_host_key(body.ip, body.ssh_port, proof["line"])
        except (InvalidToken, ValueError, SecretsInvalid, KeyError, TypeError):
            raise ApiError(
                "invalid_confirmation", "Подтверждение устарело. Повторите проверку SSH.", 422
            ) from None
        await run_in_threadpool(
            platform.trust_host_key,
            request.state.profile,
            body.ip,
            body.ssh_port,
            line,
            proof["previous"],
        )
        return {"ok": True}

    @private.post("/api/deploy")
    async def deploy_start(
        request: Request,
        payload: str = Form(...),
        fullchain: UploadFile | None = File(default=None),
        privkey: UploadFile | None = File(default=None),
        ssh_key: UploadFile | None = File(default=None),
        known_hosts: str = Form(default=""),
    ) -> JSONResponse:
        try:
            req = DeployRequest.model_validate_json(payload)
        except Exception as exc:
            return _error_body(
                "validation_error", "Invalid deploy payload" if settings.hosted else str(exc), 422
            )

        fc_bytes = await fullchain.read() if fullchain is not None else None
        pk_bytes = await privkey.read() if privkey is not None else None

        if req.protocols.hysteria2:
            if not req.domain:
                raise ApiError("validation_error", "hysteria2 requires domain", 422)
            if req.certificate_source == "letsencrypt":
                try:
                    req.domain = normalize_acme_domain(req.domain)
                except ValueError as exc:
                    raise ApiError("validation_error", str(exc), 422) from exc
            if req.certificate_source == "upload" and (not fc_bytes or not pk_bytes):
                raise ApiError(
                    "validation_error",
                    "hysteria2 requires fullchain and privkey files",
                    422,
                )
            if req.certificate_source == "vps":
                if not req.vps_fullchain_path or not req.vps_privkey_path:
                    raise ApiError(
                        "validation_error",
                        "VPS certificate paths are required",
                        422,
                    )
                for cert_path in (req.vps_fullchain_path, req.vps_privkey_path):
                    if not cert_path.startswith("/") or "\x00" in cert_path:
                        raise ApiError(
                            "validation_error",
                            "VPS certificate paths must be absolute Linux paths",
                            422,
                        )

        key_bytes = await ssh_key.read(65537) if ssh_key is not None else None
        if settings.hosted:
            assert ctx.platform is not None
            try:
                req.ip = ssh_trust.public_target(req.ip)
            except ValueError as exc:
                raise ApiError("validation_error", str(exc), 422) from exc
            saved_host_key = await run_in_threadpool(
                ctx.platform.host_key, request.state.profile, req.ip, req.ssh_port
            )
            known_hosts = saved_host_key or ""
            try:
                validate_connection(req, key_bytes, known_hosts)
            except ValueError as exc:
                raise ApiError("validation_error", str(exc), 422) from exc
        job_id = uuid.uuid4().hex
        job = DeployJob(job_id=job_id, owner=request.state.profile, status="pending")
        if ctx.platform:
            await run_in_threadpool(
                ctx.platform.claim, job.owner, job_id, "real", req.ip, ctx.worker
            )
        for old_id in list(ctx.jobs):
            if len(ctx.jobs) < 100:
                break
            if ctx.jobs[old_id].done.is_set():
                del ctx.jobs[old_id]
        ctx.jobs[job_id] = job
        job.demo_task = asyncio.create_task(
            _managed_job(
                ctx,
                job,
                lambda: _run_deploy(ctx, job, req, fc_bytes, pk_bytes, key_bytes, known_hosts),
            ),
            name=f"deploy-{job_id}",
        )
        return JSONResponse(
            status_code=202,
            content={"job_id": job_id, "status": "pending"},
        )

    @private.get("/api/deploy/stream/{job_id}")
    async def deploy_stream(job_id: str, request: Request) -> EventSourceResponse:
        if ctx.platform:
            try:
                after = int(request.headers.get("last-event-id", "0"))
                if not 0 <= after <= 1001:
                    raise ValueError
            except ValueError as exc:
                raise ApiError("validation_error", "Invalid Last-Event-ID", 422) from exc
            platform = ctx.platform
            owner = request.state.profile
            record = await run_in_threadpool(platform.job, owner, job_id, after)
            if record is None:
                raise ApiError("job_not_found", "Job not found", 404)

            async def persisted_events() -> AsyncIterator[dict[str, str]]:
                cursor = after
                while not await request.is_disconnected():
                    record = await run_in_threadpool(platform.job, owner, job_id, cursor)
                    if record is None:
                        break
                    for event in record["events"]:
                        cursor = int(event["id"])
                        yield event
                    if record["status"] in TERMINAL:
                        break
                    await asyncio.sleep(1)

            return EventSourceResponse(persisted_events())
        job = ctx.jobs.get(job_id)
        if job is None or (public_mode and job.owner != request.state.profile):
            raise ApiError("job_not_found", f"job {job_id} not found", 404)

        try:
            after_id = int(request.headers.get("last-event-id", "0"))
        except ValueError as exc:
            raise ApiError("validation_error", "Invalid Last-Event-ID", 422) from exc
        if not 0 <= after_id <= len(job.history):
            raise ApiError("validation_error", "Invalid Last-Event-ID", 422)

        async def events() -> AsyncIterator[dict[str, str]]:
            queue = job.subscribe(after_id)
            try:
                while True:
                    item = await queue.get()
                    if item is None:
                        break
                    yield item
            finally:
                job.unsubscribe(queue)

        return EventSourceResponse(events())

    @private.post("/api/deploy/demo", status_code=202)
    async def deploy_demo(request: Request, payload: str = Form(...)) -> dict[str, str]:
        if public_mode:
            if any(not job.done.is_set() for job in ctx.jobs.values()):
                raise ApiError(
                    "demo_busy", "Демо уже выполняется. Повторите после завершения.", 409
                )
            while len(ctx.jobs) >= 100:
                del ctx.jobs[next(iter(ctx.jobs))]
        try:
            req = DeployRequest.model_validate_json(payload)
        except ValidationError as exc:
            raise ApiError("validation_error", "Invalid demo deploy payload", 422) from exc

        if public_mode:
            try:
                reject_templates(req.model_dump(mode="json"))
            except ValueError as exc:
                raise ApiError("validation_error", str(exc), 422) from exc
        molecule = shutil.which("molecule")
        if molecule is None:
            raise ApiError("molecule_not_found", "Install Molecule to run the demo deployment", 503)

        job_id = uuid.uuid4().hex
        job = DeployJob(job_id=job_id, owner=request.state.profile)
        if ctx.platform:
            await run_in_threadpool(
                ctx.platform.claim, job.owner, job_id, "demo", req.ip, ctx.worker
            )
        for old_id in list(ctx.jobs):
            if len(ctx.jobs) < 100:
                break
            if ctx.jobs[old_id].done.is_set():
                del ctx.jobs[old_id]
        ctx.jobs[job_id] = job
        job.demo_task = asyncio.create_task(
            _managed_job(
                ctx, job, lambda: _run_demo(job, req, molecule, ctx.settings.ansible_timeout)
            ),
            name=f"demo-deploy-{job_id}",
        )
        return {"job_id": job_id, "status": "pending"}

    @private.post("/api/deploy/cancel/{job_id}")
    async def deploy_cancel(job_id: str, request: Request) -> dict[str, str]:
        job = ctx.jobs.get(job_id)
        if ctx.platform and job is None:
            record = await run_in_threadpool(ctx.platform.job, request.state.profile, job_id)
            if record is None:
                raise ApiError("job_not_found", "Job not found", 404)
            if record["status"] in TERMINAL:
                return {"status": record["status"]}
            raise ApiError("worker_unavailable", "Исполнитель недоступен. Проверьте VPS.", 409)
        if job is None or (public_mode and job.owner != request.state.profile):
            raise ApiError("job_not_found", f"job {job_id} not found", 404)

        if job.demo_task is not None:
            if not job.done.is_set():
                if not job.demo_task.cancelling():
                    job.demo_task.cancel()
                with suppress(asyncio.CancelledError):
                    await job.demo_task
                if not job.done.is_set():
                    job.finish("cancelled", error="Deployment cancelled by user")
            return {"status": job.status}

        # Note: This is a simplified cancel - in production you'd want to actually
        # cancel the running Ansible process. For now, we'll just mark it as cancelled.
        job.finish("cancelled", error="Deployment cancelled by user")
        return {"status": "cancelled"}

    @app.get("/api/sub/{sub_token}", response_class=PlainTextResponse)
    async def local_sub(sub_token: str) -> str:
        if ctx.platform:
            found = await run_in_threadpool(ctx.platform.subscription, sub_token)
            records = [found[0]] if found else []
        else:
            records = [ctx.store.load(ip) for ip in ctx.store.list_ips()]
        for secrets in records:
            for client in secrets.clients:
                if client.sub_token != sub_token:
                    continue
                if client.disabled:
                    raise HTTPException(status_code=404, detail="not found")
                urls = sub_builder.build_subscription_for_client(secrets, client)
                return sub_builder.encode_subscription(urls)
        raise HTTPException(status_code=404, detail="not found")

    @app.get("/api/config/{sub_token}/xray.json")
    async def local_xray_config(sub_token: str) -> Response:
        if ctx.platform:
            found = await run_in_threadpool(ctx.platform.subscription, sub_token)
            records = [found[0]] if found else []
        else:
            records = [ctx.store.load(ip) for ip in ctx.store.list_ips()]
        for secrets in records:
            for client in secrets.clients:
                if client.sub_token != sub_token:
                    continue
                if client.disabled:
                    raise HTTPException(status_code=404, detail="not found")
                content = sub_builder.dump_xray_client_config(secrets, client)
                return Response(
                    content=content,
                    media_type="application/json",
                    headers={
                        "Content-Disposition": (
                            f'attachment; filename="bypass-{client.id[:8]}-xray.json"'
                        )
                    },
                )
        raise HTTPException(status_code=404, detail="not found")

    @private.get("/api/openflux/client")
    async def openflux_client(ip: str = Query(...)) -> dict[str, str | None]:
        secrets = await storage_call(ctx.store.load, ip)
        if not secrets.protocols.openflux:
            raise ApiError("openflux_disabled", "OpenFlux is not enabled for this VPS", 404)
        return {
            "transport": secrets.openflux.transport,
            "mode": secrets.openflux.mode,
            "codec": secrets.openflux.codec,
            "command": build_client_command(secrets),
            "encryption_key": secrets.openflux.encryption_key,
        }

    app.include_router(private)
    return app


def _root_domain_from_fqdn(fqdn: str) -> str:
    parts = fqdn.strip().lower().rstrip(".").split(".")
    if len(parts) < 2:
        raise CFZoneNotFound(f"cannot derive root domain from {fqdn!r}")
    return ".".join(parts[-2:])


def _ensure_protocol_secrets(secrets: Secrets, req: DeployRequest) -> None:
    secrets.protocols = req.protocols
    secrets.routing = req.routing
    if req.domain:
        secrets.domain = req.domain
    if req.protocols.vless_reality and secrets.reality is None:
        priv, pub = crypto_utils.generate_x25519_keypair()
        secrets.reality = RealityConfig(
            private_key=priv,
            public_key=pub,
            short_id=crypto_utils.generate_short_id(),
        )
    elif req.protocols.vless_reality and secrets.reality is not None:
        if (
            secrets.reality.dest == "www.microsoft.com:443"
            and secrets.reality.server_name == "www.microsoft.com"
        ):
            secrets.reality.dest = "www.apple.com:443"
            secrets.reality.server_name = "www.apple.com"
    if req.protocols.hysteria2 and secrets.hysteria2 is None:
        secrets.hysteria2 = Hysteria2Config(
            obfs_password=crypto_utils.generate_obfs_password(),
        )
    if req.protocols.openflux:
        if req.openflux is not None:
            # Keep existing session/key unless caller sent replacements.
            incoming = req.openflux
            if not incoming.encryption_key:
                incoming.encryption_key = secrets.openflux.encryption_key
            if not incoming.session_b64:
                incoming.session_b64 = secrets.openflux.session_b64
            secrets.openflux = incoming
        if not secrets.openflux.encryption_key:
            secrets.openflux.encryption_key = crypto_utils.generate_password(32)


def _apply_cert_state(secrets: Secrets, info: CertInfo | None) -> None:
    if info is None:
        return
    secrets.cert = CertState(
        not_after=info.not_after,
        issuer=info.issuer_cn,
        sha256=info.sha256,
    )


async def _managed_job(
    ctx: AppContext, job: DeployJob, factory: Callable[[], Coroutine[Any, Any, None]]
) -> None:
    """Keep the worker lease alive, persist events, stop SSH on lease loss."""
    ctx.job_context.set(job.job_id)
    if ctx.platform is None:
        await factory()
        return
    platform = ctx.platform
    cursor = 0

    async def execute() -> None:
        await factory()

    task = asyncio.create_task(execute())
    try:
        while True:
            await asyncio.wait({task}, timeout=1)
            if task.done():
                await task
            events = list(job.history[cursor:])
            persisted_status = job.status
            await run_in_threadpool(
                platform.flush,
                job.owner,
                job.job_id,
                ctx.worker,
                persisted_status,
                events,
                job.error,
            )
            cursor += len(events)
            # The runner can finish while the database write is in flight.
            # Flush its terminal status and final event before releasing the worker.
            if task.done() and persisted_status in TERMINAL and cursor == len(job.history):
                break
    except asyncio.CancelledError:
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task
        job.finish("cancelled", "Deployment cancelled; check VPS before retrying")
        with suppress(AuthDatabaseUnavailable, LeaseLost):
            await run_in_threadpool(
                platform.flush,
                job.owner,
                job.job_id,
                ctx.worker,
                job.status,
                list(job.history[cursor:]),
                job.error,
            )
        raise
    except Exception:
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task
        # A failed persistence call can have committed. Never retry SSH automatically.
        job.finish("interrupted", "Связь с исполнителем потеряна. Проверьте VPS.")
        logger.warning("deployment %s stopped after persistence failure", job.job_id)


async def _run_demo(job: DeployJob, req: DeployRequest, molecule: str, timeout: int) -> None:
    job.status = "running"
    job.emit("log", "Demo deployment: running Molecule on localhost")
    try:
        with tempfile.TemporaryDirectory(prefix="vpnforge-demo-") as work_dir:
            run = await demo_deploy.run(molecule, Path(work_dir), req, timeout)
            try:
                async for line in run:
                    job.emit("log", line)
            finally:
                await run.aclose()
        if run.timed_out:
            job.finish("failed", error="Molecule timed out")
        elif run.returncode != 0:
            job.finish("failed", error=f"Molecule exited with {run.returncode}")
        else:
            job.finish("success")
    except asyncio.CancelledError:
        job.finish("cancelled", error="Deployment cancelled by user")
        raise
    except Exception:
        logger.exception("demo deployment %s crashed", job.job_id)
        job.finish("failed", error="Could not run the Molecule demo")


async def _run_deploy(
    ctx: AppContext,
    job: DeployJob,
    req: DeployRequest,
    fullchain: bytes | None,
    privkey: bytes | None,
    ssh_key: bytes | None = None,
    known_hosts: str = "",
) -> None:
    async def blocking(fn: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        if ctx.settings.hosted:
            return await run_in_threadpool(fn, *args, **kwargs)
        return fn(*args, **kwargs)

    job.status = "running"
    job.emit("log", "deploy started")
    run_dir = ctx.settings.runs_dir / job.job_id
    cert_info: CertInfo | None = None
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(run_dir, 0o700)

        if req.protocols.hysteria2:
            assert req.domain
            if req.certificate_source == "upload":
                assert fullchain is not None and privkey is not None
                job.emit("log", "validating uploaded certificate")
                cert_info = cert_validator.validate_cert_bytes(fullchain, privkey, req.domain)
            else:
                if req.certificate_source == "letsencrypt":
                    job.emit("log", "Let's Encrypt: автоматический выпуск и продление на VPS")
                else:
                    job.emit("log", "certificate will be validated on VPS")

            token = req.cf_api_token or ("" if ctx.settings.hosted else ctx.settings.cf_api_token)
            if token:
                job.emit("log", "upserting Cloudflare A record")
                cf = ctx.cf_factory(token)
                secrets_preview = (
                    await blocking(ctx.store.load, req.ip)
                    if await blocking(ctx.store.exists, req.ip)
                    else None
                )
                zone_id = (
                    secrets_preview.cloudflare.zone_id
                    if secrets_preview and secrets_preview.domain == req.domain
                    else None
                ) or (
                    await blocking(cf.resolve_zone_id, req.root_domain)
                    if req.root_domain
                    else await blocking(cf.resolve_zone_for_hostname, req.domain or "")
                )
                assert zone_id is not None
                record_id = await blocking(cf.upsert_a_record, zone_id, req.domain or "", req.ip)
                pending_cf = (zone_id, record_id)
            else:
                job.emit("log", "skipping DNS: no Cloudflare token")
                pending_cf = None
        else:
            pending_cf = None

        if await blocking(ctx.store.exists, req.ip):
            secrets = await blocking(ctx.store.load, req.ip)
            job.emit("log", "loaded existing secrets")
        else:
            secrets = Secrets(ip=req.ip, domain=req.domain, protocols=req.protocols)
            job.emit("log", "created new secrets document")

        _ensure_protocol_secrets(secrets, req)
        _apply_cert_state(secrets, cert_info)
        if req.protocols.hysteria2 and req.certificate_source in {"vps", "letsencrypt"}:
            secrets.cert = CertState()
        if pending_cf is not None:
            secrets.cloudflare.zone_id, secrets.cloudflare.record_id = pending_cf

        await blocking(ctx.store.save, secrets)

        if not secrets.clients:
            job.emit("log", "adding default client")
            await blocking(ctx.clients.add_client, req.ip, "default")
            secrets = await blocking(ctx.store.load, req.ip)

        xray_cfg = None
        hy_cfg = None
        if secrets.protocols.vless_reality:
            xray_cfg = config_builder.build_xray_config(secrets)
        if secrets.protocols.hysteria2:
            hy_cfg = config_builder.build_hysteria_config(secrets)
        clients_json = sub_builder.build_clients_json(secrets)

        if ctx.settings.hosted:
            reject_templates(secrets.model_dump(mode="json"))
            if ssh_key:
                key_path = run_dir / "ssh_key"
                key_path.write_bytes(ssh_key)
                os.chmod(key_path, 0o600)
                req.ssh_private_key_path = str(key_path)
            hosts_path = run_dir / "known_hosts"
            hosts_path.write_text(known_hosts + "\n", encoding="utf-8")
            os.chmod(hosts_path, 0o600)
        vps = VPSConnection(
            ip=req.ip,
            ssh_user=req.ssh_user,
            ssh_port=req.ssh_port,
            ssh_private_key_path=req.ssh_private_key_path,
            ssh_password=req.ssh_password,
        )
        hosts = inventory_builder.build_hosts_ini(vps)
        if ctx.settings.hosted:
            hosts = hosts.replace(
                "StrictHostKeyChecking=accept-new",
                f"StrictHostKeyChecking=yes -o UserKnownHostsFile={hosts_path} "
                "-o GlobalKnownHostsFile=/dev/null",
            )
        gv = inventory_builder.build_group_vars(
            secrets,
            cert_info,
            runtime=req.runtime,
            certificate_source=req.certificate_source,
            vps_fullchain_path=req.vps_fullchain_path,
            vps_privkey_path=req.vps_privkey_path,
            fullchain_b64=inventory_builder.encode_pem_b64(fullchain) if fullchain else None,
            privkey_b64=inventory_builder.encode_pem_b64(privkey) if privkey else None,
            ssh_password=req.ssh_password,
            xray_config=xray_cfg,
            hysteria_config=hy_cfg,
            clients_json=clients_json,
        )

        inventory_path = run_dir / "hosts.ini"
        gv_dir = run_dir / "group_vars"
        gv_dir.mkdir(parents=True, exist_ok=True)
        inventory_path.write_text(hosts, encoding="utf-8")
        os.chmod(inventory_path, 0o600)
        gv_path = gv_dir / "all.yml"
        gv_path.write_text(
            inventory_builder.dump_group_vars(gv, unsafe=ctx.settings.hosted), encoding="utf-8"
        )
        os.chmod(gv_path, 0o600)

        job.emit("log", "running ansible-playbook")
        run = await ctx.runner.run(PLAYBOOK, inventory_path)
        log_acc: deque[str] = deque(maxlen=200)
        try:
            async for line in run:
                log_acc.append(line[:65536])
                # Hosted logs never expose remote output: it can contain credentials.
                if not ctx.settings.hosted:
                    job.emit("log", line)
                elif line.startswith(("PLAY [", "TASK [", "PLAY RECAP")):
                    job.emit("log", line[:300])
        finally:
            await run.aclose()

        if run.timed_out:
            job.finish("failed", error="ansible timed out")
            return
        if run.returncode != 0:
            job.finish("failed", error=f"ansible exited with {run.returncode}")
            return

        if secrets.protocols.openflux and secrets.openflux.transport == "cupsonline":
            session = parse_session_b64("\n".join(log_acc))
            if session:
                secrets.openflux.session_b64 = session
                job.emit("log", "captured OpenFlux session")

        await blocking(ctx.store.save, secrets)
        job.emit("log", "secrets saved")
        job.finish("success")
    except asyncio.CancelledError:
        job.finish("cancelled", "Deployment cancelled by user; check VPS before retrying")
        raise
    except (CertError, CFError, SecretsError, ClientError, OpenFluxError, AnsibleError) as exc:
        logger.warning("deploy %s failed: %s", job.job_id, type(exc).__name__)
        code = type(exc).__name__
        job.finish("failed", error=code if ctx.settings.hosted else f"{code}: {exc}")
    except Exception as exc:
        logger.warning("deploy %s crashed: %s", job.job_id, type(exc).__name__)
        job.finish("failed", error="Deployment failed" if ctx.settings.hosted else str(exc))
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


app = create_app()
