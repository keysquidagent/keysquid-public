"""Keysquid secrets client (stdlib only)."""
from __future__ import annotations

import copy
import json
import logging
import os
import random
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, MutableMapping, Optional, Tuple, Union

from .aws_credentials import resolve_aws_credentials
from .errors import KeysquidAuthError, KeysquidError
from .sigv4 import AwsCredentials, signed_get_caller_identity

__version__ = "0.1.0"
DEFAULT_K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
log = logging.getLogger("keysquid")


# ── Auth methods ─────────────────────────────────────────────────────────────


@dataclass
class UniversalAuth:
    client_id: str
    client_secret: str = field(repr=False)


@dataclass
class TokenAuth:
    token: str = field(repr=False)


@dataclass
class KubernetesAuth:
    """Reads the service-account token at every login (rotated projected tokens just work)."""

    client_id: str
    token_path: str = DEFAULT_K8S_TOKEN_PATH
    jwt: Optional[str] = field(default=None, repr=False)
    jwt_provider: Optional[Callable[[], str]] = field(default=None, repr=False)


@dataclass
class AwsAuth:
    """Signs sts:GetCallerIdentity with SigV4; credentials from env, IRSA, container or IMDSv2 unless given."""

    client_id: str
    region: Optional[str] = None
    credentials: Optional[Union[AwsCredentials, Callable[[], AwsCredentials]]] = field(default=None, repr=False)


@dataclass
class OidcAuth:
    """JWT-based login. ``method`` may be oidc (default), jwt, gcp, azure or spiffe."""

    client_id: str
    jwt: Optional[str] = field(default=None, repr=False)
    jwt_provider: Optional[Callable[[], str]] = field(default=None, repr=False)
    method: str = "oidc"


@dataclass
class CustomAuth:
    """Any other agent auth method (tls-cert, oci, alicloud, ldap…); payload is sent as-is with clientId."""

    method: str
    client_id: str
    payload: Union[Dict, Callable[[], Dict]] = field(repr=False)


Auth = Union[UniversalAuth, TokenAuth, KubernetesAuth, AwsAuth, OidcAuth, CustomAuth]


# ── Results ──────────────────────────────────────────────────────────────────


@dataclass
class Secret:
    key: str
    value: str = field(repr=False)
    path: str = "/"


@dataclass
class ListResult:
    secrets: List[Secret]
    warnings: List[str]


@dataclass
class SetResult:
    key: str
    path: str
    version: int


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: they would carry the bearer token to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise KeysquidError(f"agent responded with a redirect ({code}); refusing to follow", code)


class KeysquidClient:
    def __init__(
        self,
        auth: Auth,
        agent_url: Optional[str] = None,
        project: Optional[str] = None,
        env: Optional[str] = None,
        path: Optional[str] = None,
        cache_ttl_seconds: float = 60,
        timeout: float = 30,
        max_retries: int = 3,
        retry_base_delay: float = 0.25,
        ca_file: Optional[str] = None,
        user_agent: Optional[str] = None,
    ):
        url = (agent_url or os.environ.get("KEYSQUID_AGENT_URL") or "").rstrip("/")
        if not url:
            raise KeysquidError("agent_url is required (or set KEYSQUID_AGENT_URL)")
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise KeysquidError("agent_url must be an http(s) URL")
        if u.username or u.password:
            raise KeysquidError("agent_url must not contain credentials")
        if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1") and not os.environ.get("KEYSQUID_ALLOW_HTTP"):
            log.warning("%s isn't https. Only use plain HTTP on a private network.", f"{u.scheme}://{u.netloc}")
        self.agent_url = url
        self._auth = auth
        self._defaults = (
            project or os.environ.get("KEYSQUID_PROJECT", ""),
            env or os.environ.get("KEYSQUID_ENV", ""),
            path or os.environ.get("KEYSQUID_PATH", "/"),
        )
        self._ttl = max(0.0, float(cache_ttl_seconds))
        self._timeout = timeout
        self._max_retries = max(0, int(max_retries))
        self._base_delay = retry_base_delay
        self._ua = user_agent or f"keysquid-python/{__version__}"
        ctx = ssl.create_default_context(cafile=ca_file)  # verification always on
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
        self._token: Optional[Tuple[str, float]] = None  # (token, refresh_at)
        self._login_lock = threading.Lock()
        self._cache: Dict[str, Tuple[float, object]] = {}
        self._cache_lock = threading.Lock()

    @classmethod
    def from_env(cls, **kw) -> "KeysquidClient":
        """KEYSQUID_AGENT_URL + KEYSQUID_TOKEN or KEYSQUID_CLIENT_ID/KEYSQUID_CLIENT_SECRET (same as the CLI)."""
        e = os.environ
        if "auth" not in kw:
            if e.get("KEYSQUID_TOKEN"):
                kw["auth"] = TokenAuth(e["KEYSQUID_TOKEN"])
            elif e.get("KEYSQUID_CLIENT_ID") and e.get("KEYSQUID_CLIENT_SECRET"):
                kw["auth"] = UniversalAuth(e["KEYSQUID_CLIENT_ID"], e["KEYSQUID_CLIENT_SECRET"])
            else:
                raise KeysquidError("no credentials: set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN)")
        return cls(**kw)

    # ── Public API ──

    def list_secrets(
        self,
        project: Optional[str] = None,
        env: Optional[str] = None,
        path: Optional[str] = None,
        recursive: bool = False,
        expand: bool = True,
        include_imports: bool = True,
    ) -> ListResult:
        s = self._scope(project, env, path)
        q = urllib.parse.urlencode(
            {**s, "recursive": _b(recursive), "expand": _b(expand), "imports": _b(include_imports)}
        )

        def fetch() -> ListResult:
            r = self._authed("GET", f"/v1/secrets?{q}")
            return ListResult(
                [Secret(x["key"], x["value"], x.get("path", "/")) for x in r.get("secrets", [])],
                list(r.get("warnings", [])),
            )

        return self._cached(f"list?{q}", fetch)

    def get_secret(self, key: str, project: Optional[str] = None, env: Optional[str] = None, path: Optional[str] = None) -> Secret:
        if not key:
            raise KeysquidError("key is required")
        p = f"/v1/secrets/{urllib.parse.quote(key, safe='')}?{urllib.parse.urlencode(self._scope(project, env, path))}"

        def fetch() -> Secret:
            x = self._authed("GET", p)["secret"]
            return Secret(x["key"], x["value"], x.get("path", "/"))

        return self._cached(f"get:{p}", fetch)

    def set_secret(
        self,
        key: str,
        value: str,
        comment: Optional[str] = None,
        project: Optional[str] = None,
        env: Optional[str] = None,
        path: Optional[str] = None,
    ) -> SetResult:
        if not key:
            raise KeysquidError("key is required")
        if not isinstance(value, str):
            raise KeysquidError("value must be a string")
        p = f"/v1/secrets/{urllib.parse.quote(key, safe='')}?{urllib.parse.urlencode(self._scope(project, env, path))}"
        body: Dict[str, str] = {"value": value}
        if comment is not None:
            body["comment"] = comment
        r = self._authed("PUT", p, body)
        self.clear_cache()
        return SetResult(r["key"], r["path"], int(r["version"]))

    def load_into_env(self, overwrite: bool = False, target: Optional[MutableMapping[str, str]] = None, **list_kw) -> List[str]:
        """Copy secrets into os.environ (or ``target``); existing keys win unless ``overwrite``. Returns keys set."""
        res = self.list_secrets(**list_kw)
        for w in res.warnings:
            log.warning("%s", w)
        target = os.environ if target is None else target
        done = []
        for s in res.secrets:
            if not overwrite and s.key in target:
                continue
            target[s.key] = s.value
            done.append(s.key)
        return done

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._cache.clear()

    def logout(self) -> None:
        self._token = None

    # ── Internals ──

    def _scope(self, project, env, path) -> Dict[str, str]:
        p = project or self._defaults[0]
        e = env or self._defaults[1]
        pa = path or self._defaults[2] or "/"
        if not p or not e:
            raise KeysquidError("project and env are required (pass them, set them on the client, or set KEYSQUID_PROJECT / KEYSQUID_ENV)")
        return {"project": p, "env": e, "path": pa}

    def _cached(self, key: str, fn):
        if self._ttl > 0:
            with self._cache_lock:
                hit = self._cache.get(key)
            if hit and time.monotonic() - hit[0] < self._ttl:
                return copy.deepcopy(hit[1])
        v = fn()
        if self._ttl > 0:
            with self._cache_lock:
                self._cache[key] = (time.monotonic(), v)
                if len(self._cache) > 1000:
                    self._cache.pop(next(iter(self._cache)))
        return copy.deepcopy(v)

    def _access_token(self) -> str:
        t = self._token
        if t and time.monotonic() < t[1]:
            return t[0]
        with self._login_lock:  # one login at a time; others reuse its result
            t = self._token
            if t and time.monotonic() < t[1]:
                return t[0]
            return self._login()

    def _login(self) -> str:
        method, body = self._login_payload()
        log.debug("keysquid login method=%s", method)
        r = self._request("POST", f"/v1/auth/{method}/login", body, None, login=True)
        tok = r.get("accessToken")
        if not tok:
            raise KeysquidAuthError("login response had no accessToken", 200)
        ttl = max(1.0, float(r.get("expiresIn") or 3600))
        self._token = (tok, time.monotonic() + ttl - min(60.0, ttl * 0.1))
        return tok

    def _login_payload(self) -> Tuple[str, Dict]:
        a = self._auth
        if isinstance(a, UniversalAuth):
            return "universal", {"clientId": a.client_id, "clientSecret": a.client_secret}
        if isinstance(a, TokenAuth):
            return "token", {"token": a.token}
        if isinstance(a, KubernetesAuth):
            if a.jwt:
                jwt = a.jwt
            elif a.jwt_provider:
                jwt = a.jwt_provider()
            else:
                with open(a.token_path, "r", encoding="utf-8") as f:
                    jwt = f.read().strip()
            return "kubernetes", {"clientId": a.client_id, "jwt": jwt}
        if isinstance(a, AwsAuth):
            region = a.region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
            c = a.credentials
            creds = c() if callable(c) else (c or resolve_aws_credentials(region))
            return "aws", {"clientId": a.client_id, **signed_get_caller_identity(creds, region)}
        if isinstance(a, OidcAuth):
            jwt = a.jwt or (a.jwt_provider() if a.jwt_provider else None)
            if not jwt:
                raise KeysquidError("OidcAuth needs jwt or jwt_provider")
            return a.method, {"clientId": a.client_id, "jwt": jwt}
        if isinstance(a, CustomAuth):
            import re

            if not re.fullmatch(r"[a-z-]{2,20}", a.method):
                raise KeysquidError("invalid auth method")
            p = a.payload() if callable(a.payload) else a.payload
            return a.method, {**p, "clientId": a.client_id}
        raise KeysquidError("unsupported auth configuration")

    def _authed(self, method: str, path: str, body: Optional[Dict] = None) -> Dict:
        tok = self._access_token()
        try:
            return self._request(method, path, body, tok)
        except KeysquidError as e:
            if e.status != 401:
                raise
            self._token = None
            return self._request(method, path, body, self._access_token())

    def _request(self, method: str, path: str, body: Optional[Dict], token: Optional[str], login: bool = False) -> Dict:
        attempt = 0
        while True:
            try:
                return self._once(method, path, body, token, login)
            except KeysquidError as e:
                if not e.retryable or attempt >= self._max_retries:
                    raise
                delay = min(10.0, self._base_delay * (2**attempt)) * (0.5 + random.random() / 2)
                log.debug("keysquid retry %s %s attempt=%d status=%s", method, path.split("?")[0], attempt + 1, e.status)
                attempt += 1
                time.sleep(delay)

    def _once(self, method: str, path: str, body: Optional[Dict], token: Optional[str], login: bool) -> Dict:
        headers = {"Accept": "application/json", "User-Agent": self._ua}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(self.agent_url + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self._timeout) as r:
                status, text = r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode("utf-8", "replace")
        except KeysquidError:
            raise
        except (socket.timeout, TimeoutError) as e:
            raise KeysquidError(f"request to the agent timed out after {self._timeout}s", 0, True) from e
        except (urllib.error.URLError, ConnectionError, OSError) as e:
            reason = getattr(e, "reason", e)
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise KeysquidError(f"request to the agent timed out after {self._timeout}s", 0, True) from e
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise KeysquidError(f"TLS verification failed: {reason}", 0, False) from e
            raise KeysquidError(f"could not reach the agent: {reason}", 0, True) from e
        try:
            parsed = json.loads(text) if text else {}
        except ValueError:
            parsed = None
        if status >= 400:
            msg = ((parsed or {}).get("error") or {}).get("message") if isinstance(parsed, dict) else None
            msg = msg or f"request failed ({status})"
            if login and status in (401, 403):
                raise KeysquidAuthError(msg, status)
            raise KeysquidError(f"{msg} [{status}]", status, status == 429 or status >= 500)
        if not isinstance(parsed, dict):
            raise KeysquidError("agent returned a non-JSON response", status)
        return parsed


def _b(v: bool) -> str:
    return "true" if v else "false"
