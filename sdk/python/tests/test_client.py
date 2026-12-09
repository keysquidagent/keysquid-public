import base64
import json
import logging
import os
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

from keysquid import (
    AwsAuth,
    AwsCredentials,
    KubernetesAuth,
    OidcAuth,
    KeysquidAuthError,
    KeysquidClient,
    KeysquidError,
    TokenAuth,
    UniversalAuth,
)

logging.getLogger("keysquid").setLevel(logging.ERROR)


class Agent:
    """In-memory Keysquid agent served over a real local HTTP server."""

    def __init__(self):
        self.calls = []
        self.valid = set()
        self.n = 0
        self.expires_in = 3600
        self.failures = []  # status codes or "drop" or ("sleep", seconds)
        self.login_status = 200
        self.store = {("/", "DB_URL"): "postgres://x", ("/", "API_KEY"): "k1", ("/sub", "NESTED"): "n"}
        self.lock = threading.Lock()
        agent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, data):
                b = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _handle(self):
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                with agent.lock:
                    agent.calls.append({"method": self.command, "path": u.path, "q": q, "body": body, "auth": self.headers.get("authorization")})
                    f = agent.failures.pop(0) if agent.failures else None
                if f == "drop":
                    self.close_connection = True
                    self.connection.shutdown(2)
                    return
                if isinstance(f, tuple):
                    time.sleep(f[1])
                elif f:
                    return self._send(f, {"error": {"message": "boom"}})
                m = re.fullmatch(r"/v1/auth/([a-z-]+)/login", u.path)
                if m:
                    if agent.login_status != 200:
                        return self._send(agent.login_status, {"error": {"message": "invalid credentials"}})
                    with agent.lock:
                        agent.n += 1
                        t = f"kwt_tok{agent.n}"
                        agent.valid.add(t)
                    return self._send(200, {"accessToken": t, "expiresIn": agent.expires_in, "tokenType": "Bearer"})
                tok = (self.headers.get("authorization") or "").replace("Bearer ", "")
                if tok not in agent.valid:
                    return self._send(401, {"error": {"message": "missing or expired access token"}})
                m = re.fullmatch(r"/v1/secrets(?:/([^/]+))?", u.path)
                if not m:
                    return self._send(404, {"error": {"message": "not found"}})
                path = q.get("path", "/")
                key = unquote(m.group(1)) if m.group(1) else None
                if self.command == "PUT" and key:
                    agent.store[(path, key)] = body["value"]
                    return self._send(200, {"ok": True, "key": key, "path": path, "version": 2})
                items = [{"key": k, "value": v, "path": p} for (p, k), v in agent.store.items()]
                if key:
                    hit = [s for s in items if s["key"] == key and s["path"] == path]
                    return self._send(200, {"secret": hit[0]}) if hit else self._send(404, {"error": {"message": "secret not found"}})
                rec = q.get("recursive") == "true"
                return self._send(200, {"secrets": [s for s in items if (s["path"].startswith(path) if rec else s["path"] == path)], "warnings": []})

            do_GET = do_PUT = do_POST = _handle

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass  # the timeout test hangs up on purpose

        self.server = Server(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def paths(self):
        return [c["path"] for c in self.calls]


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.a = Agent()
        self.addCleanup(self.a.close)

    def client(self, auth=None, **kw):
        kw.setdefault("project", "backend")
        kw.setdefault("env", "dev")
        kw.setdefault("retry_base_delay", 0.001)
        return KeysquidClient(auth or TokenAuth("kwi_x.y"), agent_url=self.a.url, **kw)

    def test_universal_login_and_list(self):
        c = self.client(UniversalAuth("id", "sec"))
        r = c.list_secrets()
        self.assertEqual(sorted(s.key for s in r.secrets), ["API_KEY", "DB_URL"])
        self.assertEqual(self.a.calls[0]["path"], "/v1/auth/universal/login")
        self.assertEqual(self.a.calls[0]["body"], {"clientId": "id", "clientSecret": "sec"})
        self.assertEqual(self.a.calls[1]["q"], {"project": "backend", "env": "dev", "path": "/", "recursive": "false", "expand": "true", "imports": "true"})
        self.assertEqual(self.a.calls[1]["auth"], "Bearer kwt_tok1")

    def test_token_login_recursive(self):
        c = self.client()
        r = c.list_secrets(recursive=True, project="other")
        self.assertEqual(len(r.secrets), 3)
        self.assertEqual(self.a.calls[0]["body"], {"token": "kwi_x.y"})
        self.assertEqual(self.a.calls[1]["q"]["project"], "other")

    def test_get_set_and_cache_invalidation(self):
        c = self.client()
        self.assertEqual(c.get_secret("DB_URL").value, "postgres://x")
        c.get_secret("DB_URL")
        self.assertEqual(self.a.paths().count("/v1/secrets/DB_URL"), 1)
        r = c.set_secret("DB_URL", "postgres://y", comment="rotate")
        self.assertEqual((r.key, r.path, r.version), ("DB_URL", "/", 2))
        put = [x for x in self.a.calls if x["method"] == "PUT"][0]
        self.assertEqual(put["body"], {"value": "postgres://y", "comment": "rotate"})
        self.assertEqual(c.get_secret("DB_URL").value, "postgres://y")

    def test_missing_secret_404_not_retried(self):
        c = self.client()
        with self.assertRaises(KeysquidError) as cm:
            c.get_secret("NOPE")
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(len(self.a.calls), 2)

    def test_cache_ttl_and_disable(self):
        c = self.client(cache_ttl_seconds=0.2)
        c.list_secrets()
        c.list_secrets()
        self.assertEqual(self.a.paths().count("/v1/secrets"), 1)
        time.sleep(0.25)
        c.list_secrets()
        self.assertEqual(self.a.paths().count("/v1/secrets"), 2)
        nc = self.client(cache_ttl_seconds=0)
        nc.list_secrets()
        nc.list_secrets()
        self.assertEqual(self.a.paths().count("/v1/secrets"), 4)

    def test_cache_returns_copies(self):
        c = self.client()
        c.list_secrets().secrets[0].value = "mutated"
        self.assertNotIn("mutated", [s.value for s in c.list_secrets().secrets])

    def test_token_refresh_before_expiry(self):
        self.a.expires_in = 2  # refresh 0.2s early
        c = self.client(cache_ttl_seconds=0)
        c.list_secrets()
        time.sleep(1.9)
        c.list_secrets()
        self.assertEqual(sum(p.endswith("/login") for p in self.a.paths()), 2)

    def test_relogin_on_401(self):
        c = self.client(cache_ttl_seconds=0)
        c.list_secrets()
        self.a.valid.clear()
        c.list_secrets()
        self.assertEqual(self.a.paths(), ["/v1/auth/token/login", "/v1/secrets", "/v1/secrets", "/v1/auth/token/login", "/v1/secrets"])

    def test_concurrent_calls_share_one_login(self):
        c = self.client(cache_ttl_seconds=0)
        ts = [threading.Thread(target=c.list_secrets) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sum(p.endswith("/login") for p in self.a.paths()), 1)

    def test_retries_5xx_and_dropped_connections(self):
        self.a.failures = [503, "drop", 502]
        self.client().list_secrets()
        self.assertEqual(len(self.a.calls), 5)

    def test_gives_up_after_max_retries(self):
        self.a.failures = [500, 500, 500]
        with self.assertRaises(KeysquidError) as cm:
            self.client(max_retries=2).list_secrets()
        self.assertEqual(cm.exception.status, 500)
        self.assertEqual(len(self.a.calls), 3)

    def test_bad_credentials(self):
        self.a.login_status = 401
        with self.assertRaises(KeysquidAuthError) as cm:
            self.client(UniversalAuth("a", "supersecret")).list_secrets()
        self.assertNotIn("supersecret", str(cm.exception))
        self.assertEqual(len(self.a.calls), 1)

    def test_timeout(self):
        self.a.failures = [("sleep", 0.5), ("sleep", 0.5)]
        with self.assertRaises(KeysquidError) as cm:
            self.client(timeout=0.1, max_retries=1).list_secrets()
        self.assertIn("timed out", str(cm.exception))

    def test_load_into_env(self):
        c = self.client()
        target = {"API_KEY": "local"}
        self.assertEqual(sorted(c.load_into_env(target=target)), ["DB_URL"])
        self.assertEqual(target["API_KEY"], "local")
        c.load_into_env(target=target, overwrite=True)
        self.assertEqual(target["API_KEY"], "k1")

    def test_kubernetes_rereads_token(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "token")
            with open(f, "w") as fh:
                fh.write("jwt-one\n")
            c = self.client(KubernetesAuth("kid", token_path=f), cache_ttl_seconds=0)
            c.list_secrets()
            self.assertEqual(self.a.calls[0]["path"], "/v1/auth/kubernetes/login")
            self.assertEqual(self.a.calls[0]["body"], {"clientId": "kid", "jwt": "jwt-one"})
            with open(f, "w") as fh:
                fh.write("jwt-two")
            c.logout()
            c.list_secrets()
            self.assertEqual(self.a.calls[2]["body"]["jwt"], "jwt-two")

    def test_oidc_provider(self):
        self.client(OidcAuth("oid", jwt_provider=lambda: "ey.jwt", method="jwt")).list_secrets()
        self.assertEqual(self.a.calls[0]["path"], "/v1/auth/jwt/login")
        self.assertEqual(self.a.calls[0]["body"], {"clientId": "oid", "jwt": "ey.jwt"})

    def test_aws_signed_request(self):
        self.client(AwsAuth("aid", region="us-west-2", credentials=AwsCredentials("AKID", "s"))).list_secrets()
        b = self.a.calls[0]["body"]
        self.assertEqual(self.a.calls[0]["path"], "/v1/auth/aws/login")
        h = json.loads(base64.b64decode(b["iamRequestHeaders"]))
        self.assertEqual(h["Host"], "sts.us-west-2.amazonaws.com")
        self.assertRegex(h["Authorization"], r"Credential=AKID/\d{8}/us-west-2/sts/aws4_request")

    def test_aws_env_credentials(self):
        env = {"AWS_ACCESS_KEY_ID": "AKENV", "AWS_SECRET_ACCESS_KEY": "x", "AWS_SESSION_TOKEN": "sess"}
        with mock.patch.dict(os.environ, env):
            self.client(AwsAuth("aid", region="eu-central-1")).list_secrets()
        h = json.loads(base64.b64decode(self.a.calls[0]["body"]["iamRequestHeaders"]))
        self.assertIn("Credential=AKENV/", h["Authorization"])
        self.assertEqual(h["X-Amz-Security-Token"], "sess")

    def test_validation(self):
        with self.assertRaises(KeysquidError):
            KeysquidClient(TokenAuth("t"), agent_url="ftp://x")
        with self.assertRaises(KeysquidError):
            KeysquidClient(TokenAuth("t"), agent_url="https://u:p@x")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(KeysquidError):
                KeysquidClient(TokenAuth("t"), agent_url=self.a.url).list_secrets()

    def test_secrets_not_in_repr(self):
        self.assertNotIn("sec", repr(UniversalAuth("id", "sec")))
        self.assertNotIn("kwi_", repr(TokenAuth("kwi_x.y")))

    def test_from_env(self):
        with mock.patch.dict(os.environ, {"KEYSQUID_AGENT_URL": self.a.url, "KEYSQUID_TOKEN": "kwi_q.w", "KEYSQUID_PROJECT": "p", "KEYSQUID_ENV": "e"}):
            KeysquidClient.from_env().list_secrets()
        self.assertEqual(self.a.calls[0]["body"], {"token": "kwi_q.w"})


if __name__ == "__main__":
    unittest.main()
