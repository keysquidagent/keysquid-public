"""AWS Signature Version 4, stdlib only (hmac + hashlib)."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import parse_qsl, quote, unquote, urlsplit

STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"


@dataclass
class AwsCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: Optional[str] = None
    expires_at: Optional[float] = None  # epoch seconds

    def __repr__(self) -> str:  # never print secrets
        return f"AwsCredentials(access_key_id={self.access_key_id!r}, secret_access_key='***')"


def _uri_encode(s: str) -> str:
    return quote(s, safe="-_.~")


def amz_date(d: _dt.datetime) -> str:
    return d.astimezone(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_v4(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: str,
    region: str,
    service: str,
    credentials: AwsCredentials,
    date: Optional[_dt.datetime] = None,
) -> Dict[str, str]:
    """Return the headers to send (input headers + Host, X-Amz-Date, X-Amz-Security-Token, Authorization)."""
    u = urlsplit(url)
    date = date or _dt.datetime.now(_dt.timezone.utc)
    stamp = amz_date(date)
    day = stamp[:8]

    out = dict(headers)
    lower = {k.lower() for k in out}
    if "host" not in lower:
        out["Host"] = u.netloc
    if "x-amz-date" not in lower:
        out["X-Amz-Date"] = stamp
    if credentials.session_token and "x-amz-security-token" not in lower:
        out["X-Amz-Security-Token"] = credentials.session_token

    canon: Dict[str, str] = {}
    for k, v in out.items():
        name = k.lower()
        if name == "authorization":
            continue
        value = re.sub(r"\s+", " ", v.strip())
        canon[name] = f"{canon[name]},{value}" if name in canon else value
    names = sorted(canon)
    canonical_headers = "".join(f"{n}:{canon[n]}\n" for n in names)
    signed_headers = ";".join(names)

    pairs = sorted((_uri_encode(k), _uri_encode(v)) for k, v in parse_qsl(u.query, keep_blank_values=True))
    query = "&".join(f"{k}={v}" for k, v in pairs)
    path = "/".join(_uri_encode(unquote(seg)) for seg in (u.path or "/").split("/")) or "/"

    canonical_request = "\n".join(
        [method.upper(), path, query, canonical_headers, signed_headers, hashlib.sha256(body.encode("utf-8")).hexdigest()]
    )
    scope = f"{day}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])

    k = _hmac(("AWS4" + credentials.secret_access_key).encode("utf-8"), day)
    k = _hmac(k, region)
    k = _hmac(k, service)
    k = _hmac(k, "aws4_request")
    signature = hmac.new(k, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={credentials.access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


def signed_get_caller_identity(credentials: AwsCredentials, region: str, date: Optional[_dt.datetime] = None) -> Dict[str, str]:
    """Login payload for Keysquid's ``aws`` auth method (the agent replays this request to STS)."""
    url = f"https://sts.{region}.amazonaws.com/"
    headers = sign_v4(
        "POST",
        url,
        {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        STS_BODY,
        region,
        "sts",
        credentials,
        date,
    )
    b64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")  # noqa: E731
    return {
        "iamHttpRequestMethod": "POST",
        "iamRequestUrl": b64(url),
        "iamRequestBody": b64(STS_BODY),
        "iamRequestHeaders": b64(json.dumps(headers, separators=(",", ":"))),
    }
