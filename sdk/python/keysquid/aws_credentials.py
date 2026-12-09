"""Resolve AWS credentials like the AWS SDKs: env → web identity (IRSA) → container (ECS / Pod Identity) → IMDSv2."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import time
import urllib.parse
import urllib.request
from typing import Mapping, Optional

from .sigv4 import AwsCredentials


def _parse_time(s: Optional[str]) -> Optional[float]:
    if not s:
        return None
    try:
        return _dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _tag(xml: str, tag: str) -> Optional[str]:
    m = re.search(rf"<{tag}>([^<]*)</{tag}>", xml)
    return m.group(1).strip() if m else None


def _from_json(j: dict) -> AwsCredentials:
    if not j.get("AccessKeyId") or not j.get("SecretAccessKey"):
        raise RuntimeError("AWS credentials endpoint returned no keys")
    return AwsCredentials(j["AccessKeyId"], j["SecretAccessKey"], j.get("Token") or None, _parse_time(j.get("Expiration")))


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def resolve_aws_credentials(region: str, env: Optional[Mapping[str, str]] = None, opener=None) -> AwsCredentials:
    env = os.environ if env is None else env
    open_ = (opener or urllib.request.build_opener()).open

    if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
        return AwsCredentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN") or None)

    if env.get("AWS_WEB_IDENTITY_TOKEN_FILE") and env.get("AWS_ROLE_ARN"):
        body = urllib.parse.urlencode(
            {
                "Action": "AssumeRoleWithWebIdentity",
                "Version": "2011-06-15",
                "RoleArn": env["AWS_ROLE_ARN"],
                "RoleSessionName": env.get("AWS_ROLE_SESSION_NAME") or f"keysquid-sdk-{int(time.time())}",
                "WebIdentityToken": _read(env["AWS_WEB_IDENTITY_TOKEN_FILE"]),
            }
        ).encode()
        req = urllib.request.Request(
            f"https://sts.{region}.amazonaws.com/",
            data=body,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        )
        with open_(req, timeout=10) as r:
            xml = r.read().decode("utf-8")
        ak, sk = _tag(xml, "AccessKeyId"), _tag(xml, "SecretAccessKey")
        if not ak or not sk:
            raise RuntimeError("AssumeRoleWithWebIdentity returned no credentials")
        return AwsCredentials(ak, sk, _tag(xml, "SessionToken"), _parse_time(_tag(xml, "Expiration")))

    rel, full = env.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI")
    if rel or full:
        url = f"http://169.254.170.2{rel}" if rel else full
        headers = {}
        tok = _read(env["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"]) if env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") else env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        if tok:
            headers["Authorization"] = tok
        with open_(urllib.request.Request(url, headers=headers), timeout=5) as r:
            return _from_json(json.loads(r.read()))

    if env.get("AWS_EC2_METADATA_DISABLED") != "true":
        base = "http://169.254.169.254/latest"
        req = urllib.request.Request(f"{base}/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"})
        with open_(req, timeout=1) as r:
            h = {"X-aws-ec2-metadata-token": r.read().decode()}
        with open_(urllib.request.Request(f"{base}/meta-data/iam/security-credentials/", headers=h), timeout=1) as r:
            role = r.read().decode().splitlines()[0].strip()
        with open_(urllib.request.Request(f"{base}/meta-data/iam/security-credentials/{urllib.parse.quote(role)}", headers=h), timeout=1) as r:
            return _from_json(json.loads(r.read()))

    raise RuntimeError("no AWS credentials found (env, web identity, container or instance metadata)")
