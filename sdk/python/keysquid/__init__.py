"""Keysquid secrets SDK for Python (stdlib only)."""
from .client import (
    DEFAULT_K8S_TOKEN_PATH,
    AwsAuth,
    CustomAuth,
    KubernetesAuth,
    ListResult,
    OidcAuth,
    KeysquidClient,
    Secret,
    SetResult,
    TokenAuth,
    UniversalAuth,
    __version__,
)
from .errors import KeysquidAuthError, KeysquidError
from .sigv4 import AwsCredentials, sign_v4, signed_get_caller_identity
from .aws_credentials import resolve_aws_credentials

__all__ = [
    "KeysquidClient",
    "KeysquidError",
    "KeysquidAuthError",
    "UniversalAuth",
    "TokenAuth",
    "KubernetesAuth",
    "AwsAuth",
    "OidcAuth",
    "CustomAuth",
    "Secret",
    "ListResult",
    "SetResult",
    "AwsCredentials",
    "sign_v4",
    "signed_get_caller_identity",
    "resolve_aws_credentials",
    "DEFAULT_K8S_TOKEN_PATH",
    "__version__",
]
