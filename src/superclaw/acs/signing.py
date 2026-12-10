"""HMAC-SHA256 signing for ACS event logs (ACS v0.1.0, section 10).

The scheme matches the ACS reference adapters (Apache-2.0, see NOTICE):

* the per-session key is HKDF-SHA256(secret, salt = 32 zero bytes,
  info = session_id), one 32-byte block;
* the signed bytes are the RFC 8785 (JCS) canonical form of the envelope with
  the container's ``signature`` member removed;
* the signature object is ``{"algorithm": "HMAC-SHA256", "value": <base64>,
  "key_id": <ACS_HMAC_KEY_ID>}`` inside ``params``.

On top of the per-envelope signatures SuperClaw keeps a log chain in each
record's ``superclaw`` sidecar (``log_chain``): SHA-256 over the previous link
and the signed bytes, so a dropped, reordered or edited line is detectable.

The secret comes from ``ACS_HMAC_SECRET`` and the label from
``ACS_HMAC_KEY_ID``. Neither value is ever logged, printed or written to a
report; errors name the variable, never its content.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

SECRET_ENV = "ACS_HMAC_SECRET"
KEY_ID_ENV = "ACS_HMAC_KEY_ID"
MIN_SECRET_BYTES = 32
ALGORITHM = "HMAC-SHA256"
CHAIN_SEED = "0" * 64


class SigningMaterialError(ValueError):
    """The signing secret or key id is missing or unusable; the message never holds the secret."""


@dataclass(frozen=True)
class SigningMaterial:
    secret: bytes = field(repr=False)
    key_id: str

    def __repr__(self) -> str:  # never show the secret, even in a traceback
        return f"SigningMaterial(key_id={self.key_id!r}, secret=<redacted>)"


def load_signing_material(
    env: Mapping[str, str] | None = None, *, required: bool = False
) -> SigningMaterial | None:
    """Read the secret and key id from the environment.

    Returns ``None`` when no secret is configured and ``required`` is false.
    Raises :class:`SigningMaterialError` when the configuration is incomplete.
    """
    env = os.environ if env is None else env
    secret = env.get(SECRET_ENV, "")
    key_id = env.get(KEY_ID_ENV, "").strip()
    if not secret:
        if required:
            raise SigningMaterialError(f"{SECRET_ENV} is not set")
        return None
    raw = secret.encode("utf-8")
    if len(raw) < MIN_SECRET_BYTES:
        raise SigningMaterialError(
            f"{SECRET_ENV} is shorter than {MIN_SECRET_BYTES} bytes (ACS section 10)"
        )
    if not key_id:
        raise SigningMaterialError(f"{SECRET_ENV} is set but {KEY_ID_ENV} is not")
    return SigningMaterial(secret=raw, key_id=key_id)


def canonicalize(obj: Any) -> bytes:
    """RFC 8785 JSON canonicalization.

    Uses the ``rfc8785`` package when it is installed. The fallback is exact for
    the values ACS envelopes carry (strings, integers, booleans, null, objects
    and arrays); it refuses floats rather than guess their canonical form.
    """
    try:
        import rfc8785  # type: ignore[import-not-found]

        return rfc8785.dumps(obj)
    except ImportError:
        _reject_floats(obj)
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError("float values need the rfc8785 package to canonicalize")
    if isinstance(obj, dict):
        for value in obj.values():
            _reject_floats(value)
    elif isinstance(obj, list):
        for value in obj:
            _reject_floats(value)


def derive_session_key(secret: bytes, session_id: str) -> bytes:
    """HKDF-SHA256 with an all-zero salt and ``info = session_id``; one 32-byte block."""
    prk = hmac.new(b"\x00" * 32, secret, hashlib.sha256).digest()
    return hmac.new(prk, session_id.encode("utf-8") + b"\x01", hashlib.sha256).digest()


def _container_key(envelope: Mapping[str, Any]) -> str:
    if "method" in envelope:
        return "params"
    if "error" in envelope:
        return "error"
    return "result"


def signing_input(envelope: Mapping[str, Any]) -> bytes:
    """JCS of the envelope without its container's ``signature`` member."""
    ckey = _container_key(envelope)
    container = envelope.get(ckey) or {}
    unsigned = {k: v for k, v in container.items() if k != "signature"}
    return canonicalize({**envelope, ckey: unsigned})


def _session_id(envelope: Mapping[str, Any]) -> str:
    params = envelope.get("params") or {}
    return str((params.get("metadata") or {}).get("session_id", ""))


def sign_envelope(envelope: dict[str, Any], material: SigningMaterial) -> dict[str, Any]:
    """Sign a request envelope in place and return it."""
    key = derive_session_key(material.secret, _session_id(envelope))
    digest = hmac.new(key, signing_input(envelope), hashlib.sha256).digest()
    ckey = _container_key(envelope)
    envelope.setdefault(ckey, {})["signature"] = {
        "algorithm": ALGORITHM,
        "value": base64.b64encode(digest).decode("ascii"),
        "key_id": material.key_id,
    }
    return envelope


def verify_envelope(envelope: Mapping[str, Any], material: SigningMaterial) -> bool:
    container = envelope.get(_container_key(envelope))
    if not isinstance(container, Mapping):
        return False
    sig = container.get("signature")
    if not isinstance(sig, Mapping) or sig.get("algorithm") != ALGORITHM:
        return False
    value = sig.get("value")
    if not isinstance(value, str) or not value:
        return False
    try:
        provided = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        expected = hmac.new(
            derive_session_key(material.secret, _session_id(envelope)),
            signing_input(envelope),
            hashlib.sha256,
        ).digest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, provided)


def _link(previous: str, envelope: Mapping[str, Any]) -> str:
    return hashlib.sha256(previous.encode("ascii") + signing_input(envelope)).hexdigest()


def sign_records(records: list[dict[str, Any]], material: SigningMaterial) -> list[dict[str, Any]]:
    """Sign every ``request`` in an exported log and add the ``log_chain`` sidecar links."""
    previous = CHAIN_SEED
    for record in records:
        request = record.get("request", record)
        sign_envelope(request, material)
        previous = _link(previous, request)
        if "request" in record:
            record.setdefault("superclaw", {})["log_chain"] = previous
    return records


@dataclass
class VerifyResult:
    total: int = 0
    signed: int = 0
    valid: int = 0
    invalid_lines: list[int] = field(default_factory=list)
    unsigned_lines: list[int] = field(default_factory=list)
    chain_breaks: list[int] = field(default_factory=list)
    key_ids: set[str] = field(default_factory=set)

    @property
    def ok(self) -> bool:
        return (
            self.total > 0
            and self.valid == self.total
            and not self.chain_breaks
            and not self.invalid_lines
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "total": self.total,
            "signed": self.signed,
            "valid": self.valid,
            "invalid_lines": self.invalid_lines,
            "unsigned_lines": self.unsigned_lines,
            "chain_breaks": self.chain_breaks,
            "key_ids": sorted(self.key_ids),
        }


def verify_records(records: list[dict[str, Any]], material: SigningMaterial) -> VerifyResult:
    """Check every signature and, where present, the log chain. Lines are numbered from 1."""
    result = VerifyResult()
    previous = CHAIN_SEED
    for lineno, record in enumerate(records, start=1):
        result.total += 1
        request = record.get("request", record)
        sig = (request.get("params") or {}).get("signature")
        if not isinstance(sig, Mapping):
            result.unsigned_lines.append(lineno)
            continue
        result.signed += 1
        result.key_ids.add(str(sig.get("key_id", "")))
        if verify_envelope(request, material):
            result.valid += 1
        else:
            result.invalid_lines.append(lineno)
        try:
            previous_link = _link(previous, request)
        except (TypeError, ValueError):
            result.chain_breaks.append(lineno)
            continue
        chain = (record.get("superclaw") or {}).get("log_chain")
        if chain is not None and chain != previous_link:
            result.chain_breaks.append(lineno)
        previous = previous_link
    return result


def read_jsonl(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]
