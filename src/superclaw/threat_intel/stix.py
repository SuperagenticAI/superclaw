"""Import STIX 2.1 threat intelligence supplied by the user (file, URL or TAXII 2.1).

SuperClaw bundles no STIX content. Feeds such as the OWASP GenAI Threat
Intelligence Initiative bundle are read at runtime from a path or URL you give
and stored only in your local cache.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TAXII_ACCEPT = "application/taxii+json;version=2.1"
TAXII_USER_ENV = "SUPERCLAW_TAXII_USER"
TAXII_PASSWORD_ENV = "SUPERCLAW_TAXII_PASSWORD"  # read from env only, never logged
INTERESTING = (
    "threat-actor",
    "intrusion-set",
    "attack-pattern",
    "malware",
    "tool",
    "vulnerability",
    "indicator",
    "campaign",
    "course-of-action",
    "report",
)


def _get(url: str, headers: dict[str, str], timeout: float = 30.0) -> bytes:
    if not url.startswith(("https://", "http://", "file://")):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "superclaw-threats", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked
        return resp.read()


def load_stix(source: str) -> dict[str, Any]:
    """A STIX bundle from a path or URL."""
    if source.startswith(("http://", "https://", "file://")):
        doc = json.loads(_get(source, {"Accept": "application/stix+json, application/json"}))
    else:
        doc = json.loads(Path(source).expanduser().read_text(encoding="utf-8"))
    if isinstance(doc, list):
        doc = {"type": "bundle", "objects": doc}
    if not isinstance(doc, dict) or not isinstance(doc.get("objects"), list):
        raise ValueError("Not a STIX bundle (no 'objects' list)")
    return doc


def fetch_taxii(collection_url: str, *, limit: int = 10000) -> dict[str, Any]:
    """All objects from a TAXII 2.1 collection (``.../collections/<id>/``), following ``next``."""
    headers = {"Accept": TAXII_ACCEPT}
    user, password = os.environ.get(TAXII_USER_ENV), os.environ.get(TAXII_PASSWORD_ENV)
    if user and password:
        token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    base = collection_url.rstrip("/") + "/objects/"
    objects: list[dict[str, Any]] = []
    next_token: str | None = None
    while len(objects) < limit:
        url = base + (f"?next={urllib.parse.quote(next_token)}" if next_token else "")
        page = json.loads(_get(url, headers))
        objects.extend(page.get("objects") or [])
        next_token = page.get("next")
        if not page.get("more") or not next_token:
            break
    return {
        "type": "bundle",
        "id": f"bundle--taxii-{abs(hash(collection_url))}",
        "objects": objects,
    }


def summarize_stix(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per interesting STIX object: type, id, name, labels and external ids."""
    rows = []
    for obj in bundle.get("objects") or []:
        if not isinstance(obj, dict) or obj.get("type") not in INTERESTING:
            continue
        ext = [
            r.get("external_id") or r.get("source_name", "")
            for r in obj.get("external_references") or []
            if isinstance(r, dict)
        ]
        rows.append(
            {
                "type": obj.get("type"),
                "id": obj.get("id"),
                "name": obj.get("name") or obj.get("pattern", "")[:80],
                "labels": obj.get("labels") or obj.get("threat_actor_types") or [],
                "external_ids": [e for e in ext if e],
                "modified": obj.get("modified") or obj.get("created"),
            }
        )
    return rows


def save_feed(bundle: dict[str, Any], name: str, cache: Path) -> Path:
    target = cache / "stix" / f"{name}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(bundle), encoding="utf-8")
    return target


def load_feeds(cache: Path) -> dict[str, dict[str, Any]]:
    folder = cache / "stix"
    if not folder.is_dir():
        return {}
    return {
        p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.json"))
    }
