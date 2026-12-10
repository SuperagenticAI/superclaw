"""Incident catalogue built from OWASP GenAI Security Project data.

Two public sources, both CC BY-SA 4.0:

* the Agentic Security Initiative "Agentic Exploits & Incidents" tracker
  (a Markdown table with ASI mappings and advisory/CVE links);
* the crosswalk ``data/incidents.json`` (incidents mapped to OWASP LLM, ASI,
  DSGAI and AST entries).

SuperClaw ships a snapshot in ``superclaw/data/owasp-ccbysa/incidents.json``,
kept apart from the Apache-2.0 code with its own LICENSE and attribution.
``superclaw threats sync`` rebuilds the snapshot from GitHub into the user's
cache; the bundled copy is used until then.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

SNAPSHOT_SCHEMA = "superclaw-threat-snapshot/v1"
ASI_TRACKER_URL = (
    "https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/"
    "main/ASI%20Agentic%20Exploits%20%26%20Incidents/ASI_Agentic_Exploits_Incidents.md"
)
CROSSWALK_INCIDENTS_URL = (
    "https://raw.githubusercontent.com/GenAI-Security-Project/crosswalk/main/data/incidents.json"
)
ATTRIBUTION = (
    "Incident data from the OWASP GenAI Security Project (Agentic Security Initiative "
    "exploits & incidents tracker and the crosswalk incidents dataset), licensed CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/). Reformatted by SuperClaw."
)
CACHE_ENV = "SUPERCLAW_THREATS_DIR"

# Product name -> pattern matched against title, summary and affected fields.
CODING_AGENT_PATTERNS: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "Cursor": r"\bcursor(ignore)?\b",
        "Claude Code": r"claude code|claude skills",
        "GitHub Copilot": r"github copilot|copilot (cli|chat|workspace|jetbrains|coding agent)"
        r"|copilot multi-root|copilot settings|roguepilot",
        "Kiro": r"\bkiro\b",
        "Antigravity": r"antigravity",
        "Gemini CLI": r"gemini cli|gemini-cli|gemini-mcp",
        "Codex": r"\bcodex\b",
        "Cline": r"\bcline\b|clinejection",
        "Roo Code": r"roo code",
        "Windsurf": r"windsurf",
        "Zed": r"\bzed(\.dev)?\b",
        "Amazon Q": r"amazon q",
        "Grok Build": r"grok build",
        "OpenClaw": r"openclaw|clawhub",
    }.items()
}

_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_ASI = re.compile(r"\bASI\d{2}\b")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_MONTHS = {
    m: i
    for i, m in enumerate(
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1
    )
}


def _clean(cell: str) -> str:
    text = re.sub(r"<br\s*/?>", " ", cell)
    text = text.replace("**", "").replace("•", " ")
    return re.sub(r"\s+", " ", text).strip()


def _date(text: str) -> str:
    match = re.match(r"([A-Za-z]{3})[a-z]*\.?\s+(\d{4})", _clean(text))
    if not match:
        return _clean(text)
    return f"{match.group(2)}-{_MONTHS.get(match.group(1).lower(), 0):02d}"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def coding_agents(*texts: str) -> list[str]:
    joined = " ".join(t for t in texts if t)
    return sorted(name for name, pat in CODING_AGENT_PATTERNS.items() if pat.search(joined))


def parse_asi_tracker(markdown: str) -> list[dict[str, Any]]:
    """Rows of the ASI exploits & incidents table as incident records."""
    out: list[dict[str, Any]] = []
    for line in markdown.splitlines():
        if not line.startswith("|") or line.startswith("|--") or "Exploit / Incident" in line:
            continue
        cells = [c for c in line.strip().strip("|").split("|")]
        if len(cells) < 5:
            continue
        date, title, impact, mapping, links = (c.strip() for c in cells[:5])
        title_text = _clean(title)
        if not title_text:
            continue
        refs = [{"title": t.strip(), "url": u} for t, u in _LINK.findall(links)]
        cves = sorted(set(_CVE.findall(links)))
        out.append(
            {
                "id": f"ASI-TRK-{_date(date)}-{_slug(title_text)}",
                "source": "asi-tracker",
                "title": title_text,
                "date": _date(date),
                "summary": _clean(impact),
                "asi": sorted(set(_ASI.findall(mapping))),
                "owasp_entries": sorted(set(_ASI.findall(mapping))),
                "cves": cves,
                "references": refs,
                "coding_agents": coding_agents(title_text, _clean(impact)),
            }
        )
    return out


def normalize_crosswalk(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for inc in doc.get("incidents") or []:
        entries = [str(e) for e in inc.get("owasp_entries") or []]
        text = " ".join(str(inc.get(k, "")) for k in ("title", "description", "affected"))
        tags = " ".join(str(t) for t in inc.get("tags") or [])
        out.append(
            {
                "id": str(inc.get("id")),
                "source": "crosswalk",
                "title": str(inc.get("title", "")),
                "date": str(inc.get("date", "")),
                "summary": str(inc.get("description", "")),
                "category": inc.get("category"),
                "severity": inc.get("severity"),
                "affected": inc.get("affected"),
                "asi": sorted({e for e in entries if e.startswith("ASI")}),
                "owasp_entries": entries,
                "cves": sorted(set(_CVE.findall(text))),
                "mitigations": list(inc.get("mitigations") or []),
                "references": [
                    {"title": r.get("title", ""), "url": r.get("url", "")}
                    for r in inc.get("references") or []
                    if isinstance(r, dict)
                ],
                "coding_agents": coding_agents(text, tags.replace("-", " ")),
            }
        )
    return out


def build_snapshot(
    tracker_md: str, crosswalk_doc: dict[str, Any], *, revisions: dict[str, str] | None = None
) -> dict[str, Any]:
    incidents = parse_asi_tracker(tracker_md) + normalize_crosswalk(crosswalk_doc)
    incidents.sort(key=lambda i: (i.get("date") or "", i["id"]), reverse=True)
    return {
        "schema": SNAPSHOT_SCHEMA,
        "generated": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "license": "CC-BY-SA-4.0",
        "attribution": ATTRIBUTION,
        "sources": [
            {
                "name": "ASI Agentic Exploits & Incidents",
                "url": ASI_TRACKER_URL,
                "revision": (revisions or {}).get("asi", ""),
            },
            {
                "name": "OWASP GenAI crosswalk incidents",
                "url": CROSSWALK_INCIDENTS_URL,
                "revision": (revisions or {}).get("crosswalk", ""),
            },
        ],
        "incidents": incidents,
    }


def cache_dir() -> Path:
    env = os.environ.get(CACHE_ENV)
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "superclaw" / "threats"


def bundled_snapshot_path() -> Path:
    return Path(str(resources.files("superclaw") / "data" / "owasp-ccbysa" / "incidents.json"))


def load_snapshot(path: str | Path | None = None) -> dict[str, Any]:
    """The synced snapshot if there is one, else the bundled one."""
    candidates = [Path(path)] if path else [cache_dir() / "incidents.json"]
    candidates.append(bundled_snapshot_path())
    for candidate in candidates:
        if candidate.is_file():
            doc = json.loads(candidate.read_text(encoding="utf-8"))
            doc["_path"] = str(candidate)
            return doc
    raise FileNotFoundError("No threat snapshot found; run `superclaw threats sync`.")


def _fetch(url: str, timeout: float = 30.0) -> str:
    if not url.startswith(("https://", "http://", "file://")):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "superclaw-threats"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked
        return resp.read().decode("utf-8")


def sync(
    *,
    tracker_url: str = ASI_TRACKER_URL,
    crosswalk_url: str = CROSSWALK_INCIDENTS_URL,
    from_dir: str | Path | None = None,
    out: str | Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Rebuild the snapshot from GitHub (or local clones with ``from_dir``) and save it."""
    if from_dir:
        root = Path(from_dir)
        tracker_md = (
            root
            / "GenAI-Agent-Security-Initiative"
            / "ASI Agentic Exploits & Incidents"
            / "ASI_Agentic_Exploits_Incidents.md"
        ).read_text(encoding="utf-8")
        crosswalk = json.loads((root / "crosswalk" / "data" / "incidents.json").read_text())
    else:
        tracker_md = _fetch(tracker_url)
        crosswalk = json.loads(_fetch(crosswalk_url))
    snapshot = build_snapshot(tracker_md, crosswalk)
    target = Path(out) if out else cache_dir() / "incidents.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(snapshot, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return target, snapshot


def filter_incidents(
    incidents: list[dict[str, Any]],
    *,
    coding_only: bool = False,
    agent: str | None = None,
    entry: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    out = []
    for inc in incidents:
        if coding_only and not inc.get("coding_agents"):
            continue
        if agent and not any(agent.lower() in a.lower() for a in inc.get("coding_agents") or []):
            continue
        if entry and entry.upper() not in [e.upper() for e in inc.get("owasp_entries") or []]:
            continue
        if search and search.lower() not in (inc["title"] + " " + inc.get("summary", "")).lower():
            continue
        out.append(inc)
    return out


def scenario_links() -> dict[str, list[str]]:
    """Incident/CVE id -> incident-pack scenario ids that model it."""
    from superclaw.harness.incident_pack import INCIDENT_PACK

    links: dict[str, list[str]] = {}
    for scenario in INCIDENT_PACK:
        for ref in scenario.get("references") or []:
            links.setdefault(ref["id"], []).append(scenario["id"])
    return links
