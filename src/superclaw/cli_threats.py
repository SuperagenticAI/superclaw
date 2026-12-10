"""``superclaw threats``: incident catalogue, sync from GitHub, STIX/TAXII import."""

from __future__ import annotations

import json
import re

import typer
from rich.console import Console
from rich.table import Table

threats_app = typer.Typer(
    help="Threat intelligence for coding agents: OWASP GenAI incidents, sync, STIX import.",
    no_args_is_help=True,
)
console = Console()
error_console = Console(stderr=True)


def _fail(message: str, code: int = 2) -> None:
    error_console.print(f"[bold red]Error:[/bold red] {message}")
    raise typer.Exit(code=code)


def _short_id(inc: dict) -> str:
    if len(inc["id"]) < 24:
        return inc["id"]
    return ", ".join(inc.get("cves", [])[:1]) or inc["id"][:24]


@threats_app.command("list")
def threats_list(
    coding: bool = typer.Option(False, "--coding", help="Only incidents naming a coding agent."),
    agent: str | None = typer.Option(None, "--agent", help="e.g. Cursor, 'Claude Code', Kiro."),
    entry: str | None = typer.Option(None, "--entry", help="OWASP id, e.g. ASI05, LLM01, DSGAI01."),
    search: str | None = typer.Option(None, "--search", help="Text in title or summary."),
    limit: int = typer.Option(40, "--limit"),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
    stix: bool = typer.Option(False, "--stix", help="List imported STIX feeds instead."),
):
    """List incidents (synced snapshot, else the bundled one)."""
    from superclaw.threat_intel.incidents import (
        cache_dir,
        filter_incidents,
        load_snapshot,
        scenario_links,
    )

    if stix:
        from superclaw.threat_intel.stix import load_feeds, summarize_stix

        rows = [
            {"feed": name, **row}
            for name, bundle in load_feeds(cache_dir()).items()
            for row in summarize_stix(bundle)
        ]
        if as_json:
            console.print_json(json.dumps(rows[:limit]))
            return
        table = Table(title=f"Imported STIX objects ({len(rows)})")
        for col in ("feed", "type", "name", "external ids"):
            table.add_column(col)
        for row in rows[:limit]:
            table.add_row(
                row["feed"], row["type"], str(row["name"])[:60], ", ".join(row["external_ids"][:3])
            )
        console.print(table)
        return

    snapshot = load_snapshot()
    rows = filter_incidents(
        snapshot["incidents"], coding_only=coding, agent=agent, entry=entry, search=search
    )
    links = scenario_links()
    for inc in rows:
        keys = [inc["id"], *inc.get("cves", [])]
        inc["scenarios"] = sorted({s for k in keys for s in links.get(k, [])})
    if as_json:
        console.print_json(json.dumps(rows[:limit], ensure_ascii=False))
        return
    table = Table(title=f"{len(rows)} incident(s)  [{snapshot.get('generated', '')}]")
    for col in ("date", "id", "title", "agents", "OWASP", "scenario"):
        table.add_column(col, overflow="fold")
    for inc in rows[:limit]:
        table.add_row(
            inc.get("date", ""),
            inc["id"]
            if len(inc["id"]) < 24
            else ", ".join(inc.get("cves", [])[:1]) or inc["id"][:24],
            inc["title"][:70],
            ", ".join(inc.get("coding_agents", [])),
            ", ".join(inc.get("owasp_entries", [])[:4]),
            ", ".join(inc["scenarios"]) or "-",
        )
    console.print(table)
    console.print(f"[dim]{snapshot.get('attribution', '')}[/dim]")


@threats_app.command("sync")
def threats_sync(
    from_dir: str | None = typer.Option(
        None, "--from-dir", help="Build from local clones (dir with the two repos) instead."
    ),
    out: str | None = typer.Option(None, "--out", help="Where to write (default: cache)."),
):
    """Refresh the incident snapshot from the OWASP GenAI GitHub repos."""
    from superclaw.threat_intel.incidents import sync

    try:
        path, snapshot = sync(from_dir=from_dir, out=out)
    except Exception as e:  # network, parse
        _fail(f"Sync failed: {e}")
        return
    coding = sum(1 for i in snapshot["incidents"] if i.get("coding_agents"))
    console.print(
        f"Synced {len(snapshot['incidents'])} incidents ({coding} naming a coding agent) -> {path}"
    )


@threats_app.command("import-stix")
def threats_import_stix(
    source: str = typer.Argument(..., help="STIX 2.1 bundle path or URL, or TAXII collection URL."),
    taxii: bool = typer.Option(
        False,
        "--taxii",
        help="SOURCE is a TAXII 2.1 collection URL (auth: SUPERCLAW_TAXII_USER"
        " / SUPERCLAW_TAXII_PASSWORD env).",
    ),
    name: str | None = typer.Option(None, "--name", help="Feed name in the cache."),
):
    """Import a user-supplied STIX feed into the local cache (nothing is bundled)."""
    from superclaw.threat_intel.incidents import cache_dir
    from superclaw.threat_intel.stix import fetch_taxii, load_stix, save_feed, summarize_stix

    try:
        bundle = fetch_taxii(source) if taxii else load_stix(source)
    except Exception as e:
        _fail(f"Could not import {source}: {e}")
        return
    feed = name or re.sub(r"[^A-Za-z0-9_.-]+", "-", source.rstrip("/").split("/")[-1])[:60]
    feed = feed.removesuffix(".json") or "feed"
    path = save_feed(bundle, feed, cache_dir())
    rows = summarize_stix(bundle)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["type"]] = counts.get(row["type"], 0) + 1
    console.print(f"Imported {len(bundle['objects'])} STIX objects as '{feed}' -> {path}")
    console.print(", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "no known types")
