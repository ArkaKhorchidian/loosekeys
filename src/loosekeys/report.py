"""Terminal report."""
from __future__ import annotations

import os
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import detectors as D
from .locations import AI, CREDS, ENV, HISTORY, KIND_ORDER, SHELLRC, SSH
from .scan import Finding, Report

SEV_STYLE = {D.CRITICAL: "bold white on #c0392b", D.HIGH: "bold #ff6b6b", D.MEDIUM: "#f5b041", D.LOW: "#7f8c8d"}
WHY = {
    HISTORY: "typed on the command line, saved in plain text, forever",
    SHELLRC: "exported in shell startup files, so every program you run can read them",
    AI: "pasted into AI assistant and MCP server configs",
    ENV: ".env and config files inside your projects",
    CREDS: "where CLIs keep their logins: expected, but stored in plain text",
    SSH: "private keys without a passphrase",
}
TITLE = {HISTORY: "SHELL & REPL HISTORY", SHELLRC: "SHELL CONFIG", AI: "AI TOOLS & MCP", ENV: "PROJECT FILES",
         CREDS: "CLI CREDENTIAL FILES", SSH: "SSH KEYS"}


def short(path: Path) -> str:
    home = str(Path(os.environ.get("LOOSEKEYS_HOME") or Path.home()))
    p = str(path)
    return "~" + p[len(home):] if p.startswith(home) else p


def score_panel(r: Report) -> Panel:
    s = r.score
    color = "#2ecc71" if s >= 80 else "#f5b041" if s >= 50 else "#e74c3c"
    bar_w = 24
    filled = round(bar_w * s / 100)
    t = Text()
    t.append(f"{s}", style=f"bold {color}")
    t.append(" / 100   ", style="dim")
    t.append("█" * filled, style=color)
    t.append("░" * (bar_w - filled), style="dim")
    c = r.counts()
    total = sum(c.values())
    t.append("\n")
    if total == 0:
        t.append("No loose secrets found. Nice.", style="bold #2ecc71")
    else:
        t.append(f"{total} secret{'s' if total != 1 else ''}", style="bold")
        parts = [(c[s], s) for s in (D.CRITICAL, D.HIGH, D.MEDIUM, D.LOW) if c[s]]
        t.append(": " + ", ".join(f"{n} {sev}" for n, sev in parts), style="dim")
    return Panel(t, title="[bold]key hygiene score[/]", title_align="left", border_style=color, expand=False,
                 padding=(0, 2))


def render(r: Report, console: Console) -> None:
    console.print()
    console.print(Text.assemble(("loosekeys", "bold #e67e22"),
                                (f"  scanned {r.scanned_files} files in {r.seconds:.1f}s · nothing left this machine",
                                 "dim")))
    if not r.findings:
        console.print()
        console.print(score_panel(r))
        return
    groups = r.unique
    for kind in KIND_ORDER:
        rows = [f for f in r.findings if f.location.kind == kind]
        if not rows:
            continue
        console.print()
        console.print(Text.assemble((f" {TITLE[kind]} ", "bold"), (f" {WHY[kind]}", "dim")))
        t = Table(show_header=False, box=None, padding=(0, 1), pad_edge=False)
        t.add_column(no_wrap=True)
        t.add_column(no_wrap=True)
        t.add_column(no_wrap=True, style="#bdc3c7")
        t.add_column(overflow="fold")
        for f in rows:
            where = Text(f"{short(f.location.path)}:{f.line}", style="cyan")
            # the section header already explains history / shell-config exposure
            extra = [n for n in f.notes if not n.startswith(("typed on the command line", "exported to every"))]
            dupes = len({(g.location.path, g.line) for g in groups[f.fingerprint]}) - 1
            if dupes > 0:
                extra.append(f"same key in {dupes} other place{'s' if dupes > 1 else ''}")
            if extra:
                where.append("\n" + " · ".join(extra), style="dim")
            t.add_row(Text(f" {f.severity.upper():8}", style=SEV_STYLE[f.severity]), f.name, f.masked, where)
        console.print(t)
    console.print()
    console.print(advice(r))
    console.print(score_panel(r))


def advice(r: Report) -> Panel:
    steps: list[Text] = []
    exposed = {f.fingerprint: f for f in r.findings if f.location.kind in (HISTORY, SHELLRC) or f.tracked}
    if exposed:
        n = len(exposed)
        s = Text(f"Rotate the {n} key{'s' if n > 1 else ''} that ended up in history, shell config or git. ",
                 style="bold")
        s.append("Revoking is the only real fix once a key has leaked into those.", style="dim")
        links = sorted({f.rotate for f in exposed.values() if f.rotate})
        for link in links[:6]:
            s.append(f"\n   {link}", style="cyan")
        steps.append(s)
    hist = [f for f in r.findings if f.location.kind == HISTORY]
    if hist:
        files = len({f.location.path for f in hist})
        s = Text("Scrub your history: ", style="bold")
        s.append("loosekeys --redact-history", style="bold #e67e22")
        s.append(f"  replaces {len(hist)} secret{'s' if len(hist) > 1 else ''} in {files} file{'s' if files > 1 else ''}"
                 " with [REDACTED] (a backup is kept). Close other terminals first, since open shells can "
                 "write their in-memory history back.", style="dim")
        steps.append(s)
    if any(f.location.kind == SHELLRC for f in r.findings):
        s = Text("Stop exporting keys from shell config. ", style="bold")
        s.append("Load them on demand instead: a password manager CLI (1Password `op run`, Bitwarden `bws run`), "
                 "the macOS keychain (`security find-generic-password -w`), or direnv per project.", style="dim")
        steps.append(s)
    if any(f.tracked for f in r.findings):
        s = Text("Untrack committed secrets: ", style="bold")
        s.append("git rm --cached <file>, add it to .gitignore, and rotate the key: it stays in git history.",
                 style="dim")
        steps.append(s)
    stale = {f.location.path for f in r.findings if any("untouched" in n for n in f.notes)}
    if stale:
        s = Text(f"Delete {len(stale)} forgotten .env file{'s' if len(stale) > 1 else ''} ", style="bold")
        s.append("from projects you haven't touched in 6+ months, or revoke what's in them.", style="dim")
        steps.append(s)
    body = Text()
    for i, s in enumerate(steps, 1):
        body.append(f"{i}. ", style="bold #e67e22")
        body.append_text(s)
        if i < len(steps):
            body.append("\n\n")
    return Panel(body or Text("Nothing urgent."), title="[bold]what to do[/]", title_align="left",
                 border_style="#e67e22", padding=(0, 1))
