"""loosekeys command line."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console

from . import __version__
from .fix import redact_histories
from .locations import default_roots, fixed_locations, project_files, ssh_keys
from .report import render, short
from .scan import scan


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="loosekeys",
        description="Find API keys and tokens sitting in plain text on your machine. Values are masked "
                    "and nothing leaves your computer.")
    p.add_argument("paths", nargs="*", type=Path, help="folders to search for project files (default: your home)")
    p.add_argument("--redact-history", action="store_true",
                   help="replace secrets in shell/REPL history files with [REDACTED] (backups are kept)")
    p.add_argument("--json", action="store_true", help="machine-readable output (values stay masked)")
    p.add_argument("--no-projects", action="store_true", help="skip the .env / project-file search")
    p.add_argument("--depth", type=int, default=6, help="how deep to search for project files (default 6)")
    p.add_argument("--version", action="version", version=f"loosekeys {__version__}")
    a = p.parse_args(argv)

    console = Console(stderr=a.json)
    locations = fixed_locations() + ssh_keys()
    if not a.no_projects:
        with console.status("[dim]looking through your projects…[/]", spinner="dots"):
            locations += list(project_files(a.paths or default_roots(), max_depth=a.depth))

    if a.redact_history:
        done = redact_histories(locations)
        if not done:
            console.print("No secrets found in your history files.")
        for path, n, backup in done:
            console.print(f"[bold green]✓[/] {short(path)}: redacted {n} secret{'s' if n > 1 else ''} "
                          f"[dim](backup: {short(backup)}; delete it once you're happy)[/]")
        if done:
            console.print("[dim]Already-open shells keep their old history in memory: close them, or the "
                          "secrets may be written back on exit. Redacting doesn't revoke anything: rotate the keys.[/]")

    with console.status("[dim]scanning…[/]", spinner="dots"):
        report = scan(locations)

    if a.json:
        print(json.dumps({"score": report.score, "counts": report.counts(), "scanned_files": report.scanned_files,
                          "findings": [f.to_dict() for f in report.findings]}, indent=2))
    else:
        render(report, console)
    return 1 if report.findings else 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
