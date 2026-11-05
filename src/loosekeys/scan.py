"""Scan locations for secrets and judge how exposed each one is."""
from __future__ import annotations

import base64
import hashlib
import math
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import detectors as D
from .locations import AI, CREDS, ENV, HISTORY, SHELLRC, SSH, Location

STALE_DAYS = 180
BUMP = {D.LOW: D.MEDIUM, D.MEDIUM: D.HIGH, D.HIGH: D.CRITICAL, D.CRITICAL: D.CRITICAL}


@dataclass
class Finding:
    location: Location
    line: int
    kind: str  # detector id
    name: str
    severity: str
    masked: str
    fingerprint: str  # short hash of the secret, to spot the same key in several places
    rotate: str = ""
    notes: list[str] = field(default_factory=list)
    tracked: bool = False

    def to_dict(self) -> dict:
        return {"path": str(self.location.path), "location": self.location.kind, "label": self.location.label,
                "line": self.line, "type": self.kind, "name": self.name, "severity": self.severity,
                "masked": self.masked, "fingerprint": self.fingerprint, "tracked_in_git": self.tracked,
                "notes": self.notes, "rotate": self.rotate}


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:12]


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:  # binary
        return None
    # latin-1 maps every byte, so zsh's metafied history survives a round trip untouched
    return data.decode("latin-1")


def _special(loc: Location, text: str) -> list[tuple[int, str, str, str, str]]:
    """Formats the regexes can't see: (line, detector id, name, severity, secret)."""
    out = []
    name = loc.path.name.lower()
    if name in (".netrc", "_netrc"):
        for m in re.finditer(r"\bpassword\s+(\S{6,})", text):
            out.append((text.count("\n", 0, m.start()) + 1, "netrc", "netrc password", D.HIGH, m.group(1)))
    elif name == ".pgpass":
        for i, line in enumerate(text.splitlines(), 1):
            parts = line.split(":")
            if len(parts) >= 5 and parts[4] and not line.startswith("#"):
                out.append((i, "pgpass", "PostgreSQL password", D.HIGH, ":".join(parts[4:])))
    elif loc.label == "kubectl":
        for m in re.finditer(r"^\s*(token|client-key-data|password):\s*[\"']?(\S{16,})", text, re.M):
            out.append((text.count("\n", 0, m.start()) + 1, "kube", f"Kubernetes {m.group(1)}", D.CRITICAL, m.group(2)))
    elif loc.label == "Docker":
        try:
            auths = json.loads(text).get("auths", {})
        except ValueError:
            auths = {}
        for registry, entry in auths.items():
            token = entry.get("auth") or entry.get("identitytoken") if isinstance(entry, dict) else None
            if token:
                line = next((i for i, l in enumerate(text.splitlines(), 1) if token[:12] in l), 1)
                out.append((line, "docker", f"Docker login for {registry}", D.HIGH, token))
    return out


def ssh_key_unencrypted(path: Path, text: str) -> bool | None:
    """True if this is a private key with no passphrase, False if encrypted, None if not a key."""
    if "PRIVATE KEY" not in text:
        return None
    if "ENCRYPTED" in text:
        return False
    m = re.search(r"-----BEGIN OPENSSH PRIVATE KEY-----\s+(.+?)-----END", text, re.S)
    if m:
        try:
            blob = base64.b64decode("".join(m.group(1).split()))
            # openssh-key-v1\0, then uint32 length + ciphername
            n = int.from_bytes(blob[15:19], "big")
            return blob[19:19 + n] == b"none"
        except (ValueError, IndexError):
            return None
    return True  # PEM without an ENCRYPTED marker


def _git_root(path: Path) -> Path | None:
    for parent in path.parents:
        if (parent / ".git").exists():
            return parent
    return None


def git_status(path: Path) -> tuple[bool, bool]:
    """(tracked by git, repository has a remote)."""
    root = _git_root(path)
    if root is None:
        return False, False
    try:
        rel = str(path.relative_to(root))
        tracked = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", rel],
                                 capture_output=True).returncode == 0
        remote = bool(subprocess.run(["git", "-C", str(root), "remote"], capture_output=True, text=True).stdout.strip())
        return tracked, remote
    except (OSError, ValueError):
        return False, False


def scan_location(loc: Location, now: float | None = None) -> list[Finding]:
    text = read_text(loc.path)
    if text is None:
        return []
    now = now or time.time()
    findings: list[Finding] = []

    if loc.kind == SSH:
        state = ssh_key_unencrypted(loc.path, text)
        if state:
            return [Finding(loc, 1, "ssh-key", "SSH private key without a passphrase", D.LOW, "(private key)",
                            fingerprint(text.strip()), notes=["add one with: ssh-keygen -p -f " + str(loc.path)])]
        return []

    hits = [(text.count("\n", 0, m.start) + 1, m.detector.id, m.detector.name, m.detector.severity, m.secret,
             m.detector.rotate) for m in D.find(text, generic=loc.kind != CREDS or loc.label in ("AWS CLI",))]
    hits += [(line, did, name, sev, secret, "") for line, did, name, sev, secret in _special(loc, text)]

    tracked = remote = False
    if loc.kind in (ENV, AI, SHELLRC):
        tracked, remote = git_status(loc.path)
    try:
        age_days = (now - loc.path.stat().st_mtime) / 86400
    except OSError:
        age_days = 0

    for line, did, name, sev, secret, rotate in hits:
        notes = []
        if did == "private-key":
            masked = "(private key)"
            secret = text  # fingerprint the whole file for de-duplication
        else:
            masked = D.mask(secret)
        if loc.kind == HISTORY:
            sev = BUMP[sev]
            notes.append("typed on the command line and saved to history")
        elif loc.kind == SHELLRC:
            notes.append("exported to every program you run")
        if tracked:
            sev = D.CRITICAL
            notes.append("committed to git" + (" (repository has a remote)" if remote else ""))
        if loc.kind == ENV and age_days > STALE_DAYS:
            notes.append(f"file untouched for {int(age_days // 30)} months")
        findings.append(Finding(loc, line, did, name, sev, masked, fingerprint(secret), rotate, notes, tracked))
    return findings


@dataclass
class Report:
    findings: list[Finding]
    scanned_files: int
    seconds: float

    @property
    def unique(self) -> dict[str, list[Finding]]:
        groups: dict[str, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.fingerprint, []).append(f)
        return groups

    def worst(self, group: list[Finding]) -> str:
        return min((f.severity for f in group), key=lambda s: D.SEVERITY_ORDER[s])

    @property
    def score(self) -> int:
        """100 = nothing loose. Each distinct secret costs points by its worst exposure."""
        cost = {D.CRITICAL: 12, D.HIGH: 7, D.MEDIUM: 3, D.LOW: 1}
        total = sum(cost[self.worst(g)] for g in self.unique.values())
        return round(100 * math.exp(-total / 60))  # one critical secret ~ 82, a dozen ~ 15

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in (D.CRITICAL, D.HIGH, D.MEDIUM, D.LOW)}
        for g in self.unique.values():
            c[self.worst(g)] += 1
        return c


def scan(locations: list[Location]) -> Report:
    t0 = time.time()
    findings: list[Finding] = []
    seen: set[Path] = set()
    n = 0
    for loc in locations:
        try:
            key = loc.path.resolve()
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        n += 1
        findings += scan_location(loc)
    findings.sort(key=lambda f: (D.SEVERITY_ORDER[f.severity], str(f.location.path), f.line))
    return Report(findings, n, time.time() - t0)
