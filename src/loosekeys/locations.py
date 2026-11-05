"""Where loose secrets live on a developer machine."""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

# kinds, from "should never contain a secret" to "conventional credential store"
HISTORY = "history"        # shell / REPL history: secrets typed on the command line
SHELLRC = "shell config"   # exported in .zshrc & co: every process you start inherits them
AI = "AI tool config"      # MCP servers / coding assistants: keys pasted into JSON
ENV = "project file"       # .env and friends inside projects
CREDS = "credential file"  # CLIs' own plaintext stores (~/.aws/credentials, ~/.npmrc, ...)
SSH = "ssh key"

KIND_ORDER = [HISTORY, SHELLRC, AI, ENV, CREDS, SSH]


@dataclass(frozen=True)
class Location:
    path: Path
    kind: str
    label: str  # human description, e.g. "zsh history"


def _home() -> Path:
    return Path(os.environ.get("LOOSEKEYS_HOME") or Path.home())


def _appdata() -> Path:
    return Path(os.environ.get("APPDATA", _home() / "AppData" / "Roaming"))


def fixed_locations(home: Path | None = None) -> list[Location]:
    h = home or _home()
    cfg = Path(os.environ.get("XDG_CONFIG_HOME", h / ".config"))
    mac = h / "Library" / "Application Support"
    win = _appdata()
    L: list[tuple[Path, str, str]] = []

    # shell + REPL histories
    histfile = os.environ.get("HISTFILE")
    L += [(Path(histfile), HISTORY, "shell history")] if histfile else []
    L += [
        (h / ".zsh_history", HISTORY, "zsh history"),
        (h / ".zhistory", HISTORY, "zsh history"),
        (h / ".bash_history", HISTORY, "bash history"),
        (h / ".local/share/fish/fish_history", HISTORY, "fish history"),
        (win / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", HISTORY, "PowerShell history"),
        (h / ".local/share/powershell/PSReadLine/ConsoleHost_history.txt", HISTORY, "PowerShell history"),
        (h / ".python_history", HISTORY, "Python REPL history"),
        (h / ".node_repl_history", HISTORY, "Node REPL history"),
        (h / ".psql_history", HISTORY, "psql history"),
        (h / ".mysql_history", HISTORY, "MySQL history"),
        (h / ".sqlite_history", HISTORY, "SQLite history"),
        (h / ".irb_history", HISTORY, "Ruby REPL history"),
        (h / ".rediscli_history", HISTORY, "redis-cli history"),
        (h / ".lesshst", HISTORY, "less history"),
    ]
    # shell startup files
    for name in (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".envrc", ".exports",
                 ".aliases", ".extra"):
        L.append((h / name, SHELLRC, name))
    L += [(cfg / "fish/config.fish", SHELLRC, "fish config")]
    L += [(p, SHELLRC, p.name) for p in sorted((cfg / "fish/conf.d").glob("*.fish"))] if (cfg / "fish/conf.d").is_dir() else []
    ps_profile = h / "Documents/PowerShell/Microsoft.PowerShell_profile.ps1"
    L += [(ps_profile, SHELLRC, "PowerShell profile")]

    # AI coding tools and MCP clients
    L += [
        (h / ".claude.json", AI, "Claude Code config"),
        (h / ".claude/settings.json", AI, "Claude Code settings"),
        (h / ".claude/settings.local.json", AI, "Claude Code settings"),
        (mac / "Claude/claude_desktop_config.json", AI, "Claude Desktop MCP config"),
        (win / "Claude/claude_desktop_config.json", AI, "Claude Desktop MCP config"),
        (cfg / "Claude/claude_desktop_config.json", AI, "Claude Desktop MCP config"),
        (h / ".cursor/mcp.json", AI, "Cursor MCP config"),
        (h / ".codeium/windsurf/mcp_config.json", AI, "Windsurf MCP config"),
        (h / ".continue/config.json", AI, "Continue config"),
        (h / ".continue/config.yaml", AI, "Continue config"),
        (h / ".aider.conf.yml", AI, "aider config"),
        (h / ".gemini/settings.json", AI, "Gemini CLI settings"),
        (h / ".codex/config.toml", AI, "Codex CLI config"),
        (h / ".codex/auth.json", AI, "Codex CLI auth"),
        (cfg / "zed/settings.json", AI, "Zed settings"),
        (mac / "Code/User/settings.json", AI, "VS Code settings"),
        (cfg / "Code/User/settings.json", AI, "VS Code settings"),
        (win / "Code/User/settings.json", AI, "VS Code settings"),
        (mac / "Code/User/mcp.json", AI, "VS Code MCP config"),
        (cfg / "Code/User/mcp.json", AI, "VS Code MCP config"),
        (cfg / "llm/keys.json", AI, "llm CLI keys"),
        (mac / "io.datasette.llm/keys.json", AI, "llm CLI keys"),
    ]
    # CLIs' plaintext credential stores
    L += [
        (h / ".aws/credentials", CREDS, "AWS CLI"),
        (h / ".aws/config", CREDS, "AWS CLI"),
        (h / ".npmrc", CREDS, "npm"),
        (h / ".yarnrc.yml", CREDS, "Yarn"),
        (h / ".pypirc", CREDS, "PyPI"),
        (h / ".netrc", CREDS, "netrc"),
        (h / "_netrc", CREDS, "netrc"),
        (h / ".git-credentials", CREDS, "git credential store"),
        (cfg / "gh/hosts.yml", CREDS, "GitHub CLI"),
        (h / ".docker/config.json", CREDS, "Docker"),
        (h / ".kube/config", CREDS, "kubectl"),
        (cfg / "gcloud/application_default_credentials.json", CREDS, "gcloud"),
        (win / "gcloud/application_default_credentials.json", CREDS, "gcloud"),
        (h / ".azure/accessTokens.json", CREDS, "Azure CLI"),
        (h / ".terraformrc", CREDS, "Terraform"),
        (h / ".terraform.d/credentials.tfrc.json", CREDS, "Terraform"),
        (h / ".gem/credentials", CREDS, "RubyGems"),
        (h / ".cargo/credentials.toml", CREDS, "Cargo"),
        (h / ".cargo/credentials", CREDS, "Cargo"),
        (h / ".cache/huggingface/token", CREDS, "Hugging Face"),
        (h / ".huggingface/token", CREDS, "Hugging Face"),
        (cfg / "hub", CREDS, "hub"),
        (h / ".config/stripe/config.toml", CREDS, "Stripe CLI"),
        (cfg / "configstore/firebase-tools.json", CREDS, "Firebase CLI"),
        (h / ".vercel/auth.json", CREDS, "Vercel CLI"),
        (mac / "com.vercel.cli/auth.json", CREDS, "Vercel CLI"),
        (h / ".fly/config.yml", CREDS, "Fly.io"),
        (h / ".config/heroku/config.json", CREDS, "Heroku"),
        (h / ".netlify/config.json", CREDS, "Netlify"),
        (mac / "netlify/Config/config.json", CREDS, "Netlify"),
        (h / ".pgpass", CREDS, "PostgreSQL"),
        (h / ".my.cnf", CREDS, "MySQL"),
    ]
    seen, out = set(), []
    for p, kind, label in L:
        try:
            rp = p.expanduser()
            if rp in seen or not rp.is_file():
                continue
        except OSError:
            continue
        seen.add(rp)
        out.append(Location(rp, kind, label))
    return out


def ssh_keys(home: Path | None = None) -> list[Location]:
    d = (home or _home()) / ".ssh"
    out = []
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.is_file() and not p.name.endswith((".pub", ".old")) and p.name not in ("known_hosts", "config",
                                                                                     "authorized_keys", "environment"):
                out.append(Location(p, SSH, "SSH key"))
    return out


# Project files worth reading during the home-directory walk.
PROJECT_FILE = re.compile(
    r"^(\.env(\..+)?|.*\.env|\.envrc|\.secrets?|secrets?\.(toml|ya?ml|json)|credentials\.json|"
    r".*service[-_]?account.*\.json|.*\.tfvars|terraform\.tfstate|\.flaskenv|docker-compose.*\.ya?ml|"
    r"application(-\w+)?\.(properties|ya?ml)|settings\.local\.py|local\.settings\.json|wrangler\.toml|"
    r"\.npmrc|\.pypirc)$", re.I)
NOT_SECRETS = re.compile(r"\.(example|sample|template|dist|defaults?|tpl|schema)(\.|$)|example|sample", re.I)
SKIP_DIRS = {
    "node_modules", ".git", ".hg", ".svn", ".venv", "venv", "env", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    "__pycache__", ".cache", "target", "build", "dist", ".next", ".nuxt", ".gradle", ".m2", ".cargo", ".rustup",
    ".npm", ".pnpm-store", ".yarn", "site-packages", "Pods", "DerivedData", "Library", "Applications", ".Trash",
    "AppData", ".local", ".vscode-server", ".cursor-server", ".pyenv", ".nvm", ".rbenv", ".sdkman", "go",
    "Music", "Movies", "Pictures", "Photos Library.photoslibrary", "snap", ".docker", ".kube", ".ssh", ".aws",
}
KEEP_HIDDEN = {".streamlit", ".config", ".devcontainer", ".github", ".vscode", ".secrets"}


def project_files(roots: list[Path], max_depth: int = 6, max_bytes: int = 1_000_000) -> Iterator[Location]:
    for root in roots:
        root = root.expanduser()
        base = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            depth = len(Path(dirpath).parts) - base
            dirnames[:] = [] if depth >= max_depth else [
                d for d in dirnames
                if d not in SKIP_DIRS and (not d.startswith(".") or d in KEEP_HIDDEN)
            ]
            for f in filenames:
                if PROJECT_FILE.match(f) and not NOT_SECRETS.search(f):
                    p = Path(dirpath) / f
                    try:
                        if p.is_file() and p.stat().st_size <= max_bytes:
                            yield Location(p, ENV, f)
                    except OSError:
                        continue


def default_roots() -> list[Path]:
    return [_home()]


def is_windows() -> bool:
    return sys.platform.startswith("win")
