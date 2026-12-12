import io
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from fakehome import build, tokens
from loosekeys import detectors as D
from loosekeys.cli import main
from loosekeys.fix import redact_file
from loosekeys.locations import fixed_locations, project_files, ssh_keys
from loosekeys.scan import scan, ssh_key_unencrypted

T = tokens()


@pytest.fixture()
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    build(h)
    monkeypatch.setenv("LOOSEKEYS_HOME", str(h))
    monkeypatch.delenv("HISTFILE", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(h / ".config"))
    monkeypatch.setenv("APPDATA", str(h / "AppData/Roaming"))
    return h


def all_locations(h):
    return fixed_locations(h) + ssh_keys(h) + list(project_files([h]))


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("key,det", [
    ("openai", "openai"), ("anthropic", "anthropic"), ("github", "github"), ("aws_id", "aws-key-id"),
    ("hf", "huggingface"), ("stripe", "stripe-live"), ("npm", "npm"), ("slack_webhook", "slack-webhook"),
    ("groq", "groq"),
])
def test_provider_detectors(key, det):
    found = [(m.detector.id, m.secret) for m in D.find(f"value: {T[key]} trailing")]
    assert found == [(det, T[key])]


@pytest.mark.parametrize("det,token", [
    # base64url alphabets include "-", and a token can end with it; a trailing \b used to reject those
    ("telegram", "1234" + "56789:" + "AA" + "x1Y2z3" * 5 + "ab-"),
    ("sendgrid", "S" + "G." + "a1B2c3" * 3 + "a1B2" + "." + "Q9w8E7" * 7 + "-"),
    ("gitlab", "gl" + "pat-" + "x1Y2z3" * 3 + "ab-"),
])
def test_tokens_ending_in_dash(det, token):
    for text in (f"value: {token}\n", f"value: {token} trailing", f"'{token}'"):
        assert [(m.detector.id, m.secret) for m in D.find(text)] == [(det, token)]


def test_aws_secret_and_db_url():
    assert [m.detector.id for m in D.find(f"aws_secret_access_key = {T['aws_secret']}")] == ["aws-secret"]
    m = next(D.find(f"postgres://admin:{T['db_password']}@db:5432/x"))
    assert m.detector.id == "db-url" and m.secret == T["db_password"]


@pytest.mark.parametrize("text", [
    "OPENAI_API_KEY=your_key_here", "API_KEY=${API_KEY}", "PASSWORD=changeme", "SECRET_KEY=<secret>",
    "TOKEN_URL=https://example.com/oauth/token", "postgres://user:password@localhost/db",
    "API_KEY=xxxxxxxxxxxxxxxxxxxx", "binary_token = token(x, 12345678901234)", "AUTH_TOKEN=$(cat ~/.token)",
])
def test_placeholders_are_ignored(text):
    assert list(D.find(text)) == []


def test_mask_never_reveals_much():
    for v in T.values():
        m = D.mask(v)
        visible = m.replace("•", "")
        assert len(visible) <= 9 and v not in m


# ---------------------------------------------------------------------------
# Full scan of a realistic home directory
# ---------------------------------------------------------------------------
def test_scan_finds_everything_and_nothing_else(home):
    r = scan(all_locations(home))
    got = {(f.location.path.relative_to(home).as_posix(), f.kind) for f in r.findings}
    assert got == {
        (".zsh_history", "openai"), (".zsh_history", "github"), (".zsh_history", "db-url"),
        (".bash_history", "huggingface"), (".python_history", "anthropic"), (".zshrc", "anthropic"),
        (".cursor/mcp.json", "github"), (".aws/credentials", "aws-key-id"), (".aws/credentials", "aws-secret"),
        (".npmrc", "npm"), ("code/chatbot/.env", "openai"), ("code/chatbot/.env", "groq"),
        ("code/shop/.env", "stripe-live"), ("code/shop/.env", "slack-webhook"), ("code/shop/.env", "generic"),
        ("code/side-project/.env", "stripe-live"),
    }
    by = {(f.location.path.relative_to(home).as_posix(), f.kind): f for f in r.findings}
    committed = by[("code/side-project/.env", "stripe-live")]
    assert committed.tracked and committed.severity == D.CRITICAL and any("remote" in n for n in committed.notes)
    assert any("untouched" in n for n in by[("code/shop/.env", "stripe-live")].notes)
    assert by[(".zsh_history", "openai")].severity == D.CRITICAL  # history bumps severity
    # same OpenAI key in history and in a .env file is one secret, seen twice
    assert by[(".zsh_history", "openai")].fingerprint == by[("code/chatbot/.env", "openai")].fingerprint
    assert len(r.unique) == 12 and 0 < r.score < 50


def test_clean_home_scores_100(tmp_path):
    (tmp_path / ".zshrc").write_text("export PATH=$HOME/bin:$PATH\n")
    r = scan(fixed_locations(tmp_path))
    assert r.findings == [] and r.score == 100


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen not installed")
def test_ssh_key_passphrase_detection(tmp_path):
    for name, pw in (("plain", ""), ("locked", "correct horse")):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", pw, "-f", str(tmp_path / name)], check=True)
    assert ssh_key_unencrypted(tmp_path / "plain", (tmp_path / "plain").read_text()) is True
    assert ssh_key_unencrypted(tmp_path / "locked", (tmp_path / "locked").read_text()) is False


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------
def test_redact_history_is_surgical(home):
    hist = home / ".zsh_history"
    hist.write_bytes(hist.read_bytes() + b": 1:0;echo caf\xc3\xa9 \x83\xa0\n")  # zsh-metafied bytes
    os.chmod(hist, 0o600)
    before = hist.read_bytes()
    n, backup = redact_file(hist)
    after = hist.read_bytes()
    assert n == 3 and backup.read_bytes() == before
    if sys.platform != "win32":  # Windows uses ACLs, not POSIX permission bits
        assert stat.S_IMODE(hist.stat().st_mode) == 0o600 and stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert T["openai"].encode() not in after and T["github"].encode() not in after
    assert after.count(b"[REDACTED]") == 3
    assert after.endswith(b": 1:0;echo caf\xc3\xa9 \x83\xa0\n")
    # every line that held no secret is byte-identical
    assert [l for l in before.split(b"\n") if b"REDACTED" not in l and l in after.split(b"\n")] == \
           [l for l in after.split(b"\n") if b"REDACTED" not in l]


# ---------------------------------------------------------------------------
# CLI: output never contains a full secret
# ---------------------------------------------------------------------------
def test_cli_json_masks_everything(home, capsys):
    code = main([str(home), "--json"])
    out = capsys.readouterr()
    data = json.loads(out.out)
    assert code == 1 and data["findings"]
    blob = out.out + out.err
    for v in T.values():
        assert v not in blob


def test_cli_pretty_output_masks_everything(home, capsys):
    main([str(home)])
    out = capsys.readouterr()
    assert "key hygiene score" in out.out
    for v in T.values():
        assert v not in out.out + out.err


def test_cli_redact_then_history_is_clean(home, capsys):
    main([str(home), "--redact-history", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert not [f for f in data["findings"] if f["location"] == "history"]
    assert (home / ".zsh_history.loosekeys.bak").exists()
