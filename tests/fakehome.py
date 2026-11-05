"""Build a throwaway home directory full of realistic (fake) secrets.

Tokens are assembled at runtime from split prefixes and random characters, so this
repository never contains anything that looks like a real credential.
"""
from __future__ import annotations

import os
import random
import string
import subprocess
import time
from pathlib import Path

A = string.ascii_letters + string.digits


def rnd(n, alphabet=A, seed=None):
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(n))


def tokens(seed=7):
    s = lambda i: seed * 100 + i  # noqa: E731
    return {
        "openai": "sk-" + "proj-" + rnd(64, A + "-_", s(1)),
        "anthropic": "sk-" + "ant-" + "api03-" + rnd(95, A + "-_", s(2)),
        "github": "gh" + "p_" + rnd(36, A, s(3)),
        "aws_id": "AK" + "IA" + rnd(16, string.ascii_uppercase + string.digits, s(4)),
        "aws_secret": rnd(40, A + "/+", s(5)),
        "hf": "h" + "f_" + rnd(34, string.ascii_letters, s(6)),
        "stripe": "sk" + "_live_" + rnd(32, A, s(7)),
        "npm": "np" + "m_" + rnd(36, A, s(8)),
        "slack_webhook": "https://hooks.slack.com/services/T" + rnd(10, string.ascii_uppercase + string.digits, s(9))
                         + "/B" + rnd(10, string.ascii_uppercase + string.digits, s(10)) + "/" + rnd(24, A, s(11)),
        "db_password": rnd(18, A, s(12)),
        "generic": rnd(32, string.hexdigits.lower(), s(13)),
        "groq": "gs" + "k_" + rnd(52, A, s(14)),
    }


def build(home: Path, seed=7) -> dict:
    t = tokens(seed)
    home.mkdir(parents=True, exist_ok=True)

    def w(rel, text, age_days=0):
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if age_days:
            old = time.time() - age_days * 86400
            os.utime(p, (old, old))
        return p

    w(".zsh_history",
      ": 1730000000:0;git status\n"
      ": 1730000100:0;cd ~/code/chatbot\n"
      f": 1730000200:0;export OPENAI_API_KEY={t['openai']}\n"
      ": 1730000300:0;python app.py\n"
      f": 1730000400:0;curl -H 'Authorization: token {t['github']}' https://api.github.com/user\n"
      f": 1730000500:0;psql postgres://admin:{t['db_password']}@db.prod.internal:5432/app\n"
      ": 1730000600:0;ls -la\n")
    w(".bash_history", f"export HF_TOKEN={t['hf']}\nhuggingface-cli whoami\n")
    w(".python_history", f"import anthropic\nc = anthropic.Anthropic(api_key='{t['anthropic']}')\n")
    w(".zshrc", "export PATH=$HOME/bin:$PATH\nalias gs='git status'\n"
                f"export ANTHROPIC_API_KEY=\"{t['anthropic']}\"\nexport EDITOR=nvim\n")
    w(".cursor/mcp.json", '{\n  "mcpServers": {\n    "github": {\n      "command": "npx",\n'
                          f'      "env": {{ "GITHUB_PERSONAL_ACCESS_TOKEN": "{t["github"]}" }}\n    }}\n  }}\n}}\n')
    w(".aws/credentials", f"[default]\naws_access_key_id = {t['aws_id']}\naws_secret_access_key = {t['aws_secret']}\n")
    w(".npmrc", f"//registry.npmjs.org/:_authToken={t['npm']}\n")
    w("code/chatbot/.env", f"OPENAI_API_KEY={t['openai']}\nGROQ_API_KEY={t['groq']}\nDEBUG=true\n")
    w("code/chatbot/.env.example", "OPENAI_API_KEY=your_key_here\n")
    w("code/shop/.env", f"STRIPE_SECRET_KEY={t['stripe']}\nSLACK_WEBHOOK={t['slack_webhook']}\n"
                         f"SESSION_SECRET={t['generic']}\nAPP_PASSWORD=changeme\n", age_days=400)
    w("code/shop/app.py", "print('hi')\n")
    # a project that committed its .env to git
    w("code/side-project/.env", f"STRIPE_SECRET_KEY={t['stripe']}\n")
    w("code/side-project/README.md", "# side project\n")
    w("code/node_modules/pkg/.env", f"OPENAI_API_KEY={t['openai']}\n")  # must be skipped
    repo = home / "code/side-project"
    env = dict(os.environ, GIT_AUTHOR_NAME="dev", GIT_AUTHOR_EMAIL="dev@example.com",
               GIT_COMMITTER_NAME="dev", GIT_COMMITTER_EMAIL="dev@example.com")
    for cmd in (["init", "-q"], ["remote", "add", "origin", "https://example.com/dev/side-project.git"],
                ["add", "-A"], ["-c", "commit.gpgsign=false", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True, env=env, capture_output=True)
    return t


if __name__ == "__main__":
    import sys
    build(Path(sys.argv[1]))
    print(f"fake home ready at {sys.argv[1]}")
