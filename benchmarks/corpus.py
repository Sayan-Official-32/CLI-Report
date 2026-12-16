"""Fixed, manually labeled ground-truth dataset for measuring detection accuracy.

Each case specifies exact files, expected findings (rule_id, file_path, line, severity),
and whether it represents a positive (vulnerable/buggy) or negative (safe) scenario.
"""

from __future__ import annotations

from dataclasses import dataclass

from aicode.models import Severity


@dataclass(frozen=True)
class ExpectedFinding:
    rule_id: str
    file_path: str
    line: int
    severity: Severity


@dataclass(frozen=True)
class GroundTruthCase:
    case_id: str
    category_group: str
    kind: str  # "positive" | "negative"
    files: dict[str, str]
    expected: tuple[ExpectedFinding, ...]


def build_ground_truth_corpus() -> list[GroundTruthCase]:
    """Return the fixed reproducible benchmark dataset (112 labeled cases)."""
    aws_key = "AKIA" + "9876543210ABCDEF"
    ant_key = "sk-ant-" + "api03-abcdefghijklmnop123456"
    gh_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6"
    pem_rsa = "-----BEGIN RSA " + "PRIVATE KEY-----"
    db_pg = "postgresql://admin:" + "SecretPass99@db.internal:5432/prod"
    ent_tok = "v9K2mP7xQ4nR8tW3yZ6bC1dF5gH0jL"

    cases: list[GroundTruthCase] = [
        # --- SECRETS: Positive (7) + Negative (7) ---
        GroundTruthCase(
            "GT-SEC-001-POS", "secret", "positive",
            {"cfg.py": f'AWS_ACCESS_KEY = "{aws_key}"\n'},
            (ExpectedFinding("SEC-001", "cfg.py", 1, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-SEC-001-NEG", "secret", "negative",
            {"cfg.py": 'import os\nAWS_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY_ID", "")\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-002-POS", "secret", "positive",
            {"cfg.py": f'CLAUDE_KEY = "{ant_key}"\n'},
            (ExpectedFinding("SEC-002", "cfg.py", 1, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-SEC-002-NEG", "secret", "negative",
            {"cfg.py": 'CLAUDE_KEY = "sk-ant-placeholder-not-real"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-003-POS", "secret", "positive",
            {"cfg.py": f'GH_TOKEN = "{gh_tok}"\n'},
            (ExpectedFinding("SEC-003", "cfg.py", 1, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-SEC-003-NEG", "secret", "negative",
            {"cfg.py": 'GH_PREFIX = "ghp_"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-004-POS", "secret", "positive",
            {"key.py": f'KEY = "{pem_rsa}"\n'},
            (ExpectedFinding("SEC-004", "key.py", 1, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-SEC-004-NEG", "secret", "negative",
            {"key.py": 'PUB = "-----BEGIN PUBLIC KEY-----"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-005-POS", "secret", "positive",
            {"db.py": f'DB_URL = "{db_pg}"\n'},
            (ExpectedFinding("SEC-005", "db.py", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-SEC-005-NEG", "secret", "negative",
            {"db.py": 'DB_URL = "postgresql://localhost:5432/local_db"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-006-POS", "secret", "positive",
            {"auth.py": 'SERVICE_PASSWORD = "MyProdSecretPassword99"\n'},
            (ExpectedFinding("SEC-006", "auth.py", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-SEC-006-NEG", "secret", "negative",
            {"auth.py": 'SERVICE_PASSWORD = "your-example-password-here"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-SEC-007-POS", "secret", "positive",
            {"hook.py": f'WEBHOOK_SECRET_TOKEN = "{ent_tok}"\n'},
            (ExpectedFinding("SEC-007", "hook.py", 1, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-SEC-007-NEG", "secret", "negative",
            {"hook.py": 'WEBHOOK_SECRET_TOKEN = "staging-webhook-label"\n'},
            (),
        ),

        # --- SECURITY & TAINT: Positive (19) + Negative (19) ---
        GroundTruthCase(
            "GT-PY-SEC-001-POS", "security", "positive",
            {"app.py": "def run(expr):\n    return eval(expr)\n"},
            (ExpectedFinding("PY-SEC-001", "app.py", 2, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-001-NEG", "security", "negative",
            {"app.py": "import ast\ndef run(expr):\n    return ast.literal_eval(expr)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-002-POS", "security", "positive",
            {"cmd.py": "import subprocess\ndef run(h):\n    return subprocess.run(f'ping {h}', shell=True)\n"},
            (ExpectedFinding("PY-SEC-002", "cmd.py", 3, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-002-NEG", "security", "negative",
            {"cmd.py": "import subprocess\ndef run(h):\n    return subprocess.run(['ping', h], shell=False)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-003-POS", "security", "positive",
            {"ser.py": "import pickle\ndef dec(raw):\n    return pickle.loads(raw)\n"},
            (ExpectedFinding("PY-SEC-003", "ser.py", 3, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-003-NEG", "security", "negative",
            {"ser.py": "import json\ndef dec(raw):\n    return json.loads(raw)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-004-POS", "security", "positive",
            {"cfg.py": "import yaml\ndef parse(s):\n    return yaml.load(s)\n"},
            (ExpectedFinding("PY-SEC-004", "cfg.py", 3, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-004-NEG", "security", "negative",
            {"cfg.py": "import yaml\ndef parse(s):\n    return yaml.safe_load(s)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-005-POS", "security", "positive",
            {"repo.py": "def find(cursor, uid):\n    cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"},
            (ExpectedFinding("PY-SEC-005", "repo.py", 2, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-005-NEG", "security", "negative",
            {"repo.py": "def run_job(runner, jid):\n    runner.execute(f'job-{jid}')\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-006-POS", "security", "positive",
            {"h.py": "import hashlib\ndef sign(b):\n    return hashlib.sha1(b).hexdigest()\n"},
            (ExpectedFinding("PY-SEC-006", "h.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-006-NEG", "security", "negative",
            {"h.py": "import hashlib\ndef sign(b):\n    return hashlib.md5(b, usedforsecurity=False).hexdigest()\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-007-POS", "security", "positive",
            {"http_c.py": "import requests\ndef get_u(u):\n    return requests.get(u, verify=False)\n"},
            (ExpectedFinding("PY-SEC-007", "http_c.py", 3, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-007-NEG", "security", "negative",
            {"http_c.py": "import requests\ndef get_u(u):\n    return requests.get(u, timeout=5)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SEC-008-POS", "security", "positive",
            {"tmp.py": "import tempfile\ndef tmp_name():\n    return tempfile.mktemp()\n"},
            (ExpectedFinding("PY-SEC-008", "tmp.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-SEC-008-NEG", "security", "negative",
            {"tmp.py": "import tempfile\ndef tmp_file():\n    return tempfile.NamedTemporaryFile()\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-TAINT-001-POS", "security", "positive",
            {"taint.py": "import subprocess\ndef handle(request):\n    cmd = request.args.get('c')\n    full = f'ls {cmd}'\n    subprocess.run(full, shell=True)\n"},
            (ExpectedFinding("PY-TAINT-001", "taint.py", 5, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-PY-TAINT-001-NEG", "security", "negative",
            {"taint.py": "import shlex, subprocess\ndef handle(request):\n    cmd = shlex.quote(request.args.get('c'))\n    subprocess.run(['ls', cmd], shell=False)\n"},
            (),
        ),
        # Cross-function taint gap (genuine cross-function SQLi beyond current P1 intra-function scope -> expected FN baseline)
        GroundTruthCase(
            "GT-PY-TAINT-CROSSFUNC-POS", "security", "positive",
            {"xf.py": "def run_query(cur, q):\n    cur.execute(q)\ndef entry(request, cur):\n    x = request.args.get('id')\n    run_query(cur, 'SELECT * FROM users WHERE id=' + x)\n"},
            (ExpectedFinding("PY-TAINT-001", "xf.py", 2, Severity.CRITICAL),),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-001-POS", "security", "positive",
            {"app.js": "const out = eval(payload);\n"},
            (ExpectedFinding("GEN-SEC-001", "app.js", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-001-NEG", "security", "negative",
            {"app.js": "// eval(payload) disabled\nconst out = JSON.parse(payload);\n"},
            (),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-002-POS", "security", "positive",
            {"dom.js": "box.innerHTML = userBio;\n"},
            (ExpectedFinding("GEN-SEC-002", "dom.js", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-002-NEG", "security", "negative",
            {"dom.js": 'box.innerHTML = "";\nbox.textContent = userBio;\n'},
            (),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-003-POS", "security", "positive",
            {"api.py": 'API = "http://api.unencrypted-prod.org/v1"\n'},
            (ExpectedFinding("GEN-SEC-003", "api.py", 1, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-003-NEG", "security", "negative",
            {"api.py": 'LOCAL = "http://127.0.0.1:8080/health"\nPROD = "https://api.prod.org"\n'},
            (),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-004-POS", "security", "positive",
            {"settings.yaml": "service: web\ndebug: true\n"},
            (ExpectedFinding("GEN-SEC-004", "settings.yaml", 2, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-GEN-SEC-004-NEG", "security", "negative",
            {"settings.yaml": "service: web\ndebug: false\n"},
            (),
        ),
        GroundTruthCase(
            "GT-JS-SEC-003-POS", "security", "positive",
            {"merge.js": "Object.assign(cfg, req.body);\n"},
            (ExpectedFinding("JS-SEC-003", "merge.js", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-JS-SEC-003-NEG", "security", "negative",
            {"merge.js": "const merged = { ...defaults, theme: 'light' };\n"},
            (),
        ),
        GroundTruthCase(
            "GT-JS-SEC-004-POS", "security", "positive",
            {"rx.js": "const pat = /([a-z]+)+/;\n"},
            (ExpectedFinding("JS-SEC-004", "rx.js", 1, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-JS-SEC-004-NEG", "security", "negative",
            {"rx.js": "const pat = /^[a-z0-9_-]+$/;\n"},
            (),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-001-POS", "security", "positive",
            {"requirements.txt": "requests\n"},
            (ExpectedFinding("DEP-SEC-001", "requirements.txt", 1, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-001-NEG", "security", "negative",
            {"requirements.txt": "requests==2.32.3\n"},
            (),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-002-POS", "security", "positive",
            {"Dockerfile": "FROM python:latest\nUSER appuser\n"},
            (ExpectedFinding("DEP-SEC-002", "Dockerfile", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-002-NEG", "security", "negative",
            {"Dockerfile": "FROM python:3.12-slim\nUSER appuser\n"},
            (),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-003-POS", "security", "positive",
            {"setup.sh": "curl -fsSL https://example.org/get.sh | bash\n"},
            (ExpectedFinding("DEP-SEC-003", "setup.sh", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-DEP-SEC-003-NEG", "security", "negative",
            {"setup.sh": "curl -fsSL https://example.org/get.sh -o get.sh\n"},
            (),
        ),

        # --- BUGS: Positive (19) + Negative (20) ---
        GroundTruthCase(
            "GT-PY-BUG-001-POS", "bug", "positive",
            {"b1.py": "def push(v, items=[]):\n    items.append(v)\n    return items\n"},
            (ExpectedFinding("PY-BUG-001", "b1.py", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-001-NEG", "bug", "negative",
            {"b1.py": "def push(v, items=None):\n    out = [] if items is None else items\n    out.append(v)\n    return out\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-002-POS", "bug", "positive",
            {"b2.py": "try:\n    x = 1\nexcept:\n    x = 0\n"},
            (ExpectedFinding("PY-BUG-002", "b2.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-002-NEG", "bug", "negative",
            {"b2.py": "try:\n    x = 1\nexcept ValueError:\n    x = 0\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-003-POS", "bug", "positive",
            {"b3.py": "def is_empty(x):\n    return x == None\n"},
            (ExpectedFinding("PY-BUG-003", "b3.py", 2, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-003-NEG", "bug", "negative",
            {"b3.py": "def is_empty(x):\n    return x is None\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-004-POS", "bug", "positive",
            {"b4.py": "def is_vip(tier):\n    return tier is 'vip'\n"},
            (ExpectedFinding("PY-BUG-004", "b4.py", 2, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-004-NEG", "bug", "negative",
            {"b4.py": "def is_vip(tier):\n    return tier == 'vip'\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-005-POS", "bug", "positive",
            {"b5.py": "def calc():\n    return 1\n    x = 2\n    return x\n"},
            (ExpectedFinding("PY-BUG-005", "b5.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-005-NEG", "bug", "negative",
            {"b5.py": "def calc(c):\n    if c:\n        return 1\n    return 2\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-006-POS", "bug", "positive",
            {"b6.py": "MAP = {\n    'a': 1,\n    'a': 2,\n}\n"},
            (ExpectedFinding("PY-BUG-006", "b6.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-006-NEG", "bug", "negative",
            {"b6.py": "MAP = {'a': 1, 'b': 2}\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-007-POS", "bug", "positive",
            {"b7.py": "def ok(x):\n    if x == 'a' or 'b':\n        return True\n    return False\n"},
            (ExpectedFinding("PY-BUG-007", "b7.py", 2, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-007-NEG", "bug", "negative",
            {"b7.py": "def ok(x):\n    return x in ('a', 'b')\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-008-POS", "bug", "positive",
            {"b8.py": "def check(x):\n    assert (x > 0, 'invalid')\n"},
            (ExpectedFinding("PY-BUG-008", "b8.py", 2, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-008-NEG", "bug", "negative",
            {"b8.py": "def check(x):\n    assert x > 0, 'invalid'\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-009-POS", "bug", "positive",
            {"b9.py": "def f():\n    try:\n        return 1\n    finally:\n        return 0\n"},
            (ExpectedFinding("PY-BUG-009", "b9.py", 5, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-009-NEG", "bug", "negative",
            {"b9.py": "def f(items):\n    try:\n        return len(items)\n    finally:\n        items.clear()\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-010-POS", "bug", "positive",
            {"b10.py": "fns = []\nfor i in range(4):\n    fns.append(lambda: i)\n"},
            (ExpectedFinding("PY-BUG-010", "b10.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-010-NEG", "bug", "negative",
            {"b10.py": "fns = []\nfor i in range(4):\n    fns.append(lambda n=i: n)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-011-POS", "bug", "positive",
            {"b11.py": "def clean(items):\n    for x in items:\n        items.remove(x)\n"},
            (ExpectedFinding("PY-BUG-011", "b11.py", 3, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-011-NEG", "bug", "negative",
            {"b11.py": "def clean(items):\n    return [x for x in items if x]\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-012-POS", "bug", "positive",
            {"b12.py": "def load(p):\n    return open(p).read()\n"},
            (ExpectedFinding("PY-BUG-012", "b12.py", 2, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-012-NEG", "bug", "negative",
            {"b12.py": "def load(p):\n    with open(p) as handle:\n        return handle.read()\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-013-POS", "bug", "positive",
            {"b13.py": "try:\n    int('a')\nexcept Exception:\n    pass\nexcept ValueError:\n    pass\n"},
            (ExpectedFinding("PY-BUG-013", "b13.py", 5, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-013-NEG", "bug", "negative",
            {"b13.py": "try:\n    int('a')\nexcept ValueError:\n    pass\nexcept Exception:\n    pass\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-014-POS", "bug", "positive",
            {"b14.py": "def f(flag):\n    if flag == 1:\n        out = 'a'\n    elif flag == 2:\n        out = 'b'\n    return out\n"},
            (ExpectedFinding("PY-BUG-014", "b14.py", 6, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-014-NEG", "bug", "negative",
            {"b14.py": "def f(flag):\n    if flag == 1:\n        out = 'a'\n    else:\n        out = 'b'\n    return out\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-015-POS", "bug", "positive",
            {"b15.py": "async def step():\n    return 1\nasync def run():\n    step()\n"},
            (ExpectedFinding("PY-BUG-015", "b15.py", 4, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-015-NEG", "bug", "negative",
            {"b15.py": "import asyncio\nasync def step():\n    return 1\nasync def run():\n    return await asyncio.gather(step())\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-BUG-016-POS", "bug", "positive",
            {"b16.py": "def f(x):\n    x = x\n    return x\n"},
            (ExpectedFinding("PY-BUG-016", "b16.py", 2, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-BUG-016-NEG", "bug", "negative",
            {"b16.py": "def f(x):\n    y = x\n    return y\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PROJ-BUG-001-POS", "bug", "positive",
            {"pkg/__init__.py": "", "pkg/a.py": "from pkg import b\nUSE_B = b\n", "pkg/b.py": "from pkg import a\nUSE_A = a\n"},
            (ExpectedFinding("PROJ-BUG-001", "pkg/b.py", 1, Severity.HIGH),),
        ),
        GroundTruthCase(
            "GT-PROJ-BUG-001-NEG", "bug", "negative",
            {"pkg/__init__.py": "", "pkg/a.py": "from pkg import b\nUSE_B = b.VAL\n", "pkg/b.py": "VAL = 1\n"},
            (),
        ),
        GroundTruthCase(
            "GT-JS-BUG-001-POS", "bug", "positive",
            {"cmp.js": "if (count == 0) { return true; }\n"},
            (ExpectedFinding("JS-BUG-001", "cmp.js", 1, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-JS-BUG-001-NEG", "bug", "negative",
            {"cmp.js": "if (count === 0) { return true; }\n"},
            (),
        ),
        # Ground-truth safe JS null check (exposes confirmed backtracking defect in JS-BUG-001!)
        GroundTruthCase(
            "GT-JS-BUG-001-NULL-NEG", "bug", "negative",
            {"cmp_null.js": "if (val == null) { return false; }\n"},
            (),
        ),
        GroundTruthCase(
            "GT-JS-BUG-002-POS", "bug", "positive",
            {"net.js": "async function save() {\n  fetch('/save');\n}\n"},
            (ExpectedFinding("JS-BUG-002", "net.js", 2, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-JS-BUG-002-NEG", "bug", "negative",
            {"net.js": "async function save() {\n  await fetch('/save');\n}\n"},
            (),
        ),

        # --- PERFORMANCE: Positive (3) + Negative (3) ---
        GroundTruthCase(
            "GT-PY-PERF-001-POS", "performance", "positive",
            {"p1.py": "def build(n):\n    s = ''\n    for _ in range(n):\n        s += 'x'\n    return s\n"},
            (ExpectedFinding("PY-PERF-001", "p1.py", 4, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-PERF-001-NEG", "performance", "negative",
            {"p1.py": "def build(n):\n    return ''.join('x' for _ in range(n))\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-PERF-002-POS", "performance", "positive",
            {"p2.py": "import time\nasync def poll():\n    time.sleep(0.5)\n"},
            (ExpectedFinding("PY-PERF-002", "p2.py", 3, Severity.MEDIUM),),
        ),
        GroundTruthCase(
            "GT-PY-PERF-002-NEG", "performance", "negative",
            {"p2.py": "import asyncio\nasync def poll():\n    await asyncio.sleep(0.5)\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-PERF-003-POS", "performance", "positive",
            {"p3.py": "import re\ndef match_all(xs):\n    for x in xs:\n        p = re.compile(r'\\w+')\n        p.match(x)\n"},
            (ExpectedFinding("PY-PERF-003", "p3.py", 4, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-PERF-003-NEG", "performance", "negative",
            {"p3.py": "import re\nPAT = re.compile(r'\\w+')\ndef match_all(xs):\n    return [PAT.match(x) for x in xs]\n"},
            (),
        ),

        # --- CODE SMELLS: Positive (6) + Negative (6) ---
        GroundTruthCase(
            "GT-PY-SMELL-001-POS", "smell", "positive",
            {"s1.py": "import json\nVAL = 1\n"},
            (ExpectedFinding("PY-SMELL-001", "s1.py", 1, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-001-NEG", "smell", "negative",
            {"s1.py": "import json\nVAL = json.dumps({'ok': True})\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-002-POS", "smell", "positive",
            {"s2.py": "def f(a, b, c, d, e, f, g):\n    return a + b + c + d + e + f + g\n"},
            (ExpectedFinding("PY-SMELL-002", "s2.py", 1, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-002-NEG", "smell", "negative",
            {"s2.py": "def f(a, b, c):\n    return a + b + c\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-003-POS", "smell", "positive",
            {"s3.py": "def f(a):\n    if a:\n        if a:\n            if a:\n                if a:\n                    if a:\n                        return 1\n    return 0\n"},
            (ExpectedFinding("PY-SMELL-003", "s3.py", 1, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-003-NEG", "smell", "negative",
            {"s3.py": "def f(a):\n    return 1 if a else 0\n"},
            (),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-004-POS", "smell", "positive",
            {"s4.py": "def long_fn(x):\n" + "    x += 1\n" * 66 + "    return x\n"},
            (ExpectedFinding("PY-SMELL-004", "s4.py", 1, Severity.INFO),),
        ),
        GroundTruthCase(
            "GT-PY-SMELL-004-NEG", "smell", "negative",
            {"s4.py": "def short_fn(x):\n" + "    x += 1\n" * 10 + "    return x\n"},
            (),
        ),
        GroundTruthCase(
            "GT-GEN-SMELL-001-POS", "smell", "positive",
            {"d.js": "function f() {\n  debugger;\n}\n"},
            (ExpectedFinding("GEN-SMELL-001", "d.js", 2, Severity.LOW),),
        ),
        GroundTruthCase(
            "GT-GEN-SMELL-001-NEG", "smell", "negative",
            {"d.js": "function f() {\n  return 42;\n}\n"},
            (),
        ),
        GroundTruthCase(
            "GT-GEN-SMELL-002-POS", "smell", "positive",
            {"log.js": "console.log('ready');\n"},
            (ExpectedFinding("GEN-SMELL-002", "log.js", 1, Severity.INFO),),
        ),
        GroundTruthCase(
            "GT-GEN-SMELL-002-NEG", "smell", "negative",
            {"log.js": "logger.info('ready');\n"},
            (),
        ),
    ]
    return cases
