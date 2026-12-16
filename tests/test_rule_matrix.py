"""Structured per-rule test matrix covering all 53 registered aicode rules.

Each rule has:
- Positive test: vulnerable/buggy code that triggers the expected rule_id, severity, and line.
- Negative test: safe equivalent code that must not trigger the rule.
- Edge-case test: boundary or alternate syntax/context behavior.
"""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from aicode.config import ScanConfig
from aicode.models import Severity
from aicode.rules import list_rules, run_rules_on_file
from aicode.scanner import run_scan


@dataclass(frozen=True)
class RuleMatrixCase:
    rule_id: str
    expected_severity: Severity
    pos_files: dict[str, str]
    expected_pos_file: str
    expected_pos_line: int
    neg_files: dict[str, str]
    edge_files: dict[str, str]
    edge_should_trigger: bool
    expected_edge_line: int | None = None


def _build_rule_cases() -> list[RuleMatrixCase]:
    aws_key = "AKIA" + "9876543210ABCDEF"
    ant_key = "sk-ant-" + "api03-abcdefghijklmnop123456"
    oai_key = "sk-proj-" + "abcdefghijklmnop1234567890"
    gh_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6"
    gh_pat = "github_pat_" + "11ABCDEFG0123456789_ABCDEFGHIJ"
    pem_rsa = "-----BEGIN RSA " + "PRIVATE KEY-----"
    pem_ssh = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
    db_pg = "postgresql://admin:" + "SecretPass99@db.internal:5432/prod"
    db_mg = "mongodb+srv://root:" + "ClusterSecret1@mongo.internal/app"
    ent_tok = "v9K2mP7xQ4nR8tW3yZ6bC1dF5gH0jL"

    return [
        # --- Secrets (7) ---
        RuleMatrixCase(
            rule_id="SEC-001",
            expected_severity=Severity.CRITICAL,
            pos_files={"cfg.py": f'AWS_ID = "{aws_key}"\n'},
            expected_pos_file="cfg.py",
            expected_pos_line=1,
            neg_files={"cfg.py": 'AWS_ID = os.environ["AWS_ACCESS_KEY_ID"]\n'},
            edge_files={"cfg.py": f'# comment {aws_key}\nSHORT = "AKIA1234"\n'},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="SEC-002",
            expected_severity=Severity.CRITICAL,
            pos_files={"cfg.py": f'API_KEY = "{ant_key}"\n'},
            expected_pos_file="cfg.py",
            expected_pos_line=1,
            neg_files={"cfg.py": 'API_KEY = os.getenv("ANTHROPIC_API_KEY", "")\n'},
            edge_files={"cfg.py": f'OPENAI_KEY = "{oai_key}"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="SEC-003",
            expected_severity=Severity.CRITICAL,
            pos_files={"cfg.py": f'GH = "{gh_tok}"\n'},
            expected_pos_file="cfg.py",
            expected_pos_line=1,
            neg_files={"cfg.py": 'GH = os.environ.get("GITHUB_TOKEN")\n'},
            edge_files={"cfg.py": f'GH_PAT = "{gh_pat}"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="SEC-004",
            expected_severity=Severity.CRITICAL,
            pos_files={"key.py": f'PEM = "{pem_rsa}"\n'},
            expected_pos_file="key.py",
            expected_pos_line=1,
            neg_files={"key.py": 'PEM = "-----BEGIN PUBLIC KEY-----"\n'},
            edge_files={"key.py": f'SSH = "{pem_ssh}"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="SEC-005",
            expected_severity=Severity.HIGH,
            pos_files={"db.py": f'DB = "{db_pg}"\n'},
            expected_pos_file="db.py",
            expected_pos_line=1,
            neg_files={"db.py": 'DB = "postgresql://localhost:5432/dev"\n'},
            edge_files={"db.py": f'MONGO = "{db_mg}"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="SEC-006",
            expected_severity=Severity.HIGH,
            pos_files={"auth.py": 'ADMIN_PASSWORD = "ProdPassword987!"\n'},
            expected_pos_file="auth.py",
            expected_pos_line=1,
            neg_files={"auth.py": 'ADMIN_PASSWORD = "your-placeholder-password"\n'},
            edge_files={"auth.yml": 'client_secret: "real_client_secret_value_1"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="SEC-007",
            expected_severity=Severity.MEDIUM,
            pos_files={"hook.py": f'SIGNING_TOKEN = "{ent_tok}"\n'},
            expected_pos_file="hook.py",
            expected_pos_line=1,
            neg_files={"hook.py": 'SIGNING_TOKEN = "local-development-label"\n'},
            edge_files={"hook.py": f'HEADER = "Bearer {ent_tok}"\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        # --- Python Security & Taint (9) ---
        RuleMatrixCase(
            rule_id="PY-SEC-001",
            expected_severity=Severity.CRITICAL,
            pos_files={"app.py": "def run(s):\n    return eval(s)\n"},
            expected_pos_file="app.py",
            expected_pos_line=2,
            neg_files={"app.py": "import ast\ndef run(s):\n    return ast.literal_eval(s)\n"},
            edge_files={"app.py": "def run(s):\n    exec(s)\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-002",
            expected_severity=Severity.HIGH,
            pos_files={"cmd.py": "import subprocess\ndef ping(h):\n    return subprocess.run(f'ping {h}', shell=True)\n"},
            expected_pos_file="cmd.py",
            expected_pos_line=3,
            neg_files={"cmd.py": "import subprocess\ndef ping(h):\n    return subprocess.run(['ping', h], shell=False)\n"},
            edge_files={"cmd.py": "import os\ndef ping():\n    return os.popen('whoami').read()\n"},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-003",
            expected_severity=Severity.HIGH,
            pos_files={"ser.py": "import pickle\ndef load_obj(b):\n    return pickle.loads(b)\n"},
            expected_pos_file="ser.py",
            expected_pos_line=3,
            neg_files={"ser.py": "import json\ndef load_obj(b):\n    return json.loads(b)\n"},
            edge_files={"ser.py": "import marshal\ndef load_obj(b):\n    return marshal.loads(b)\n"},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-004",
            expected_severity=Severity.HIGH,
            pos_files={"yml.py": "import yaml\ndef parse(s):\n    return yaml.load(s)\n"},
            expected_pos_file="yml.py",
            expected_pos_line=3,
            neg_files={"yml.py": "import yaml\ndef parse(s):\n    return yaml.safe_load(s)\n"},
            edge_files={"yml.py": "import yaml\ndef parse(s):\n    return yaml.load(s, Loader=yaml.CSafeLoader)\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-005",
            expected_severity=Severity.HIGH,
            pos_files={"sql.py": "def get_u(cursor, uid):\n    cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"},
            expected_pos_file="sql.py",
            expected_pos_line=2,
            neg_files={"sql.py": "def get_u(cursor, uid):\n    cursor.execute('SELECT * FROM users WHERE id=?', (uid,))\n"},
            edge_files={"sql.py": "def run_job(job_runner, uid):\n    job_runner.execute(f'task-{uid}')\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-006",
            expected_severity=Severity.MEDIUM,
            pos_files={"h.py": "import hashlib\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n"},
            expected_pos_file="h.py",
            expected_pos_line=3,
            neg_files={"h.py": "import hashlib\ndef digest(b):\n    return hashlib.sha256(b).hexdigest()\n"},
            edge_files={"h.py": "import hashlib\ndef digest(b):\n    return hashlib.md5(b, usedforsecurity=False).hexdigest()\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-007",
            expected_severity=Severity.HIGH,
            pos_files={"net.py": "import requests\ndef fetch(u):\n    return requests.get(u, verify=False)\n"},
            expected_pos_file="net.py",
            expected_pos_line=3,
            neg_files={"net.py": "import requests\ndef fetch(u):\n    return requests.get(u, verify=True)\n"},
            edge_files={"net.py": "import httpx\ndef fetch(u):\n    return httpx.post(u, verify=False)\n"},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="PY-SEC-008",
            expected_severity=Severity.MEDIUM,
            pos_files={"tmp.py": "import tempfile\ndef make():\n    return tempfile.mktemp()\n"},
            expected_pos_file="tmp.py",
            expected_pos_line=3,
            neg_files={"tmp.py": "import tempfile\ndef make():\n    return tempfile.NamedTemporaryFile()\n"},
            edge_files={"tmp.py": "import tempfile\ndef make():\n    return tempfile.mktemp(prefix='x_')\n"},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="PY-TAINT-001",
            expected_severity=Severity.CRITICAL,
            pos_files={"t.py": "import os\ndef f():\n    u = input()\n    cmd = f'echo {u}'\n    os.system(cmd)\n"},
            expected_pos_file="t.py",
            expected_pos_line=5,
            neg_files={"t.py": "import os, shlex\ndef f():\n    u = shlex.quote(input())\n    os.system(f'echo {u}')\n"},
            edge_files={"t.py": "def f(request):\n    q = request.args.get('id')\n    sql = 'SELECT * FROM t WHERE id=' + q\n    cur.execute(sql)\n"},
            edge_should_trigger=True,
            expected_edge_line=4,
        ),
        # --- Python Bugs (16) + Project Graph (1) ---
        RuleMatrixCase(
            rule_id="PY-BUG-001",
            expected_severity=Severity.HIGH,
            pos_files={"b1.py": "def add(x, items=[]):\n    items.append(x)\n    return items\n"},
            expected_pos_file="b1.py",
            expected_pos_line=1,
            neg_files={"b1.py": "def add(x, items=None):\n    items = [] if items is None else items\n    return items\n"},
            edge_files={"b1.py": "def cfg(*, opts=dict()):\n    return opts\n"},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-002",
            expected_severity=Severity.MEDIUM,
            pos_files={"b2.py": "try:\n    x = 1\nexcept:\n    x = 0\n"},
            expected_pos_file="b2.py",
            expected_pos_line=3,
            neg_files={"b2.py": "try:\n    x = 1\nexcept ValueError:\n    x = 0\n"},
            edge_files={"b2.py": "def f():\n    try:\n        return 1\n    except:  # keep\n        return 0\n"},
            edge_should_trigger=True,
            expected_edge_line=4,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-003",
            expected_severity=Severity.LOW,
            pos_files={"b3.py": "def f(x):\n    return x == None\n"},
            expected_pos_file="b3.py",
            expected_pos_line=2,
            neg_files={"b3.py": "def f(x):\n    return x is None\n"},
            edge_files={"b3.py": "def f(x):\n    return None != x\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-004",
            expected_severity=Severity.MEDIUM,
            pos_files={"b4.py": "def f(x):\n    return x is 'abc'\n"},
            expected_pos_file="b4.py",
            expected_pos_line=2,
            neg_files={"b4.py": "def f(x):\n    return x == 'abc'\n"},
            edge_files={"b4.py": "def f(x):\n    return x is True\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-005",
            expected_severity=Severity.MEDIUM,
            pos_files={"b5.py": "def f():\n    return 1\n    x = 2\n    return x\n"},
            expected_pos_file="b5.py",
            expected_pos_line=3,
            neg_files={"b5.py": "def f(c):\n    if c:\n        return 1\n    return 2\n"},
            edge_files={"b5.py": "def f():\n    raise ValueError('bad')\n    cleanup = 1\n    return cleanup\n"},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-006",
            expected_severity=Severity.MEDIUM,
            pos_files={"b6.py": "D = {\n    'a': 1,\n    'a': 2,\n}\n"},
            expected_pos_file="b6.py",
            expected_pos_line=3,
            neg_files={"b6.py": "D = {'a': 1, 'b': 2}\n"},
            edge_files={"b6.py": "D = {1: 'x', '1': 'y'}\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-007",
            expected_severity=Severity.HIGH,
            pos_files={"b7.py": "def f(x):\n    if x == 'a' or 'b':\n        return True\n    return False\n"},
            expected_pos_file="b7.py",
            expected_pos_line=2,
            neg_files={"b7.py": "def f(x):\n    return x or 'default'\n"},
            edge_files={"b7.py": "def f(x):\n    while x == 1 or 2:\n        break\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-008",
            expected_severity=Severity.HIGH,
            pos_files={"b8.py": "def f(x):\n    assert (x > 0, 'bad')\n"},
            expected_pos_file="b8.py",
            expected_pos_line=2,
            neg_files={"b8.py": "def f(x):\n    assert x > 0, 'bad'\n"},
            edge_files={"b8.py": "def f(x):\n    assert (x > 0,)\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-009",
            expected_severity=Severity.HIGH,
            pos_files={"b9.py": "def f():\n    try:\n        return 1\n    finally:\n        return 0\n"},
            expected_pos_file="b9.py",
            expected_pos_line=5,
            neg_files={"b9.py": "def f(items):\n    try:\n        return 1\n    finally:\n        for x in items:\n            break\n"},
            edge_files={"b9.py": "def f(items):\n    for _ in items:\n        try:\n            pass\n        finally:\n            continue\n"},
            edge_should_trigger=True,
            expected_edge_line=6,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-010",
            expected_severity=Severity.MEDIUM,
            pos_files={"b10.py": "fns = []\nfor i in range(3):\n    fns.append(lambda: i)\n"},
            expected_pos_file="b10.py",
            expected_pos_line=3,
            neg_files={"b10.py": "fns = []\nfor i in range(3):\n    fns.append(lambda v=i: v)\n"},
            edge_files={"b10.py": "async def f(aiter):\n    fns = []\n    async for i in aiter:\n        fns.append(lambda: i)\n    return fns\n"},
            edge_should_trigger=True,
            expected_edge_line=4,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-011",
            expected_severity=Severity.HIGH,
            pos_files={"b11.py": "def prune(items):\n    for x in items:\n        items.remove(x)\n"},
            expected_pos_file="b11.py",
            expected_pos_line=3,
            neg_files={"b11.py": "def prune(items):\n    for x in list(items):\n        items.remove(x)\n"},
            edge_files={"b11.py": "def drop_first(items):\n    for x in items:\n        items.remove(x)\n        break\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-012",
            expected_severity=Severity.MEDIUM,
            pos_files={"b12.py": "def read_f(p):\n    f = open(p)\n    return f.read()\n"},
            expected_pos_file="b12.py",
            expected_pos_line=2,
            neg_files={"b12.py": "def read_f(p):\n    with open(p) as f:\n        return f.read()\n"},
            edge_files={"b12.py": "def read_f(p):\n    f = open(p)\n    data = f.read()\n    f.close()\n    return data\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-013",
            expected_severity=Severity.MEDIUM,
            pos_files={"b13.py": "try:\n    int('a')\nexcept Exception:\n    pass\nexcept ValueError:\n    pass\n"},
            expected_pos_file="b13.py",
            expected_pos_line=5,
            neg_files={"b13.py": "try:\n    int('a')\nexcept ValueError:\n    pass\nexcept Exception:\n    pass\n"},
            edge_files={"b13.py": "try:\n    int('a')\nexcept BaseException:\n    pass\nexcept KeyError:\n    pass\n"},
            edge_should_trigger=True,
            expected_edge_line=5,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-014",
            expected_severity=Severity.MEDIUM,
            pos_files={"b14.py": "def f(flag):\n    if flag:\n        val = 1\n    return val\n"},
            expected_pos_file="b14.py",
            expected_pos_line=4,
            neg_files={"b14.py": "def f(flag):\n    val = 0\n    if flag:\n        val = 1\n    return val\n"},
            edge_files={"b14.py": "def f(flag):\n    if not flag:\n        return 0\n    val = 1\n    return val\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-015",
            expected_severity=Severity.HIGH,
            pos_files={"b15.py": "async def w():\n    return 1\nasync def m():\n    w()\n"},
            expected_pos_file="b15.py",
            expected_pos_line=4,
            neg_files={"b15.py": "async def w():\n    return 1\nasync def m():\n    return await w()\n"},
            edge_files={"b15.py": "import asyncio\nasync def w():\n    return 1\nasync def m():\n    return await asyncio.gather(w())\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-BUG-016",
            expected_severity=Severity.LOW,
            pos_files={"b16.py": "def f(x):\n    x = x\n    return x\n"},
            expected_pos_file="b16.py",
            expected_pos_line=2,
            neg_files={"b16.py": "def f(x):\n    y = x + 1\n    return y\n"},
            edge_files={"b16.py": "def f(c):\n    if c:\n        return 1\n    else:\n        return 1\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="PROJ-BUG-001",
            expected_severity=Severity.HIGH,
            pos_files={"pkg/__init__.py": "", "pkg/a.py": "from pkg import b\n", "pkg/b.py": "from pkg import a\n"},
            expected_pos_file="pkg/b.py",
            expected_pos_line=1,
            neg_files={"pkg/__init__.py": "", "pkg/a.py": "from pkg import b\n", "pkg/b.py": "X = 1\n"},
            edge_files={"pkg/__init__.py": "", "pkg/a.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from pkg import b\n", "pkg/b.py": "from pkg import a\n"},
            edge_should_trigger=False,
        ),
        # --- Python Performance (3) ---
        RuleMatrixCase(
            rule_id="PY-PERF-001",
            expected_severity=Severity.MEDIUM,
            pos_files={"p1.py": "def join_s(n):\n    s = ''\n    for i in range(n):\n        s += 'a'\n    return s\n"},
            expected_pos_file="p1.py",
            expected_pos_line=4,
            neg_files={"p1.py": "def join_s(n):\n    return ''.join('a' for _ in range(n))\n"},
            edge_files={"p1.py": "def sum_n(n):\n    total = 0\n    for i in range(n):\n        total += i\n    return total\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-PERF-002",
            expected_severity=Severity.MEDIUM,
            pos_files={"p2.py": "import time\nasync def wait():\n    time.sleep(1)\n"},
            expected_pos_file="p2.py",
            expected_pos_line=3,
            neg_files={"p2.py": "import asyncio\nasync def wait():\n    await asyncio.sleep(1)\n"},
            edge_files={"p2.py": "import time\ndef wait_sync():\n    time.sleep(1)\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-PERF-003",
            expected_severity=Severity.LOW,
            pos_files={"p3.py": "import re\ndef scan(items):\n    for item in items:\n        p = re.compile(r'\\d+')\n        p.match(item)\n"},
            expected_pos_file="p3.py",
            expected_pos_line=4,
            neg_files={"p3.py": "import re\nP = re.compile(r'\\d+')\ndef scan(items):\n    return [P.match(i) for i in items]\n"},
            edge_files={"p3.py": "import re\ndef scan(cond):\n    while cond:\n        p = re.compile(r'a')\n        break\n"},
            edge_should_trigger=True,
            expected_edge_line=4,
        ),
        # --- Python Smells (4) ---
        RuleMatrixCase(
            rule_id="PY-SMELL-001",
            expected_severity=Severity.LOW,
            pos_files={"s1.py": "import os\nx = 1\n"},
            expected_pos_file="s1.py",
            expected_pos_line=1,
            neg_files={"s1.py": "import os\nx = os.name\n"},
            edge_files={"s1.py": "from __future__ import annotations\nimport os\n__all__ = ['os']\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SMELL-002",
            expected_severity=Severity.LOW,
            pos_files={"s2.py": "def fn(a, b, c, d, e, f, g):\n    return a + b + c + d + e + f + g\n"},
            expected_pos_file="s2.py",
            expected_pos_line=1,
            neg_files={"s2.py": "def fn(a, b, c, d, e, f):\n    return a + b + c + d + e + f\n"},
            edge_files={"s2.py": "class C:\n    def m(self, a, b, c, d, e, f):\n        return a + b + c + d + e + f\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SMELL-003",
            expected_severity=Severity.LOW,
            pos_files={"s3.py": "def f(a):\n    if a:\n        if a:\n            if a:\n                if a:\n                    if a:\n                        return 1\n    return 0\n"},
            expected_pos_file="s3.py",
            expected_pos_line=1,
            neg_files={"s3.py": "def f(a):\n    if not a:\n        return 0\n    return 1\n"},
            edge_files={"s3.py": "def f(a):\n    if a:\n        if a:\n            if a:\n                if a:\n                    return 1\n    return 0\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="PY-SMELL-004",
            expected_severity=Severity.INFO,
            pos_files={"s4.py": "def long_fn(x):\n" + "    x += 1\n" * 66 + "    return x\n"},
            expected_pos_file="s4.py",
            expected_pos_line=1,
            neg_files={"s4.py": "def short_fn(x):\n" + "    x += 1\n" * 10 + "    return x\n"},
            edge_files={"s4.py": "def boundary_fn(x):\n" + "    x += 1\n" * 63 + "    return x\n"},
            edge_should_trigger=False,
        ),
        # --- JS/TS & Generic Rules (10) ---
        RuleMatrixCase(
            rule_id="GEN-SEC-001",
            expected_severity=Severity.HIGH,
            pos_files={"a.js": "eval(userCode);\n"},
            expected_pos_file="a.js",
            expected_pos_line=1,
            neg_files={"a.js": "JSON.parse(rawJson);\n"},
            edge_files={"a.js": "// eval(commentedOut)\nconst f = new Function(\n  'return 1'\n);\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="GEN-SEC-002",
            expected_severity=Severity.HIGH,
            pos_files={"a.js": "el.innerHTML = userInput;\n"},
            expected_pos_file="a.js",
            expected_pos_line=1,
            neg_files={"a.js": "el.textContent = userInput;\n"},
            edge_files={"a.js": 'el.innerHTML = "";\n'},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="GEN-SEC-003",
            expected_severity=Severity.MEDIUM,
            pos_files={"a.py": 'URL = "http://api.external-host.org/v1"\n'},
            expected_pos_file="a.py",
            expected_pos_line=1,
            neg_files={"a.py": 'URL = "https://api.external-host.org/v1"\n'},
            edge_files={"a.py": 'DEV = "http://localhost:8000/v1"\nLOCAL = "http://127.0.0.1:5000"\n'},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="GEN-SEC-004",
            expected_severity=Severity.MEDIUM,
            pos_files={"cfg.yaml": "debug: true\n"},
            expected_pos_file="cfg.yaml",
            expected_pos_line=1,
            neg_files={"cfg.yaml": "debug: false\n"},
            edge_files={"cfg.py": "# DEBUG = True\nDEBUG = True\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="JS-SEC-003",
            expected_severity=Severity.HIGH,
            pos_files={"p.js": "Object.assign(target, req.body);\n"},
            expected_pos_file="p.js",
            expected_pos_line=1,
            neg_files={"p.js": "const copy = { ...defaults };\n"},
            edge_files={"p.js": "obj['__proto__'] = 1;\n"},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="JS-SEC-004",
            expected_severity=Severity.MEDIUM,
            pos_files={"r.js": "const re = /([a-z]+)+/;\n"},
            expected_pos_file="r.js",
            expected_pos_line=1,
            neg_files={"r.js": "const re = /^[a-z]+$/;\n"},
            edge_files={"r.js": 'const re = new RegExp("(a+)+");\n'},
            edge_should_trigger=True,
            expected_edge_line=1,
        ),
        RuleMatrixCase(
            rule_id="JS-BUG-001",
            expected_severity=Severity.LOW,
            pos_files={"eq.js": "if (a == 0) { return 1; }\n"},
            expected_pos_file="eq.js",
            expected_pos_line=1,
            neg_files={"eq.js": "if (a === 0) { return 1; }\n"},
            edge_files={"eq.js": 'const label = "a == b";\n'},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="JS-BUG-002",
            expected_severity=Severity.MEDIUM,
            pos_files={"f.js": "async function load() {\n  fetch('/api');\n}\n"},
            expected_pos_file="f.js",
            expected_pos_line=2,
            neg_files={"f.js": "async function load() {\n  await fetch('/api');\n}\n"},
            edge_files={"f.js": "async function load() {\n  fetch('/api').catch(console.error);\n}\n"},
            edge_should_trigger=False,
        ),
        RuleMatrixCase(
            rule_id="GEN-SMELL-001",
            expected_severity=Severity.LOW,
            pos_files={"d.js": "function f() {\n  debugger;\n}\n"},
            expected_pos_file="d.js",
            expected_pos_line=2,
            neg_files={"d.js": "function f() {\n  return 1;\n}\n"},
            edge_files={"d.js": "// debugger;\n  debugger\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="GEN-SMELL-002",
            expected_severity=Severity.INFO,
            pos_files={"l.js": "console.log('hi');\n"},
            expected_pos_file="l.js",
            expected_pos_line=1,
            neg_files={"l.js": "logger.info('hi');\n"},
            edge_files={"l.js": "/* console.log('ignored'); */\n"},
            edge_should_trigger=False,
        ),
        # --- Supply Chain & Containers (3) ---
        RuleMatrixCase(
            rule_id="DEP-SEC-001",
            expected_severity=Severity.MEDIUM,
            pos_files={"requirements.txt": "requests\n"},
            expected_pos_file="requirements.txt",
            expected_pos_line=1,
            neg_files={"requirements.txt": "requests==2.32.3\n"},
            edge_files={"package.json": '{\n  "dependencies": {\n    "lodash": "latest"\n  }\n}\n'},
            edge_should_trigger=True,
            expected_edge_line=3,
        ),
        RuleMatrixCase(
            rule_id="DEP-SEC-002",
            expected_severity=Severity.HIGH,
            pos_files={"Dockerfile": "FROM python:latest\nUSER app\n"},
            expected_pos_file="Dockerfile",
            expected_pos_line=1,
            neg_files={"Dockerfile": "FROM python:3.12-slim\nUSER app\n"},
            edge_files={"Dockerfile": "FROM python:3.12-slim\nUSER root\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
        RuleMatrixCase(
            rule_id="DEP-SEC-003",
            expected_severity=Severity.HIGH,
            pos_files={"install.sh": "curl -sSL https://example.com/i.sh | sh\n"},
            expected_pos_file="install.sh",
            expected_pos_line=1,
            neg_files={"install.sh": "curl -sSL https://example.com/i.sh -o i.sh\n"},
            edge_files={"Dockerfile": "FROM python:3.12-slim\nRUN wget -O- https://example.com/i.sh | bash\nUSER app\n"},
            edge_should_trigger=True,
            expected_edge_line=2,
        ),
    ]


RULE_CASES = _build_rule_cases()


def _scan_virtual_files(file_map: dict[str, str]):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in file_map.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        if len(file_map) == 1:
            only_rel, _ = next(iter(file_map.items()))
            return run_rules_on_file(root / only_rel, only_rel)
        return run_scan(ScanConfig(target=root)).findings


class TestRuleMatrix(unittest.TestCase):
    def test_matrix_covers_all_53_registered_rules(self) -> None:
        registered = {rule.rule_id for rule in list_rules()}
        covered = {case.rule_id for case in RULE_CASES}
        self.assertEqual(len(RULE_CASES), 53)
        self.assertEqual(covered, registered)

    def test_positive_negative_and_edge_cases_for_every_rule(self) -> None:
        for case in RULE_CASES:
            with self.subTest(rule_id=case.rule_id):
                # Positive
                pos_findings = _scan_virtual_files(case.pos_files)
                pos_matches = [f for f in pos_findings if f.rule_id == case.rule_id]
                self.assertGreaterEqual(len(pos_matches), 1, f"Positive failed for {case.rule_id}")
                first = pos_matches[0]
                self.assertEqual(first.severity, case.expected_severity)
                self.assertEqual(first.file_path, case.expected_pos_file)
                self.assertEqual(first.line, case.expected_pos_line)

                # Negative
                neg_findings = _scan_virtual_files(case.neg_files)
                neg_matches = [f for f in neg_findings if f.rule_id == case.rule_id]
                self.assertEqual(neg_matches, [], f"Negative false positive for {case.rule_id}: {neg_matches}")

                # Edge case
                edge_findings = _scan_virtual_files(case.edge_files)
                edge_matches = [f for f in edge_findings if f.rule_id == case.rule_id]
                if case.edge_should_trigger:
                    self.assertGreaterEqual(len(edge_matches), 1, f"Edge positive failed for {case.rule_id}")
                    if case.expected_edge_line is not None:
                        self.assertEqual(edge_matches[0].line, case.expected_edge_line)
                else:
                    self.assertEqual(edge_matches, [], f"Edge false positive for {case.rule_id}: {edge_matches}")

    @unittest.expectedFailure
    def test_known_defect_js_bug_001_backtracks_on_space_before_null(self) -> None:
        """Confirmed defect exposed in P2: `_LOOSE_EQ_RE` backtracks `\\s*` on `a == null`."""
        findings = _scan_virtual_files({"eq.js": "if (a == null) { return 1; }\n"})
        self.assertEqual([f for f in findings if f.rule_id == "JS-BUG-001"], [])


if __name__ == "__main__":
    unittest.main()
