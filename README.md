# aicode

**Local-first intelligent software auditor** for developers, students, and small teams.

`aicode` scans your project's source code locally to detect **bugs, security vulnerabilities, hardcoded secrets, performance issues, and code smells** using deterministic static analysis rules — with **zero cloud uploads by default**.

When you want plain-language guidance and concrete fix suggestions, you can enable built-in local explanations (`--explain`) or opt into Claude AI (`--provider claude`), which sends only minimal, secret-redacted finding snippets.

---

## Core Principles

1. **Local-first & private by default**: Static analysis runs 100% locally. Cloud AI is never called unless you explicitly pass `--provider claude`.
2. **Rules detect, AI explains**: Static AST and pattern rules do the detection; Claude only explains findings in 3 parts (*Explanation*, *Why it matters*, *How to fix*).
3. **High-signal reporting**: Findings include `confidence` levels (`high`, `medium`, `low`), deduplicate overlapping taint/sink alerts with correlated rule evidence, and use token/AST-safe auto-fixing (`--fix`) that preserves strings and inline comments.
4. **Minimal payload**: When `--provider claude` is used, only the rule name, severity, short description, relative file + line number, and the triggering snippet (with detected secrets redacted) are sent — never your whole repository.
5. **Resilient**: If `ANTHROPIC_API_KEY` is missing or the network is unavailable, `aicode` falls back gracefully to built-in local explanations and never crashes.
6. **Cached & cost-controlled**: Responses are cached in `.aicode_cache/explanations.json` and capped per run via `--max-ai-findings`.

---

## Installation

```bash
git clone https://github.com/Sayan-Official-32/CLI-Report.git
cd CLI-Report
pip install -e .
aicode --version
```

*(Recommended: create and activate a virtual environment with `python -m venv .venv` before running `pip install -e .`.)*

Or run directly without installing globally:

```bash
# macOS / Linux
PYTHONPATH=src python -m aicode scan .

# Windows PowerShell
$env:PYTHONPATH="src"; python -m aicode scan .
```

---

## New User Workflow (Step-by-Step)

Follow this simple 5-step flow the first time you use `aicode`:

1. **Install once** (see [Installation](#installation) above) and verify with `aicode --version`.
2. **Run your first local scan (100% offline)** on any project folder:
   ```bash
   aicode scan /path/to/your-project --explain
   ```
   This scans your files locally and prints bugs, security risks, hardcoded secrets, performance issues, and code smells with 3-part local explanations (*Explanation*, *Why it matters*, *How to fix*).
3. **Preview and apply safe auto-fixes**:
   ```bash
   aicode scan /path/to/your-project --dry-run
   aicode scan /path/to/your-project --fix
   ```
4. **Generate a shareable HTML report**:
   ```bash
   aicode scan /path/to/your-project --explain --html report.html
   ```
   Open `report.html` in your browser to search and filter issues.
5. **(Optional) Turn on AI explanations**:
   - **Free & offline with Ollama**:
     ```bash
     ollama pull llama3.2
     aicode scan /path/to/your-project --provider ollama --model llama3.2 --html report.html
     ```
   - **Cloud AI with Claude** (after setting `ANTHROPIC_API_KEY` in `.env` or your environment):
     ```bash
     aicode scan /path/to/your-project --provider claude --max-ai-findings 5 --html report.html
     ```

---

## Everyday Cheat Sheet

```bash
# 1. Pure local scan (default, offline)
aicode .

# 2. Local scan with explanations + auto HTML report (aicode-report.html)
aicode . -e -r

# 3. Ollama short form (run from inside your project folder)
aicode -p ollama:tinyllama -n 2 -r

# 4. Preview or apply safe auto-fixes
aicode . --dry-run
aicode . -f

# 5. Fail CI build on high/critical issues
aicode . --ci --fail-on high

# 6. Scan only files changed in Git (or staged for commit)
aicode . --changed
aicode . --staged

# 7. List all built-in static analysis rules
aicode rules
```

### Inline Suppressions
Suppress a specific intentional line with `# aicode: ignore <RULE_ID>` (or `// aicode: ignore <RULE_ID>` in JS/TS), or `# aicode: ignore-next-line <RULE_ID>` on the line above.

### Short Flags Reference
- `-e` = `--explain`
- `-p` = `--provider` (`local`, `ollama[:model]`, `claude[:model]`)
- `-m` = `--model`
- `-n` = `--max-ai-findings` (caps new uncached AI calls per run; default `10`, `-1` for unlimited)
- `-r` = `--report` (auto-saves `aicode-report.html` inside the scanned folder)
- `-f` = `--fix`
- `-s` = `--severity`

---

## All CLI Commands

`aicode` has **3 subcommands** plus global help and version flags:

| Command | Purpose | Example |
|---|---|---|
| `scan` *(default)* | Scan a file or directory for bugs, security risks, secrets, performance issues, and smells | `aicode scan .` or `aicode .` |
| `rules` | List all 53 built-in rules, severities, categories, and `[auto-fix]` support | `aicode rules` |
| `cache stats` | Show the cache path and number of cached AI explanations | `aicode cache stats [--cache-dir PATH]` |
| `cache clear` | Clear saved AI explanations from the local cache | `aicode cache clear [--cache-dir PATH]` |
| `--help` / `-h` | Show command usage and all available flags | `aicode --help` or `aicode scan --help` |
| `--version` / `-V` | Print the installed `aicode` version | `aicode --version` |

---

## Optional Local AI with Ollama (100% Offline)

1. Install Ollama and pull a model (for example `qwen2.5-coder` or `llama3.2`):
   ```bash
   ollama pull llama3.2
   ollama serve
   ```
2. Run `aicode` with `--provider ollama`:
   ```bash
   aicode scan . --explain --provider ollama --model llama3.2 --html report.html
   ```

---

## Optional Claude AI Setup

1. Copy `.env.example` to `.env` (`.env` is already in `.gitignore`):
   ```bash
   cp .env.example .env
   ```
2. Add your Anthropic API key to `.env` or set `ANTHROPIC_API_KEY` in your environment:
   ```env
   ANTHROPIC_API_KEY=sk-ant-...
   ```
3. Run with `--provider claude`:
   ```bash
   aicode scan src/ --explain --provider claude --max-ai-findings 5
   ```

Manage the local AI cache:
```bash
aicode cache stats
aicode cache clear
```

---

## CI Integration

Use `--ci` and `--fail-on` to fail builds when high/critical issues are found:

```bash
aicode scan . --ci --fail-on high --html aicode-report.html
```

Exit codes:
- `0`: No unfixed findings at or above `--fail-on`
- `1`: One or more unfixed findings at or above `--fail-on`
- `2`: Invalid path or CLI usage

See [.github/workflows/aicode.yml](.github/workflows/aicode.yml) for a ready-to-use GitHub Actions workflow.

---

## Testing & Benchmarking

Run the full test suite (including the 53-rule positive/negative/edge matrix):

```bash
# macOS / Linux
PYTHONPATH=src python -m unittest discover -s tests -v

# Windows PowerShell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

Run the reproducible accuracy (Precision/Recall/F1/FPR/FNR) and performance/memory benchmark suite:

```bash
# macOS / Linux
PYTHONPATH=src python -m benchmarks.run_benchmark

# Windows PowerShell
$env:PYTHONPATH="src"; python -m benchmarks.run_benchmark
```
