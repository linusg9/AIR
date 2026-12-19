# AIR — Automated Intelligence & Reconnaissance

> **A free, open-source, local-first cybersecurity workbench with an in-app
> AI co-pilot you can talk to in plain English.**

AIR unifies subdomain enumeration, HTTP probing, takeover detection, content
discovery, vulnerability scanning, exploit-chain correlation, scheduled
monitoring, and a one-click shareable report writer into a single, easy-to-run
Flask app. The local AI co-pilot (Ollama by default — zero cost, zero
API keys) understands your scan results, summarizes findings, drafts
remediation plans, and can customize the app itself on your command.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)

---

## Why AIR?

- **Free & local-first.** Runs entirely on your laptop. No cloud, no API
  keys required, no telemetry. The AI co-pilot talks to your own Ollama.
- **Open source.** MIT licensed. Use it, fork it, ship it, audit it.
- **Built for non-coders.** Talk to the AI in plain English. Say *"run a
  scan on example.com every day"*, *"turn the accent purple and add a
  Nikto module"*, *"summarize the worst findings"* — it does the work.
- **Real security tooling.** Pluggable pipeline: Subfinder, Assetfinder,
  CRT.sh, Httprobe, Subzy, Dirsearch, Nuclei, Nikto, and anything else
  you can express as a shell command. Add your own modules from the UI.
- **Correlated results.** Findings are stitched into MITRE ATT&CK-mapped
  exploit chains with a 0–10 risk score.
- **Persistent & comparable.** Every scan lands in a queryable SQLite
  history. Compare two scans to see what changed. Full-text search.
- **Scheduled monitoring.** *"Check this target every 24 hours"* —
  AIR does it and tracks the diff.
- **One-click reports.** Export any scan as a self-contained HTML
  report (perfect for emailing), or Markdown / JSON / CSV.
- **Safe by design.** AI actions go through a strict whitelist + preview
  card. Nothing the model says can directly touch your filesystem or
  shell. Every applied change is auto-backed-up and one-click revertable.

---

## Quick start

```bash
git clone https://github.com/yourname/AIR_Unified_Platform.git
cd AIR_Unified_Platform
./run.sh
```

Then open <http://localhost:5000>.

> The launcher creates a Python venv, installs Flask + Flask-Cors, and
> starts the backend on port 5000.

### Optional: enable the AI co-pilot

```bash
# In a separate terminal
ollama serve
ollama pull llama3.1
```

Open the **AI Assistant** tab — it'll pick up the model automatically.
No API key, no cloud, no cost.

### Optional: install the recon tools

The pipeline shells out to real security tools. Install the ones you
want and make sure they're on your `PATH`:

```bash
# Debian / Ubuntu
sudo apt install -y subfinder assetfinder httprobe nuclei nikto jq
go install -v github.com/tomnomnom/waybackurls@latest
pip install dirsearch sublist3r
```

---

## Talking to AIR (the AI co-pilot)

Switch to the **AI Assistant** tab and type like a human. The assistant
turns your request into a structured action, shows you a preview card,
and only applies it after you click **Apply**. Every applied change is
auto-backed-up and one-click revertable.

**Toggle Agent Mode** at the top of the assistant tab to unlock
theme/UI/module changes. Without agent mode, the assistant is a
purely conversational analysis co-pilot.

Examples:

- *"Summarize the current scan and tell me what to fix first."*
- *"Run a scan on example.com with subfinder, nuclei, and nikto."*
- *"Add a new module called wpscan with command `wpscan --url {target}`."*
- *"Change the accent color to neon purple."*
- *"Show me only the critical findings."*
- *"Schedule a daily scan on shop.example.com."*
- *"Export the last scan as an HTML report."*
- *"What was the risk score 3 days ago compared to today?"*
- *"Rename the Dashboard tab to Home."*
- *"Switch the AI to use the mistral model."*

You can ask anything that fits the app's capabilities — modules,
themes, scans, history, reports, schedules, settings, analysis. The
co-pilot will tell you when something is outside its scope.

Press `/` from anywhere in the app to jump straight to the chat input.

---

## Features

| | |
|---|---|
| **Recon pipeline** | Pluggable shell-out to Subfinder, Assetfinder, CRT.sh, Sublist3r, Findomain, GAU, Waybackurls, Httprobe, Subzy, Dirsearch, Nuclei, Nikto, and anything you add. |
| **Real terminal** | PTY-backed live streaming — you see every byte a tool emits, not a buffered dump. |
| **Exploit chains** | Findings are correlated into higher-level chains with MITRE ATT&CK techniques, impact ratings, and remediation steps. |
| **Risk score** | 0–10 weighted score, recomputed on every scan. |
| **History** | Every completed scan is persisted in SQLite. Browse, load, compare, search, delete. |
| **Search** | Full-text search across targets and finding text. |
| **Reports** | One-click HTML / Markdown / JSON / CSV export. HTML is self-contained (inline CSS, no external fonts) — perfect for sharing. |
| **Scheduling** | Recurring scans with diff-over-time tracking. |
| **Compare scans** | Side-by-side: added / removed findings, risk delta. |
| **AI co-pilot** | Local-first (Ollama), OpenAI-compatible fallback. Streaming responses. |
| **Jarvis agent mode** | The AI proposes app changes (theme, modules, UI labels, brand, settings). You preview and apply. Auto-backup + one-click revert. |
| **Multi-provider AI** | Ollama (default, free) or any OpenAI-compatible API. Switch in Settings. |
| **Multi-user safe** | Per-action validation, dangerous-command blocking, no shell injection, no prompt-injection escape hatches. |
| **Open source** | MIT. Fork it, ship it, audit it. |
| **Scope Guard** | Hard-blocks scans against out-of-scope targets — allow/deny wildcard rules, fails closed. Off by default, opt-in in Settings. |
| **Bounty pipeline tracker** | Tag any finding `pending` / `reported` / `duplicate` / `not-applicable` / `paid`, with notes and a manual severity override. |
| **Submission-ready export** | One-click Markdown writeup (title, steps to reproduce, impact, remediation) for a single finding — the format you'd paste into a H1/Bugcrowd report. |
| **CVE Finder** | Keyword lookup against the free NVD API, cached locally, surfaced automatically in AI chat context for relevant findings. |
| **Payload Generator** | Curated, filterable payload reference (XSS, SQLi, IDOR, SSRF, XXE, command injection, JWT) with context and tag filters. |
| **Quick Command Runner** | Embedded terminal on the Dashboard for one-off commands (installing tools, checking versions) without leaving the app. Not a full interactive TTY — see note below. |
| **RAG-grounded AI** | Security reference notes and CVEs are retrieved and injected into the AI's context automatically, before it answers — not dependent on the model deciding to "use a tool". |

---

## Project layout

```
AIR_Unified_Platform/
├── backend/
│   ├── app.py                # Flask routes
│   ├── ai_providers.py       # Ollama + OpenAI-compatible clients
│   ├── jarvis.py             # NLU -> structured actions
│   ├── action_validator.py   # Whitelisted action validation
│   ├── agent_actions.py      # Apply + revert agent changes
│   ├── scheduler.py          # Recurring scan schedules
│   ├── reports.py            # HTML/MD/JSON/CSV exports
│   ├── decision_tree.py      # Finding -> chain correlation
│   ├── database.py           # SQLite scan history
│   ├── ollama_client.py      # Legacy thin client (compat)
│   ├── tools.json            # Module registry
│   └── config.json           # Local settings (gitignored)
├── frontend/
│   └── index.html            # Single-page UI
├── tests/
│   ├── conftest.py
│   ├── test_action_validator.py
│   ├── test_jarvis.py
│   ├── test_reports.py
│   ├── test_scheduler.py
│   └── test_decision_tree.py
├── .github/workflows/ci.yml  # CI
├── scans/                    # Raw tool output (gitignored)
├── run.sh                    # One-command launcher
├── requirements.txt
├── .env.example
├── LICENSE
└── README.md
```

---

## Installing recon tools

All modules in `backend/tools.json` are **enabled by default**, but each
one shells out to a real external binary — AIR doesn't bundle them.
A module with a missing binary is automatically skipped with a clear
log line (`[!] Skipping X — missing binary(ies): ...`) rather than
failing silently or hanging. Check what's actually installed anytime
via **Modules → Availability** in the UI, or:

```bash
curl -s http://localhost:5000/api/tools/availability | python3 -m json.tool
```

On Kali Linux, most of these are one command each:

```bash
# Already preinstalled on most Kali images:
#   nikto, nuclei (sometimes)

# Go-based tools (requires Go: sudo apt install golang-go)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/httprobe@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/gwen001/github-subdomains@latest
go install github.com/PentestPad/subzy@latest
export PATH="$PATH:$(go env GOPATH)/bin"   # add to ~/.bashrc to persist

# Rust-based
cargo install findomain

# Python-based
pip install sublist3r --break-system-packages
pip install dirsearch --break-system-packages

# jq, used by the CRT.sh module's pipeline
sudo apt install jq
```

After installing, re-check `/api/tools/availability` (or reload the
Modules tab) — no restart of the app is required, since availability
is checked live via `shutil.which()` on each request.

`GitHub-Subdomains` additionally needs a GitHub personal access token
set under **Settings → github_token** — it's skipped automatically
until one is configured.

---

## Configuration

All runtime config lives in `backend/config.json` (gitignored) and is
also editable from the **Settings** tab inside the app:

- `ollama_host` — default `http://localhost:11434`
- `ollama_model` — default `llama3.1`. **On machines with ~8GB RAM or
  less, use a smaller model** (`llama3.2:3b` or `qwen2.5:3b`) — the
  8B default will be slow and can hit memory pressure alongside the
  Flask app and Ollama running together.
- `ollama_provider` — `ollama` (default) or `openai_compat`
- `openai_base_url` / `openai_api_key` — for any OpenAI-compatible API
- `github_token` — for the GitHub-Subdomains module (optional)
- `rag_enabled` — inject relevant security reference notes into the AI's
  context automatically (default `true`). Falls back to a built-in
  keyword search if `chromadb` isn't installed — see
  `requirements-rag.txt` for the optional semantic-search upgrade.
- `cve_lookup_enabled` — automatically look up possibly-related CVEs
  (via the free NVD API, cached locally) for products mentioned in
  current findings (default `true`).

---

## Safety

AIR is designed to be safe even if you paste hostile content (like a
malicious subdomain) into the chat. The AI co-pilot:

- **Cannot edit your files directly.** Every change is a structured
  action validated against a whitelist, then shown to you for approval.
- **Cannot run arbitrary shell.** Tool commands are checked for
  dangerous patterns (`rm -rf /`, `curl|sh`, fork bombs, etc.) before
  they're accepted.
- **Cannot exfiltrate data.** All AI calls go to a local Ollama you
  control, or to whichever provider you configure in Settings.

---

## Testing

```bash
pip install pytest
pytest -q
```

Tests cover action validation, the JSON extractor, report generation,
scheduling, and the exploit-chain decision tree.

---

## Contributing

PRs welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
Security issues — see [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
