"""
AIR Unified Platform — backend service.

Open-source, free, local-first cybersecurity workbench with an in-app
AI co-pilot (AIR) you can talk to in plain English. Combines
recon pipeline, exploit-chain correlation, scheduled monitoring, scan
history, shareable report writer, and a validated agent engine that
lets the AI propose app changes (theme, modules, UI labels) the user
reviews and applies with one click.
"""

import os
import json
import time
import signal
import shutil
import shlex
import select
import struct
import fcntl
import termios
import threading
import subprocess
import re
import csv
import io
import hashlib
import html
import ssl
import urllib.request
import urllib.parse

from flask import Flask, jsonify, request, send_from_directory, Response, stream_with_context
from flask_cors import CORS

from database import DatabaseManager
from decision_tree import AttackDecisionTree
from ai_providers import get_provider
from jarvis import (build_messages, parse_jarvis_response, parse_jarvis_plan,
                    MULTI_STEP_INSTRUCTION, AUTHORIZED_CONTEXT, _extract_json_object)
from scheduler import ScheduleManager
from reports import render_html, render_markdown, render_json, render_csv, render_finding_submission
from knowledge_base import build_knowledge_context, get_knowledge_base
from threat_intel import build_cve_context
import scope_guard
import payload_generator
import agent_actions

BUILD_TAG = "AIR-unified-build-2 (Jarvis + Reports + Scheduler + Open-Source)"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_FILE = os.path.join(BASE_DIR, "tools.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
SCANS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "scans"))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend"))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# --------------------------------------------------------------------------
# Tool environment
# --------------------------------------------------------------------------
# The real security-tool binaries on this Kali box live in ~/TOOLS/bin
# (Go/Rust/pipx installs) and are NOT on the default PATH the Flask app
# inherits when launched from its venv. We prepend them so every module
# resolves, and so `httpx-toolkit` (ProjectDiscovery httpx) is found —
# note plain `httpx` on Kali is the *Python* client, a different tool.
HOME_DIR = os.path.expanduser("~")
TOOLS_DIR = os.environ.get("AIR_TOOLS_DIR", os.path.join(HOME_DIR, "TOOLS"))
TOOL_PATH_DIRS = [
    os.path.join(TOOLS_DIR, "bin"),
    os.path.join(TOOLS_DIR, "sdk", "go", "bin"),
    os.path.join(HOME_DIR, "go", "bin"),
    os.path.join(HOME_DIR, ".local", "bin"),
]
# Wordlists / template roots exposed to tool commands as placeholders.
SECLISTS_DIR = os.path.join(TOOLS_DIR, "wordlists", "SecLists")
FUZZING_TEMPLATES_DIR = os.path.join(TOOLS_DIR, "vuln-scanning", "fuzzing-templates")

# Map a stored secret name -> the environment variable(s) the relevant
# tools read it from automatically (so a configured token "just works"
# without being written into every command line).
SECRET_ENV_ALIASES = {
    "github_token": ["GITHUB_TOKEN", "GH_TOKEN"],
    "chaos_api_key": ["CHAOS_KEY", "PDCP_API_KEY"],
    "shodan_api_key": ["SHODAN_API_KEY", "SHODAN_KEY"],
    "censys_api_id": ["CENSYS_API_ID"],
    "censys_api_secret": ["CENSYS_API_SECRET"],
    "virustotal_api_key": ["VT_API_KEY", "VIRUSTOTAL_API_KEY"],
    "securitytrails_api_key": ["SECURITYTRAILS_KEY"],
    "openai_api_key": ["OPENAI_API_KEY"],
    "anthropic_api_key": ["ANTHROPIC_API_KEY"],
    "gemini_api_key": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    "openrouter_api_key": ["OPENROUTER_API_KEY"],
    "groq_api_key": ["GROQ_API_KEY"],
}


def tool_search_path():
    """PATH string used to resolve tool binaries, TOOLS/bin first."""
    prefix = [d for d in TOOL_PATH_DIRS if os.path.isdir(d)]
    return os.pathsep.join(prefix + [os.environ.get("PATH", "")])


def which_tool(name):
    """shutil.which but against the tool search path (TOOLS/bin included),
    so availability checks match what the scanner will actually run."""
    return shutil.which(name, path=tool_search_path())


_SECRET_RE = re.compile(r"\{secret:([A-Za-z0-9_]+)\}")


def _all_secrets(cfg):
    secrets = dict(cfg.get("secrets") or {})
    if cfg.get("github_token"):
        secrets.setdefault("github_token", cfg["github_token"])
    return secrets


def substitute_placeholders(command, target, out_dir, cfg):
    """Expand the placeholders a module command may contain. Every value
    is shell-quoted. Supported: {target} {output_dir} {github_token}
    {secret:NAME} {seclists} {fuzzing_templates} {tools_dir}."""
    secrets = _all_secrets(cfg)
    cmd = (command
           .replace("{target}", shlex.quote(target))
           .replace("{output_dir}", shlex.quote(out_dir))
           .replace("{github_token}", shlex.quote(secrets.get("github_token", "")))
           .replace("{seclists}", shlex.quote(SECLISTS_DIR))
           .replace("{fuzzing_templates}", shlex.quote(FUZZING_TEMPLATES_DIR))
           .replace("{tools_dir}", shlex.quote(TOOLS_DIR)))
    cmd = _SECRET_RE.sub(lambda m: shlex.quote(secrets.get(m.group(1), "")), cmd)
    return cmd


def _required_secret_missing(command, cfg):
    """Return the name of a secret a command needs but which is unset, or
    None. Used to skip (not silently fail) a module that needs a token."""
    secrets = _all_secrets(cfg)
    if "{github_token}" in command and not secrets.get("github_token"):
        return "github_token"
    for name in _SECRET_RE.findall(command):
        if not secrets.get(name):
            return name
    return None


def build_tool_env():
    """Environment for every shelled-out security tool: TOOLS/bin on PATH
    plus any configured secrets exported as the env vars those tools read.
    """
    env = dict(os.environ)
    existing = env.get("PATH", "")
    prefix = os.pathsep.join([d for d in TOOL_PATH_DIRS if os.path.isdir(d)])
    env["PATH"] = (prefix + os.pathsep + existing) if prefix else existing
    env.setdefault("GOROOT", os.path.join(TOOLS_DIR, "sdk", "go"))
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    secrets = dict(cfg.get("secrets") or {})
    # Legacy top-level github_token stays authoritative if present.
    if cfg.get("github_token"):
        secrets.setdefault("github_token", cfg["github_token"])
    for name, value in secrets.items():
        if not value:
            continue
        for var in SECRET_ENV_ALIASES.get(name, [name.upper()]):
            env[var] = value
    return env

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")
CORS(app)

lock = threading.RLock()
db = DatabaseManager()
decision_tree = AttackDecisionTree()
scheduler = ScheduleManager()
os.makedirs(REPORTS_DIR, exist_ok=True)

state = {
    "status": "idle",
    "logs": [],
    "target": "None",
    "subdomains": [],
    "live_hosts": [],
    "vulnerabilities": [],
    "exploit_chains": [],
    "risk_score": 0.0,
    "findings": 0,
    "current_module": None,
    "scan_dir": None,
    "pgid": None,
    "stop_flag": False,
    "skip_flag": False,
    "ports": [],
    "autopilot_handoff": [],
    "autopilot_suggestion": "",
    "deltas": None,
    "verified_leads": [],
    "verifying": False,
}

# Hard per-module runtime cap so a single tool (e.g. a JS secrets scan over
# hundreds of scripts) can't stall the whole pipeline for hours. Overridable
# with AIR_MODULE_TIMEOUT (seconds). Skipping/stopping still work instantly.
MODULE_MAX_RUNTIME_SECONDS = int(os.environ.get("AIR_MODULE_TIMEOUT", "420"))

# Which module is the preferred producer of each shared pipeline file. Drives
# dependency auto-enable: a tool that `needs` one of these files pulls in the
# matching producer (transitively), so any tool can be run on its own and still
# get real input instead of just the bare target.
FILE_DEFAULT_PRODUCER = {
    "subdomains.txt": "Subfinder",
    "live.txt": "HTTP Probe",
    "urls.txt": "URL Collection",
    "js.txt": "JS Collection",
    "ports.txt": "Port Scan (naabu)",
    "gf_xss.txt": "GF Classify", "gf_sqli.txt": "GF Classify", "gf_ssti.txt": "GF Classify",
    "gf_rce.txt": "GF Classify", "gf_lfi.txt": "GF Classify", "gf_redirect.txt": "GF Classify",
    "api_urls.txt": "API Endpoints (filter)",
    "exposed_files.txt": "Sensitive Files Probe",
}


def resolve_dependencies(selected_names, all_tools):
    """Expand a set of tool names to include every prerequisite producer its
    members need (transitively)."""
    by_name = {t["name"]: t for t in all_tools}
    chosen = set()

    def add(name):
        if name in chosen or name not in by_name:
            return
        chosen.add(name)
        for f in (by_name[name].get("needs") or []):
            producer = FILE_DEFAULT_PRODUCER.get(f)
            if producer and producer in by_name:
                add(producer)

    for n in selected_names:
        add(n)
    return chosen


def order_tools(tool_names, all_tools):
    """Order tools so producers run before consumers (by dependency depth,
    tie-broken by registry order). Cycle-safe."""
    by_name = {t["name"]: t for t in all_tools}
    reg_index = {t["name"]: i for i, t in enumerate(all_tools)}
    memo = {}

    def level(name, stack):
        if name in memo:
            return memo[name]
        t = by_name.get(name)
        if not t or not t.get("needs") or name in stack:
            memo[name] = 0
            return 0
        lv = 0
        for f in (t.get("needs") or []):
            p = FILE_DEFAULT_PRODUCER.get(f)
            if p and p in by_name and p != name:
                lv = max(lv, 1 + level(p, stack | {name}))
        memo[name] = lv
        return lv

    return sorted(tool_names, key=lambda n: (level(n, set()), reg_index.get(n, 9999)))

TARGET_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-_.]{0,251}[A-Za-z0-9])?$")

DEFAULT_CONFIG = {
    "github_token": "",
    # llama3.1 (8B) is a reasonable default on 16GB+ machines. On
    # constrained hardware (~8GB RAM), use a smaller model such as
    # llama3.2:3b or qwen2.5:3b — see README's Configuration section.
    "ollama_host": "http://localhost:11434",
    # qwen3.5:2b is the recommended balance of speed + accuracy on
    # constrained hardware (~8GB RAM) — see README's Configuration
    # section. Change freely if your machine can handle more.
    "ollama_model": "qwen3.5:2b",
    "ollama_provider": "ollama",
    "openai_base_url": "https://api.openai.com/v1",
    "openai_api_key": "",
    # Findings notifications (fire-and-forget hunting). Discord/Slack webhook
    # URL and/or Telegram bot token + chat id. Empty = notifications off.
    "notify_webhook": "",
    "notify_telegram_token": "",
    "notify_telegram_chat": "",
    # Auto-verify autopilot leads (OOB confirmation via interactsh) when a run finishes.
    "verify_leads_auto": True,
    "ollama_num_predict": 4096,
    "ollama_num_ctx": 4096,
    "ollama_temperature": 0.4,
    # Retrieval-augmented grounding: injects short reference notes and
    # possibly-related CVEs into the AI's context BEFORE it answers,
    # rather than relying on the model to decide to look things up
    # (small local models are unreliable at agentic tool-calling).
    # Both fail gracefully to "no extra context" if chromadb isn't
    # installed or the network is unreachable.
    "rag_enabled": True,
    "cve_lookup_enabled": True,
    # Named API tokens / secrets the modules use. Edited from the
    # Settings > Tokens & Secrets panel. Values are written to the
    # local config.json only, never logged or sent anywhere. Each is
    # exported to the env var(s) its tool reads (see SECRET_ENV_ALIASES)
    # and is also available in any command as {secret:NAME}.
    "secrets": {},
}

# Tokens surfaced in the UI by default (even before a value is set), so
# the user has an obvious place to paste each one. Free-form names are
# allowed too.
KNOWN_SECRETS = [
    {"name": "github_token", "label": "GitHub Token",
     "hint": "github-subdomains, git-hound, gau GitHub source", "placeholder": "ghp_..."},
    {"name": "chaos_api_key", "label": "Chaos API Key",
     "hint": "chaos (ProjectDiscovery subdomain dataset)", "placeholder": "..."},
    {"name": "shodan_api_key", "label": "Shodan API Key",
     "hint": "uncover (-e shodan)", "placeholder": "..."},
    {"name": "censys_api_id", "label": "Censys API ID",
     "hint": "uncover (-e censys)", "placeholder": "..."},
    {"name": "censys_api_secret", "label": "Censys API Secret",
     "hint": "uncover (-e censys)", "placeholder": "..."},
    {"name": "virustotal_api_key", "label": "VirusTotal API Key",
     "hint": "passive DNS / subdomain sources", "placeholder": "..."},
    {"name": "securitytrails_api_key", "label": "SecurityTrails API Key",
     "hint": "passive subdomain sources", "placeholder": "..."},
    {"name": "openai_api_key", "label": "OpenAI API Key",
     "hint": "AI chat — OpenAI (GPT) provider", "placeholder": "sk-..."},
    {"name": "anthropic_api_key", "label": "Anthropic API Key",
     "hint": "AI chat — Claude provider", "placeholder": "sk-ant-..."},
    {"name": "gemini_api_key", "label": "Google Gemini API Key",
     "hint": "AI chat — Gemini provider", "placeholder": "AIza..."},
    {"name": "openrouter_api_key", "label": "OpenRouter API Key",
     "hint": "AI chat — one key for GPT, Claude & Gemini", "placeholder": "sk-or-..."},
    {"name": "groq_api_key", "label": "Groq API Key",
     "hint": "AI chat — Groq (fast free Llama/Mixtral)", "placeholder": "gsk_..."},
]

# Per-TARGET chat memory. Each target the operator scans gets its own
# conversation so suggestions/context don't bleed between engagements; a new
# target starts fresh, and any target's chat can be exported. All AI providers
# share the same per-target memory (switching provider keeps the thread).
chat_sessions = {}            # target -> [ {"role","content"}, ... ]
chat_meta = {"active": "general"}


def _active_target():
    return chat_meta["active"]


def _chat_session():
    return chat_sessions.setdefault(chat_meta["active"], [])


def _switch_chat_target(target):
    """Point chat memory at a target (creating a fresh thread the first time)."""
    t = target if (target and target != "None") else "general"
    chat_meta["active"] = t
    chat_sessions.setdefault(t, [])
    return t

# Per-user UI customization overrides (in-memory; persisted via agent_actions)
ui_state = {
    "tab_labels": {},
    "brand_name": "A · I · R",
    "brand_subtitle": "Unified Platform",
    "css_overrides": {},
}


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                cfg = json.load(f)
            merged = {**DEFAULT_CONFIG, **cfg}
            return merged
        except Exception:
            return dict(DEFAULT_CONFIG)
    return dict(DEFAULT_CONFIG)


def save_config(cfg):
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=4)


def load_tools():
    if os.path.exists(TOOLS_FILE):
        with open(TOOLS_FILE, "r") as f:
            return json.load(f).get("tools", [])
    return []


def save_tools(tools_list):
    with open(TOOLS_FILE, "w") as f:
        json.dump({"tools": tools_list}, f, indent=4)


# Strip ANSI colour / cursor / OSC escape sequences and carriage-return
# progress spam so the live terminal and saved results stay clean text.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_SPINNER_RE = re.compile(r"[⠀-⣿▏▎▍▌▋▊▉█░▒▓]")


def sanitize_line(text):
    """Clean a single output line: drop ANSI escapes, collapse carriage-return
    overwrites (progress bars) to the final segment, strip spinner glyphs."""
    if not text:
        return text
    if "\r" in text:
        text = text.split("\r")[-1]
    text = _ANSI_RE.sub("", text)
    text = _SPINNER_RE.sub("", text)
    return text.rstrip()


def log(line):
    line = sanitize_line(line)
    with lock:
        state["logs"].append(f"[{time.strftime('%H:%M:%S')}] {line}")
        # Bound the in-memory log so a long scan doesn't grow unbounded.
        if len(state["logs"]) > 5000:
            state["logs"] = state["logs"][-3000:]


# --------------------------------------------------------------------------
# PTY-backed command execution
# --------------------------------------------------------------------------
def run_in_pty(cmd):
    import pty

    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
    except Exception:
        pass

    proc = subprocess.Popen(
        cmd,
        shell=True,
        executable="/bin/bash",
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=os.setsid,
        close_fds=True,
        cwd=SCANS_DIR,
        env=build_tool_env(),
    )
    os.close(slave_fd)

    with lock:
        state["pgid"] = proc.pid

    start_time = time.time()
    buf = b""
    try:
        while True:
            with lock:
                stop = state["stop_flag"]
                skip = state["skip_flag"]
            elapsed = time.time() - start_time
            timed_out = elapsed > MODULE_MAX_RUNTIME_SECONDS
            if stop or skip or timed_out:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if skip and not stop:
                    with lock:
                        state["skip_flag"] = False  # one skip = one tool
                    log("[!] Skipped current module by user — moving to the next.")
                elif timed_out and not stop:
                    log(f"[!] Module hit the {MODULE_MAX_RUNTIME_SECONDS}s time limit — "
                        f"terminated, moving to the next. (Raise AIR_MODULE_TIMEOUT to allow longer.)")
                break
            try:
                ready, _, _ = select.select([master_fd], [], [], 0.5)
            except OSError:
                break
            if master_fd in ready:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    data = b""
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode("utf-8", errors="replace").rstrip("\r")
                    if text:
                        log(text)
            if proc.poll() is not None:
                try:
                    while True:
                        data = os.read(master_fd, 4096)
                        if not data:
                            break
                        buf += data
                except OSError:
                    pass
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    if buf:
        text = buf.decode("utf-8", errors="replace").rstrip("\r")
        if text:
            log(text)

    proc.wait()
    with lock:
        state["pgid"] = None
    return proc.returncode


# --------------------------------------------------------------------------
# General-purpose embedded terminal (Dashboard tab)
#
# Reuses the same PTY-streaming approach as the scan pipeline above, but
# with its own isolated state so ad-hoc commands (installing a tool,
# checking a version, a quick one-off) never interleave with scan logs.
#
# Deliberately NOT a full interactive TTY: there's no stdin channel back
# into the running process, so commands that need interactive input —
# most notably `sudo` prompting for a password — will hang until they
# time out rather than actually prompt you. This mirrors the same
# trust boundary as the rest of AIR (single-user, localhost-bound) and
# is documented in the UI rather than silently broken. For anything
# needing `sudo`, configure passwordless sudo for specific commands on
# your own machine, or run it in a real terminal instead.
# --------------------------------------------------------------------------
terminal_lock = threading.Lock()
terminal_state = {
    "running": False,
    "logs": [],
    "exit_code": None,
    "pgid": None,
    "stop_flag": False,
    "command": "",
}

TERMINAL_MAX_RUNTIME_SECONDS = 600  # hard cap so a stuck command can't run forever unattended


def _terminal_log(line):
    line = sanitize_line(line)
    with terminal_lock:
        terminal_state["logs"].append(f"[{time.strftime('%H:%M:%S')}] {line}")
        if len(terminal_state["logs"]) > 2000:
            terminal_state["logs"] = terminal_state["logs"][-1500:]


def run_terminal_command(cmd):
    import pty

    with terminal_lock:
        if terminal_state["running"]:
            return
        terminal_state["running"] = True
        terminal_state["exit_code"] = None
        terminal_state["stop_flag"] = False
        terminal_state["command"] = cmd
        terminal_state["logs"] = []

    _terminal_log(f"$ {cmd}")

    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
    except Exception:
        pass

    proc = subprocess.Popen(
        cmd,
        shell=True,
        executable="/bin/bash",
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=os.setsid,
        close_fds=True,
        cwd=SCANS_DIR,
        env=build_tool_env(),
    )
    os.close(slave_fd)

    with terminal_lock:
        terminal_state["pgid"] = proc.pid

    start_time = time.time()
    buf = b""
    try:
        while True:
            with terminal_lock:
                stop = terminal_state["stop_flag"]
            if stop or (time.time() - start_time) > TERMINAL_MAX_RUNTIME_SECONDS:
                if not stop:
                    _terminal_log(f"[!] Command exceeded {TERMINAL_MAX_RUNTIME_SECONDS}s limit — terminating.")
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            try:
                ready, _, _ = select.select([master_fd], [], [], 0.5)
            except OSError:
                break
            if master_fd in ready:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    data = b""
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode("utf-8", errors="replace").rstrip("\r")
                    if text:
                        _terminal_log(text)
            if proc.poll() is not None:
                try:
                    while True:
                        data = os.read(master_fd, 4096)
                        if not data:
                            break
                        buf += data
                except OSError:
                    pass
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    if buf:
        text = buf.decode("utf-8", errors="replace").rstrip("\r")
        if text:
            _terminal_log(text)

    proc.wait()
    with terminal_lock:
        terminal_state["pgid"] = None
        terminal_state["running"] = False
        terminal_state["exit_code"] = proc.returncode
    _terminal_log(f"[exit code: {proc.returncode}]")


@app.route("/api/terminal/run", methods=["POST"])
def terminal_run():
    with terminal_lock:
        if terminal_state["running"]:
            return jsonify({"ok": False, "error": "A terminal command is already running."}), 400
    data = request.json or {}
    cmd = (data.get("command") or "").strip()
    if not cmd or len(cmd) > 2000:
        return jsonify({"ok": False, "error": "Command must be 1-2000 characters."}), 400
    threading.Thread(target=run_terminal_command, args=(cmd,), daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/terminal/stop", methods=["POST"])
def terminal_stop():
    with terminal_lock:
        if not terminal_state["running"]:
            return jsonify({"ok": True, "status": "not_running"})
        terminal_state["stop_flag"] = True
    return jsonify({"ok": True, "status": "stopping"})


@app.route("/api/terminal/status", methods=["GET"])
def terminal_status():
    since = request.args.get("since", default=0, type=int)
    with terminal_lock:
        logs_slice = terminal_state["logs"][since:]
        return jsonify({
            "running": terminal_state["running"],
            "logs": logs_slice,
            "log_count": len(terminal_state["logs"]),
            "exit_code": terminal_state["exit_code"],
            "command": terminal_state["command"],
        })


# Shell keywords, builtins and ubiquitous coreutils that are never the
# "real" tool a module depends on — so availability checks don't flag a
# `while`/`for`/`tee` as a missing binary.
_SHELL_NOISE = {
    "cat", "echo", "sort", "sudo", "grep", "sed", "jq", "awk", "cut", "tr",
    "head", "tail", "tee", "wc", "curl", "wget", "xargs", "uniq", "printf",
    "while", "for", "do", "done", "if", "then", "else", "fi", "read", "exit",
    "true", "false", "test", "set", "cd", "mkdir", "rm", "cp", "mv", "ls",
    "touch", "export", "eval", "exec", "time", "timeout", "tar", "unzip",
}


# Keywords that introduce a command but are not themselves binaries —
# stripped from the front of a segment so `do gf ...` yields `gf`.
_LEAD_KEYWORDS = {"do", "then", "else", "elif", "!"}
# Command wrappers: strip the wrapper AND its leading option flags / numeric
# args, so `timeout -k 5 240 arjun ...` yields `arjun`, not a false miss.
_PREFIX_WRAPPERS = {"sudo", "nohup", "env", "command", "exec", "eval", "time",
                    "timeout", "stdbuf", "nice", "ionice", "xargs"}
# Segments that begin with these are shell control constructs, not a
# command invocation — skipped whole (e.g. `for p in xss sqli`).
_SKIP_SEGMENT_HEADS = {"for", "while", "until", "if", "case", "select",
                       "test", "[", "[[", "exit", "return", "done", "fi",
                       "esac", "in"}
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DUR_RE = re.compile(r"^\d+[smhd]?$")


def _split_segments(cmd):
    """Split a command into pipeline/sequence segments, respecting quotes so a
    `|` inside a quoted regex does not create a bogus segment."""
    segs, cur, q, i, n = [], [], None, 0, len(cmd)
    while i < n:
        c = cmd[i]
        if q:
            cur.append(c)
            if c == q:
                q = None
        elif c in "'\"":
            q = c; cur.append(c)
        elif c in "|;&\n`()":
            segs.append("".join(cur)); cur = []
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return segs


def _candidate_binaries(cmd):
    """The distinct external-tool binary names a command line depends on,
    with shell syntax, keywords, variable assignments, env prefixes and
    command wrappers (timeout/sudo/env/xargs…) filtered out. Quote-aware."""
    heads = []
    for seg in _split_segments(cmd):
        seg = seg.strip().lstrip("({ \t")
        if not seg or seg.startswith("$"):
            continue
        try:
            words = shlex.split(seg, comments=False)
        except ValueError:
            words = seg.split()
        # strip leading env assignments, keywords and wrappers (+ their flags)
        changed = True
        while words and changed:
            changed = False
            w = words[0]
            if _ASSIGN_RE.match(w):
                words = words[1:]; changed = True; continue
            if w in _LEAD_KEYWORDS or w in _PREFIX_WRAPPERS:
                words = words[1:]
                while words and (words[0].startswith("-") or _DUR_RE.match(words[0])):
                    words = words[1:]
                changed = True; continue
        if not words:
            continue
        head = words[0].strip("(){}<>!$ \t")
        if not head or head in _SHELL_NOISE or head in _SKIP_SEGMENT_HEADS:
            continue
        if "=" in head or head.startswith("[") or head.startswith("-"):
            continue
        if not re.match(r"^[A-Za-z][A-Za-z0-9_.\-/]*$", head):
            continue
        if head not in heads:
            heads.append(head)
    return heads


def binary_missing(cmd):
    heads = _candidate_binaries(cmd)
    if not heads:
        return False
    # A module is only "missing" if NONE of its real tools resolve.
    return all(which_tool(h) is None for h in heads)


def _tool_binaries(cmd):
    """Extract the distinct binary names a tool's command line depends
    on, so the UI can show per-tool install status before a scan ever
    runs — turning a silent mid-scan failure into an actionable,
    visible checklist.
    """
    # If we can't confidently identify any real binary, report none (treat as
    # available) rather than emitting a garbage token as a false "missing".
    return _candidate_binaries(cmd)


@app.route("/api/tools/availability", methods=["GET"])
def tools_availability():
    """Reports which tools' underlying binaries are actually installed
    on this machine, so 'this module doesn't work' becomes a clear,
    fixable checklist instead of a silent mid-scan failure.
    """
    tools = load_tools()
    report = []
    for tool in tools:
        binaries = _tool_binaries(tool["command"])
        missing = [b for b in binaries if which_tool(b) is None]
        report.append({
            "name": tool["name"],
            "category": tool.get("category", "Custom"),
            "enabled": tool.get("enabled", False),
            "binaries": binaries,
            "missing": missing,
            "available": len(missing) == 0,
        })
    return jsonify({"ok": True, "tools": report})


# --------------------------------------------------------------------------
# Findings / correlation parsing
# --------------------------------------------------------------------------
def _parse_outputs(out_dir, target):
    subs = set()
    # subdomains.txt is the unified file every subdomain module appends to
    # (via `anew`); the rest are legacy per-tool filenames kept for back-compat.
    for fname in ("subdomains.txt", "subfinder.txt", "sublist3r.txt", "assetfinder.txt", "findomain.txt", "crtsh.txt", "github-subdomains.txt"):
        fpath = os.path.join(out_dir, fname)
        if os.path.exists(fpath):
            with open(fpath, "r", errors="replace") as f:
                subs.update(l.strip() for l in f if l.strip())
    if subs:
        with lock:
            state["subdomains"] = sorted(subs)

    live_file = os.path.join(out_dir, "live.txt")
    if os.path.exists(live_file):
        with open(live_file, "r", errors="replace") as f:
            hosts = [l.strip() for l in f if l.strip()]
        with lock:
            state["live_hosts"] = hosts

    ports_file = os.path.join(out_dir, "ports.txt")
    if os.path.exists(ports_file):
        with open(ports_file, "r", errors="replace") as f:
            ports = [l.strip() for l in f if l.strip()]
        with lock:
            state["ports"] = sorted(set(ports))

    vulnerabilities = []

    subzy_file = os.path.join(out_dir, "subzy_takeover.txt")
    if not os.path.exists(subzy_file):
        subzy_file = os.path.join(out_dir, "subzy_results.txt")
    if os.path.exists(subzy_file):
        with open(subzy_file, "r", errors="replace") as f:
            content = f.read()
        if "VULNERABLE" in content.upper():
            vulnerabilities.append(
                {
                    "target": target,
                    "template_id": "subdomain-takeover",
                    "severity": "HIGH",
                    "info": "Subdomain takeover candidate identified via Subzy",
                }
            )

    dirsearch_file = os.path.join(out_dir, "dirsearch.txt")
    if os.path.exists(dirsearch_file):
        with open(dirsearch_file, "r", errors="replace") as f:
            for line in f:
                low = line.lower()
                if any(tok in low for tok in (".env", ".git", "config.php", "backup", ".sql", ".bak")):
                    vulnerabilities.append(
                        {
                            "target": target,
                            "template_id": "exposed-file",
                            "severity": "HIGH",
                            "matched": line.strip(),
                            "info": "Potentially sensitive file/path exposed",
                        }
                    )

    nuclei_file = os.path.join(out_dir, "nuclei_results.json")
    if not os.path.exists(nuclei_file):
        nuclei_file = os.path.join(out_dir, "nuclei_cves.txt")
    if os.path.exists(nuclei_file):
        with open(nuclei_file, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    vulnerabilities.append(
                        {
                            "target": item.get("host", target),
                            "template_id": item.get("template-id", "nuclei-finding"),
                            "severity": item.get("info", {}).get("severity", "info").upper(),
                            "matched": item.get("matched-at", ""),
                            "info": item.get("info", {}).get("name", "Nuclei finding"),
                        }
                    )
                except json.JSONDecodeError:
                    sev = "INFO"
                    for s in ("critical", "high", "medium", "low"):
                        if f"[{s}]" in line.lower():
                            sev = s.upper()
                            break
                    vulnerabilities.append(
                        {"target": target, "template_id": "nuclei-finding", "severity": sev, "info": line}
                    )

    with lock:
        state["vulnerabilities"] = vulnerabilities
        state["findings"] = len(vulnerabilities)
        state["exploit_chains"] = decision_tree.evaluate(state["subdomains"], state["live_hosts"], vulnerabilities)
        state["risk_score"] = decision_tree.risk_score(state["subdomains"], state["live_hosts"], vulnerabilities)


def _execute_module(tool, target, out_dir, cfg):
    """Run a single module into out_dir: placeholder substitution, token
    + binary skip checks, PTY execution, then parse outputs. Returns
    'ran', 'skipped' or 'error'. Shared by the normal pipeline and
    Autopilot so both behave identically per module."""
    cmd = substitute_placeholders(tool["command"], target, out_dir, cfg)

    missing_secret = _required_secret_missing(tool["command"], cfg)
    if missing_secret:
        log(f"[!] Skipping {tool['name']} — no '{missing_secret}' token configured "
            f"(set one in Settings > Tokens & Secrets).")
        return "skipped"

    log("")
    _cat = tool.get("category", "Custom")
    log(f"[+] Executing module: {tool['name']}  ·  {_cat}")
    log(f"    $ {cmd}")

    if binary_missing(cmd):
        missing_bins = [b for b in _tool_binaries(tool["command"]) if which_tool(b) is None]
        log(f"[!] Skipping {tool['name']} — missing binary(ies): {', '.join(missing_bins)}. "
            f"Check Modules > Availability.")
        return "skipped"

    status = "ran"
    try:
        rc = run_in_pty(cmd)
        if rc == 0:
            log(f"[+] {tool['name']} finished (exit 0).")
        else:
            log(f"[-] {tool['name']} exited with code {rc}.")
    except Exception as e:
        log(f"[!] Critical error running {tool['name']}: {e}")
        status = "error"

    _parse_outputs(out_dir, target)
    return status


def run_pipeline(target, selected_tools):
    with lock:
        state.update(
            {
                "status": "running",
                "logs": [],
                "target": target,
                "subdomains": [],
                "live_hosts": [],
                "ports": [],
                "vulnerabilities": [],
                "exploit_chains": [],
                "risk_score": 0.0,
                "findings": 0,
                "stop_flag": False,
                "skip_flag": False,
                "deltas": None, "verified_leads": [],
            }
        )

    _switch_chat_target(target)   # per-target chat memory for manual scans too
    log(f"Initializing pipeline for target: {target}")

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(SCANS_DIR, f"{target}_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    with lock:
        state["scan_dir"] = out_dir

    cfg = load_config()
    all_tools = load_tools()
    by_name = {t["name"]: t for t in all_tools}
    if not selected_tools:
        # Empty list = all enabled modules (used by scheduler / API with no
        # explicit choice). Autopilot does NOT come through here.
        chosen = {t["name"] for t in all_tools if t.get("enabled")}
    else:
        # Explicit selection is authoritative. Auto-include each tool's
        # prerequisite producers (transitively) so a tool that needs
        # subdomains.txt / live.txt / urls.txt etc. gets real input instead
        # of only the bare target — toggle one tool, its chain comes along.
        chosen = resolve_dependencies(set(selected_tools), all_tools)
        added = chosen - set(selected_tools)
        if added:
            log(f"[deps] Auto-enabled prerequisite module(s): {', '.join(sorted(added))}")
    # Order so producers always run before the tools that consume their files.
    ordered = order_tools(chosen, all_tools)
    tools_to_run = [by_name[n] for n in ordered if n in by_name]

    if not tools_to_run:
        log("No active modules selected — nothing to run.")

    for tool in tools_to_run:
        with lock:
            if state["stop_flag"]:
                log("Pipeline forcefully terminated by user.")
                break
            state["current_module"] = tool["name"]
        _execute_module(tool, target, out_dir, cfg)
        # Refresh live counts (subdomains / live hosts) after each module so
        # the dashboard stats climb during the scan, not only at the end.
        try:
            _parse_outputs(out_dir, target)
        except Exception:
            pass

    with lock:
        finished_clean = not state["stop_flag"]
        state["current_module"] = None

    if finished_clean:
        _persist_scan(target, out_dir)
        log("[+] Scan cycle completed successfully.")
        with lock:
            state["status"] = "completed"
    else:
        with lock:
            state["status"] = "stopped"


def _persist_scan(target, out_dir):
    """Correlate findings and save the scan to history. Does not change
    run status, so a multi-target Autopilot batch can persist each
    target while the batch as a whole stays 'running'."""
    log("")
    log("[+] Aggregating output artifacts & correlating findings...")
    _parse_outputs(out_dir, target)
    # Diff against the previous scan of this target BEFORE saving the new one.
    deltas = _compute_deltas(target)
    with lock:
        state["deltas"] = deltas
    if deltas.get("first_scan"):
        log("[Δ] First scan of this target — baseline captured.")
    else:
        ns, nl, nf = len(deltas["new_subdomains"]), len(deltas["new_live_hosts"]), len(deltas["new_findings"])
        log(f"[Δ] New since last scan — subdomains:{ns} live:{nl} findings:{nf}")
        for s in deltas["new_subdomains"][:15]:
            log(f"      + sub  {s}")
        for f in deltas["new_findings"][:15]:
            log(f"      + find {f}")
    with lock:
        chains = state["exploit_chains"]
        summary = {
            "out_dir": out_dir,
            "subdomains_count": len(state["subdomains"]),
            "live_hosts_count": len(state["live_hosts"]),
            "findings_count": state["findings"],
            "risk_score": state["risk_score"],
        }
        full_snapshot = {
            "target": target,
            "subdomains": state["subdomains"],
            "live_hosts": state["live_hosts"],
            "vulnerabilities": state["vulnerabilities"],
            "exploit_chains": state["exploit_chains"],
            "risk_score": state["risk_score"],
        }
    if chains:
        log(f"[!] {len(chains)} correlated exploit chain(s) identified — see Exploit Chains tab.")
    try:
        db.save_scan(target, summary, full_snapshot)
    except Exception as e:
        log(f"[!] Warning: failed to persist scan to database: {e}")
    return len(chains)


# --------------------------------------------------------------------------
# Autopilot — adaptive, evidence-driven module chaining
# --------------------------------------------------------------------------
# Phase 1 always runs: map the surface. Phase 2 modules only fire when
# phase 1 produced evidence they'd act on (a clue → the matching tool),
# so a single domain expands into exactly the right chain.
AUTOPILOT_PHASE1 = [
    "Subfinder", "CRT.sh", "HTTP Probe", "Tech Fingerprint",
    "Port Scan (naabu)", "URL Collection", "GF Classify", "JS Collection", "Nuclei",
]


def _file_has_lines(out_dir, name):
    p = os.path.join(out_dir, name)
    try:
        return os.path.getsize(p) > 0
    except OSError:
        return False


def _file_text(out_dir, name):
    try:
        with open(os.path.join(out_dir, name), "r", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def _autopilot_phase2(out_dir):
    """Inspect phase-1 artifacts and return the ordered list of follow-up
    module names the evidence justifies, with a short reason for each."""
    plan = []  # (module_name, reason)

    def add(name, reason):
        if name not in [p[0] for p in plan]:
            plan.append((name, reason))

    # gf-classified parameter candidates -> the matching injection tool
    if _file_has_lines(out_dir, "gf_xss.txt"):
        add("Dalfox XSS", "reflected/XSS-candidate parameters found")
        add("XSStrike", "XSS-candidate parameters found")
    if _file_has_lines(out_dir, "gf_sqli.txt"):
        add("SQLi (sqlmap)", "SQLi-candidate parameters found")
    if _file_has_lines(out_dir, "gf_ssti.txt"):
        add("SSTI (SSTImap)", "template-injection-candidate parameters found")
    if _file_has_lines(out_dir, "gf_rce.txt"):
        add("Command Injection (commix)", "command-injection-candidate parameters found")
    if _file_has_lines(out_dir, "gf_lfi.txt"):
        add("LFI (lfimap)", "LFI-candidate parameters found")
    if _file_has_lines(out_dir, "gf_redirect.txt"):
        add("Open Redirect (Oralyzer)", "open-redirect-candidate parameters found")

    # JS surface -> secrets + endpoint extraction
    if _file_has_lines(out_dir, "js.txt"):
        add("JS Secrets", "JavaScript files discovered")
        add("JS Endpoints", "JavaScript files discovered")

    # Any crawled URLs -> DAST + CRLF fuzzing
    if _file_has_lines(out_dir, "urls.txt"):
        add("Nuclei DAST", "crawled URL corpus available for DAST fuzzing")
        add("CRLF (crlfuzz)", "crawled URL corpus available")

    # GraphQL detected anywhere -> API testing
    corpus = (_file_text(out_dir, "fingerprint.txt") + _file_text(out_dir, "urls.txt")).lower()
    if "graphql" in corpus:
        add("GraphQL Fingerprint", "GraphQL endpoint signal detected")
        add("GraphQL Schema", "GraphQL endpoint signal detected")

    # Open ports -> service/version + TLS detail
    if _file_has_lines(out_dir, "ports.txt"):
        add("Service/Version (nmap)", "open ports found — fingerprint services")
        add("TLS Inspect (tlsx)", "hosts up — inspect TLS certs / SANs")
    # Subdomains -> takeover check
    if _file_has_lines(out_dir, "subdomains.txt"):
        add("Subdomain Takeover (subzy)", "subdomains enumerated — check for takeover")

    # CMS signal -> CMS-specific checks
    if any(cms in corpus for cms in ("wordpress", "wp-content", "drupal", "joomla")):
        add("CMS Detect (CMSeeK)", "CMS fingerprint detected")
    if "wordpress" in corpus or "wp-content" in corpus:
        add("WordPress (wpscan)", "WordPress detected — run wpscan")

    # Live hosts present -> breadth checks that apply to any web host
    if _file_has_lines(out_dir, "live.txt"):
        add("Content Discovery", "live hosts to brute-force for hidden paths")
        add("CORS (Corsy)", "live hosts to test for CORS misconfig")
        add("Exposed .git", "live hosts to test for exposed .git")
        add("403 Bypass (nomore403)", "live hosts to test for 403 bypass")
        add("Request Smuggling (smuggler)", "live hosts to test for request smuggling")

    return plan


AUTOPILOT_ADVISOR_PROMPT = AUTHORIZED_CONTEXT + """

You are AIR's Autopilot Advisor. A fully-automated recon pass just finished on the operator's authorized \
target. Using ONLY the recon facts provided (subdomains, live hosts, open ports, URLs, findings, ranked \
leads), produce a tight, PRIORITIZED plan for manual bug-bounty testing — exactly where to dig first and why. \
Be concrete and hunter-minded: name the specific hosts / endpoints / parameters, the vuln classes worth \
trying on each, and the precise next step (Burp Repeater, a payload, a tool). No fluff, no disclaimers, no \
restating the whole dataset. Output short markdown: a ranked '## Top leads' list (each line: `target → test → \
why`), then optional '## Quick wins' and '## Deeper digs'. If recon is thin, name the ONE recon step that \
unlocks the most and stop."""


def _pick_autopilot_ai(cfg):
    """Choose the best-suited, actually-configured AI for Autopilot's advisor.
    Explicit config override wins; otherwise prefer providers whose key is set,
    in a quality/reliability order (Gemini first — free, fast, verified)."""
    if cfg.get("autopilot_provider"):
        return cfg["autopilot_provider"], (cfg.get("autopilot_model") or cfg.get("ollama_model") or "")
    secrets = cfg.get("secrets") or {}
    prefs = [
        ("gemini", "gemini-3.5-flash-lite", "gemini_api_key"),
        ("openai", "gpt-4o-mini", "openai_api_key"),
        ("openrouter", "google/gemini-2.0-flash-exp:free", "openrouter_api_key"),
        ("anthropic", "claude-3-5-haiku-latest", "anthropic_api_key"),
    ]
    for prov, model, keyname in prefs:
        if secrets.get(keyname) or cfg.get(keyname):
            return prov, model
    return "ollama", cfg.get("ollama_model", "llama3")


def _notify(title, lines):
    """Send a notification to the configured Discord/Slack webhook and/or
    Telegram. No-op if nothing is configured. Never raises."""
    cfg = load_config()
    body = title + "\n" + "\n".join(lines) if lines else title
    body = body[:1800]
    hook = (cfg.get("notify_webhook") or "").strip()
    sent = False
    if hook:
        try:
            # Discord uses "content", Slack uses "text" — send both; each ignores the other.
            data = json.dumps({"content": body, "text": body}).encode("utf-8")
            req = urllib.request.Request(hook, data=data,
                                         headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=12)
            sent = True
        except Exception as e:
            log(f"[notify] webhook failed: {e}")
    tok = (cfg.get("notify_telegram_token") or "").strip()
    chat = (cfg.get("notify_telegram_chat") or "").strip()
    if tok and chat:
        try:
            import urllib.parse
            url = (f"https://api.telegram.org/bot{tok}/sendMessage?"
                   + urllib.parse.urlencode({"chat_id": chat, "text": body}))
            urllib.request.urlopen(url, timeout=12)
            sent = True
        except Exception as e:
            log(f"[notify] telegram failed: {e}")
    return sent


def _compute_deltas(target):
    """Diff the CURRENT in-memory results against this target's most recent
    PRIOR saved scan, so a re-run surfaces only what's new. Call before saving."""
    prev = None
    try:
        for s in db.list_scans(limit=300):
            if s.get("target") == target:
                prev = db.get_scan(s["id"])
                break
    except Exception:
        prev = None
    with lock:
        cur_subs = set(state["subdomains"])
        cur_live = set(state["live_hosts"])
        cur_find = set(v.get("info", "") for v in state["vulnerabilities"] if v.get("info"))
    if not prev:
        return {"first_scan": True, "new_subdomains": [], "new_live_hosts": [], "new_findings": []}
    pd = prev.get("data") or {}
    psubs = set(pd.get("subdomains", []))
    plive = set(pd.get("live_hosts", []))
    pfind = set(v.get("info", "") for v in pd.get("vulnerabilities", []) if v.get("info"))
    return {
        "first_scan": False,
        "new_subdomains": sorted(cur_subs - psubs),
        "new_live_hosts": sorted(cur_live - plive),
        "new_findings": sorted(cur_find - pfind),
    }


def _host_from_entry(entry):
    """Normalise a scope entry to a bare, scannable hostname — or None.
    Turns 'https://app.example.com/v2' -> 'app.example.com', '*.example.com'
    -> 'example.com', and rejects junk tokens like 'web'/'api' (no dot)."""
    e = (entry or "").strip()
    if not e:
        return None
    e = re.sub(r"^[A-Za-z][A-Za-z0-9+.\-]*://", "", e)   # strip scheme
    e = e.split("/")[0].split("?")[0].split("#")[0]        # strip path/query/frag
    e = e.split("@")[-1]                                    # strip creds
    e = e.split(":")[0]                                     # strip port
    e = e.replace("*.", "").strip().strip(".").lower()
    if "." in e and TARGET_RE.match(e):
        return e
    return None


def _inscope_targets():
    """Clean, deduped list of in-scope hostnames, with out-of-scope removed."""
    sc = scope_guard.get_scope()
    deny = set(h for h in (_host_from_entry(d) for d in sc.get("deny", [])) if h)
    out = []
    for a in sc.get("allow", []):
        h = _host_from_entry(a)
        if h and h not in deny and h not in out:
            out.append(h)
    return out


_TOOL_MATCH_STOPWORDS = {"scan", "run", "only", "just", "the", "and", "test", "on", "for", "do"}


def _match_tool_names(names, all_tools):
    """Map loose tool references ('naabu', 'port scan') to exact module names."""
    if not names:
        return []
    exact = [t["name"] for t in all_tools]
    exact_lower = {n.lower(): n for n in exact}
    out = []
    for raw in names:
        n = (raw or "").strip()
        if not n or n.lower() in _TOOL_MATCH_STOPWORDS:
            continue
        if n in exact:
            if n not in out:
                out.append(n)
            continue
        nl = n.lower()
        hit = exact_lower.get(nl)
        if not hit:
            for name in exact:
                low = name.lower()
                if (nl in low or low in nl) and len(nl) >= 3:
                    hit = name
                    break
        if hit and hit not in out:
            out.append(hit)
    return out


def _run_constrained(targets, tool_names):
    """Run ONLY the requested modules (plus their prerequisites) across the
    given targets — used when the operator says 'run only naabu on X'."""
    for t in targets:
        with lock:
            if state.get("stop_flag"):
                break
        try:
            run_pipeline(t, tool_names)
        except Exception as e:
            log(f"[AP] Error on {t}: {e}")


AUTOPILOT_COMMANDER_PROMPT = AUTHORIZED_CONTEXT + """

You are Autopilot — AIR's conversational hunting commander. The operator talks to you in plain English. You \
decide what they want and reply. You must respond with ONLY a single JSON object, no prose, no markdown fences:

{"intent":"chat","reply":"<your helpful, friendly reply>"}
  → Use for greetings, questions, planning, or anything that is NOT an explicit command to begin. Reply like a \
    sharp bug-bounty teammate. NEVER start a scan here.

{"intent":"attack","targets":["example.com", ...],"use_scope":false,"tools":[],"reply":"<short confirmation>"}
  → Use ONLY when the operator clearly tells you to begin (attack / scan / hunt / recon / launch / start / go / \
    fire on <domain>). Put the explicit target domains in "targets". If they say to use their in-scope list / \
    scope / "everything in scope", set "use_scope": true and leave "targets": [].
  → "tools": if the operator restricts the run to specific modules ("run ONLY naabu", "just do subdomain enum", \
    "only port scan", "nuclei only"), put the matching module names here (choose from AVAILABLE MODULES below, \
    exact names). If they want the normal full adaptive hunt, leave "tools": [] (empty).

Rules: a plain 'hi', a question, or a vague remark is intent "chat" — do not attack. Only extract real domains \
the operator actually names. When they say "only"/"just"/"nothing else", honor it strictly via "tools". Keep \
replies concise. Output just the JSON object."""


_AP_ATTACK_WORDS = ("attack", "scan", "hunt", "recon", "launch", "start", "pwn",
                    "enumerate", "fire", "go hunt", "begin")


def _autopilot_intent_fallback(msg):
    """Heuristic intent when the AI is unavailable: only 'attack' on an explicit
    command word + a real domain or a scope reference; otherwise a friendly chat."""
    low = msg.lower()
    wants_scope = any(k in low for k in ("in-scope", "in scope", "scope list",
                                         "everything in scope", "my scope", "all scope",
                                         "inscope"))
    doms = [d for d in re.findall(r"\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+\b", low)
            if _host_from_entry(d)]
    commanded = any(w in low for w in _AP_ATTACK_WORDS)
    # If they said "only"/"just", pass the message words as tool candidates so
    # the matcher can restrict the run (e.g. "run only naabu" -> naabu).
    tools = low.split() if any(k in low for k in ("only", "just", "nothing else")) else []
    if commanded and (doms or wants_scope):
        return "attack", doms, wants_scope, "On it — launching.", tools
    if any(g in low for g in ("hi", "hey", "hello", "yo", "sup")) and len(low) < 12:
        return "chat", [], False, ("Hey! I'm Autopilot. Name a target and tell me to go "
                                   "(e.g. \"attack example.com\"), or say \"run my in-scope list\"."), []
    return "chat", [], False, ("Tell me what to hit and I'll run the full recon→exploit chain — "
                               "e.g. \"hunt example.com\" or \"run my in-scope list\". "
                               "Ask me anything else too; I only start when you say so."), []


def _autopilot_advise(target, out_dir):
    """After an autopilot pass, ask the chosen AI for a prioritized manual-
    testing plan. Stored on state + appended to the target's chat memory."""
    cfg = load_config()
    prov_name, model = _pick_autopilot_ai(cfg)
    try:
        provider = get_provider(prov_name, cfg)
    except Exception:
        return
    with lock:
        subs = state["subdomains"][:40]
        live = state["live_hosts"][:40]
        ports = state.get("ports", [])[:40]
        vulns = state["vulnerabilities"][:25]
        handoff = state.get("autopilot_handoff", [])[:20]
    parts = [f"Target: {target}",
             f"Subdomains ({len(subs)}): " + (", ".join(subs) or "none"),
             f"Live hosts ({len(live)}): " + (", ".join(live) or "none"),
             f"Open ports ({len(ports)}): " + (", ".join(ports) or "none")]
    if vulns:
        parts.append("Findings:\n" + "\n".join(f"- [{v.get('severity','INFO')}] {v.get('info','')}" for v in vulns))
    if handoff:
        parts.append("Ranked leads:\n" + "\n".join(f"- [P{h.get('priority')}] {h.get('url')} — {h.get('why')}" for h in handoff))
    context = "\n".join(parts)
    messages = [{"role": "system", "content": AUTOPILOT_ADVISOR_PROMPT},
                {"role": "user", "content": context}]
    full = ""
    try:
        for chunk in provider.chat_stream(messages, model, options={"num_predict": 1400, "num_ctx": 8192, "temperature": 0.3}):
            if not chunk.get("ok"):
                break
            if chunk.get("delta"):
                full += chunk["delta"]
            if chunk.get("done"):
                break
    except Exception:
        full = ""
    full = full.strip()
    if full:
        with lock:
            state["autopilot_suggestion"] = full
        _chat_session().append({"role": "assistant",
                                "content": f"**🤖 Autopilot Advisor — {target}** _(via {prov_name})_\n\n" + full})
        log(f"[AP] AI advisor plan ready via {prov_name} — see the Autopilot panel / AI Assistant.")
    else:
        log(f"[AP] AI advisor ({prov_name}) returned nothing — check the key in Settings.")


def _autopilot_notify(target):
    """Push a notification summarizing the highest-value leads + what's new,
    so the operator can fire-and-forget. No-op if no channel configured."""
    with lock:
        handoff = state.get("autopilot_handoff", [])
        deltas = state.get("deltas") or {}
        nsub = len(state["subdomains"])
        nlive = len(state["live_hosts"])
        nfind = state["findings"]
    top = [h for h in handoff if h.get("priority") == 1][:6]
    lines = [f"Surface: {nsub} subs · {nlive} live · {nfind} findings"]
    if not deltas.get("first_scan"):
        lines.append(f"New since last: +{len(deltas.get('new_subdomains',[]))} subs, "
                     f"+{len(deltas.get('new_findings',[]))} findings")
    if top:
        lines.append("Top leads:")
        lines += [f"• [{h.get('tag','?')}] {h.get('url')}" for h in top]
    else:
        lines.append("No P1 leads — surface mapped, see handoff.")
    if _notify(f"🤖 AIR Autopilot finished: {target}", lines):
        log("[notify] Sent autopilot summary notification.")


def _autopilot_one(target, cfg, tools_by_name):
    """Run the full adaptive chain for one in-scope target and persist it."""
    _switch_chat_target(target)   # each target gets its own fresh chat memory
    with lock:
        state.update({
            "status": "running", "logs": state.get("logs", []), "target": target,
            "subdomains": [], "live_hosts": [], "ports": [], "vulnerabilities": [],
            "exploit_chains": [], "risk_score": 0.0, "findings": 0,
            "stop_flag": False, "skip_flag": False, "autopilot_suggestion": "", "deltas": None, "verified_leads": [],
        })
    log("")
    log(f"========== AUTOPILOT: {target} ==========")
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(SCANS_DIR, f"{target}_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    with lock:
        state["scan_dir"] = out_dir

    # Phase 1 — map the surface. Add token-gated passive sources if keys exist.
    phase1 = list(AUTOPILOT_PHASE1)
    if _all_secrets(cfg).get("chaos_api_key"):
        phase1.insert(1, "Chaos")
    if _all_secrets(cfg).get("github_token"):
        phase1.insert(1, "GitHub-Subdomains")
    log(f"[AP] Phase 1 — surface mapping ({len(phase1)} modules).")
    for name in phase1:
        with lock:
            if state["stop_flag"]:
                return out_dir, True
            state["current_module"] = f"AP:{name}"
        tool = tools_by_name.get(name)
        if tool:
            _execute_module(tool, target, out_dir, cfg)

    # Phase 2 — adaptive: only what the evidence justifies.
    plan = _autopilot_phase2(out_dir)
    if not plan:
        log("[AP] Phase 2 — no follow-up clues found; surface mapping only.")
    else:
        log(f"[AP] Phase 2 — {len(plan)} follow-up module(s) selected from clues:")
        for name, reason in plan:
            log(f"      • {name}  ←  {reason}")
    for name, reason in plan:
        with lock:
            if state["stop_flag"]:
                return out_dir, True
            state["current_module"] = f"AP:{name}"
        tool = tools_by_name.get(name)
        if tool:
            log("")
            log(f"[AP] Chaining '{name}' — {reason}")
            _execute_module(tool, target, out_dir, cfg)

    _build_manual_handoff(target, out_dir)
    _persist_scan(target, out_dir)
    if load_config().get("verify_leads_auto", True):
        verify_leads()   # OOB-confirm the leads before we hand them over
    _autopilot_advise(target, out_dir)
    _autopilot_notify(target)
    log(f"[AP] Autopilot finished for {target}.")
    return out_dir, state.get("stop_flag", False)


# ==========================================================================
# OOB engine + lead verifier — turn "candidate" leads into Confirmed / Likely
# / False with evidence. interactsh gives out-of-band proof for blind bugs.
# ==========================================================================
_VERIFY_SSL = ssl.create_default_context()
_VERIFY_SSL.check_hostname = False
_VERIFY_SSL.verify_mode = ssl.CERT_NONE
_SQL_ERRORS = ("sql syntax", "mysql_fetch", "you have an error in your sql",
               "ora-0", "oracle error", "sqlite", "unclosed quotation", "pg::",
               "postgresql", "sqlstate", "odbc", "warning: mysql", "mysqli")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _vhttp(url, method="GET", data=None, headers=None, follow=False, timeout=8):
    """Minimal HTTP probe for verification. Returns (status, headers, body) or
    (None, {}, '')."""
    h = {"User-Agent": "Mozilla/5.0 (AIR-Verifier)", "Accept": "*/*"}
    h.update(headers or {})
    if isinstance(data, str):
        data = data.encode()
    handlers = [urllib.request.HTTPSHandler(context=_VERIFY_SSL)]
    if not follow:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    try:
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        r = opener.open(req, timeout=timeout)
        return r.getcode(), dict(r.headers), r.read(300000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(300000).decode("utf-8", "replace") if e.fp else ""
        except Exception:
            body = ""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None, {}, ""


def _marker(prefix="air"):
    return prefix + hashlib.sha1(os.urandom(16)).hexdigest()[:8]


def _inject_params(url, value, cap=3):
    """Yield variants of url with one query param replaced by `value`."""
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    out = []
    for i in range(len(qs)):
        if i >= cap:
            break
        nq = list(qs)
        nq[i] = (qs[i][0], value)
        out.append(urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(nq))))
    return out


def _append_params(url, raw_suffix, cap=3):
    """Yield variants with `raw_suffix` (already URL-encoded) appended to one
    param's existing value — used for blind boolean-diff tests."""
    p = urllib.parse.urlparse(url)
    pairs = p.query.split("&") if p.query else []
    out = []
    for i in range(min(len(pairs), cap)):
        np = list(pairs)
        np[i] = pairs[i] + raw_suffix
        out.append(urllib.parse.urlunparse(p._replace(query="&".join(np))))
    return out


class InteractshSession:
    """Runs interactsh-client, exposes an OOB payload domain, and lets callers
    check whether a unique marker triggered a DNS/HTTP callback."""

    def __init__(self):
        self.proc = None
        self.domain = None
        self.outfile = None
        self.errfile = None

    def start(self, timeout=12):
        if which_tool("interactsh-client") is None:
            return None
        try:
            self.outfile = os.path.join(SCANS_DIR, f".itsh_{os.getpid()}_{int(time.time())}.jsonl")
            self.errfile = self.outfile + ".err"
            ef = open(self.errfile, "w")
            self.proc = subprocess.Popen(
                ["interactsh-client", "-json", "-o", self.outfile, "-n", "1"],
                stdout=ef, stderr=ef, env=build_tool_env(), cwd=SCANS_DIR,
            )
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    txt = open(self.errfile).read()
                except Exception:
                    txt = ""
                m = re.search(r"([a-z0-9]{20,}\.oast\.[a-z]+)", sanitize_line(txt))
                if m:
                    self.domain = m.group(1)
                    break
                time.sleep(0.4)
        except Exception as e:
            log(f"[verify] interactsh failed to start: {e}")
            self.domain = None
        return self.domain

    def payload(self, marker):
        return f"{marker}.{self.domain}" if self.domain else None

    def hits_text(self):
        try:
            return open(self.outfile).read().lower()
        except Exception:
            return ""

    def stop(self):
        try:
            if self.proc:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=4)
                except Exception:
                    self.proc.kill()
        except Exception:
            pass
        for f in (self.outfile, self.errfile):
            try:
                if f and os.path.exists(f):
                    os.remove(f)
            except Exception:
                pass


def _verify_one(lead, itsh, oob):
    """Verify a single lead. Returns dict with verdict/evidence; registers an
    OOB marker in `oob` (marker->lead_id) for blind checks resolved later."""
    url = (lead.get("url") or "").strip()
    tag = (lead.get("tag") or "").lower()
    host = urllib.parse.urlparse(url).hostname
    if not host:
        return {"verdict": "skipped", "evidence": "no host in lead"}
    try:
        allowed, reason = scope_guard.check_target(host)
    except Exception:
        allowed = True
    if not allowed:
        return {"verdict": "skipped", "evidence": f"out of scope ({reason})"}

    # --- Reflection: XSS ---
    if tag == "xss":
        probe = _marker("aoz") + "\"'<x>"
        variants = _inject_params(url, probe)
        if not variants:
            return {"verdict": "unverified", "evidence": "no query param to inject"}
        reflected_enc = False
        for u in variants:
            _, _, body = _vhttp(u)
            if body and probe in body:
                return {"verdict": "confirmed", "evidence": "payload reflected UNENCODED in response (XSS)"}
            if body and probe.split("\"")[0] in body:
                reflected_enc = True
        return {"verdict": "likely", "evidence": "marker reflected (encoded) — try context breakout"} if reflected_enc \
            else {"verdict": "false", "evidence": "payload not reflected"}

    # --- SQLi: error-based, then blind boolean-diff (PortSwigger-style labs
    #     are usually NOT error-based, so absence of an error is NOT "false"). ---
    if tag == "sqli":
        for u in _inject_params(url, "1'\"") or [url]:
            _, _, body = _vhttp(u)
            low = (body or "").lower()
            if any(sig in low for sig in _SQL_ERRORS):
                return {"verdict": "likely", "evidence": "SQL error surfaced by a quote — confirm with sqlmap"}
        # blind boolean differential: TRUE vs FALSE condition appended to the value
        base = _append_params(url, "")
        true_u = _append_params(url, "'+AND+'1'%3d'1")   # ...' AND '1'='1
        false_u = _append_params(url, "'+AND+'1'%3d'2")  # ...' AND '1'='2
        for i in range(min(len(base), len(true_u), len(false_u))):
            _, _, b0 = _vhttp(base[i]); _, _, bt = _vhttp(true_u[i]); _, _, bf = _vhttp(false_u[i])
            lb, lt, lf = len(b0 or ""), len(bt or ""), len(bf or "")
            # TRUE ~ baseline, FALSE clearly diverges = classic blind SQLi signal
            if lb and lf and abs(lt - lb) < max(40, lb * 0.02) and abs(lf - lb) > max(60, lb * 0.05):
                return {"verdict": "likely", "evidence": "blind boolean SQLi signal (TRUE≈baseline, FALSE differs) — confirm with sqlmap"}
        return {"verdict": "unverified", "evidence": "no error/boolean signal — may still be blind/time-based; run sqlmap"}

    # --- Math-eval: SSTI ---
    if tag == "ssti":
        for payload, want in (("{{7*7}}", "49"), ("${7*7}", "49"), ("<%= 7*7 %>", "49")):
            for u in _inject_params(url, payload) or []:
                _, _, body = _vhttp(u)
                if body and want in body and payload not in body:
                    return {"verdict": "confirmed", "evidence": f"template evaluated {payload} -> {want} (SSTI)"}
        return {"verdict": "false", "evidence": "template expression not evaluated"}

    # --- File-read: LFI ---
    if tag == "lfi":
        for payload in ("../../../../../../etc/passwd", "/etc/passwd", "....//....//....//etc/passwd"):
            for u in _inject_params(url, payload) or []:
                _, _, body = _vhttp(u)
                if body and re.search(r"root:.*:0:0:", body):
                    return {"verdict": "confirmed", "evidence": "read /etc/passwd (LFI/path traversal)"}
        return {"verdict": "false", "evidence": "no /etc/passwd contents returned"}

    # --- Header-follow + OOB: Open Redirect ---
    if tag == "redirect":
        mk = _marker("aor")
        payloads = [itsh.payload(mk) and f"https://{itsh.payload(mk)}/", "https://example.com/air-redir"]
        for pl in filter(None, payloads):
            for u in _inject_params(url, pl) or []:
                code, hdrs, _ = _vhttp(u)
                loc = (hdrs.get("Location") or hdrs.get("location") or "")
                if code and 300 <= code < 400 and ("example.com/air-redir" in loc or (itsh.domain and itsh.domain in loc)):
                    return {"verdict": "confirmed", "evidence": f"redirects to attacker URL via Location: {loc[:80]}"}
        if itsh.domain:
            oob[mk] = lead.get("url")
            return {"verdict": "likely", "evidence": "payload sent — awaiting OOB callback"}
        return {"verdict": "false", "evidence": "no attacker-controlled redirect"}

    # --- OOB: RCE (curl callback) ---
    if tag == "rce":
        if not itsh.domain:
            return {"verdict": "unverified", "evidence": "OOB unavailable (interactsh not running)"}
        mk = _marker("arce")
        pl = itsh.payload(mk)
        for val in (f";curl http://{pl}/;", f"|curl http://{pl}/", f"$(curl http://{pl}/)", f"`curl http://{pl}/`"):
            for u in _inject_params(url, val) or []:
                _vhttp(u)
        oob[mk] = lead.get("url")
        return {"verdict": "likely", "evidence": "command payloads sent — awaiting OOB callback"}

    # --- Direct GET + signature: exposed source / secrets ---
    if tag == "secrets":
        code, _, body = _vhttp(url)
        low = (body or "").lower()
        if code == 200 and ("[core]" in low or "ref:" in low or "aws_" in low or "secret" in low or "private_key" in low or "password" in low):
            return {"verdict": "confirmed", "evidence": f"HTTP 200 with sensitive content at {urllib.parse.urlparse(url).path}"}
        if code == 200 and body:
            return {"verdict": "likely", "evidence": "path returns 200 — review contents"}
        return {"verdict": "false", "evidence": f"path not accessible (HTTP {code})"}

    # --- Introspection: GraphQL ---
    if tag == "graphql":
        q = '{"query":"query{__schema{queryType{name} types{name}}}"}'
        code, _, body = _vhttp(url, method="POST", data=q, headers={"Content-Type": "application/json"})
        if body and ("__schema" in body or "queryType" in body or '"types"' in body):
            return {"verdict": "confirmed", "evidence": "GraphQL introspection is ENABLED"}
        return {"verdict": "false", "evidence": "introspection disabled or not GraphQL"}

    return {"verdict": "unverified", "evidence": f"no verifier for '{tag}'"}


def verify_leads(leads=None, cap=25):
    """Actively verify handoff leads; OOB-confirm blind ones via interactsh.
    Stores results on state['verified_leads'] and notifies on confirmations."""
    with lock:
        if state.get("verifying"):
            return state.get("verified_leads", [])
        leads = list(leads if leads is not None else state.get("autopilot_handoff", []))
        state["verifying"] = True
    leads = leads[:cap]
    results = []
    itsh = InteractshSession()
    domain = itsh.start()
    log("")
    log(f"[verify] Verifying {len(leads)} lead(s)" + (f" — OOB via {domain}" if domain else " — OOB unavailable (no interactsh)"))
    oob = {}
    try:
        for lead in leads:
            res = _verify_one(lead, itsh, oob)
            merged = {**lead, **res}
            results.append(merged)
            with lock:
                state["verified_leads"] = list(results)
        # resolve OOB callbacks
        if domain and oob:
            log(f"[verify] Waiting for OOB callbacks on {len(oob)} blind lead(s)…")
            time.sleep(13)
            hits = itsh.hits_text()
            for r in results:
                for mk, u in oob.items():
                    if u == r.get("url") and mk.lower() in hits:
                        r["verdict"] = "confirmed"
                        r["oob"] = True
                        r["evidence"] = f"OUT-OF-BAND callback received ({mk}.{domain}) — blind bug CONFIRMED"
    finally:
        itsh.stop()
        with lock:
            state["verified_leads"] = list(results)
            state["verifying"] = False
    conf = [r for r in results if r.get("verdict") == "confirmed"]
    likely = [r for r in results if r.get("verdict") == "likely"]
    log(f"[verify] Done — {len(conf)} CONFIRMED, {len(likely)} likely, {len(results)} checked.")
    for r in conf:
        log(f"      ✓ CONFIRMED [{r.get('tag')}] {r.get('url')} — {r.get('evidence')}")
    if conf:
        _notify(f"✅ AIR verified {len(conf)} CONFIRMED finding(s)",
                [f"[{r.get('tag')}] {r.get('url')}" for r in conf[:8]])
    return results


def _build_manual_handoff(target, out_dir):
    """Rank the most promising leads for hands-on testing (Burp / Chrome)
    so Autopilot ends by telling you exactly where to dig, not just
    dumping raw tool output. Stored on state + written to handoff.txt."""
    leads = []  # (priority, url, why, tag)

    def add_lines(name, why, prio, tag, cap=25):
        for line in _file_text(out_dir, name).splitlines():
            u = line.strip()
            if u.startswith("http"):
                leads.append((prio, u, why, tag))
                cap -= 1
                if cap <= 0:
                    break

    # Confirmed/parameter leads first (highest signal), then surface.
    # tag → bug class, drives the colored chip in the handoff UI.
    add_lines("dalfox_xss.txt", "Dalfox flagged — verify XSS in Burp Repeater", 1, "XSS")
    add_lines("gf_sqli.txt", "SQLi-candidate param — test in Burp / sqlmap", 2, "SQLi")
    add_lines("gf_ssti.txt", "SSTI-candidate param — test template injection", 2, "SSTI")
    add_lines("gf_rce.txt", "Command-injection-candidate param", 2, "RCE")
    add_lines("gf_lfi.txt", "LFI-candidate param — test path traversal", 2, "LFI")
    add_lines("gf_redirect.txt", "Open-redirect-candidate param", 3, "Redirect")
    add_lines("gf_xss.txt", "XSS-candidate param — try manual payloads", 3, "XSS")
    add_lines("git_exposed.txt", "Exposed .git — dump & review source", 1, "Secrets")
    # GraphQL endpoints from the crawl
    for line in _file_text(out_dir, "urls.txt").splitlines():
        if "graphql" in line.lower() and line.strip().startswith("http"):
            leads.append((1, line.strip(), "GraphQL endpoint — introspect in Burp/GraphQL tooling", "GraphQL"))

    # Dedup by (URL, vuln-class) — a single URL can be injectable in more than
    # one class (e.g. ?productId= is SQLi while ?term= on the same URL is XSS),
    # so we keep a lead per class and verify each independently.
    best = {}
    for prio, url, why, tag in leads:
        key = (url, tag)
        if key not in best or prio < best[key][0]:
            best[key] = (prio, why, tag)
    ranked = sorted(([p, u, w, t] for (u, _t), (p, w, t) in best.items()), key=lambda r: r[0])[:50]

    handoff = [{"url": u, "why": w, "priority": p, "tag": t} for p, u, w, t in ranked]
    with lock:
        state["autopilot_handoff"] = handoff
    try:
        with open(os.path.join(out_dir, "handoff.txt"), "w") as f:
            f.write(f"# Manual-testing handoff for {target}\n")
            f.write("# Priority 1 = highest. Open these in Burp / Chrome.\n\n")
            for h in handoff:
                f.write(f"[P{h['priority']}] {h['url']}\n      {h['why']}\n")
    except OSError:
        pass
    if handoff:
        log("")
        log(f"[AP] Manual-testing handoff — top {len(handoff)} lead(s) ready "
            f"(see Autopilot panel / handoff.txt):")
        for h in handoff[:8]:
            log(f"      [P{h['priority']}] {h['url']}  — {h['why']}")
    return handoff


def run_autopilot(targets):
    """Entry point: run the adaptive chain over one or more in-scope
    targets, sequentially. Scope Guard is enforced per target — an
    out-of-scope domain is skipped, not scanned, and never aborts the
    batch."""
    cfg = load_config()
    tools_by_name = {t["name"]: t for t in load_tools()}
    with lock:
        state.update({"status": "running", "logs": [], "stop_flag": False, "autopilot_handoff": []})

    log(f"[AP] Autopilot batch starting — {len(targets)} target(s).")
    scanned = 0
    for target in targets:
        with lock:
            if state["stop_flag"]:
                log("[AP] Batch stopped by user.")
                break
        allowed, reason = scope_guard.check_target(target)
        if not allowed:
            log(f"[AP] SKIP {target} — out of scope ({reason}).")
            continue
        try:
            _autopilot_one(target, cfg, tools_by_name)
            scanned += 1
        except Exception as e:
            log(f"[AP] Error on {target}: {e}")

    with lock:
        state["current_module"] = None
        state["status"] = "completed" if not state["stop_flag"] else "stopped"
    log(f"[AP] Autopilot batch complete — {scanned}/{len(targets)} target(s) scanned.")


# --------------------------------------------------------------------------
# Scheduler runner
# --------------------------------------------------------------------------
def _scheduler_loop():
    """Background thread that runs scheduled scans when due."""
    while True:
        try:
            for sched in scheduler.due():
                target = sched["target"]
                try:
                    tools = json.loads(sched.get("tools") or "[]")
                except Exception:
                    tools = []
                log(f"[scheduler] Running scheduled scan for {target}")
                try:
                    run_pipeline(target, tools)
                except Exception as e:
                    log(f"[scheduler] Error: {e}")
                scheduler.mark_ran(sched["id"], sched["interval_hours"])
        except Exception as e:
            log(f"[scheduler] Loop error: {e}")
        time.sleep(60)


threading.Thread(target=_scheduler_loop, daemon=True).start()


# --------------------------------------------------------------------------
# Routes — static
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/api/version", methods=["GET"])
def version():
    return jsonify({"build": BUILD_TAG})


@app.route("/api/health", methods=["GET"])
def health():
    cfg = load_config()
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    models = provider.list_models()
    return jsonify({
        "ok": True,
        "build": BUILD_TAG,
        "ai_provider": provider.name,
        "ai_reachable": len(models) > 0,
        "models": models,
    })


# --------------------------------------------------------------------------
# Routes — tool configuration
# --------------------------------------------------------------------------
@app.route("/api/tools", methods=["GET", "POST"])
def manage_tools():
    if request.method == "POST":
        save_tools(request.json.get("tools", []))
        return jsonify({"status": "success"})
    return jsonify({"tools": load_tools(), "producers": FILE_DEFAULT_PRODUCER})


@app.route("/api/tools/<int:idx>", methods=["PUT", "DELETE"])
def edit_tool(idx):
    tools = load_tools()
    if idx < 0 or idx >= len(tools):
        return jsonify({"error": "Module index out of range"}), 404

    if request.method == "DELETE":
        removed = tools.pop(idx)
        save_tools(tools)
        return jsonify({"status": "deleted", "tool": removed})

    data = request.json or {}
    name = (data.get("name") or "").strip()
    command = (data.get("command") or "").strip()
    if not name or not command:
        return jsonify({"error": "name and command are required"}), 400

    tools[idx] = {
        "name": name,
        "command": command,
        "enabled": bool(data.get("enabled", tools[idx].get("enabled", True))),
        "category": (data.get("category") or tools[idx].get("category") or "Custom").strip(),
        # Preserve dependency wiring across edits (was being wiped, which broke
        # selective runs). Default to standalone ([]) for new/custom tools.
        "needs": data.get("needs", tools[idx].get("needs") or []),
        "produces": data.get("produces", tools[idx].get("produces")),
    }
    save_tools(tools)
    return jsonify({"status": "updated", "tool": tools[idx]})


@app.route("/api/tools/check", methods=["POST"])
def check_binary():
    cmd = (request.json or {}).get("command", "")
    return jsonify({"missing": binary_missing(cmd) if cmd else True})


# --------------------------------------------------------------------------
# Routes — scan control
# --------------------------------------------------------------------------
@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    with lock:
        if state["status"] == "running":
            return jsonify({"error": "A scan is already running"}), 400

    data = request.json or {}
    target = (data.get("target") or "").strip()
    if not TARGET_RE.match(target):
        return jsonify({"error": "Invalid target. Use a plain hostname/domain, e.g. example.com"}), 400

    # Scope Guard: hard block, not a warning. The most common way
    # hunters get removed from a bounty program is scanning an
    # out-of-scope asset by mistake — this check runs before anything
    # else, and there is no bypass flag.
    allowed, reason = scope_guard.check_target(target)
    if not allowed:
        return jsonify({"error": f"Blocked by Scope Guard: {reason}"}), 403

    tools_selected = data.get("tools", [])
    threading.Thread(target=run_pipeline, args=(target, tools_selected), daemon=True).start()
    return jsonify({"status": "started"})


@app.route("/api/autopilot/start", methods=["POST"])
def autopilot_start():
    """Fully-unattended adaptive hunt. Enter one domain, a list, or send
    use_scope=true to run every in-scope domain from scope.json. Each
    target is scope-checked, surface-mapped, then chained into exactly
    the modules the evidence justifies, ending with a Burp handoff."""
    with lock:
        if state["status"] == "running":
            return jsonify({"error": "A scan is already running"}), 400

    data = request.json or {}
    targets = []
    if data.get("use_scope"):
        # Run the cleaned in-scope list (URLs → hostnames, wildcards stripped,
        # junk tokens and out-of-scope entries removed).
        targets = _inscope_targets()
    raw = data.get("targets") or ([data.get("target")] if data.get("target") else [])
    for t in raw:
        h = _host_from_entry(t) or ((t or "").strip() if TARGET_RE.match((t or "").strip()) else None)
        if h and h not in targets:
            targets.append(h)

    if not targets:
        if data.get("use_scope"):
            return jsonify({"error": "Your in-scope list has no valid domains. Add real hostnames "
                                     "(e.g. example.com) in the Scope box next to Autopilot."}), 400
        return jsonify({"error": "No valid target. Enter a domain like example.com, "
                                 "or use 'Run in-scope list'."}), 400

    threading.Thread(target=run_autopilot, args=(targets,), daemon=True).start()
    return jsonify({"status": "started", "targets": targets})


@app.route("/api/notify/test", methods=["POST"])
def notify_test():
    """Send a test notification to the configured channel(s)."""
    ok = _notify("✅ AIR notification test", ["If you can read this, notifications are wired up."])
    if ok:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "No channel configured, or the send failed. "
                    "Add a Discord/Slack webhook URL (or Telegram token + chat id) in Settings and save."})


@app.route("/api/verify/leads", methods=["POST"])
def verify_leads_route():
    """Run the OOB verifier over the current handoff leads (on demand)."""
    with lock:
        if state.get("verifying"):
            return jsonify({"ok": False, "error": "Verification already in progress."})
        leads = list(state.get("autopilot_handoff", []))
    if not leads:
        return jsonify({"ok": False, "error": "No leads to verify yet — run a scan or autopilot first."})
    threading.Thread(target=verify_leads, kwargs={"leads": leads}, daemon=True).start()
    return jsonify({"ok": True, "status": "verifying", "count": len(leads)})


@app.route("/api/autopilot/scope-preview", methods=["GET"])
def autopilot_scope_preview():
    """Show exactly which hostnames 'Run in-scope list' would hit."""
    return jsonify({"ok": True, "targets": _inscope_targets()})


@app.route("/api/autopilot/chat", methods=["POST"])
def autopilot_chat():
    """Chat-assisted autopilot: converse freely; only launch when the operator
    clearly commands an attack. Uses the best configured AI, with a safe
    keyword fallback if no AI is reachable."""
    data = request.json or {}
    msg = (data.get("message") or "").strip()
    if not msg:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg = load_config()
    all_tools = load_tools()
    prov_name, model = _pick_autopilot_ai(cfg)
    intent, targets, use_scope, reply, tools = None, [], False, None, []
    try:
        provider = get_provider(prov_name, cfg)
        module_list = "AVAILABLE MODULES (exact names):\n" + "\n".join(
            f"- {t['name']}" for t in all_tools)
        messages = [{"role": "system", "content": AUTOPILOT_COMMANDER_PROMPT + "\n\n" + module_list},
                    {"role": "user", "content": msg}]
        full = ""
        for chunk in provider.chat_stream(messages, model, options={"num_predict": 500, "temperature": 0.2}):
            if not chunk.get("ok"):
                break
            if chunk.get("delta"):
                full += chunk["delta"]
            if chunk.get("done"):
                break
        obj = _extract_json_object(full)
        if obj:
            intent = obj.get("intent", "chat")
            reply = obj.get("reply")
            targets = obj.get("targets") or []
            use_scope = bool(obj.get("use_scope"))
            tools = obj.get("tools") or []
    except Exception:
        pass

    if reply is None or intent is None:
        intent, targets, use_scope, reply, tools = _autopilot_intent_fallback(msg)

    if intent == "attack":
        tlist = _inscope_targets() if use_scope else []
        for t in targets:
            h = _host_from_entry(t) or ((t or "").strip() if TARGET_RE.match((t or "").strip()) else None)
            if h and h not in tlist:
                tlist.append(h)
        if not tlist:
            return jsonify({"ok": True, "intent": "chat",
                            "reply": (reply or "") + " — but I couldn't find a valid target. "
                            "Name a domain (example.com) or add some to your in-scope box."})
        with lock:
            if state["status"] == "running":
                return jsonify({"ok": True, "intent": "chat",
                                "reply": "A scan is already running — stop it before launching another."})
        matched = _match_tool_names(tools, all_tools)
        if matched:
            # Constrained run — ONLY the requested modules (+ their prerequisites).
            threading.Thread(target=_run_constrained, args=(tlist, matched), daemon=True).start()
            return jsonify({"ok": True, "intent": "attack", "targets": tlist, "tools": matched,
                            "reply": reply or ("🚀 Running only [" + ", ".join(matched) + "] on: " + ", ".join(tlist))})
        # Full adaptive hunt.
        threading.Thread(target=run_autopilot, args=(tlist,), daemon=True).start()
        return jsonify({"ok": True, "intent": "attack", "targets": tlist,
                        "reply": reply or ("🚀 Launching full autopilot on: " + ", ".join(tlist))})

    return jsonify({"ok": True, "intent": "chat", "reply": reply or "…"})


@app.route("/api/autopilot/handoff", methods=["GET"])
def autopilot_handoff():
    with lock:
        return jsonify({"ok": True, "handoff": state.get("autopilot_handoff", [])})


@app.route("/api/scope", methods=["GET"])
def get_scope_config():
    return jsonify({"ok": True, "scope": scope_guard.get_scope()})


@app.route("/api/scope", methods=["POST"])
def update_scope_config():
    data = request.json or {}
    try:
        scope = scope_guard.set_scope(
            enabled=data.get("enabled"),
            allow=data.get("allow"),
            deny=data.get("deny"),
        )
        return jsonify({"ok": True, "scope": scope})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/api/scope/check", methods=["GET"])
def check_scope():
    target = (request.args.get("target") or "").strip()
    allowed, reason = scope_guard.check_target(target)
    return jsonify({"ok": True, "allowed": allowed, "reason": reason})


@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    with lock:
        if state["status"] != "running":
            return jsonify({"status": "not_running"})
        state["stop_flag"] = True
        pgid = state["pgid"]
    if pgid:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    return jsonify({"status": "stopping"})


@app.route("/api/scan/skip", methods=["POST"])
def skip_module():
    """Skip only the currently running module and continue with the next —
    the scan is NOT stopped. Kills the current tool's process group."""
    with lock:
        if state["status"] != "running":
            return jsonify({"status": "not_running"})
        state["skip_flag"] = True
        pgid = state["pgid"]
        current = state.get("current_module")
    if pgid:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return jsonify({"status": "skipping", "module": current})


@app.route("/api/scan/status", methods=["GET"])
def get_status():
    since = request.args.get("since", default=0, type=int)
    with lock:
        logs_slice = state["logs"][since:]
        return jsonify(
            {
                "status": state["status"],
                "logs": logs_slice,
                "log_count": len(state["logs"]),
                "target": state["target"],
                "subdomains": state["subdomains"],
                "live_hosts": state["live_hosts"],
                "ports": state.get("ports", []),
                "vulnerabilities": state["vulnerabilities"],
                "exploit_chains": state["exploit_chains"],
                "risk_score": state["risk_score"],
                "findings": state["findings"],
                "current_module": state["current_module"],
                "autopilot_handoff": state.get("autopilot_handoff", []),
                "autopilot_suggestion": state.get("autopilot_suggestion", ""),
                "deltas": state.get("deltas"),
                "verified_leads": state.get("verified_leads", []),
                "verifying": state.get("verifying", False),
                "chat_target": _active_target(),
            }
        )


# --------------------------------------------------------------------------
# Routes — file-based history
# --------------------------------------------------------------------------
@app.route("/api/history", methods=["GET"])
def get_history():
    if not os.path.exists(SCANS_DIR):
        return jsonify({"scans": []})
    scans = [d for d in os.listdir(SCANS_DIR) if os.path.isdir(os.path.join(SCANS_DIR, d))]
    scans.sort(reverse=True)
    return jsonify({"scans": scans})


def _safe_scan_path(scan_name):
    path = os.path.abspath(os.path.join(SCANS_DIR, scan_name))
    # Boundary-safe containment check — see tests/test_path_safety.py
    # for why a plain path.startswith(SCANS_DIR) is unsafe.
    try:
        if os.path.commonpath([path, SCANS_DIR]) != SCANS_DIR:
            return None
    except ValueError:
        return None
    return path


@app.route("/api/history/<scan_name>", methods=["GET"])
def get_scan_files(scan_name):
    path = _safe_scan_path(scan_name)
    if not path or not os.path.exists(path):
        return jsonify({"files": []})
    files = sorted(f for f in os.listdir(path) if os.path.isfile(os.path.join(path, f)))
    return jsonify({"files": files})


@app.route("/api/history/<scan_name>/<file_name>", methods=["GET"])
def get_file_content(scan_name, file_name):
    path = _safe_scan_path(scan_name)
    if not path:
        return jsonify({"content": "Invalid scan session."}), 400
    fpath = os.path.abspath(os.path.join(path, file_name))
    try:
        contained = os.path.commonpath([fpath, path]) == path
    except ValueError:
        contained = False
    if not contained or not os.path.exists(fpath):
        return jsonify({"content": "File not found."}), 404
    with open(fpath, "r", errors="replace") as f:
        content = f.read()
    return jsonify({"content": content})


# --------------------------------------------------------------------------
# Routes — database-backed scan history
# --------------------------------------------------------------------------
@app.route("/api/db/scans", methods=["GET"])
def db_list_scans():
    return jsonify({"scans": db.list_scans()})


@app.route("/api/db/scans/<int:scan_id>", methods=["GET"])
def db_get_scan(scan_id):
    result = db.get_scan(scan_id)
    if not result:
        return jsonify({"error": "not found"}), 404
    return jsonify(result)


@app.route("/api/db/scans/compare", methods=["POST"])
def db_compare_scans():
    data = request.json or {}
    a_id = data.get("scan_id_a")
    b_id = data.get("scan_id_b")
    a = db.get_scan(a_id) if isinstance(a_id, int) else None
    b = db.get_scan(b_id) if isinstance(b_id, int) else None
    if not a or not b:
        return jsonify({"error": "scan_id_a and scan_id_b must be valid"}), 400
    a_vulns = {(v.get("template_id"), v.get("target")): v for v in a.get("data", {}).get("vulnerabilities", [])}
    b_vulns = {(v.get("template_id"), v.get("target")): v for v in b.get("data", {}).get("vulnerabilities", [])}
    added = [v for k, v in b_vulns.items() if k not in a_vulns]
    removed = [v for k, v in a_vulns.items() if k not in b_vulns]
    return jsonify({
        "scan_a": {"id": a["id"], "target": a["target"], "risk_score": a["risk_score"]},
        "scan_b": {"id": b["id"], "target": b["target"], "risk_score": b["risk_score"]},
        "added_findings": added,
        "removed_findings": removed,
        "risk_delta": round(b["risk_score"] - a["risk_score"], 2),
    })


@app.route("/api/db/search", methods=["GET"])
def db_search():
    """Full-text search across saved scans."""
    q = (request.args.get("q") or "").strip().lower()
    if not q:
        return jsonify({"results": []})
    out = []
    for s in db.list_scans(limit=200):
        target_hit = q in (s.get("target") or "").lower()
        finding_hit = False
        full = db.get_scan(s["id"])
        for v in (full or {}).get("data", {}).get("vulnerabilities", []):
            blob = " ".join(str(x) for x in v.values()).lower()
            if q in blob:
                finding_hit = True
                break
        if target_hit or finding_hit:
            out.append(s)
    return jsonify({"results": out})


# --------------------------------------------------------------------------
# Routes — settings
# --------------------------------------------------------------------------
@app.route("/api/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        cfg = load_config()
        data = request.json or {}
        for key in DEFAULT_CONFIG.keys():
            if key in data:
                cfg[key] = data[key]
        save_config(cfg)
        return jsonify({"status": "saved"})
    cfg = load_config()
    masked = dict(cfg)
    if masked.get("github_token"):
        masked["github_token"] = "•" * 8 + masked["github_token"][-4:]
        masked["github_token_set"] = True
    else:
        masked["github_token_set"] = False
        masked["github_token"] = ""
    if masked.get("openai_api_key"):
        masked["openai_api_key"] = "•" * 8 + masked["openai_api_key"][-4:]
        masked["openai_api_key_set"] = True
    else:
        masked["openai_api_key_set"] = False
        masked["openai_api_key"] = ""
    # Never ship raw secret values in the settings dump — the dedicated
    # /api/secrets endpoint returns masked entries instead.
    masked.pop("secrets", None)
    return jsonify(masked)


def _mask_secret(value):
    if not value:
        return ""
    if len(value) <= 6:
        return "•" * len(value)
    return "•" * 8 + value[-4:]


@app.route("/api/secrets", methods=["GET", "POST"])
def manage_secrets():
    """Named token store. GET returns every known + user-added token with
    its value masked and whether it is set. POST sets/updates one token.
    Raw values live only in backend/config.json on this machine."""
    cfg = load_config()
    secrets = _all_secrets(cfg)
    if request.method == "POST":
        data = request.json or {}
        name = (data.get("name") or "").strip()
        value = data.get("value")
        if not name or not re.match(r"^[A-Za-z0-9_]{2,64}$", name):
            return jsonify({"error": "Invalid token name (use letters, digits, underscore)."}), 400
        store = dict(cfg.get("secrets") or {})
        if value is None or value == "":
            return jsonify({"error": "Empty value — use DELETE to remove a token."}), 400
        store[name] = value
        cfg["secrets"] = store
        # Keep the legacy top-level github_token mirror in sync.
        if name == "github_token":
            cfg["github_token"] = value
        save_config(cfg)
        return jsonify({"status": "saved", "name": name})

    known_names = [k["name"] for k in KNOWN_SECRETS]
    meta = {k["name"]: k for k in KNOWN_SECRETS}
    out = []
    for name in known_names + [n for n in secrets if n not in known_names]:
        m = meta.get(name, {})
        val = secrets.get(name, "")
        out.append({
            "name": name,
            "label": m.get("label", name.replace("_", " ").title()),
            "hint": m.get("hint", "Custom token — use as {secret:%s}" % name),
            "placeholder": m.get("placeholder", "..."),
            "set": bool(val),
            "masked": _mask_secret(val),
            "env": SECRET_ENV_ALIASES.get(name, [name.upper()]),
            "known": name in meta,
        })
    return jsonify({"ok": True, "secrets": out})


@app.route("/api/secrets/<name>", methods=["DELETE"])
def delete_secret(name):
    cfg = load_config()
    store = dict(cfg.get("secrets") or {})
    removed = store.pop(name, None) is not None
    cfg["secrets"] = store
    if name == "github_token":
        cfg["github_token"] = ""
    save_config(cfg)
    return jsonify({"status": "deleted" if removed else "absent", "name": name})


# --------------------------------------------------------------------------
# Routes — AI Assistant
# --------------------------------------------------------------------------
@app.route("/api/ai/models", methods=["GET"])
def ai_models():
    cfg = load_config()
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    models = provider.list_models()
    return jsonify({"ok": True, "models": models, "provider": provider.name})


@app.route("/api/knowledge/search", methods=["GET"])
def knowledge_search():
    """Direct search against the local security knowledge base, for the
    Resources panel — independent of the chat flow."""
    query = (request.args.get("q") or "").strip()
    if not query or len(query) > 200:
        return jsonify({"ok": False, "error": "Query must be 1-200 characters."}), 400
    try:
        kb = get_knowledge_base()
        results = kb.search(query, top_k=5)
        return jsonify({"ok": True, "results": results, "backend": kb.backend_name()})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/threat-intel/cve", methods=["GET"])
def threat_intel_cve():
    """Direct CVE keyword lookup (NVD, cached), for the Resources panel."""
    keyword = (request.args.get("keyword") or "").strip()
    if not keyword or len(keyword) > 100:
        return jsonify({"ok": False, "error": "Keyword must be 1-100 characters."}), 400
    try:
        from threat_intel import lookup_cves
        results = lookup_cves(keyword, limit=10)
        return jsonify({"ok": True, "results": results})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/payloads", methods=["GET"])
def get_payloads():
    """Curated payload reference for the Resources tab's Payload
    Generator — filterable by vulnerability class, injection context,
    and tags (e.g. exclude 'script-tag' for '<script>-free XSS').
    """
    vuln_class = (request.args.get("class") or "").strip()
    if not vuln_class:
        return jsonify({"ok": True, "classes": payload_generator.VULN_CLASSES})

    context = request.args.get("context")
    exclude_tags = request.args.getlist("exclude_tag")
    include_tags = request.args.getlist("include_tag")

    results = payload_generator.get_payloads(
        vuln_class, context=context,
        exclude_tags=exclude_tags or None,
        include_tags=include_tags or None,
    )
    return jsonify({
        "ok": True,
        "class": vuln_class,
        "results": results,
        "contexts": payload_generator.list_contexts(vuln_class),
        "tags": payload_generator.list_tags(vuln_class),
    })


def _finding_key(finding):
    """Stable identity for a finding across repeated views of the same
    scan — a hash of host + template_id, since findings are re-parsed
    from raw tool output on each read rather than stored as fixed rows.
    """
    raw = f"{finding.get('host','')}|{finding.get('template_id','')}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


@app.route("/api/scans/<int:scan_id>/findings/tracker", methods=["GET"])
def get_findings_tracker(scan_id):
    """Bounty pipeline tracker: returns status/severity-override/notes
    for every finding in a scan that's been tagged at least once.
    Untagged findings simply don't appear (frontend treats them as
    status='new' by default).
    """
    trackers = db.get_finding_trackers(scan_id)
    return jsonify({"ok": True, "trackers": trackers})


@app.route("/api/scans/<int:scan_id>/findings/tracker", methods=["POST"])
def update_finding_tracker(scan_id):
    data = request.json or {}
    finding_key = (data.get("finding_key") or "").strip()
    if not finding_key:
        return jsonify({"ok": False, "error": "finding_key is required."}), 400

    status = data.get("status")
    if status is not None and status not in ("new", "pending", "reported", "duplicate", "not-applicable", "paid"):
        return jsonify({"ok": False, "error": "Invalid status value."}), 400

    severity_override = data.get("severity_override")
    if severity_override is not None and severity_override not in ("critical", "high", "medium", "low", "info", ""):
        return jsonify({"ok": False, "error": "Invalid severity value."}), 400

    notes = data.get("notes")
    if notes is not None and len(notes) > 5000:
        return jsonify({"ok": False, "error": "Notes must be under 5000 characters."}), 400

    try:
        result = db.set_finding_tracker(scan_id, finding_key, status=status, severity_override=severity_override, notes=notes)
        return jsonify({"ok": True, "tracker": result})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/pipeline/findings", methods=["GET"])
def pipeline_findings():
    """Cross-scan bounty pipeline view — every tagged finding across
    all scans, optionally filtered by status.
    """
    status = request.args.get("status")
    results = db.list_tracked_findings(status=status)
    return jsonify({"ok": True, "findings": results})


@app.route("/api/scans/<int:scan_id>/findings/<finding_key>/submission", methods=["GET"])
def finding_submission_report(scan_id, finding_key):
    """One-click submission-ready writeup for a single finding — the
    thing you'd actually paste into a H1/Bugcrowd report form, rather
    than the full multi-page scan report.
    """
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({"ok": False, "error": "Scan not found."}), 404

    vulns = scan["data"].get("vulnerabilities", [])
    finding = next((v for v in vulns if _finding_key(v) == finding_key), None)
    if not finding:
        return jsonify({"ok": False, "error": "Finding not found in this scan."}), 404

    tracker = db.get_finding_trackers(scan_id).get(finding_key, {})
    severity = tracker.get("severity_override") or finding.get("severity", "info")

    writeup = render_finding_submission(scan["target"], finding, severity, tracker.get("notes", ""))
    return jsonify({"ok": True, "writeup": writeup, "finding_key": finding_key})


def _scan_context_prompt():
    with lock:
        target = state["target"]
        subs = len(state["subdomains"])
        hosts = state["live_hosts"][:8]
        vulns = state["vulnerabilities"][:20]
        chains = state["exploit_chains"]
        risk = state["risk_score"]

    if target == "None":
        return "No scan has been run yet in this session. Answer generally, and suggest the user run a scan first if relevant."

    vuln_lines = "\n".join(
        f"- [{v.get('severity')}] {v.get('template_id')}: {v.get('info')}" for v in vulns
    ) or "- none recorded"
    chain_lines = "\n".join(f"- {c['chain_id']}: {c['title']} ({c['impact']})" for c in chains) or "- none"

    return (
        f"Scan context (target: {target}): {subs} subdomains, "
        f"live hosts sample: {', '.join(hosts) or 'none'}, risk {risk}/10.\n"
        f"Findings:\n{vuln_lines}\nExploit chains:\n{chain_lines}\n"
    )


# --------------------------------------------------------------------------
# Plain chat: a real cybersecurity / bug-bounty expert co-pilot.
#
# This is deliberately NOT routed through jarvis.build_messages(). Jarvis's
# prompt forces every reply into a strict JSON envelope so the app can turn
# it into a preview card — that's exactly right for Agent Mode, but it was
# previously also being used for ordinary conversation, which meant:
#   1) the model had to spend part of every reply satisfying JSON syntax
#      instead of just answering, which is slower and hurts answer quality
#      (especially on smaller local models), and
#   2) the raw streamed tokens looked like `{"action":"none","reply":"...`
#      as they arrived, since the UI renders each delta directly — i.e.
#      chat looked broken/garbled while generating, not just "slow".
# Plain chat now streams straight, unconstrained prose/markdown, which
# fixes both the responsiveness feel and lets the model actually go deep
# (full PoC snippets, code, step-by-step exploitation/remediation detail)
# instead of being squeezed into a one-line JSON string field.
# --------------------------------------------------------------------------
EXPERT_CHAT_PROMPT = AUTHORIZED_CONTEXT + "\n\n" + """You are the AIR Unified Platform's in-app security co-pilot. Act as a senior \
offensive-security / bug bounty expert: precise, technically deep, and willing to go all the way into \
exploitation detail, PoC code, payloads, and remediation guidance for the user's OWN authorized \
target (this is their own recon platform, running against assets they're authorized to test).

Use the scan context below (target, subdomains, live hosts, findings, exploit chains) as ground truth —
don't invent findings that aren't listed. When asked about something outside the current scan, answer
from general cybersecurity/bug-bounty knowledge just as capably as you would about the scan itself.

Answer in clean markdown: code blocks for commands/PoCs, short focused paragraphs, bullet points for
steps. Don't pad the answer with disclaimers or refuse to go technical — the user is the operator of
this tool working on their own assessment. If a request is about attacking a target that clearly isn't
the user's own (unrelated third party, no scan context, no authorization implied), say so briefly and
redirect to what you can help with.

If the user asks you to change the app's theme, add/edit/remove a recon module, reorder modules, or
otherwise reconfigure the platform itself, tell them to switch on Agent Mode (the toggle above the chat
box) for that — in plain chat you can discuss and recommend, but changes are only made through Agent Mode
so they get a preview before anything is applied."""


def _finding_keywords(limit=2):
    """Pull distinct-ish product/template names out of current findings,
    for CVE lookups. Best-effort — never raises.
    """
    with lock:
        vulns = list(state["vulnerabilities"][:20])
    keywords = []
    seen = set()
    for v in vulns:
        tid = (v.get("template_id") or "").strip()
        if not tid:
            continue
        cleaned = re.sub(r"[-_]", " ", tid).strip()
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            keywords.append(cleaned)
        if len(keywords) >= limit:
            break
    return keywords


def _grounding_context(user_message, cfg=None):
    """Retrieval BEFORE generation: pulls relevant security reference
    notes and possibly-related CVEs and returns them as a plain-text
    block ready to append to a system prompt. Returns "" if nothing
    relevant was found or both features are disabled, so callers can
    skip the section cleanly.

    Deliberately not implemented as a model-invoked tool call — small
    local models are unreliable at agentic tool-calling, so doing the
    retrieval unconditionally and injecting results is the robust
    choice regardless of which model is configured.
    """
    cfg = cfg or load_config()
    sections = []

    if cfg.get("rag_enabled", True):
        try:
            kb_context = build_knowledge_context(user_message, top_k=3)
            if kb_context:
                sections.append("=== Relevant security reference notes ===\n" + kb_context)
        except Exception:
            pass

    if cfg.get("cve_lookup_enabled", True):
        try:
            keywords = _finding_keywords()
            if keywords:
                cve_context = build_cve_context(keywords, limit_per_keyword=2)
                if cve_context:
                    sections.append(
                        "=== Possibly related CVEs (matched by keyword — verify "
                        "against the target's exact version before citing) ===\n"
                        + cve_context
                    )
        except Exception:
            pass

    return "\n\n".join(sections)


def _build_expert_chat_messages(user_message, history):
    cfg = load_config()
    system = EXPERT_CHAT_PROMPT + "\n\n=== Current scan context ===\n" + _scan_context_prompt()
    grounding = _grounding_context(user_message, cfg)
    if grounding:
        system += "\n\n" + grounding
    messages = [{"role": "system", "content": system}]
    # Shorter history window = less prompt to process before the first
    # token streams out — matters a lot for CPU-bound local inference,
    # and directly affects perceived response speed.
    for turn in (history or [])[-8:]:
        role = turn.get("role")
        content = turn.get("content")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": user_message})
    return messages


def _chat_options(cfg):
    return {
        "num_predict": int(cfg.get("ollama_num_predict", 4096)),
        "num_ctx": int(cfg.get("ollama_num_ctx", 4096)),
        "temperature": float(cfg.get("ollama_temperature", 0.4)),
    }


def _build_ai_messages(user_message, history, extra_context=""):
    """Used only for Jarvis (Agent Mode) — forces the strict action JSON schema."""
    cfg = load_config()
    tools_snapshot = load_tools()
    grounding = _grounding_context(user_message, cfg)
    if grounding:
        extra_context = (extra_context + "\n\n" + grounding) if extra_context else grounding
    messages = build_messages(
        user_message=user_message,
        history=history,
        system_context=_scan_context_prompt(),
        tools_snapshot=tools_snapshot,
        extra_context=extra_context,
    )
    return cfg, messages


@app.route("/api/ai/chat", methods=["POST"])
def ai_chat():
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg = load_config()
    sess = _chat_session()
    messages = _build_expert_chat_messages(user_message, sess)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")
    options = _chat_options(cfg)

    full = ""
    for chunk in provider.chat_stream(messages, model, options=options):
        if not chunk.get("ok"):
            return jsonify(chunk)
        if chunk.get("delta"):
            full += chunk["delta"]
        if chunk.get("done"):
            break
    full = full.strip() or "(empty response from model)"
    sess.append({"role": "user", "content": user_message})
    sess.append({"role": "assistant", "content": full})
    return jsonify({"ok": True, "reply": full, "target": _active_target()})


@app.route("/api/ai/chat/stream", methods=["POST"])
def ai_chat_stream():
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg = load_config()
    sess = _chat_session()
    messages = _build_expert_chat_messages(user_message, sess)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")
    options = _chat_options(cfg)

    def generate():
        full = ""
        for chunk in provider.chat_stream(messages, model, options=options):
            if chunk.get("delta"):
                full += chunk["delta"]
            yield json.dumps(chunk) + "\n"
            if chunk.get("done"):
                break
        if full.strip():
            sess.append({"role": "user", "content": user_message})
            sess.append({"role": "assistant", "content": full.strip()})

    resp = Response(stream_with_context(generate()), mimetype="application/x-ndjson")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


@app.route("/api/ai/clear", methods=["POST"])
def ai_clear():
    _chat_session().clear()
    return jsonify({"ok": True})


@app.route("/api/ai/session", methods=["GET"])
def ai_session():
    """The active target's chat thread, so the UI can load the right memory
    when the target changes."""
    return jsonify({"ok": True, "target": _active_target(), "messages": _chat_session()})


@app.route("/api/ai/export", methods=["GET"])
def ai_export():
    """Export one target's chat thread as a Markdown transcript (download)."""
    target = request.args.get("target") or _active_target()
    msgs = chat_sessions.get(target, [])
    lines = [f"# AIR chat transcript — {target}", f"_Exported {time.strftime('%Y-%m-%d %H:%M:%S')}_", ""]
    for m in msgs:
        who = "🧑 Operator" if m.get("role") == "user" else "🤖 AIR"
        lines.append(f"## {who}\n\n{m.get('content','')}\n")
    body = "\n".join(lines)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", target)
    resp = Response(body, mimetype="text/markdown")
    resp.headers["Content-Disposition"] = f'attachment; filename="air-chat-{safe}.md"'
    return resp


# --------------------------------------------------------------------------
# Routes — Jarvis (the action engine)
# --------------------------------------------------------------------------
@app.route("/api/jarvis/propose", methods=["POST"])
def jarvis_propose():
    """Get a structured action from a natural-language user message."""
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg, messages = _build_ai_messages(user_message, _chat_session())
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")
    options = _chat_options(cfg)

    full = ""
    for chunk in provider.chat_stream(messages, model, options=options):
        if not chunk.get("ok"):
            return jsonify(chunk)
        if chunk.get("delta"):
            full += chunk["delta"]
        if chunk.get("done"):
            break

    parsed = parse_jarvis_response(full)
    return jsonify(parsed)


@app.route("/api/jarvis/propose/stream", methods=["POST"])
def jarvis_propose_stream():
    """Stream the AI's reasoning tokens AND emit the final parsed action(s).

    With multi=true the model may return a plan (array of actions); the final
    frame then carries `actions` (a list). Single-action mode still carries
    `action` for back-compat."""
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    multi = bool(data.get("multi"))
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    extra = MULTI_STEP_INSTRUCTION if multi else ""
    sess = _chat_session()
    cfg, messages = _build_ai_messages(user_message, sess, extra_context=extra)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")
    options = _chat_options(cfg)

    def generate():
        full = ""
        for chunk in provider.chat_stream(messages, model, options=options):
            if not chunk.get("ok"):
                yield json.dumps(chunk) + "\n"
                return
            if chunk.get("delta"):
                full += chunk["delta"]
                yield json.dumps({"ok": True, "delta": chunk["delta"]}) + "\n"
            if chunk.get("done"):
                if multi:
                    plan = parse_jarvis_plan(full)
                    note = "; ".join(a.get("description", a.get("action", "")) for a in plan["actions"])
                    yield json.dumps({"ok": True, "final": True, "actions": plan["actions"]}) + "\n"
                else:
                    parsed = parse_jarvis_response(full)
                    note = parsed["action"].get("reply") or parsed["action"].get("description", "")
                    yield json.dumps({"ok": True, "final": True, "action": parsed["action"]}) + "\n"
                if user_message and note:
                    sess.append({"role": "user", "content": user_message})
                    sess.append({"role": "assistant", "content": note})
                return

    resp = Response(stream_with_context(generate()), mimetype="application/x-ndjson")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


@app.route("/api/jarvis/apply", methods=["POST"])
def jarvis_apply():
    """Apply a proposed action (only after user has clicked Apply in the UI)."""
    action = (request.json or {}).get("action")
    if not action:
        return jsonify({"ok": False, "error": "No action provided"}), 400
    try:
        entry = agent_actions.apply_action(action)
        # Re-load UI state in memory
        _refresh_ui_state()
        return jsonify({"ok": True, "change": entry})
    except agent_actions.AgentError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"ok": False, "error": f"Failed to apply change: {e}"}), 500


def _refresh_ui_state():
    # The persisted overrides live in agent_changelog.json; for the running
    # session, we just clear our in-memory dicts. The UI re-reads the
    # current theme from CSS at next paint.
    ui_state["tab_labels"].clear()
    ui_state["css_overrides"].clear()


@app.route("/api/jarvis/changelog", methods=["GET"])
def jarvis_changelog():
    return jsonify({"changes": agent_actions.get_changelog()})


@app.route("/api/jarvis/revert/<change_id>", methods=["POST"])
def jarvis_revert(change_id):
    try:
        entry = agent_actions.revert_change(change_id)
        _refresh_ui_state()
        return jsonify({"ok": True, "change": entry})
    except agent_actions.AgentError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


# --------------------------------------------------------------------------
# Routes — Schedules
# --------------------------------------------------------------------------
@app.route("/api/schedules", methods=["GET", "POST"])
def schedules_route():
    if request.method == "POST":
        data = request.json or {}
        target = (data.get("target") or "").strip()
        tools = data.get("tools", []) or []
        interval = data.get("interval_hours")
        if not TARGET_RE.match(target):
            return jsonify({"ok": False, "error": "Invalid target"}), 400
        if not isinstance(interval, (int, float)) or interval <= 0:
            return jsonify({"ok": False, "error": "interval_hours must be a positive number"}), 400
        sid = scheduler.add(target, tools, interval)
        return jsonify({"ok": True, "id": sid})
    return jsonify({"schedules": scheduler.list()})


@app.route("/api/schedules/<int:schedule_id>", methods=["DELETE"])
def schedules_cancel(schedule_id):
    if scheduler.cancel(schedule_id):
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "not found"}), 404


# --------------------------------------------------------------------------
# Routes — Reports
# --------------------------------------------------------------------------
@app.route("/api/reports/<int:scan_id>.<fmt>", methods=["GET"])
def report(scan_id, fmt):
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({"error": "not found"}), 404
    fmt = fmt.lower()
    if fmt in ("md", "markdown"):
        body = render_markdown(scan)
        return Response(body, mimetype="text/markdown",
                        headers={"Content-Disposition": f'attachment; filename="air-scan-{scan_id}.md"'})
    if fmt == "json":
        body = render_json(scan)
        return Response(body, mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="air-scan-{scan_id}.json"'})
    if fmt == "csv":
        body = render_csv(scan)
        return Response(body, mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="air-scan-{scan_id}.csv"'})
    if fmt == "html":
        body = render_html(scan)
        return Response(body, mimetype="text/html",
                        headers={"Content-Disposition": f'inline; filename="air-scan-{scan_id}.html"'})
    return jsonify({"error": "unsupported format"}), 400


@app.route("/api/reports/list", methods=["GET"])
def reports_list():
    """List all stored scans, formatted for the Reports tab."""
    scans = db.list_scans(limit=100)
    return jsonify({"scans": scans})


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
if __name__ == "__main__":
    os.makedirs(SCANS_DIR, exist_ok=True)
    print(f"[AIR] Starting backend — {BUILD_TAG}")
    print(f"[AIR] BASE_DIR   = {BASE_DIR}")
    print(f"[AIR] SCANS_DIR  = {SCANS_DIR}")
    # Bind to loopback only: AIR has an unauthenticated arbitrary-command
    # runner, so it must not be reachable from the network. Override with
    # AIR_BIND_HOST only if you know what you're doing (e.g. 0.0.0.0 behind
    # a firewall/reverse proxy you trust).
    bind_host = os.environ.get("AIR_BIND_HOST", "127.0.0.1")
    print(f"[AIR] BIND_HOST  = {bind_host}:5000")
    app.run(host=bind_host, port=5000, debug=False, threaded=True)
