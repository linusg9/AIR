"""
AIR Unified Platform — backend service.

Open-source, free, local-first cybersecurity workbench with an in-app
AI co-pilot (AIR-Jarvis) you can talk to in plain English. Combines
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
import html
import ipaddress
import urllib.parse

from flask import Flask, jsonify, request, send_from_directory, Response, stream_with_context

from database import DatabaseManager
from decision_tree import AttackDecisionTree
from ai_providers import get_provider
from jarvis import build_messages, parse_jarvis_response
from scheduler import ScheduleManager
from reports import render_html, render_markdown, render_json, render_csv
import agent_actions

BUILD_TAG = "AIR-unified-build-2 (Jarvis + Reports + Scheduler + Open-Source)"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_FILE = os.path.join(BASE_DIR, "tools.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
SCANS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "scans"))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend"))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")


# --------------------------------------------------------------------------
# Local-only access
# --------------------------------------------------------------------------
# The dashboard has no login, yet it can start scans and edit module commands,
# so it answers only the page it served itself, on this machine. No CORS
# headers are sent, and every request is checked:
#   * the caller must be on this machine (loopback address);
#   * the Host header must be a loopback name, which stops DNS-rebinding sites;
#   * anything that changes state must not come from another web origin.
# From another device, tunnel over SSH instead of opening the port:
#   ssh -L 5000:127.0.0.1:5000 user@this-machine
_LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1"}


def _is_loopback_address(addr):
    try:
        ip = ipaddress.ip_address(addr or "")
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


@app.before_request
def _local_requests_only():
    host = request.host.lower()
    try:
        name = urllib.parse.urlsplit("//" + host).hostname or ""
    except ValueError:
        name = ""
    if not _is_loopback_address(request.remote_addr) or name not in _LOOPBACK_NAMES:
        return jsonify({"error": "AIR only answers requests from this machine."}), 403
    # Browsers label where a request came from; other sites may not use the API,
    # not even with a plain GET.
    if (request.path.startswith("/api/")
            and request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")):
        return jsonify({"error": "Request from another site refused."}), 403
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("Origin")
        if origin is not None and urllib.parse.urlsplit(origin).netloc.lower() != host:
            return jsonify({"error": "Request from another site refused."}), 403


@app.after_request
def _security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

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
}

TARGET_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-_.]{0,251}[A-Za-z0-9])?$")

DEFAULT_CONFIG = {
    "github_token": "",
    "ollama_host": "http://localhost:11434",
    "ollama_model": "llama3.1",
    "ollama_provider": "ollama",
    "openai_base_url": "https://api.openai.com/v1",
    "openai_api_key": "",
}

# In-memory chat history per session (single-user app)
chat_history = []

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


def log(line):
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
    )
    os.close(slave_fd)

    with lock:
        state["pgid"] = proc.pid

    buf = b""
    try:
        while True:
            with lock:
                stop = state["stop_flag"]
            if stop:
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


def binary_missing(cmd):
    first = cmd.strip().split(" ")[0]
    if first in ("cat", "echo", "sort", "sudo", "f") or "|" in cmd or ";" in cmd:
        tokens = re.split(r"[|;]", cmd)
        heads = [t.strip().split(" ")[0] for t in tokens if t.strip()]
        heads = [h for h in heads if h not in ("cat", "echo", "sort", "sudo") and not h.startswith("f=") and not h.startswith("[")]
        return all(shutil.which(h) is None for h in heads) if heads else False
    return shutil.which(first) is None


# --------------------------------------------------------------------------
# Findings / correlation parsing
# --------------------------------------------------------------------------
def _parse_outputs(out_dir, target):
    subs = set()
    for fname in ("subfinder.txt", "sublist3r.txt", "assetfinder.txt", "findomain.txt", "crtsh.txt", "github-subdomains.txt"):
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


def run_pipeline(target, selected_tools):
    with lock:
        state.update(
            {
                "status": "running",
                "logs": [],
                "target": target,
                "subdomains": [],
                "live_hosts": [],
                "vulnerabilities": [],
                "exploit_chains": [],
                "risk_score": 0.0,
                "findings": 0,
                "stop_flag": False,
            }
        )

    log(f"Initializing pipeline for target: {target}")

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(SCANS_DIR, f"{target}_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    with lock:
        state["scan_dir"] = out_dir

    cfg = load_config()
    all_tools = load_tools()
    if not selected_tools:
        # Empty list = all enabled modules
        tools_to_run = [t for t in all_tools if t.get("enabled")]
    else:
        tools_to_run = [t for t in all_tools if t.get("enabled") and t["name"] in selected_tools]

    if not tools_to_run:
        log("No active modules selected — nothing to run.")

    for tool in tools_to_run:
        with lock:
            if state["stop_flag"]:
                log("Pipeline forcefully terminated by user.")
                break
            state["current_module"] = tool["name"]

        cmd = (
            tool["command"]
            .replace("{target}", shlex.quote(target))
            .replace("{output_dir}", shlex.quote(out_dir))
            .replace("{github_token}", shlex.quote(cfg.get("github_token", "")))
        )

        if "{github_token}" in tool["command"] and not cfg.get("github_token"):
            log(f"[!] Skipping {tool['name']} — no GitHub token configured (set one in Settings).")
            continue

        log("")
        log(f"[+] Executing module: {tool['name']}")
        log(f"    $ {cmd}")

        if binary_missing(cmd):
            log(f"[!] Warning: binary for '{tool['name']}' not found on PATH — command may fail.")

        try:
            rc = run_in_pty(cmd)
            if rc == 0:
                log(f"[+] {tool['name']} finished (exit 0).")
            else:
                log(f"[-] {tool['name']} exited with code {rc}.")
        except Exception as e:
            log(f"[!] Critical error running {tool['name']}: {e}")

        _parse_outputs(out_dir, target)

    with lock:
        finished_clean = not state["stop_flag"]
        state["current_module"] = None

    if finished_clean:
        log("")
        log("[+] Aggregating final output artifacts & correlating findings...")
        _parse_outputs(out_dir, target)
        with lock:
            chains = state["exploit_chains"]
        if chains:
            log(f"[!] {len(chains)} correlated exploit chain(s) identified — see Exploit Chains tab.")
        log("[+] Scan cycle completed successfully.")
        with lock:
            state["status"] = "completed"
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
        try:
            db.save_scan(target, summary, full_snapshot)
        except Exception as e:
            log(f"[!] Warning: failed to persist scan to database: {e}")
    else:
        with lock:
            state["status"] = "stopped"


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
    return jsonify({"tools": load_tools()})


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

    tools_selected = data.get("tools", [])
    threading.Thread(target=run_pipeline, args=(target, tools_selected), daemon=True).start()
    return jsonify({"status": "started"})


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
                "vulnerabilities": state["vulnerabilities"],
                "exploit_chains": state["exploit_chains"],
                "risk_score": state["risk_score"],
                "findings": state["findings"],
                "current_module": state["current_module"],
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
    if not path.startswith(SCANS_DIR):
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
    if not fpath.startswith(path) or not os.path.exists(fpath):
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
    return jsonify(masked)


# --------------------------------------------------------------------------
# Routes — AI Assistant
# --------------------------------------------------------------------------
@app.route("/api/ai/models", methods=["GET"])
def ai_models():
    cfg = load_config()
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    models = provider.list_models()
    return jsonify({"ok": True, "models": models, "provider": provider.name})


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
        f"You are a concise defensive recon co-pilot for the user's own authorized assessment. "
        f"Keep answers focused and to the point. Don't fabricate findings not listed above."
    )


def _build_ai_messages(user_message, history, extra_context=""):
    cfg = load_config()
    tools_snapshot = load_tools()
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
    history = data.get("history", [])
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg, messages = _build_ai_messages(user_message, history)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")

    # Collect the full reply (non-streaming)
    full = ""
    for chunk in provider.chat_stream(messages, model):
        if not chunk.get("ok"):
            return jsonify(chunk)
        if chunk.get("delta"):
            full += chunk["delta"]
        if chunk.get("done"):
            break
    full = full.strip() or "(empty response from model)"
    return jsonify({"ok": True, "reply": full})


@app.route("/api/ai/chat/stream", methods=["POST"])
def ai_chat_stream():
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    history = data.get("history", [])
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg, messages = _build_ai_messages(user_message, history)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")

    def generate():
        for chunk in provider.chat_stream(messages, model):
            yield json.dumps(chunk) + "\n"

    resp = Response(stream_with_context(generate()), mimetype="application/x-ndjson")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


@app.route("/api/ai/clear", methods=["POST"])
def ai_clear():
    chat_history.clear()
    return jsonify({"ok": True})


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

    cfg, messages = _build_ai_messages(user_message, chat_history)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")

    full = ""
    for chunk in provider.chat_stream(messages, model):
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
    """Stream the AI's reasoning tokens AND emit the final parsed action."""
    data = request.json or {}
    user_message = (data.get("message") or "").strip()
    if not user_message:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    cfg, messages = _build_ai_messages(user_message, chat_history)
    provider = get_provider(cfg.get("ollama_provider", "ollama"), cfg)
    model = cfg.get("ollama_model", "llama3.1")

    def generate():
        full = ""
        for chunk in provider.chat_stream(messages, model):
            if not chunk.get("ok"):
                yield json.dumps(chunk) + "\n"
                return
            if chunk.get("delta"):
                full += chunk["delta"]
                yield json.dumps({"ok": True, "delta": chunk["delta"]}) + "\n"
            if chunk.get("done"):
                parsed = parse_jarvis_response(full)
                yield json.dumps({"ok": True, "final": True, "action": parsed["action"]}) + "\n"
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
    # Loopback only: there is no login (see _local_requests_only above).
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
