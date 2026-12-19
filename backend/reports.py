"""
Report generation — turns a saved scan into a self-contained,
shareable artifact in HTML, Markdown, JSON, or CSV format.

The HTML report is fully self-contained (inline CSS, no external
fonts) so it can be emailed or shared as a single file.
"""

import json
import csv
import io
import html
from datetime import datetime

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _scan_obj(scan_row):
    return {
        "id": scan_row.get("id"),
        "target": scan_row.get("target"),
        "timestamp": scan_row.get("timestamp"),
        "subdomains_count": scan_row.get("subdomains_count", 0),
        "live_hosts_count": scan_row.get("live_hosts_count", 0),
        "findings_count": scan_row.get("findings_count", 0),
        "risk_score": scan_row.get("risk_score", 0),
        "data": scan_row.get("data", {}),
    }


def _findings_sorted(scan):
    vulns = scan.get("data", {}).get("vulnerabilities", []) or []
    return sorted(
        vulns,
        key=lambda v: SEVERITY_RANK.get((v.get("severity") or "INFO").upper(), 99),
    )


def _summary_rows(scan):
    s = _scan_obj(scan)
    return (
        f"<tr><th>Target</th><td>{html.escape(str(s['target']))}</td></tr>"
        f"<tr><th>Scan ID</th><td>#{s['id']}</td></tr>"
        f"<tr><th>Timestamp</th><td>{html.escape(str(s['timestamp']))}</td></tr>"
        f"<tr><th>Subdomains</th><td>{s['subdomains_count']}</td></tr>"
        f"<tr><th>Live Hosts</th><td>{s['live_hosts_count']}</td></tr>"
        f"<tr><th>Findings</th><td>{s['findings_count']}</td></tr>"
        f"<tr><th>Risk Score</th><td><b>{s['risk_score']}/10</b></td></tr>"
    )


def render_html(scan) -> str:
    s = _scan_obj(scan)
    data = s.get("data", {})
    chains = data.get("exploit_chains", []) or []
    findings = _findings_sorted(s)
    subs = data.get("subdomains", []) or []
    hosts = data.get("live_hosts", []) or []

    findings_rows = "".join(
        f"<tr><td><span class='sev sev-{html.escape((v.get('severity') or 'INFO').lower())}'>{html.escape(v.get('severity') or 'INFO')}</span></td>"
        f"<td>{html.escape(v.get('template_id') or '')}</td>"
        f"<td>{html.escape(v.get('target') or '')}</td>"
        f"<td>{html.escape(v.get('info') or '')}</td></tr>"
        for v in findings
    ) or "<tr><td colspan='4' class='muted'>No findings.</td></tr>"

    chains_html = "".join(
        f"""
        <div class="chain impact-{html.escape((c.get('impact') or '').lower())}">
          <div class="chain-head">
            <span class="chain-title">{html.escape(c.get('title') or '')}</span>
            <span class="badge">{html.escape(c.get('impact') or '')}</span>
          </div>
          <ol class="chain-steps">{"".join(f"<li>{html.escape(st)}</li>" for st in (c.get('steps') or []))}</ol>
          <div class="chain-remediation"><b>Remediation:</b> {html.escape(c.get('remediation') or '')}</div>
          <div class="chain-meta">{html.escape(c.get('chain_id') or '')} · {html.escape(c.get('mitre_technique') or '')}</div>
        </div>
        """
        for c in chains
    ) or "<p class='muted'>No correlated exploit chains.</p>"

    subs_html = ", ".join(html.escape(x) for x in subs[:300]) or "—"
    hosts_html = ", ".join(html.escape(x) for x in hosts[:300]) or "—"

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>AIR Report — {html.escape(str(s['target']))} #{s['id']}</title>
<style>
:root {{
  --void:#0A0E14; --panel:#0F1520; --panel-raised:#141C2B; --line:#223047;
  --text:#E7EEF5; --text-dim:#7186A0; --signal:#33E8C4; --amber:#FFB454;
  --alert:#FF5C72; --critical:#FF3B6B;
}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--void);color:var(--text);margin:0;padding:40px 20px;line-height:1.55;}}
.container{{max-width:960px;margin:0 auto;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:32px;box-shadow:0 30px 60px -20px rgba(0,0,0,.7);}}
h1{{margin:0 0 4px 0;font-size:26px;letter-spacing:.02em;}}
h2{{margin:32px 0 12px 0;font-size:15px;color:var(--signal);text-transform:uppercase;letter-spacing:.1em;border-bottom:1px solid var(--line);padding-bottom:8px;}}
.sub{{color:var(--text-dim);font-size:13px;margin-bottom:24px;}}
table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px;}}
th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);}}
th{{color:var(--text-dim);font-weight:600;width:160px;}}
.muted{{color:var(--text-dim);}}
.sev{{display:inline-block;padding:2px 9px;border-radius:20px;font-size:10.5px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;}}
.sev-critical{{background:rgba(255,59,107,.15);color:var(--critical);}}
.sev-high{{background:rgba(255,92,114,.13);color:var(--alert);}}
.sev-medium{{background:rgba(255,180,84,.13);color:var(--amber);}}
.sev-low,.sev-info{{background:rgba(113,134,160,.13);color:var(--text-dim);}}
.badge{{font-size:10px;font-weight:700;padding:2px 8px;border-radius:20px;background:rgba(255,59,107,.15);color:var(--critical);}}
.chain{{background:var(--panel-raised);border:1px solid var(--line);border-left:3px solid var(--critical);border-radius:8px;padding:16px;margin:12px 0;}}
.chain.impact-high{{border-left-color:var(--alert);}}
.chain.impact-medium{{border-left-color:var(--amber);}}
.chain-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}}
.chain-title{{font-weight:700;}}
.chain-steps{{margin:10px 0;padding-left:20px;color:var(--text-dim);}}
.chain-remediation{{margin-top:8px;color:var(--signal);font-size:13px;}}
.chain-meta{{color:var(--text-dim);font-size:11px;margin-top:8px;font-family:monospace;}}
.kpi-row{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0;}}
.kpi{{background:var(--panel-raised);border:1px solid var(--line);border-radius:8px;padding:14px;}}
.kpi .label{{font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.1em;}}
.kpi .value{{font-size:24px;font-weight:700;margin-top:4px;font-family:'SF Mono',Monaco,monospace;}}
.kpi .value.crit{{color:var(--critical);}}
.kpi .value.warn{{color:var(--amber);}}
.kpi .value.ok{{color:var(--signal);}}
.footer{{margin-top:30px;font-size:11px;color:var(--text-dim);text-align:center;}}
</style></head><body>
<div class="container">
  <h1>AIR Recon Report</h1>
  <div class="sub">Generated {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")} UTC · AIR Unified Platform</div>

  <h2>Overview</h2>
  <table><tbody>{_summary_rows(s)}</tbody></table>

  <div class="kpi-row">
    <div class="kpi"><div class="label">Subdomains</div><div class="value ok">{s['subdomains_count']}</div></div>
    <div class="kpi"><div class="label">Live Hosts</div><div class="value warn">{s['live_hosts_count']}</div></div>
    <div class="kpi"><div class="label">Findings</div><div class="value crit">{s['findings_count']}</div></div>
    <div class="kpi"><div class="label">Risk Score</div><div class="value crit">{s['risk_score']}/10</div></div>
    <div class="kpi"><div class="label">Chains</div><div class="value warn">{len(chains)}</div></div>
  </div>

  <h2>Exploit Chains</h2>
  {chains_html}

  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Detail</th></tr></thead>
    <tbody>{findings_rows}</tbody>
  </table>

  <h2>Subdomains</h2>
  <p class="muted">{subs_html}</p>

  <h2>Live Hosts</h2>
  <p class="muted">{hosts_html}</p>

  <div class="footer">AIR Unified Platform — open-source cybersecurity workbench</div>
</div>
</body></html>"""


def render_markdown(scan) -> str:
    s = _scan_obj(scan)
    data = s.get("data", {})
    chains = data.get("exploit_chains", []) or []
    findings = _findings_sorted(s)
    out = [
        f"# AIR Recon Report — {s['target']} (Scan #{s['id']})",
        "",
        f"- **Timestamp:** {s['timestamp']}",
        f"- **Subdomains:** {s['subdomains_count']}",
        f"- **Live Hosts:** {s['live_hosts_count']}",
        f"- **Findings:** {s['findings_count']}",
        f"- **Risk Score:** {s['risk_score']}/10",
        "",
        "## Exploit Chains",
    ]
    if not chains:
        out.append("_No correlated chains._")
    for c in chains:
        out += [
            f"### {c.get('title')} ({c.get('impact')})",
            f"_{c.get('chain_id')} · {c.get('mitre_technique')}_",
            "",
            *(f"1. {st}" for st in (c.get("steps") or [])),
            "",
            f"**Remediation:** {c.get('remediation')}",
            "",
        ]
    out += ["## Findings", "", "| Severity | Type | Target | Detail |", "|---|---|---|---|"]
    for v in findings:
        out.append(
            f"| {v.get('severity') or 'INFO'} | {v.get('template_id') or ''} | {v.get('target') or ''} | {v.get('info') or ''} |"
        )
    return "\n".join(out)


def render_json(scan) -> str:
    return json.dumps(_scan_obj(scan), indent=2, default=str)


def render_csv(scan) -> str:
    findings = _findings_sorted(scan)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "template_id", "target", "matched", "info"])
    for v in findings:
        w.writerow([v.get("severity"), v.get("template_id"), v.get("target"), v.get("matched", ""), v.get("info", "")])
    return buf.getvalue()


def render_finding_submission(target, finding, severity, notes="") -> str:
    """A single-finding, submission-ready writeup — the format you'd
    actually paste into a HackerOne/Bugcrowd report form (title, steps
    to reproduce, impact, remediation), as opposed to the full
    multi-page scan report render_html/render_markdown produce.

    Deliberately plain Markdown, not HTML — report forms want plain
    text/Markdown input, not a styled document.
    """
    title = finding.get("template_id") or finding.get("info") or "Untitled finding"
    host = finding.get("host") or finding.get("target") or target
    matched = finding.get("matched") or finding.get("target") or ""
    info = finding.get("info") or "No additional detail captured by the scanner."
    severity_label = (severity or "info").upper()

    lines = [
        f"# {title}",
        "",
        f"**Severity:** {severity_label}",
        f"**Target:** {host}",
        "",
        "## Summary",
        "",
        info,
        "",
        "## Steps to Reproduce",
        "",
        f"1. Navigate to / send a request to: `{matched or host}`",
        "2. Observe the behavior described in the Summary above.",
        "3. (Fill in any manual verification steps you performed beyond the automated scan.)",
        "",
        "## Impact",
        "",
        "(Describe the real-world impact of this finding for this specific target — "
        "automated severity ratings are a starting point, not a substitute for your own assessment.)",
        "",
        "## Suggested Remediation",
        "",
        finding.get("remediation") or "(Add a remediation recommendation specific to this finding.)",
    ]

    if notes:
        lines += ["", "## Tester Notes (internal — remove before submitting)", "", notes]

    return "\n".join(lines)
