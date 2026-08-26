"""
Correlates raw findings from the recon pipeline into higher-level exploit
chains with a MITRE ATT&CK technique reference, an impact rating, and a
rough risk score — merged/expanded from the Red-Teaming Framework's
decision_tree.py.

This stays purely descriptive: it labels *patterns already present* in
your own scan output (e.g. "a takeover finding plus an exposed live host")
using publicly documented technique IDs. It does not generate exploit
code or step-by-step attack instructions beyond naming the technique.
"""

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 2, "INFO": 1}


class AttackDecisionTree:
    def evaluate(self, subdomains, live_hosts, vulnerabilities):
        chains = []

        has_takeover = any(v.get("template_id") == "subdomain-takeover" for v in vulnerabilities)
        has_ssrf = any("ssrf" in (v.get("template_id") or "").lower() for v in vulnerabilities)
        has_exposure = any(
            (v.get("template_id") or "").lower() in ("exposed-file", "exposed-panel", "git-config", "env-file")
            for v in vulnerabilities
        )
        critical_or_high = [v for v in vulnerabilities if v.get("severity") in ("CRITICAL", "HIGH")]

        if has_exposure and has_ssrf:
            chains.append(
                {
                    "chain_id": "CHAIN-EXPOSURE-SSRF",
                    "title": "Exposed Configuration + SSRF Pivot",
                    "impact": "CRITICAL",
                    "steps": [
                        "1. An exposed configuration/secret endpoint was identified on a live host.",
                        "2. A separate SSRF-class finding on the same asset set could allow internal pivoting.",
                        "3. Combined, these findings suggest credential exposure could be leveraged for internal reconnaissance.",
                    ],
                    "mitre_technique": "T1552.001 - Unsecured Credentials: Private Keys",
                    "remediation": "Rotate any exposed secrets immediately, remove public access to config/env endpoints, and restrict egress on the SSRF-affected host.",
                }
            )

        if has_takeover:
            chains.append(
                {
                    "chain_id": "CHAIN-TAKEOVER",
                    "title": "Dangling DNS / Subdomain Takeover Risk",
                    "impact": "HIGH",
                    "steps": [
                        f"1. Enumeration identified {len(subdomains)} total subdomains.",
                        f"2. {len(live_hosts)} were confirmed reachable via HTTP probing.",
                        "3. Subzy flagged at least one subdomain pointing to an unclaimed external service.",
                    ],
                    "mitre_technique": "T1584.001 - Compromise Infrastructure: Domains",
                    "remediation": "Remove the dangling DNS record or re-claim the referenced service immediately.",
                }
            )

        if len(critical_or_high) >= 3:
            chains.append(
                {
                    "chain_id": "CHAIN-MULTI-HIGH",
                    "title": "Multiple High-Severity Exposures on Live Hosts",
                    "impact": "HIGH",
                    "steps": [
                        f"1. {len(critical_or_high)} critical/high severity findings were confirmed across live hosts.",
                        "2. Concentration of high-severity issues increases likelihood of a viable attack path.",
                        "3. Prioritize triage of these hosts before lower-severity findings.",
                    ],
                    "mitre_technique": "T1190 - Exploit Public-Facing Application",
                    "remediation": "Patch or take offline the affected services; re-scan after remediation to confirm closure.",
                }
            )

        return chains

    @staticmethod
    def risk_score(subdomains, live_hosts, vulnerabilities):
        if not vulnerabilities:
            return 1.0 if live_hosts else 0.0
        weighted = sum(SEVERITY_WEIGHT.get(v.get("severity", "INFO"), 1) for v in vulnerabilities)
        # normalize against a soft cap so a handful of criticals saturates near 10
        score = min(10.0, round(weighted / 3.0, 1))
        return score
