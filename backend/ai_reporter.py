import os
import requests

# This module tries DeepSeek-like API if configured, else falls back to templating.
DEEPSEEK_URL = os.environ.get("DEEPSEEK_URL")   # user can set
DEEPSEEK_KEY = os.environ.get("DEEPSEEK_KEY")

def ai_summarize(findings):
    """
    findings: dict with scanner results
    Returns a human-readable summary and remediation suggestions.
    If DEEPSEEK credentials provided, call your API.
    """
    # Quick local templated summary
    summary_lines = []
    open_ports = [p for p,v in findings.get('ports', {}).items() if v]
    summary_lines.append(f"Detected {len(open_ports)} open ports.")
    if findings.get('ssl', {}).get('valid') is False:
        summary_lines.append("SSL/TLS check: certificate invalid or unreachable.")
    if findings.get('cves'):
        summary_lines.append(f"Matched {len(findings['cves'])} potential CVE groups.")

    # Provide templated remediation
    remediations = []
    if open_ports:
        remediations.append("Review open services and close or firewall unused ports. Harden exposed services.")
    if findings.get('ssl', {}).get('expiry'):
        remediations.append("Renew or rotate TLS certificates if they are near expiry. Use strong cipher suites.")
    if findings.get('cves'):
        remediations.append("Patch affected software versions and follow vendor advisories.")

    # If DeepSeek API available, call it for a richer summary (example)
    if DEEPSEEK_URL and DEEPSEEK_KEY:
        try:
            payload = {"findings": findings}
            headers = {"Authorization": f"Bearer {DEEPSEEK_KEY}"}
            resp = requests.post(DEEPSEEK_URL, json=payload, headers=headers, timeout=10)
            if resp.ok:
                data = resp.json()
                return data.get("summary", "\n".join(summary_lines)), data.get("remediation", remediations)
        except Exception:
            pass

    return "\n".join(summary_lines), remediations
