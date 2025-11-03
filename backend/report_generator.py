from jinja2 import Template
import os
from datetime import datetime

HTML_TEMPLATE = """
<html>
<head><meta charset="utf-8"><title>VulnX Report</title></head>
<body>
<h1>VulnX Scan Report - {{ target }}</h1>
<p>Run at: {{ when }}</p>
<h2>Summary</h2>
<pre>{{ summary }}</pre>

<h2>Open Ports</h2>
<ul>
{% for p, open_ in ports.items() %}
  <li>Port {{ p }} — {{ 'open' if open_ else 'closed' }}</li>
{% endfor %}
</ul>

<h2>SSL</h2>
<pre>{{ ssl }}</pre>

<h2>CVE Matches</h2>
<pre>{{ cves }}</pre>

<h2>Remediation</h2>
<ul>
{% for r in remediation %}
  <li>{{ r }}</li>
{% endfor %}
</ul>

</body>
</html>
"""

def generate_html_report(target, findings, summary, remediation, outpath="report.html"):
    tpl = Template(HTML_TEMPLATE)
    html = tpl.render(target=target, when=datetime.utcnow().isoformat(), summary=summary, ports=findings.get('ports', {}), ssl=findings.get('ssl', {}), cves=findings.get('cves', []), remediation=remediation)
    with open(outpath, "w", encoding="utf-8") as f:
        f.write(html)
    return outpath
