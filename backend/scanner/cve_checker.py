# Lightweight CVE lookup placeholder
# In production, connect to NVD, Vulners, or DeepSeek.
import requests

def lookup_cves_for_banner(banner_text):
    """
    Simple heuristic: look for common product names in banner_text
    and return a placeholder list. Replace with real CVE API calls.
    """
    products = []
    lower = banner_text.lower()
    if "apache" in lower:
        products.append("apache")
    if "nginx" in lower:
        products.append("nginx")
    if "openssl" in lower or "openssl" in lower:
        products.append("openssl")
    results = []
    for p in products:
        # Placeholder: in real use, query a CVE DB/API
        results.append({
            'product': p,
            'cves': [
                {'id': f'CVE-PLACEHOLDER-2025-0001', 'summary': f'Example vulnerability for {p}', 'severity': 'Medium'}
            ]
        })
    return results
