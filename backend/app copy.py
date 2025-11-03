from fastapi import FastAPI, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import socket
from scanner.port_scanner import quick_scan
from scanner.ssl_analyzer import get_cert_info
from scanner.whois_lookup import whois_info
from scanner.cve_checker import lookup_cves_for_banner
from ai_reporter import ai_summarize
from report_generator import generate_html_report
import os, uuid

app = FastAPI(title="VulnX API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SCAN_STORE = {}  # in-memory; replace with DB for persistence

class ScanRequest(BaseModel):
    target: str
    ports: list = None
    use_nmap: bool = False
    auth_token: str = None  # optional gating token

@app.post("/api/scan")
async def start_scan(req: ScanRequest, background: BackgroundTasks):
    # Safety: require explicit authorization token for non-local hosts (replace with real policy)
    if not req.target:
        return {"error":"target required"}
    scan_id = str(uuid.uuid4())
    SCAN_STORE[scan_id] = {"status":"queued", "result":None}
    background.add_task(run_scan, scan_id, req.target, req.ports)
    return {"scan_id": scan_id}

@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    return SCAN_STORE.get(scan_id, {"error":"unknown scan id"})

def run_scan(scan_id, target, ports=None):
    SCAN_STORE[scan_id]["status"] = "running"
    findings = {}
    # resolve hostname
    try:
        host = socket.gethostbyname(target)
    except Exception as e:
        SCAN_STORE[scan_id] = {"status":"error", "error":f"DNS resolution failed: {e}"}
        return

    # port scan
    results = quick_scan(host, ports)
    findings['ports'] = results

    # banner grab (light) - attempt connect to HTTP if open
    banner_text = ""
    if results.get(80) or results.get(8080):
        try:
            import requests
            r = requests.get(f"http://{target}", timeout=5)
            banner_text = r.headers.get('server','') + " " + (r.text[:200] if r.text else "")
        except Exception:
            banner_text = ""

    # ssl check
    findings['ssl'] = get_cert_info(target, 443)

    # whois
    findings['whois'] = whois_info(target)

    # cve heuristics
    findings['cves'] = lookup_cves_for_banner(banner_text)

    summary, remediation = ai_summarize(findings)
    findings['summary'] = summary
    findings['remediation'] = remediation

    # generate report file
    outpath = f"reports/report_{scan_id}.html"
    os.makedirs("reports", exist_ok=True)
    generate_html_report(target, findings, summary, remediation, outpath=outpath)

    SCAN_STORE[scan_id] = {"status":"done", "result": findings, "report": outpath}

