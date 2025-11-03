# simple, safe port scanner (non-intrusive)
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = [21,22,23,25,53,80,110,135,139,143,443,445,587,3306,3389,8080]

def scan_port(host, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            res = s.connect_ex((host, port))
            return port, (res == 0)
    except Exception:
        return port, False

def quick_scan(host, ports=None, workers=50):
    if ports is None:
        ports = COMMON_PORTS
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(scan_port, host, p): p for p in ports}
        for fut in as_completed(futures):
            p, open_ = fut.result()
            results[p] = open_
    return results
