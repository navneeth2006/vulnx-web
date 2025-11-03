import ssl, socket
from datetime import datetime

def get_cert_info(host, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get('notAfter')
        issued_to = cert.get('subject', ())
        issuer = cert.get('issuer', ())
        expiry = None
        if not_after:
            expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
        return {
            'valid': True,
            'expiry': expiry.isoformat() if expiry else None,
            'issuer': issuer,
            'subject': issued_to,
            'raw': cert
        }
    except Exception as e:
        return {'valid': False, 'error': str(e)}
