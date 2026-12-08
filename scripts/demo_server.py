"""Run the dashboard on synthetic findings, no Tenable account needed.

    python scripts/demo_server.py   # then open http://localhost:8000
"""
import os, sys, uuid
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TIO_ACCESS_KEY", "demo-access-key-0000"); os.environ.setdefault("TIO_SECRET_KEY", "demo")
import main, uvicorn

def rec(asset, pid, port, out=""):
    return {"asset": asset, "plugin": {"id": pid}, "port": {"port": port, "protocol": "TCP"},
            "severity_id": 2 if pid in (104743, 157288) else 0, "output": out, "last_found": "2026-12-05T09:00:00Z"}
recs = []
def host(name, ip, os_, specs):
    a = {"uuid": str(uuid.uuid5(uuid.NAMESPACE_DNS, name)), "fqdn": name, "ipv4": ip, "operating_system": [os_]}
    for s in specs: recs.append(rec(a, *s))
SH = "The TLS service on port 443/TLSv1.3 offers these ciphers vulnerable to Shor's:\n  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
host("web01.example.com", "203.0.113.10", "Ubuntu 24.04", [(277653, 443, "Port 443: X25519MLKEM768, SecP256r1MLKEM768"), (298387, 443, SH), (277653, 22, "mlkem768x25519-sha256"), (138330, 443)])
host("legacy-app.example.com", "203.0.113.20", "Windows Server 2016", [(277650, 443), (298387, 443, SH), (104743, 443), (157288, 443), (83875, 443), (35291, 443)])
host("bastion.example.com", "203.0.113.30", "Debian 12", [(277653, 22, "sntrup761x25519-sha512@openssh.com"), (277650, 8443), (298387, 8443, SH)])
host("old-vpn.example.com", "203.0.113.40", "FortiOS", [(104743, 443), (20007, 443), (65821, 443)])
host("printer.example.com", "203.0.113.50", "HP JetDirect", [(21643, 443), (10863, 443)])
host("api.example.com", "203.0.113.60", "Amazon Linux 2023", [(277653, 443, "X25519Kyber768Draft00")])
class T:
    class exports:
        @staticmethod
        def vulns(**kw): return iter(recs)
main._get_tio = lambda: T
uvicorn.run(main.app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")), log_level="warning")
