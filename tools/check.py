#!/usr/bin/env python3
"""
Skrip pemeriksaan (baseline / retest) untuk Lab Pertemuan 13 (Flask).
HANYA untuk aplikasi lab lokal: menolak target selain localhost / 127.0.0.1.

Pemakaian:  python tools/check.py [BASE_URL]     (default http://127.0.0.1:5050)
"""
import http.client
import re
import sys
from urllib.parse import urlparse, urlencode

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5050"
u = urlparse(BASE)
if u.scheme != "http" or u.hostname not in ("localhost", "127.0.0.1"):
    print("Ditolak: skrip ini hanya boleh dipakai pada lab lokal (http://127.0.0.1 atau localhost).")
    sys.exit(2)

passed = failed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"  [PASS] {msg}")


def bad(msg):
    global failed
    failed += 1
    print(f"  [FAIL] {msg}")


def info(msg):
    print(f"  [INFO] {msg}")


def req(path, method="GET", data=None):
    """Kembalikan (status, objek header, isi). Tidak mengikuti redirect."""
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=5)
    headers, body = {}, None
    if data is not None:
        body = urlencode(data)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    r = conn.getresponse()
    text = r.read().decode("utf-8", "replace")
    out = (r.status, r.msg, text)
    conn.close()
    return out


print(f"== Target: {BASE}")
try:
    status, H, _ = req("/")
except OSError:
    print("Tidak dapat terhubung ke lab. Pastikan aplikasi berjalan:  python app.py")
    sys.exit(2)


def hdr(name):
    return H.get(name)


print("[1] Security headers pada /")
if hdr("Content-Security-Policy"): ok("Content-Security-Policy")
else: bad("Content-Security-Policy")
if (hdr("X-Content-Type-Options") or "").lower() == "nosniff": ok("X-Content-Type-Options: nosniff")
else: bad("X-Content-Type-Options: nosniff")
if hdr("Referrer-Policy"): ok("Referrer-Policy")
else: bad("Referrer-Policy")
if hdr("Permissions-Policy"): ok("Permissions-Policy")
else: bad("Permissions-Policy")
if hdr("X-Frame-Options") or "frame-ancestors" in (hdr("Content-Security-Policy") or "").lower():
    ok("Perlindungan framing (X-Frame-Options / frame-ancestors)")
else:
    bad("Perlindungan framing (X-Frame-Options / frame-ancestors)")
csp = (hdr("Content-Security-Policy") or "")
script_src = re.search(r"script-src([^;]*)", csp)
if script_src and "unsafe-inline" in script_src.group(1):
    bad("CSP script-src memuat 'unsafe-inline' (melemahkan CSP)")
info("HSTS tidak dinilai: lab berjalan di HTTP. Bahas pada diskusi.")

print("[2] Kebocoran informasi versi")
server = hdr("Server") or ""
if re.search(r"werkzeug|python|\d+\.\d+", server, re.I): bad(f"Header Server membocorkan teknologi/versi ({server})")
else: ok("Header Server tidak membocorkan teknologi/versi")

print("[3] Penanganan error")
status, _, body = req("/report?n=0")
if re.search(r"Traceback|ZeroDivisionError|Werkzeug Debugger|\.py", body):
    bad("Halaman error masih membocorkan detail (traceback / nama berkas)")
else:
    ok("Halaman error tidak membocorkan detail")

print("[4] Eksposur file dan direktori")
status, _, body = req("/backup/")
if "Index of" in body: bad("Daftar isi /backup/ masih tampil")
else: ok(f"Daftar isi /backup/ tidak tampil (HTTP {status})")
for path in ("/.env", "/backup/config.old.txt", "/app.py"):
    status, _, body = req(path)
    if status == 200: bad(f"{path} masih dapat diakses (HTTP {status})")
    else: ok(f"{path} tidak dapat diakses (HTTP {status})")

print("[5] Cookie sesi")
cookies = H.get_all("Set-Cookie") or []
sess = [c for c in cookies if c.lower().startswith("session=")]
if not sess:
    bad("Tidak ada cookie sesi pada respons / (pastikan aplikasi berjalan normal)")
else:
    c = sess[0].lower()
    if "httponly" in c: ok("Cookie: HttpOnly")
    else: bad("Cookie: HttpOnly")
    if "samesite=lax" in c or "samesite=strict" in c: ok("Cookie: SameSite")
    else: bad("Cookie: SameSite (Lax/Strict)")
    if "secure" in c: ok("Cookie: Secure")
    else: info("Cookie Secure belum ada (opsional di lab HTTP; wajib di produksi HTTPS)")

print("[6] Kredensial bawaan")
status, RH, _ = req("/login", "POST", {"username": "admin", "password": "admin123"})
if status in (301, 302, 303) and "/admin" in (RH.get("Location") or ""):
    bad("Login admin / admin123 masih berhasil")
else:
    ok("Login admin / admin123 ditolak")

print(f"\nRingkasan: {passed} PASS, {failed} FAIL")
sys.exit(0 if failed == 0 else 1)
