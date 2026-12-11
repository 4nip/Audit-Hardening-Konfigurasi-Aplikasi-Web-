"""
Lab Pertemuan 13 - Portal Kemahasiswaan (Flask)
Aplikasi LAB untuk praktikum Keamanan Web. Hanya jalankan di komputer Anda sendiri.
"""
import os
from flask import Flask, render_template, request, session, redirect, abort
from markupsafe import escape
from werkzeug.serving import WSGIRequestHandler


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ------------------------------------------------------------------ Konfigurasi
app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("LAB_SECRET_KEY") or os.urandom(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ADMIN_USER = "admin"
ADMIN_PASS = os.environ.get("LAB_ADMIN_PASS")


class HandlerSenyap(WSGIRequestHandler):
    def version_string(self):
        return "webserver"


# ------------------------------------------------------------------ Header respons
@app.after_request
def tambah_header(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    return resp



# ------------------------------------------------------------------ Halaman
@app.route("/")
def index():
    session["kunjungan"] = session.get("kunjungan", 0) + 1
    return render_template("index.html", kunjungan=session["kunjungan"])


@app.route("/login", methods=["GET", "POST"])
def login():
    pesan = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if ADMIN_PASS and u == ADMIN_USER and p == ADMIN_PASS:
            session["user"] = u
            return redirect("/admin")
        pesan = "Username atau password salah."
    return render_template("login.html", pesan=pesan)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/admin")
def admin():
    if not session.get("user"):
        return redirect("/login")
    return render_template("admin.html", user=session["user"])


@app.route("/report")
def report():
    total = 270
    n = int(request.args.get("n", 0))
    rata = total // n
    return render_template("report.html", rata=rata)


# @app.route("/backup/")
# def backup_index():
#     folder = os.path.join(BASE_DIR, "backup")
#     if not os.path.isdir(folder):
#         abort(404)
#     items = "".join(
#         f'<li><a href="/backup/{escape(n)}">{escape(n)}</a></li>'
#         for n in sorted(os.listdir(folder))
#     )
#     return (
#         "<html><head><title>Index of /backup/</title></head><body>"
#         f"<h1>Index of /backup/</h1><ul>{items}</ul></body></html>"
#     )


# ------------------------------------------------------------------ Menjalankan
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False, request_handler=HandlerSenyap)
