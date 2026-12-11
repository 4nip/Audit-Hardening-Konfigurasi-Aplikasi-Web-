# Lab Pertemuan 13 - Security Misconfiguration & Security Headers (Flask)

Aplikasi LAB yang sengaja dibuat tidak aman. Hanya jalankan di komputer Anda sendiri.
Aplikasi hanya mendengarkan 127.0.0.1:5050 (tidak terjangkau dari jaringan).
Seluruh "kredensial" dan "data" di folder ini adalah data palsu.

Linux / macOS:
    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    python app.py

Windows (PowerShell):
    py -m venv venv ; venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python app.py

Buka http://127.0.0.1:5050 lalu, di terminal kedua (venv aktif):
    python tools/check.py        # baseline / retest
