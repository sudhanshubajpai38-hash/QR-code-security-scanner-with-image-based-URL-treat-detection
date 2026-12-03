import os
import csv
import json
import sqlite3
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, jsonify, send_file
)
from fpdf import FPDF

from scanner.qr_decoder import save_and_validate_image, decode_qr_from_file
from scanner.camera_scanner import decode_qr_from_base64
from security.url_analyzer import analyze_url
from security.risk_assessment import calculate_risk

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "qr_shield_dev_secret_2026")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
REPORTS_FOLDER = os.path.join(BASE_DIR, 'reports')
DB_PATH = os.path.join(BASE_DIR, 'database.db')

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORTS_FOLDER, exist_ok=True)


# ── Database ────────────────────────────────────────────────────────────────

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    # Create table if it doesn't exist
    conn.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT NOT NULL,
            source_type TEXT NOT NULL,
            qr_content TEXT NOT NULL,
            is_url INTEGER NOT NULL,
            domain TEXT,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            indicators_json TEXT NOT NULL,
            upi_details_json TEXT,
            reputation_verdict TEXT
        )
    ''')
    # ── Non-destructive migration: add new columns to existing DBs ───────────
    existing_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
    }
    if 'upi_details_json' not in existing_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN upi_details_json TEXT")
    if 'reputation_verdict' not in existing_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN reputation_verdict TEXT")
    conn.commit()
    conn.close()


init_db()


def save_scan_record(source_type: str, content: str, analysis: dict, risk: dict) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Serialize UPI fields if present
    upi_json = None
    if risk.get("is_upi") and risk.get("upi_fields"):
        upi_json = json.dumps(risk["upi_fields"])

    # Store domain reputation verdict
    rep_verdict = analysis.get("reputation", {}).get("verdict", "N/A")

    cursor.execute('''
        INSERT INTO scans (
            scan_time, source_type, qr_content, is_url, domain,
            risk_score, risk_level, indicators_json,
            upi_details_json, reputation_verdict
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        scan_time,
        source_type,
        content,
        1 if analysis.get("is_url") else 0,
        analysis.get("domain", "N/A"),
        risk["score"],
        risk["level"],
        json.dumps(risk["indicators"]),
        upi_json,
        rep_verdict,
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id


# ── Routes ──────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan-image', methods=['POST'])
def scan_image():
    file = request.files.get('qr_image')
    valid, result = save_and_validate_image(file, UPLOAD_FOLDER)
    if not valid:
        flash(result, 'danger')
        return redirect(url_for('index'))

    file_path = result
    # Decode first, then remove — fixing the original finally-before-decode bug
    detected, qr_data = decode_qr_from_file(file_path)
    try:
        os.remove(file_path)
    except OSError:
        pass

    if not detected:
        # qr_data is an error string when detected=False
        flash(qr_data, 'warning')
        return redirect(url_for('index'))

    # qr_data is a list of decoded strings when detected=True
    qr_list = qr_data if isinstance(qr_data, list) else [qr_data]

    # For multiple QR codes, save all and redirect to the first result
    scan_ids = []
    for content in qr_list:
        analysis = analyze_url(content)
        risk = calculate_risk(analysis)
        scan_id = save_scan_record("Image Upload", content, analysis, risk)
        scan_ids.append(scan_id)

    if len(scan_ids) > 1:
        flash(f"{len(scan_ids)} QR codes detected in this image. Showing analysis of the first one.", "info")

    return redirect(url_for('view_result', scan_id=scan_ids[0]))


@app.route('/scan-camera', methods=['POST'])
def scan_camera():
    payload = request.get_json(silent=True) or {}
    frame_data = payload.get('image', '')
    detected, qr_data = decode_qr_from_base64(frame_data)

    if not detected:
        return jsonify({"detected": False, "message": qr_data})

    analysis = analyze_url(qr_data)
    risk = calculate_risk(analysis)
    scan_id = save_scan_record("Live Camera", qr_data, analysis, risk)
    return jsonify({"detected": True, "redirect_url": url_for('view_result', scan_id=scan_id)})


@app.route('/result/<int:scan_id>')
def view_result(scan_id):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
    conn.close()
    if not row:
        flash("Scan record not found.", "danger")
        return redirect(url_for('index'))

    scan = dict(row)
    scan['indicators'] = json.loads(scan['indicators_json'])

    # Re-run analysis so template gets full analysis + upi_fields + reputation
    analysis = analyze_url(scan['qr_content'])
    risk = calculate_risk(analysis)

    # Restore stored UPI fields from DB if re-analysis did not produce them
    # (defensive: analysis always produces them now, but guard for old records)
    if not risk.get('upi_fields') and scan.get('upi_details_json'):
        risk['upi_fields'] = json.loads(scan['upi_details_json'])
        risk['is_upi'] = True

    return render_template('result.html', scan=scan, analysis=analysis, risk=risk)


@app.route('/dashboard')
def dashboard():
    conn = get_db_connection()
    total = conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0]
    low = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level = 'LOW RISK'").fetchone()[0]
    medium = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level = 'MEDIUM RISK'").fetchone()[0]
    high = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level = 'HIGH RISK'").fetchone()[0]
    unknown = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level = 'UNKNOWN'").fetchone()[0]
    recent = conn.execute('SELECT * FROM scans ORDER BY id DESC LIMIT 10').fetchall()
    conn.close()

    stats = {"total": total, "low": low, "medium": medium, "high": high, "unknown": unknown}
    return render_template('dashboard.html', stats=stats, recent=recent)


@app.route('/history')
def history():
    q = request.args.get('q', '').strip()
    level_filter = request.args.get('level', '').strip()
    conn = get_db_connection()

    base_query = 'SELECT * FROM scans'
    conditions = []
    params = []

    if q:
        conditions.append('(qr_content LIKE ? OR domain LIKE ?)')
        params.extend([f'%{q}%', f'%{q}%'])
    if level_filter:
        conditions.append('risk_level = ?')
        params.append(level_filter)

    if conditions:
        base_query += ' WHERE ' + ' AND '.join(conditions)

    base_query += ' ORDER BY id DESC'
    scans = conn.execute(base_query, params).fetchall()
    conn.close()
    return render_template('history.html', scans=scans, q=q, level_filter=level_filter)


@app.route('/export/csv')
def export_csv():
    conn = get_db_connection()
    scans = conn.execute(
        'SELECT id, scan_time, source_type, qr_content, domain, risk_score, risk_level '
        'FROM scans ORDER BY id DESC'
    ).fetchall()
    conn.close()

    csv_path = os.path.join(REPORTS_FOLDER, 'qr_shield_report.csv')
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['ID', 'Timestamp', 'Source', 'Extracted Content', 'Domain', 'Risk Score', 'Risk Level'])
        for row in scans:
            writer.writerow(list(row))

    return send_file(csv_path, as_attachment=True, download_name='qr_shield_report.csv')


@app.route('/export/pdf')
def export_pdf():
    conn = get_db_connection()
    scans = conn.execute(
        'SELECT id, scan_time, source_type, qr_content, risk_score, risk_level '
        'FROM scans ORDER BY id DESC LIMIT 50'
    ).fetchall()
    conn.close()

    pdf = FPDF()
    pdf.set_margins(15, 15, 15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 12, "QR Shield - Security Audit Report", ln=True, align="C")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  Total shown: {len(scans)}", ln=True, align="C")
    pdf.set_draw_color(60, 100, 160)
    pdf.line(15, pdf.get_y() + 2, 195, pdf.get_y() + 2)
    pdf.ln(6)

    for s in scans:
        # Sanitize content for latin-1 encoding used by FPDF
        safe_content = s['qr_content'][:80].encode('latin-1', 'replace').decode('latin-1')
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 7, f"#{s['id']}  {s['scan_time']}  |  {s['risk_level']} (Score: {s['risk_score']}/100)", ln=True)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, f"  Source: {s['source_type']}  |  Payload: {safe_content}", ln=True)
        pdf.ln(2)

    pdf_path = os.path.join(REPORTS_FOLDER, 'qr_shield_audit.pdf')
    pdf.output(pdf_path)
    return send_file(pdf_path, as_attachment=True, download_name='qr_shield_audit.pdf')


@app.route('/delete/<int:scan_id>', methods=['POST'])
def delete_scan(scan_id):
    conn = get_db_connection()
    conn.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
    conn.commit()
    conn.close()
    flash(f"Scan #{scan_id} deleted.", "info")
    return redirect(url_for('history'))


# ── Security headers (allow camera on localhost) ────────────────────────────
@app.after_request
def add_security_headers(response):
    # Allow camera in browser (required for getUserMedia on localhost)
    response.headers['Permissions-Policy'] = 'camera=(*)'
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    # Prevent MIME sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    # Bind to 127.0.0.1 so the browser treats it as a secure context
    # and camera API (getUserMedia) works without HTTPS.
    # To allow external access AND camera, use HTTPS with a certificate.
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"\n  QR Shield is running at: http://{host}:{port}")
    print(f"  Open in browser:         http://127.0.0.1:{port}\n")
    app.run(host=host, port=port, debug=True)
