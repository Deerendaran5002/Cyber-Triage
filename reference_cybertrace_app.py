"""CYBERTRACE: a local-only backend for authorized or synthetic evidence."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("CYBERTRACE_DATA_DIR", BASE_DIR / "storage")).resolve()
EVIDENCE_DIR = DATA_DIR / "evidence"
DB_PATH = DATA_DIR / "cybertrace.sqlite3"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
ALLOWED_REPORTS = {"json", "csv", "pdf"}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES + 1024 * 1024  # Allow multipart headers around a max-size file
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect_db() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db() -> None:
    with connect_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
            original_name TEXT NOT NULL, stored_name TEXT NOT NULL, sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL, uploaded_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
            evidence_id TEXT REFERENCES evidence(id), title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
            source TEXT NOT NULL DEFAULT 'manual', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT REFERENCES cases(id),
            action TEXT NOT NULL, details_json TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
        CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
        CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_id);
        """)


def audit(db: sqlite3.Connection, case_id: str | None, action: str, details: dict[str, Any]) -> None:
    db.execute("INSERT INTO audit_log(case_id, action, details_json, created_at) VALUES (?, ?, ?, ?)",
               (case_id, action, json.dumps(details, sort_keys=True), now_iso()))


def error(message: str, status: int):
    return jsonify({"error": message}), status


def get_case(db: sqlite3.Connection, case_id: str):
    return db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()


def case_report(case_id: str) -> dict[str, Any] | None:
    with connect_db() as db:
        case = get_case(db, case_id)
        if case is None:
            return None
        evidence = db.execute("SELECT id, original_name, sha256, size_bytes, uploaded_at FROM evidence WHERE case_id = ? ORDER BY uploaded_at", (case_id,)).fetchall()
        findings = db.execute("SELECT id, evidence_id, title, description, severity, source, created_at FROM findings WHERE case_id = ? ORDER BY created_at", (case_id,)).fetchall()
        events = db.execute("SELECT action, details_json, created_at FROM audit_log WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    return {
        "case": dict(case),
        "evidence": [dict(row) for row in evidence],
        "findings": [dict(row) for row in findings],
        "audit": [{"action": row["action"], "details": json.loads(row["details_json"]), "created_at": row["created_at"]} for row in events],
    }


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "CYBERTRACE API", "api_version": "1"})


@app.post("/api/cases")
def create_case():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Send a JSON object with a title and optional description.", 400)
    title = str(data.get("title", "")).strip()
    description = str(data.get("description", "")).strip()
    if not title:
        return error("title is required.", 400)
    if len(title) > 200 or len(description) > 5000:
        return error("title must be at most 200 characters and description at most 5000.", 400)
    case_id, created_at = str(uuid.uuid4()), now_iso()
    with connect_db() as db:
        db.execute("INSERT INTO cases(id, title, description, created_at) VALUES (?, ?, ?, ?)", (case_id, title, description, created_at))
        audit(db, case_id, "case_created", {"title": title})
    return jsonify({"id": case_id, "title": title, "description": description, "created_at": created_at}), 201


@app.get("/api/cases")
def list_cases():
    with connect_db() as db:
        rows = db.execute("SELECT id, title, description, created_at FROM cases ORDER BY created_at DESC").fetchall()
    return jsonify({"cases": [dict(row) for row in rows]})


@app.get("/api/cases/<case_id>")
def read_case(case_id: str):
    with connect_db() as db:
        case = get_case(db, case_id)
        if case is None:
            return error("Case not found.", 404)
        evidence = db.execute("SELECT id, original_name, sha256, size_bytes, uploaded_at FROM evidence WHERE case_id = ? ORDER BY uploaded_at", (case_id,)).fetchall()
    return jsonify({"case": dict(case), "evidence": [dict(row) for row in evidence]})


@app.post("/api/cases/<case_id>/evidence")
def upload_evidence(case_id: str):
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return error("Attach one file using the multipart field named 'file'.", 400)
    original_name = Path(upload.filename.replace("\\", "/")).name[:255] or "unnamed"
    evidence_id = str(uuid.uuid4())
    stored_name = evidence_id + ".bin"
    destination_dir = EVIDENCE_DIR / case_id
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / stored_name
    digest = hashlib.sha256()
    size = 0
    try:
        with connect_db() as db:
            if get_case(db, case_id) is None:
                return error("Case not found.", 404)
        # Write a separate copy under a generated name. Never alter the source file.
        with destination.open("xb") as output:
            while True:
                chunk = upload.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise RequestEntityTooLarge()
                digest.update(chunk)
                output.write(chunk)
        uploaded_at = now_iso()
        sha256 = digest.hexdigest()
        with connect_db() as db:
            db.execute("INSERT INTO evidence(id, case_id, original_name, stored_name, sha256, size_bytes, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (evidence_id, case_id, original_name, stored_name, sha256, size, uploaded_at))
            audit(db, case_id, "evidence_uploaded", {"evidence_id": evidence_id, "sha256": sha256, "size_bytes": size})
    except RequestEntityTooLarge:
        destination.unlink(missing_ok=True)
        return error("File exceeds the 50 MiB upload limit.", 413)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    return jsonify({"id": evidence_id, "case_id": case_id, "filename": original_name, "sha256": sha256, "size_bytes": size, "uploaded_at": uploaded_at}), 201


@app.get("/api/cases/<case_id>/findings")
def list_findings(case_id: str):
    with connect_db() as db:
        if get_case(db, case_id) is None:
            return error("Case not found.", 404)
        rows = db.execute("SELECT id, evidence_id, title, description, severity, source, created_at FROM findings WHERE case_id = ? ORDER BY created_at", (case_id,)).fetchall()
    return jsonify({"case_id": case_id, "findings": [dict(row) for row in rows]})


@app.post("/api/cases/<case_id>/findings")
def add_finding(case_id: str):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Send a JSON object with a title.", 400)
    title = str(data.get("title", "")).strip()
    description = str(data.get("description", "")).strip()
    severity = str(data.get("severity", "info")).lower()
    source = str(data.get("source", "analysis-engine")).strip()[:100]
    evidence_id = data.get("evidence_id") or None
    if not title or len(title) > 200 or len(description) > 10000:
        return error("title is required (max 200 characters); description max is 10000.", 400)
    if severity not in {"info", "low", "medium", "high", "critical"}:
        return error("severity must be info, low, medium, high, or critical.", 400)
    finding_id, created_at = str(uuid.uuid4()), now_iso()
    with connect_db() as db:
        if get_case(db, case_id) is None:
            return error("Case not found.", 404)
        if evidence_id and db.execute("SELECT 1 FROM evidence WHERE id = ? AND case_id = ?", (evidence_id, case_id)).fetchone() is None:
            return error("evidence_id must belong to this case.", 400)
        db.execute("INSERT INTO findings(id, case_id, evidence_id, title, description, severity, source, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (finding_id, case_id, evidence_id, title, description, severity, source, created_at))
        audit(db, case_id, "finding_added", {"finding_id": finding_id, "source": source})
    return jsonify({"id": finding_id, "case_id": case_id, "evidence_id": evidence_id, "title": title, "description": description, "severity": severity, "source": source, "created_at": created_at}), 201


@app.get("/api/cases/<case_id>/reports/<fmt>")
def export_report(case_id: str, fmt: str):
    fmt = fmt.lower()
    if fmt not in ALLOWED_REPORTS:
        return error("Format must be json, csv, or pdf.", 400)
    data = case_report(case_id)
    if data is None:
        return error("Case not found.", 404)
    if fmt == "json":
        return Response(json.dumps(data, indent=2), mimetype="application/json", headers={"Content-Disposition": f"attachment; filename=cybertrace-{case_id}.json"})
    if fmt == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        def csv_safe(value: Any) -> Any:
            # Prevent spreadsheet apps from treating untrusted text as a formula.
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + value
            return value
        writer.writerow(["record_type", "id", "title_or_filename", "description_or_hash", "severity", "source", "evidence_id", "size_bytes", "created_at"])
        case = data["case"]
        writer.writerow([csv_safe(value) for value in ["case", case["id"], case["title"], case["description"], "", "", "", "", case["created_at"]]])
        for item in data["evidence"]:
            writer.writerow([csv_safe(value) for value in ["evidence", item["id"], item["original_name"], item["sha256"], "", "", "", item["size_bytes"], item["uploaded_at"]]])
        for item in data["findings"]:
            writer.writerow([csv_safe(value) for value in ["finding", item["id"], item["title"], item["description"], item["severity"], item["source"], item["evidence_id"] or "", "", item["created_at"]]])
        return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=cybertrace-{case_id}.csv"})
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas
    except ImportError:
        return error("PDF export needs ReportLab. Install dependencies from requirements.txt.", 503)
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    y = height - 50
    def line(text: str, indent: int = 0):
        nonlocal y
        if y < 55:
            pdf.showPage()
            y = height - 50
        # Avoid control characters and keep long untrusted text from escaping the page.
        text = "".join(ch if ch.isprintable() else " " for ch in str(text))
        pdf.drawString(50 + indent, y, text[:110])
        y -= 16
    line("CYBERTRACE Forensic Case Report")
    line(f"Case: {data['case']['title']}")
    line(f"Case ID: {case_id}")
    line(f"Created: {data['case']['created_at']}")
    line("Description: " + data["case"]["description"])
    y -= 8
    line(f"Evidence ({len(data['evidence'])})")
    for item in data["evidence"]:
        line(f"{item['original_name']} | SHA-256: {item['sha256']} | {item['size_bytes']} bytes", 12)
    y -= 8
    line(f"Findings ({len(data['findings'])})")
    for item in data["findings"]:
        line(f"[{item['severity']}] {item['title']} (source: {item['source']})", 12)
        line(item["description"], 24)
    pdf.save()
    buffer.seek(0)
    return send_file(buffer, mimetype="application/pdf", as_attachment=True, download_name=f"cybertrace-{case_id}.pdf")


@app.errorhandler(RequestEntityTooLarge)
def too_large(_exc):
    return error("Request exceeds the 50 MiB upload limit.", 413)


init_db()

if __name__ == "__main__":
    # Local development only. Do not expose this debug server to a network.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
