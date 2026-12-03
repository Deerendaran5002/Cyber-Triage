"""Cyber Triage backend (Flask + SQLite). Connects analyzer.py to a real workflow:
case -> evidence import (SHA-256, read-only) -> analysis -> findings/review -> timeline -> reports.
"""
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import uuid
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape

from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from analyzer import TOOL_VERSION, analyze, load_iocs

APP_VERSION = "triage-app 0.1"
BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("TRIAGE_DB", os.path.join(BASE, "triage.db"))
STORAGE = os.environ.get("TRIAGE_STORAGE", os.path.join(BASE, "storage"))
ORIG_DIR = os.path.join(STORAGE, "originals")   # read-only originals
WORK_DIR = os.path.join(STORAGE, "working")     # copies that get analyzed
ALLOWED_EXT = {".log": "auth_log", ".txt": "auth_log", ".csv": "network_csv"}
MAX_BYTES = 50 * 1024 * 1024   # upload limit (from the CYBERTRACE backend contract)
REVIEW_STATUSES = ("Needs Review", "Confirmed", "Dismissed", "False Positive")
CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

LIMITATIONS = [
    "Only two evidence types are supported and tested: SSH-style authentication logs (.log/.txt) and network connection CSV files (.csv). RAW disk images, registry hives and PCAPs are not parsed.",
    "Scores come from deterministic rules with fixed weights. They are not machine learning and are not a verdict of maliciousness.",
    "IOCs in iocs.json are synthetic DEMO data, not real threat intelligence.",
    "The corroboration rule can be triggered by several rules firing on the same IP and may overstate independent support.",
    "A SHA-256 hash proves byte-level identity at the time it was measured. It does not prove that the evidence is authentic or that any finding is malicious.",
    "Timestamps without a timezone are reported as such (timezone_known = false); no timezone is assumed in the data.",
    "All findings require review by an investigator, who makes the final conclusions.",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  case_id TEXT PRIMARY KEY, title TEXT NOT NULL, examiner TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Open', notes TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (
  evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(case_id),
  name TEXT NOT NULL, type TEXT, size INTEGER, source TEXT,
  sha256 TEXT NOT NULL, hash_tool TEXT, imported_by TEXT, imported_at TEXT,
  integrity_status TEXT, original_path TEXT, working_path TEXT, analyzed_with TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
  artifact_id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL REFERENCES evidence(evidence_id),
  type TEXT, value TEXT, source_path TEXT, record_offset TEXT,
  event_time TEXT, timezone_known INTEGER, raw_line TEXT,
  UNIQUE (evidence_id, record_offset));
CREATE TABLE IF NOT EXISTS findings (
  finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(artifact_id),
  rule_id TEXT, severity TEXT, score INTEGER, explanation TEXT, basis TEXT,
  review_status TEXT NOT NULL DEFAULT 'Needs Review', examiner_notes TEXT DEFAULT '',
  UNIQUE (artifact_id, rule_id));
CREATE TABLE IF NOT EXISTS audit_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT, username TEXT, action TEXT, details TEXT, ts TEXT);
"""

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BYTES
IOCS = load_iocs(os.path.join(BASE, "iocs.json"))


# ---------- helpers ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    os.makedirs(ORIG_DIR, exist_ok=True)
    os.makedirs(WORK_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def operator():
    name = request.headers.get("X-Operator") or request.form.get("operator") or "examiner"
    return name.strip()[:60] or "examiner"


def audit(case_id, action, details=None):
    db().execute(
        "INSERT INTO audit_events (case_id, username, action, details, ts) VALUES (?,?,?,?,?)",
        (case_id, operator(), action, json.dumps(details or {}), now()))


def err(message, code=400):
    return jsonify({"error": message}), code


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def get_case(case_id):
    return db().execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()


def evidence_public(row):
    d = dict(row)
    d.pop("original_path", None)   # never expose server paths
    d.pop("working_path", None)
    return d


def _sort_key(ts):
    # Sort key only: naive times are treated as UTC for ordering, but timezone_known is still reported.
    if not ts:
        return (1, 0.0)
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (0, dt.timestamp())


def query_findings(case_id, severity=None, status=None, q=None):
    sql = """SELECT f.finding_id, f.rule_id, f.severity, f.score, f.explanation, f.basis,
                    f.review_status, f.examiner_notes,
                    a.type AS artifact_type, a.value, a.source_path, a.record_offset,
                    a.event_time, a.timezone_known, a.raw_line,
                    e.evidence_id, e.name AS evidence_name, e.sha256
             FROM findings f JOIN artifacts a ON a.artifact_id = f.artifact_id
             JOIN evidence e ON e.evidence_id = a.evidence_id
             WHERE e.case_id = ?"""
    params = [case_id]
    if severity:
        sql += " AND f.severity = ?"
        params.append(severity)
    if status:
        sql += " AND f.review_status = ?"
        params.append(status)
    if q:
        sql += " AND (a.value LIKE ? OR f.explanation LIKE ? OR a.raw_line LIKE ? OR f.rule_id LIKE ?)"
        params += [f"%{q}%"] * 4
    sql += " ORDER BY f.score DESC, f.finding_id"
    return [dict(r) for r in db().execute(sql, params)]


def query_timeline(case_id):
    rows = db().execute(
        """SELECT a.artifact_id, a.type, a.value, a.source_path, a.record_offset, a.event_time,
                  a.timezone_known, e.name AS evidence_name,
                  MAX(f.score) AS score, MAX(f.severity) AS severity_any
           FROM artifacts a JOIN evidence e ON e.evidence_id = a.evidence_id
           LEFT JOIN findings f ON f.artifact_id = a.artifact_id
           WHERE e.case_id = ? GROUP BY a.artifact_id""", (case_id,)).fetchall()
    events = [dict(r) for r in rows]
    for ev in events:
        s = ev["score"]
        ev["severity"] = None if s is None else ("High" if s >= 70 else "Medium" if s >= 40 else "Low")
        ev.pop("severity_any", None)
    events.sort(key=lambda ev: _sort_key(ev["event_time"]))
    return events


def query_summary(case_id):
    d = db()
    sev = {"High": 0, "Medium": 0, "Low": 0}
    base = """FROM findings f JOIN artifacts a ON a.artifact_id=f.artifact_id
              JOIN evidence e ON e.evidence_id=a.evidence_id WHERE e.case_id=?"""
    for r in d.execute(f"SELECT f.severity s, COUNT(*) n {base} GROUP BY f.severity", (case_id,)):
        sev[r["s"]] = r["n"]
    by_type = {r["t"]: r["n"] for r in d.execute(f"SELECT a.type t, COUNT(*) n {base} GROUP BY a.type", (case_id,))}
    by_src = {r["t"]: r["n"] for r in d.execute(f"SELECT e.name t, COUNT(*) n {base} GROUP BY e.name", (case_id,))}
    by_status = {r["t"]: r["n"] for r in d.execute(f"SELECT f.review_status t, COUNT(*) n {base} GROUP BY f.review_status", (case_id,))}
    n_ev = d.execute("SELECT COUNT(*) FROM evidence WHERE case_id=?", (case_id,)).fetchone()[0]
    n_art = d.execute("SELECT COUNT(*) FROM artifacts a JOIN evidence e ON e.evidence_id=a.evidence_id WHERE e.case_id=?", (case_id,)).fetchone()[0]
    return {"evidence_count": n_ev, "artifact_count": n_art, "findings_by_severity": sev,
            "findings_by_artifact_type": by_type, "findings_by_source": by_src,
            "findings_by_review_status": by_status}


def build_report(case_id):
    d = db()
    case = dict(get_case(case_id))
    evidence = [evidence_public(r) for r in d.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY evidence_id", (case_id,))]
    return {
        "report_generated_at": now(),
        "tool": {"app": APP_VERSION, "analyzer": TOOL_VERSION},
        "analysis_scope": {
            "evidence_files": [e["name"] for e in evidence],
            "parsers": ["auth_log", "network_csv"],
            "rules": ["R-IOC (+40)", "R-PERSIST (+20)", "R-BURST (+15)", "R-PATH (+10)", "R-CORR (+15)"],
            "ioc_source": "iocs.json (synthetic DEMO data)",
        },
        "case": case,
        "evidence": evidence,
        "summary": query_summary(case_id),
        "findings": query_findings(case_id),
        "timeline": query_timeline(case_id),
        "labels": {
            "observed_data": "artifact fields: value, source file, record offset, event time, raw line",
            "heuristic_alert": "rule ids, score and explanation from deterministic rules (advisory)",
            "analyst_interpretation": "review_status and examiner_notes entered by the investigator",
        },
        "hash_note": LIMITATIONS[4],
        "limitations": LIMITATIONS,
    }


def csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s   # stop spreadsheet formula injection


def build_csv(report):
    out = io.StringIO()
    cols = ["finding_id", "severity", "score", "review_status", "rule_id", "artifact_type", "value",
            "evidence_name", "sha256", "record_offset", "event_time", "timezone_known",
            "basis", "explanation", "examiner_notes"]
    w = csv.writer(out)
    w.writerow(cols)
    for f in report["findings"]:
        w.writerow([csv_safe(f.get(c)) for c in cols])
    return out.getvalue()


def build_pdf(report):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36,
                            title=f"Triage report {report['case']['case_id']}")
    ss = getSampleStyleSheet()
    small = ss["BodyText"].clone("small", fontSize=7.5, leading=9)

    def P(text, style=None):
        return Paragraph(xml_escape(str(text if text is not None else "")), style or small)

    def table(rows, widths):
        t = Table(rows, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dde3ee")),
                               ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    c, s = report["case"], report["summary"]
    story = [Paragraph("Cyber Triage Investigation Report", ss["Title"]),
             P(f"Generated: {report['report_generated_at']}  |  Tool: {report['tool']['app']} / {report['tool']['analyzer']}"),
             Spacer(1, 8), Paragraph("1. Case overview", ss["Heading2"]),
             table([[P("Case ID"), P(c["case_id"])], [P("Title"), P(c["title"])], [P("Examiner"), P(c["examiner"])],
                    [P("Status"), P(c["status"])], [P("Created"), P(c["created_at"])], [P("Notes"), P(c["notes"])],
                    [P("Scope"), P("; ".join(report["analysis_scope"]["evidence_files"]) or "no evidence")]], [90, 433]),
             Spacer(1, 8), Paragraph("2. Evidence inventory and hashes", ss["Heading2"])]
    rows = [[P("Name"), P("Size"), P("Imported"), P("SHA-256"), P("Integrity")]]
    for e in report["evidence"]:
        rows.append([P(e["name"]), P(e["size"]), P(f"{e['imported_at']} by {e['imported_by']}"), P(e["sha256"]), P(e["integrity_status"])])
    story += [table(rows, [100, 40, 95, 190, 98]), Spacer(1, 4), P(report["hash_note"]),
              Spacer(1, 8), Paragraph("3. Analysis summary", ss["Heading2"]),
              P(f"Evidence items: {s['evidence_count']}  |  Artifacts parsed: {s['artifact_count']}  |  Findings by severity: {s['findings_by_severity']}"),
              P(f"By artifact type: {s['findings_by_artifact_type']}  |  By review status: {s['findings_by_review_status']}"),
              Spacer(1, 4), P("Labels: observed data = artifact fields; heuristic alert = rule score and explanation (advisory); analyst interpretation = review status and notes."),
              Spacer(1, 8), Paragraph("4. Prioritized findings", ss["Heading2"])]
    shown = report["findings"][:40]
    rows = [[P("Severity"), P("Score"), P("Rule"), P("Artifact / source"), P("Explanation"), P("Review")]]
    for f in shown:
        rows.append([P(f["severity"]), P(f["score"]), P(f["rule_id"]),
                     P(f"{f['value']} ({f['evidence_name']}, {f['record_offset']})"), P(f["explanation"]), P(f["review_status"])])
    story.append(table(rows, [40, 32, 70, 110, 200, 71]))
    if len(report["findings"]) > len(shown):
        story.append(P(f"Showing top {len(shown)} of {len(report['findings'])} findings. See the CSV/JSON export for all."))
    story += [Spacer(1, 8), Paragraph("5. Timeline snapshot", ss["Heading2"])]
    rows = [[P("Time"), P("Type"), P("Value"), P("Source"), P("Severity")]]
    for ev in report["timeline"][:20]:
        t = ev["event_time"] or "unknown"
        if ev["event_time"] and not ev["timezone_known"]:
            t += " (no timezone)"
        rows.append([P(t), P(ev["type"]), P(ev["value"]), P(f"{ev['evidence_name']}, {ev['record_offset']}"), P(ev["severity"] or "-")])
    story.append(table(rows, [125, 70, 130, 120, 78]))
    story += [Spacer(1, 8), Paragraph("6. Limitations", ss["Heading2"])]
    story += [P(f"- {item}") for item in report["limitations"]]
    doc.build(story)
    return buf.getvalue()


# ---------- routes ----------
@app.after_request
def cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Operator"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
    return resp


@app.errorhandler(413)
def too_large(_e):
    return err(f"File too large (limit {MAX_BYTES // (1024 * 1024)} MB)", 413)


@app.get("/")
def index():
    return send_from_directory(BASE, "index.html")


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "CYBERTRACE API", "api_version": "1", "app": APP_VERSION})


@app.post("/api/cases")
def create_case():
    data = request.get_json(silent=True) or {}
    case_id = str(data.get("case_id", "")).strip()
    title = str(data.get("title", "")).strip()
    examiner = str(data.get("examiner", "")).strip()
    if not CASE_ID_RE.match(case_id):
        return err("case_id is required (letters, digits, - or _, max 40)")
    if not title or not examiner:
        return err("title and examiner are required")
    try:
        db().execute("INSERT INTO cases (case_id, title, examiner, notes, created_at) VALUES (?,?,?,?,?)",
                     (case_id, title, examiner, str(data.get("notes", "")), now()))
    except sqlite3.IntegrityError:
        return err("Case ID already exists", 409)
    audit(case_id, "CASE_CREATED", {"title": title, "examiner": examiner})
    db().commit()
    return jsonify(dict(get_case(case_id))), 201


@app.get("/api/cases")
def list_cases():
    return jsonify([dict(r) for r in db().execute("SELECT * FROM cases ORDER BY created_at DESC")])


@app.get("/api/cases/<case_id>")
def case_detail(case_id):
    case = get_case(case_id)
    if not case:
        return err("Case not found", 404)
    return jsonify({"case": dict(case), "summary": query_summary(case_id)})


@app.get("/api/iocs")
def list_iocs():
    return jsonify(list(IOCS.values()))


@app.post("/api/cases/<case_id>/evidence")
def import_evidence(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    f = request.files.get("file")
    if not f or not f.filename:
        return err("No file uploaded")
    name = secure_filename(f.filename)          # blocks path traversal
    ext = os.path.splitext(name)[1].lower()
    if not name or ext not in ALLOWED_EXT:
        audit(case_id, "IMPORT_REJECTED", {"name": f.filename[:100], "reason": "unsupported type"})
        db().commit()
        return err(f"Unsupported file type '{ext}'. Supported: {', '.join(sorted(ALLOWED_EXT))}")
    stored = f"{uuid.uuid4().hex[:8]}_{name}"
    orig_path = os.path.join(ORIG_DIR, case_id, stored)
    work_path = os.path.join(WORK_DIR, case_id, stored)
    os.makedirs(os.path.dirname(orig_path), exist_ok=True)
    os.makedirs(os.path.dirname(work_path), exist_ok=True)
    f.save(orig_path)
    size = os.path.getsize(orig_path)
    if size == 0:
        os.chmod(orig_path, 0o644)
        os.remove(orig_path)
        audit(case_id, "IMPORT_REJECTED", {"name": name, "reason": "empty file"})
        db().commit()
        return err("File is empty")
    digest = sha256_file(orig_path)
    shutil.copyfile(orig_path, work_path)       # analysis runs on the working copy only
    os.chmod(orig_path, 0o444)                  # original becomes read-only
    cur = db().execute(
        """INSERT INTO evidence (case_id, name, type, size, source, sha256, hash_tool, imported_by,
                                 imported_at, integrity_status, original_path, working_path)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (case_id, name, ALLOWED_EXT[ext], size, request.form.get("source", "").strip()[:200], digest,
         "hashlib sha256 (Python)", operator(), now(), "Verified (at import)", orig_path, work_path))
    eid = cur.lastrowid
    audit(case_id, "EVIDENCE_IMPORTED", {"evidence_id": eid, "name": name, "size": size, "sha256": digest})
    db().commit()
    return jsonify(evidence_public(db().execute("SELECT * FROM evidence WHERE evidence_id=?", (eid,)).fetchone())), 201


@app.get("/api/cases/<case_id>/evidence")
def list_evidence(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    rows = db().execute("SELECT * FROM evidence WHERE case_id=? ORDER BY evidence_id", (case_id,))
    return jsonify([evidence_public(r) for r in rows])


@app.post("/api/evidence/<int:eid>/analyze")
def analyze_evidence(eid):
    d = db()
    ev = d.execute("SELECT * FROM evidence WHERE evidence_id=?", (eid,)).fetchone()
    if not ev:
        return err("Evidence not found", 404)
    case_id = ev["case_id"]
    before = sha256_file(ev["original_path"])
    if before != ev["sha256"]:
        d.execute("UPDATE evidence SET integrity_status='MISMATCH' WHERE evidence_id=?", (eid,))
        audit(case_id, "INTEGRITY_MISMATCH", {"evidence_id": eid, "expected": ev["sha256"], "found": before})
        d.commit()
        return err("Integrity check failed: the original evidence no longer matches its import hash", 409)
    audit(case_id, "ANALYSIS_STARTED", {"evidence_id": eid, "analyzer": TOOL_VERSION})
    try:
        result = analyze(ev["working_path"], IOCS)
    except Exception as exc:  # safe error, app stays responsive
        audit(case_id, "ANALYSIS_FAILED", {"evidence_id": eid, "error": str(exc)[:200]})
        d.commit()
        return err(f"Could not analyze this evidence: {exc}")
    for a in result["artifacts"]:
        d.execute(
            """INSERT OR IGNORE INTO artifacts (evidence_id, type, value, source_path, record_offset,
                                                event_time, timezone_known, raw_line)
               VALUES (?,?,?,?,?,?,?,?)""",
            (eid, a["type"], a["value"], ev["name"], a["record_offset"],
             a["event_time"].isoformat() if a["event_time"] else None, int(a["timezone_known"]), a["raw_line"]))
    ids = {r["record_offset"]: r["artifact_id"] for r in
           d.execute("SELECT artifact_id, record_offset FROM artifacts WHERE evidence_id=?", (eid,))}
    new_findings = 0
    for f in result["findings"]:
        cur = d.execute(
            """INSERT OR IGNORE INTO findings (artifact_id, rule_id, severity, score, explanation, basis)
               VALUES (?,?,?,?,?,?)""",
            (ids[f["artifact_offset"]], f["rule_id"], f["severity"], f["score"], f["explanation"], f["basis"]))
        new_findings += cur.rowcount
    after = sha256_file(ev["original_path"])
    status = "Verified" if after == ev["sha256"] else "MISMATCH"
    d.execute("UPDATE evidence SET integrity_status=?, analyzed_with=? WHERE evidence_id=?", (status, TOOL_VERSION, eid))
    audit(case_id, "ANALYSIS_FINISHED", {"evidence_id": eid, "artifacts": len(result["artifacts"]),
                                         "findings": len(result["findings"]), "new_findings": new_findings,
                                         "integrity": status})
    d.commit()
    out = {"evidence_id": eid, "artifacts_parsed": len(result["artifacts"]), "findings_total": len(result["findings"]),
           "new_findings": new_findings, "sha256_before": before, "sha256_after": after,
           "integrity_status": status, "analyzer": TOOL_VERSION}
    if not result["artifacts"]:
        out["warning"] = "No parsable records were found. The file may be corrupt or in an unexpected format."
    return jsonify(out)


@app.get("/api/cases/<case_id>/findings")
def list_findings(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    return jsonify(query_findings(case_id, request.args.get("severity"), request.args.get("status"), request.args.get("q")))


MANUAL_SEVERITY = {"info": ("Low", 5), "low": ("Low", 20), "medium": ("Medium", 50),
                   "high": ("High", 75), "critical": ("High", 95)}


@app.post("/api/cases/<case_id>/findings")
def add_finding(case_id):
    """Accept one finding from an external analysis engine or an examiner (CYBERTRACE contract).
    Body: {evidence_id, title, description, severity: info|low|medium|high|critical, source}.
    It is stored as a 'manual' artifact + finding so it shows in the list, timeline and reports."""
    if not get_case(case_id):
        return err("Case not found", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return err("Send a JSON object with a title.")
    title = str(data.get("title", "")).strip()
    description = str(data.get("description", "")).strip()
    severity = str(data.get("severity", "info")).lower()
    source = str(data.get("source", "analysis-engine")).strip()[:100] or "analysis-engine"
    if not title or len(title) > 200 or len(description) > 10000:
        return err("title is required (max 200 characters); description max is 10000.")
    if severity not in MANUAL_SEVERITY:
        return err("severity must be info, low, medium, high, or critical.")
    try:
        eid = int(data.get("evidence_id"))
    except (TypeError, ValueError):
        return err("evidence_id (an evidence item of this case) is required.")
    d = db()
    if not d.execute("SELECT 1 FROM evidence WHERE evidence_id=? AND case_id=?", (eid, case_id)).fetchone():
        return err("evidence_id must belong to this case.")
    label, score = MANUAL_SEVERITY[severity]
    offset = "manual-" + uuid.uuid4().hex[:8]
    cur = d.execute(
        """INSERT INTO artifacts (evidence_id, type, value, source_path, record_offset, event_time,
                                  timezone_known, raw_line) VALUES (?,?,?,?,?,?,?,?)""",
        (eid, "manual", title, source, offset, None, 0, description))
    fcur = d.execute(
        """INSERT INTO findings (artifact_id, rule_id, severity, score, explanation, basis)
           VALUES (?,?,?,?,?,?)""",
        (cur.lastrowid, "MANUAL", label, score, description or title, f"external finding from {source} (severity: {severity})"))
    audit(case_id, "FINDING_ADDED", {"finding_id": fcur.lastrowid, "source": source, "severity": severity})
    d.commit()
    return jsonify({"finding_id": fcur.lastrowid, "case_id": case_id, "evidence_id": eid, "title": title,
                    "severity": label, "score": score, "source": source}), 201


@app.patch("/api/findings/<int:fid>")
def review_finding(fid):
    data = request.get_json(silent=True) or {}
    row = db().execute("""SELECT f.*, e.case_id FROM findings f JOIN artifacts a ON a.artifact_id=f.artifact_id
                          JOIN evidence e ON e.evidence_id=a.evidence_id WHERE f.finding_id=?""", (fid,)).fetchone()
    if not row:
        return err("Finding not found", 404)
    status = data.get("review_status", row["review_status"])
    if status not in REVIEW_STATUSES:
        return err(f"review_status must be one of: {', '.join(REVIEW_STATUSES)}")
    notes = str(data.get("examiner_notes", row["examiner_notes"] or ""))[:2000]
    db().execute("UPDATE findings SET review_status=?, examiner_notes=? WHERE finding_id=?", (status, notes, fid))
    audit(row["case_id"], "FINDING_REVIEWED", {"finding_id": fid, "from": row["review_status"], "to": status})
    db().commit()
    return jsonify({"finding_id": fid, "review_status": status, "examiner_notes": notes})


@app.get("/api/cases/<case_id>/timeline")
def timeline(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    return jsonify(query_timeline(case_id))


@app.get("/api/cases/<case_id>/summary")
def summary(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    return jsonify(query_summary(case_id))


@app.get("/api/cases/<case_id>/audit")
def audit_trail(case_id):
    if not get_case(case_id):
        return err("Case not found", 404)
    rows = db().execute("SELECT * FROM audit_events WHERE case_id=? ORDER BY event_id", (case_id,))
    return jsonify([dict(r) for r in rows])


@app.get("/api/cases/<case_id>/reports/<fmt>")   # CYBERTRACE-style path; same output as report.<fmt>
def report_alias(case_id, fmt):
    return report(case_id, fmt)


@app.get("/api/cases/<case_id>/report.<fmt>")
def report(case_id, fmt):
    if not get_case(case_id):
        return err("Case not found", 404)
    if fmt not in ("json", "csv", "pdf"):
        return err("Format must be json, csv or pdf", 404)
    rep = build_report(case_id)
    audit(case_id, "REPORT_EXPORTED", {"format": fmt})
    db().commit()
    fname = f"triage_{case_id}.{fmt}"
    headers = {"Content-Disposition": f"attachment; filename={fname}"}
    if fmt == "json":
        return Response(json.dumps(rep, indent=2), mimetype="application/json", headers=headers)
    if fmt == "csv":
        return Response(build_csv(rep), mimetype="text/csv", headers=headers)
    try:
        return Response(build_pdf(rep), mimetype="application/pdf", headers=headers)
    except ImportError:
        return err("PDF export needs reportlab: python3 -m pip install reportlab", 501)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
