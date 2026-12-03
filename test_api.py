"""End-to-end tests for the integrated app (uses a temporary database and storage folder)."""
import csv
import hashlib
import io
import json
import os
import stat
import tempfile

_tmp = tempfile.mkdtemp()
os.environ["TRIAGE_DB"] = os.path.join(_tmp, "test.db")
os.environ["TRIAGE_STORAGE"] = os.path.join(_tmp, "storage")

import app as appmod  # noqa: E402

client = appmod.app.test_client()
HDR = {"X-Operator": "tester"}
results = []


def check(name, expected, observed, ok):
    ok = bool(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    print(f"    expected: {expected}")
    print(f"    observed: {observed}")
    results.append(ok)


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def upload(case, filename, data):
    return client.post(f"/api/cases/{case}/evidence", headers=HDR,
                       data={"file": (io.BytesIO(data), filename), "source": "lab sample"},
                       content_type="multipart/form-data")


auth_bytes = open("sample_auth.log", "rb").read()
net_bytes = open("sample_network.csv", "rb").read()

# API1 create case
r = client.post("/api/cases", headers=HDR, json={"case_id": "C1", "title": "Demo", "examiner": "Tester"})
check("API1 Create case", "201 and case_id C1", f"{r.status_code}, {r.get_json().get('case_id')}",
      r.status_code == 201 and r.get_json()["case_id"] == "C1")

# API2 import supported evidence, hash matches an independent hash
r = upload("C1", "sample_auth.log", auth_bytes)
ev = r.get_json()
check("API2 Import + SHA-256", "201, sha256 equals independent hash, no server paths exposed",
      f"{r.status_code}, match={ev.get('sha256') == hashlib.sha256(auth_bytes).hexdigest()}",
      r.status_code == 201 and ev["sha256"] == hashlib.sha256(auth_bytes).hexdigest() and "original_path" not in ev)
eid = ev["evidence_id"]

# API3 unsupported type is rejected with a clear error and nothing is stored
r = upload("C1", "malware.exe", b"MZ fake")
n = len(client.get("/api/cases/C1/evidence").get_json())
check("API3 Unsupported input", "400 with clear error, evidence count stays 1",
      f"{r.status_code}, '{r.get_json().get('error')}', count={n}", r.status_code == 400 and "Unsupported" in r.get_json()["error"] and n == 1)

# API4 corrupt input: safe result, warning, app still responsive
r = upload("C1", "broken.log", b"\x00\xff\xfe garbage\n" * 5)
bad_id = r.get_json()["evidence_id"]
a = client.post(f"/api/evidence/{bad_id}/analyze", headers=HDR)
alive = client.get("/api/cases").status_code
check("API4 Corrupt input", "200 with warning, 0 artifacts, app responsive",
      f"{a.status_code}, artifacts={a.get_json().get('artifacts_parsed')}, warning={'warning' in a.get_json()}, alive={alive}",
      a.status_code == 200 and a.get_json()["artifacts_parsed"] == 0 and "warning" in a.get_json() and alive == 200)

# API5 analysis: IOC findings with source references, integrity verified
a = client.post(f"/api/evidence/{eid}/analyze", headers=HDR).get_json()
f = client.get("/api/cases/C1/findings").get_json()
top = f[0]
check("API5 Analysis + IOC finding", "7 findings, top is High 70 and names IOC 203.0.113.50 with source line, integrity Verified",
      f"{a['findings_total']} findings, top={top['severity']} {top['score']} at {top['record_offset']}, integrity={a['integrity_status']}",
      a["findings_total"] == 7 and top["score"] == 70 and "203.0.113.50" in top["explanation"] and a["integrity_status"] == "Verified")

# API6 re-analysis does not create duplicates
a2 = client.post(f"/api/evidence/{eid}/analyze", headers=HDR).get_json()
f2 = client.get("/api/cases/C1/findings").get_json()
check("API6 No duplicate findings", "second run adds 0 new findings, total still 7",
      f"new={a2['new_findings']}, total={len(f2)}", a2["new_findings"] == 0 and len(f2) == 7)

# API7 benign records are not flagged
offsets = {x["record_offset"] for x in f2}
check("API7 Benign not flagged", "priya records (lines 8, 9) have no findings",
      f"flagged lines: {sorted(offsets)}", "line 8" not in offsets and "line 9" not in offsets)

# API8 review status + notes saved; invalid status rejected
fid = f2[0]["finding_id"]
r = client.patch(f"/api/findings/{fid}", headers=HDR, json={"review_status": "Confirmed", "examiner_notes": "checked source log"})
bad = client.patch(f"/api/findings/{fid}", headers=HDR, json={"review_status": "Guilty"})
saved = client.get("/api/cases/C1/findings?status=Confirmed").get_json()
check("API8 Review workflow", "Confirmed + note saved; invalid status gives 400",
      f"{r.status_code}, saved={len(saved)}, invalid={bad.status_code}",
      r.status_code == 200 and len(saved) == 1 and saved[0]["examiner_notes"] == "checked source log" and bad.status_code == 400)

# API9 timeline is ordered by time
t = client.get("/api/cases/C1/timeline").get_json()
times = [e["event_time"] for e in t if e["event_time"]]
check("API9 Timeline order", "earliest event is auth line 8 (09:02)",
      f"first={t[0]['record_offset']} at {t[0]['event_time']}", t[0]["record_offset"] == "line 8" and times == sorted(times))

# API10 JSON and CSV exports parse and contain key fields
j = client.get("/api/cases/C1/report.json", headers=HDR)
jd = json.loads(j.data)
c = client.get("/api/cases/C1/report.csv", headers=HDR)
rows = list(csv.DictReader(io.StringIO(c.data.decode())))
need = {"case", "evidence", "findings", "limitations", "hash_note", "tool", "report_generated_at"}
check("API10 JSON + CSV export", "JSON has key sections; CSV rows == findings and has explanation + sha256 columns",
      f"json keys ok={need <= set(jd)}, csv rows={len(rows)}",
      need <= set(jd) and len(rows) == len(jd["findings"]) == 7 and "explanation" in rows[0] and rows[0]["sha256"])

# API11 PDF export opens as a PDF
p = client.get("/api/cases/C1/report.pdf", headers=HDR)
check("API11 PDF export", "200, bytes start with %PDF",
      f"{p.status_code}, starts={p.data[:5]!r}, size={len(p.data)}", p.status_code == 200 and p.data[:4] == b"%PDF")

# API12 audit trail records the actions
actions = [x["action"] for x in client.get("/api/cases/C1/audit").get_json()]
need_a = {"CASE_CREATED", "EVIDENCE_IMPORTED", "IMPORT_REJECTED", "ANALYSIS_STARTED", "ANALYSIS_FINISHED", "FINDING_REVIEWED", "REPORT_EXPORTED"}
users = {x["username"] for x in client.get("/api/cases/C1/audit").get_json()}
check("API12 Audit trail", "import, rejection, analysis, review and export all logged with operator name",
      f"missing={sorted(need_a - set(actions))}, users={sorted(users)}", need_a <= set(actions) and "tester" in users)

# API13 source evidence unchanged and read-only
conn = appmod.sqlite3.connect(os.environ["TRIAGE_DB"])
orig = conn.execute("SELECT original_path FROM evidence WHERE evidence_id=?", (eid,)).fetchone()[0]
conn.close()
mode = os.stat(orig).st_mode
check("API13 Source preservation", "original hash equals the uploaded bytes and file has no write permission",
      f"hash match={sha(orig) == hashlib.sha256(auth_bytes).hexdigest()}, writable={bool(mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))}",
      sha(orig) == hashlib.sha256(auth_bytes).hexdigest() and not mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))

# API14 path traversal in filename is neutralised
r = upload("C1", "../../evil.log", auth_bytes)
e = r.get_json()
conn = appmod.sqlite3.connect(os.environ["TRIAGE_DB"])
path = conn.execute("SELECT original_path FROM evidence WHERE evidence_id=?", (e["evidence_id"],)).fetchone()[0]
conn.close()
inside = os.path.realpath(path).startswith(os.path.realpath(os.environ["TRIAGE_STORAGE"]))
check("API14 Path traversal", "stored name is 'evil.log' and file stays inside the storage folder",
      f"name={e['name']}, inside={inside}", e["name"] == "evil.log" and inside)

# API15 network CSV works end to end too
r = upload("C1", "sample_network.csv", net_bytes)
nid = r.get_json()["evidence_id"]
a = client.post(f"/api/evidence/{nid}/analyze", headers=HDR).get_json()
check("API15 Second evidence type", "network CSV: 4 artifacts, 3 findings",
      f"{a['artifacts_parsed']} artifacts, {a['findings_total']} findings", a["artifacts_parsed"] == 4 and a["findings_total"] == 3)

# API16 health check (CYBERTRACE contract)
r = client.get("/api/health")
check("API16 Health", "200 and status ok", f"{r.status_code}, {r.get_json()}", r.status_code == 200 and r.get_json()["status"] == "ok")

# API17 external/manual finding endpoint: validation, storage, appears in findings, audit and reports
bad_sev = client.post("/api/cases/C1/findings", headers=HDR, json={"evidence_id": eid, "title": "x", "severity": "huge"})
no_ev = client.post("/api/cases/C1/findings", headers=HDR, json={"title": "x", "severity": "low"})
before = len(client.get("/api/cases/C1/findings").get_json())
r = client.post("/api/cases/C1/findings", headers=HDR,
                json={"evidence_id": eid, "title": "Suspicious cron entry", "description": "seen by teammate engine", "severity": "high", "source": "ext-engine"})
after = client.get("/api/cases/C1/findings").get_json()
audit_actions = [x["action"] for x in client.get("/api/cases/C1/audit").get_json()]
check("API17 Add finding", "400 for bad severity / missing evidence, 201 for valid; list grows by 1; FINDING_ADDED audited",
      f"{bad_sev.status_code}, {no_ev.status_code}, {r.status_code}, {before}->{len(after)}",
      bad_sev.status_code == 400 and no_ev.status_code == 400 and r.status_code == 201
      and len(after) == before + 1 and "FINDING_ADDED" in audit_actions
      and any(f["rule_id"] == "MANUAL" and f["severity"] == "High" for f in after))

# API18 CYBERTRACE-style report path returns the same data
r1 = client.get("/api/cases/C1/reports/json")
r2 = client.get("/api/cases/C1/report.json")
bad = client.get("/api/cases/C1/reports/exe")
check("API18 /reports/<fmt> path", "200 JSON incl. manual finding; unknown format rejected",
      f"{r1.status_code}, {r2.status_code}, bad={bad.status_code}",
      r1.status_code == 200 and r2.status_code == 200 and bad.status_code == 404
      and any(f["rule_id"] == "MANUAL" for f in r1.get_json()["findings"]))

print(f"\n{sum(results)}/{len(results)} API tests passed")
