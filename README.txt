CYBER TRIAGE - integrated project (analysis + backend + demo UI)

FILES
  README_cybertrace_backend.md / reference_cybertrace_app.py   the CYBERTRACE backend as supplied (kept for reference);
                     its health check, manual-findings endpoint, /reports/<fmt> path, 50 MiB limit and
                     CSV-injection guard are merged into app.py.
  app.py             Flask backend: cases, evidence import (SHA-256, read-only), analysis, findings review,
                     timeline, summary, audit trail, PDF/JSON/CSV reports. Uses SQLite (nothing to install).
  analyzer.py        Analysis engine (parsers, IOC matching, rules, scoring).   [Member 2]
  iocs.json          DEMO indicators (synthetic).
  sample_auth.log    DEMO evidence (auth log).      sample_network.csv   DEMO evidence (network).
  index.html         Simple demo page served by the backend at http://127.0.0.1:5000
  test_analyzer.py   8 tests for the analysis engine.
  test_api.py        18 end-to-end tests for the backend.

START (in a terminal, inside this folder)
  python3 -m pip install -r requirements.txt
  python3 app.py
  then open http://127.0.0.1:5000 in a browser

DEMO ORDER
  1 Create a case.  2 Import sample_auth.log, then click Analyze.  3 Click a finding to see the score
  explanation and source line.  4 Mark it Confirmed/Dismissed with a note.  5 Look at the timeline.
  6 Export PDF, JSON and CSV.  7 Show the audit trail.  Repeat with sample_network.csv.

RUN THE TESTS
  python3 test_analyzer.py
  python3 test_api.py

API (all JSON, prefix /api)
  POST /cases                      GET /cases                    GET /cases/<id>
  POST /cases/<id>/evidence        (multipart: file, source)     GET /cases/<id>/evidence
  POST /evidence/<id>/analyze
  GET  /cases/<id>/findings?severity=&status=&q=      PATCH /findings/<id>  {review_status, examiner_notes}
  GET  /cases/<id>/timeline        GET /cases/<id>/summary       GET /cases/<id>/audit
  GET  /health                     POST /cases/<id>/findings  {evidence_id, title, description, severity, source}
                                   (severity: info|low|medium|high|critical; evidence_id must be in the case)
  GET  /cases/<id>/reports/<json|csv|pdf>  (same as report.<fmt>)
  GET  /cases/<id>/report.pdf | report.json | report.csv       GET /iocs
  Send the operator name in the X-Operator header (used in the audit trail).

NOTES
  - Originals are saved to storage/originals (made read-only); analysis runs on storage/working copies.
  - Supported evidence: .log/.txt (auth log), .csv (network). Other types are rejected with a clear error.
  - All IOCs and sample data are synthetic DEMO data. Findings are heuristic alerts for human review.
  - The tables match the problem statement (Case, Evidence, Artifact, Finding, IOC list, Audit Event) and can
    be moved to PostgreSQL later if required.
