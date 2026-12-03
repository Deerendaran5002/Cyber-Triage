# CYBERTRACE backend

A local Flask API for authorized or synthetic forensic evidence. It keeps uploaded copies separate from source files, hashes each copy with SHA-256, records metadata and audit events in SQLite, accepts findings from a teammate's analysis engine, and exports case reports.

This prototype stores evidence without analyzing or executing it. Use only evidence you are authorized to handle. Keep the development server bound to localhost.

## Start

From this folder in VS Code's terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

On Windows, activate with `.venv\\Scripts\\activate`. The API is at `http://127.0.0.1:5000`. SQLite data and evidence copies are created in `storage/` (ignored by Git). Set `CYBERTRACE_DATA_DIR` before starting to use a different storage folder.

## API contract (version 1)

All JSON requests use `Content-Type: application/json`; successful responses are JSON unless downloading a report. Errors use `{"error":"..."}`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness check |
| POST | `/api/cases` | Create a case: `{"title":"...","description":"..."}` |
| GET | `/api/cases` | List cases |
| GET | `/api/cases/{case_id}` | Case and evidence metadata |
| POST | `/api/cases/{case_id}/evidence` | Upload multipart field `file`; max 50 MiB |
| GET | `/api/cases/{case_id}/findings` | List findings |
| POST | `/api/cases/{case_id}/findings` | Add a finding |
| GET | `/api/cases/{case_id}/reports/{json|csv|pdf}` | Download report |

### Evidence upload response

`{"id":"...","case_id":"...","filename":"sample.bin","sha256":"64 lowercase hex characters","size_bytes":123,"uploaded_at":"UTC ISO-8601"}`

The file is saved as a generated `.bin` name under `storage/evidence/{case_id}/`; the supplied filename is metadata only. The upload is streamed and hashed while writing. The original selected file is not modified.

### Findings integration

The analysis teammate can POST one result per request:

```json
{
  "evidence_id": "evidence UUID or null",
  "title": "Finding title",
  "description": "What the analysis observed",
  "severity": "info | low | medium | high | critical",
  "source": "analysis-engine-name"
}
```

`evidence_id` must refer to evidence in the same case. The API stores the finding and logs the event. For batch or asynchronous analysis, the team can later add a job endpoint without changing this finding shape.

## Quick manual check

With the server running, create a case using the VS Code terminal:

```bash
curl -X POST http://127.0.0.1:5000/api/cases -H 'Content-Type: application/json' -d '{"title":"Synthetic sample"}'
```

Use the returned `id` in `/api/cases/{id}/evidence`, `/findings`, and `/reports/json`, `/reports/csv`, or `/reports/pdf`. A teammate's browser frontend can call these routes while using the same local server; if it runs on a different origin, configure a specific development CORS origin before connecting it.
