import csv, json, re
from collections import defaultdict
from datetime import datetime, timedelta

TOOL_VERSION = "triage-analysis 0.1"

AUTH_RE = re.compile(r'^(?P<ts>\S+)\s+(?P<host>\S+)\s+\S+?:\s+(?P<msg>.*)$')
FAIL_RE = re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)')
OK_RE = re.compile(r'Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+)')
PERSIST_RE = re.compile(r'(currentversion\\run|schtasks\s+/create|crontab|\\startup\\)', re.I)
ODD_PATH_RE = re.compile(r'(\\users\\public\\|\\temp\\|\\appdata\\|/tmp/)', re.I)


def parse_ts(s):
    """Return (datetime or None, has_timezone). Never assume a timezone."""
    try:
        dt = datetime.fromisoformat(s.strip())
        return dt, dt.tzinfo is not None
    except ValueError:
        return None, False


def make_artifact(atype, value, ts, src, offset, raw, indicators, entity=None, extra=None):
    dt, has_tz = parse_ts(ts)
    return {
        "type": atype, "value": value, "event_time": dt,
        "timezone_known": has_tz, "source_path": src,
        "record_offset": offset, "raw_line": raw,
        "indicators": indicators, "entity": entity, "extra": extra or {},
    }


def parse_auth_log(path):
    arts = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            m = AUTH_RE.match(line)
            if not m:
                continue
            msg = m["msg"]
            fm, om = FAIL_RE.search(msg), OK_RE.search(msg)
            if fm:
                arts.append(make_artifact("auth_failed", fm["ip"], m["ts"], path, f"line {n}",
                            line, [("ip", fm["ip"])], fm["ip"], {"user": fm["user"]}))
            elif om:
                arts.append(make_artifact("auth_success", om["ip"], m["ts"], path, f"line {n}",
                            line, [("ip", om["ip"])], om["ip"], {"user": om["user"]}))
    return arts


def parse_network_csv(path):
    arts = []
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        for n, row in enumerate(csv.DictReader(f), 2):   # line 1 is the header
            ind = [("ip", row.get("dst_ip", "")), ("domain", row.get("domain", "")),
                   ("path", row.get("process", ""))]
            arts.append(make_artifact("network", row.get("dst_ip", ""), row.get("timestamp", ""),
                        path, f"line {n}", str(dict(row)),
                        [(t, v) for t, v in ind if v], row.get("dst_ip"), dict(row)))
    return arts


def parse_file(path):
    if path.lower().endswith(".csv"):
        return parse_network_csv(path)
    if path.lower().endswith((".log", ".txt")):
        return parse_auth_log(path)
    raise ValueError("Unsupported evidence type")


def load_iocs(path):
    with open(path, encoding="utf-8") as f:
        return {(i["indicator_type"], i["value"].lower()): i for i in json.load(f)}


def severity(score):
    return "High" if score >= 70 else "Medium" if score >= 40 else "Low"


def analyze(path, iocs):
    arts = parse_file(path)
    factors = defaultdict(list)   # record_offset -> [(rule_id, points, reason)]

    # Rule 1: exact IOC match (+40)
    for a in arts:
        for t, v in a["indicators"]:
            hit = iocs.get((t, v.lower()))
            if hit:
                factors[a["record_offset"]].append(
                    ("R-IOC", 40, f"Exact match to IOC {t}={v} ({hit['description']})"))

    # Rule 2: burst of failed logins from one IP (+15): 5+ within 10 minutes
    by_ip = defaultdict(list)
    for a in arts:
        if a["type"] == "auth_failed" and a["event_time"]:
            by_ip[a["value"]].append(a)
    for ip, items in by_ip.items():
        items.sort(key=lambda a: a["event_time"])
        for i in range(len(items)):
            j = i
            while j + 1 < len(items) and items[j + 1]["event_time"] - items[i]["event_time"] <= timedelta(minutes=10):
                j += 1
            if j - i + 1 >= 5:
                factors[items[i]["record_offset"]].append(
                    ("R-BURST", 15, f"{j - i + 1} failed logins from {ip} within 10 minutes"))
                break

    # Rules 3 and 4: persistence (+20), unusual path (+10)
    for a in arts:
        text = a["extra"].get("process", "")
        if text and PERSIST_RE.search(text):
            factors[a["record_offset"]].append(("R-PERSIST", 20, f"Persistence-related command: {text}"))
        if text and ODD_PATH_RE.search(text):
            factors[a["record_offset"]].append(("R-PATH", 10, f"Execution from uncommon location: {text}"))

    # Rule 5: corroboration (+15) if the same IP is flagged by 2+ different rules
    rules_by_entity = defaultdict(set)
    for a in arts:
        for rid, _, _ in factors.get(a["record_offset"], []):
            if a["entity"]:
                rules_by_entity[a["entity"]].add(rid)
    for a in arts:
        if a["record_offset"] in factors and len(rules_by_entity.get(a["entity"], ())) >= 2:
            factors[a["record_offset"]].append(
                ("R-CORR", 15, f"Other rules also flagged {a['entity']} in this evidence"))

    # Build findings (benign records get NO finding)
    findings = []
    for a in arts:
        fs = factors.get(a["record_offset"])
        if not fs:
            continue
        score = min(100, sum(p for _, p, _ in fs))
        has_ioc = any(r == "R-IOC" for r, _, _ in fs)
        findings.append({
            "artifact_offset": a["record_offset"],     # backend links this to the artifact row
            "rule_id": "+".join(r for r, _, _ in fs),
            "score": score, "severity": severity(score),
            "basis": "exact IOC match (observed)" if has_ioc else "heuristic alert (not a verdict)",
            "explanation": "; ".join(f"{t} (+{p})" for _, p, t in fs),
            "review_status": "Needs Review",
        })
    return {"tool": TOOL_VERSION, "artifacts": arts, "findings": findings}


if __name__ == "__main__":
    iocs = load_iocs("iocs.json")
    for f in ("sample_auth.log", "sample_network.csv"):
        res = analyze(f, iocs)
        print(f"\n=== {f}: {len(res['artifacts'])} artifacts, {len(res['findings'])} findings")
        for x in sorted(res["findings"], key=lambda x: -x["score"]):
            print(x["severity"], x["score"], x["artifact_offset"], "|", x["explanation"])
