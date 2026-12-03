import hashlib
import os
import tempfile

from analyzer import analyze, load_iocs, parse_ts

iocs = load_iocs("iocs.json")
results = []


def check(name, expected, observed, ok):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    print(f"    expected: {expected}")
    print(f"    observed: {observed}")
    results.append(ok)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


auth = analyze("sample_auth.log", iocs)
net = analyze("sample_network.csv", iocs)

# T3: unsupported input is rejected clearly
try:
    analyze("evidence.exe", iocs)
    check("T3 Unsupported input", "ValueError (clear rejection)", "no error raised", False)
except ValueError as e:
    check("T3 Unsupported input", "ValueError (clear rejection)", f"ValueError: {e}", True)

# T4: corrupt input does not crash
tmp = tempfile.NamedTemporaryFile(suffix=".log", delete=False)
tmp.write(b"\x00\xff\xfe garbage \x80\x81\n" * 5)
tmp.close()
try:
    res = analyze(tmp.name, iocs)
    check("T4 Corrupt input", "no crash, 0 findings",
          f"no crash, {len(res['findings'])} findings", len(res["findings"]) == 0)
except Exception as e:
    check("T4 Corrupt input", "no crash, 0 findings", f"crashed: {e}", False)
finally:
    os.remove(tmp.name)

# T5: known IOC produces a finding with the matched indicator
ioc_findings = [f for f in auth["findings"] if "R-IOC" in f["rule_id"]]
ok = len(ioc_findings) > 0 and "203.0.113.50" in ioc_findings[0]["explanation"]
check("T5 IOC match", "finding that names IOC 203.0.113.50 and its source line",
      f"{len(ioc_findings)} IOC findings, first at {ioc_findings[0]['artifact_offset'] if ioc_findings else 'none'}", ok)

# T6: benign records get no finding
flagged = {f["artifact_offset"] for f in auth["findings"]} | {f["artifact_offset"] for f in net["findings"]}
benign_ok = "line 8" not in flagged and "line 9" not in flagged and "line 2" not in {f["artifact_offset"] for f in net["findings"]}
check("T6 Benign sample", "priya logins (auth lines 8, 9) and chrome.exe (network line 2) not flagged",
      f"flagged auth lines: {sorted(f['artifact_offset'] for f in auth['findings'])}", benign_ok)

# T7: score and explanation are visible
top = max(auth["findings"], key=lambda f: f["score"])
ok = top["score"] == 70 and top["severity"] == "High" and "(+40)" in top["explanation"] and "(+15)" in top["explanation"]
check("T7 Scoring", "High, score 70, explanation lists +40 IOC and +15 factors",
      f"{top['severity']}, {top['score']}, explanation: {top['explanation'][:70]}...", ok)

# T8: events can be ordered by time
timed = sorted(auth["artifacts"], key=lambda a: a["event_time"])
ok = timed[0]["record_offset"] == "line 8" and timed[-1]["record_offset"] == "line 7"
check("T8 Timeline order", "earliest event is line 8 (09:02), latest is line 7 (10:16)",
      f"earliest {timed[0]['record_offset']}, latest {timed[-1]['record_offset']}", ok)

# T12: source file is unchanged by analysis
before = sha256("sample_auth.log")
analyze("sample_auth.log", iocs)
after = sha256("sample_auth.log")
check("T12 Source preservation", "SHA-256 before == after",
      f"before {before[:16]}..., after {after[:16]}...", before == after)

# Timezone handling: never assume a timezone
dt, has_tz = parse_ts("2026-12-03T10:15:01")
dt2, has_tz2 = parse_ts("2026-12-03T10:15:01+05:30")
check("Timezone not assumed", "naive time -> timezone_known False; offset time -> True",
      f"naive: {has_tz}, with offset: {has_tz2}", (has_tz is False) and (has_tz2 is True))

print(f"\n{sum(results)}/{len(results)} tests passed")
