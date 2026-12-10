"""Scan one pull request commit with Bandit and upload the report to S3."""
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

import boto3

WORK_DIR = "/tmp/work"
REPO_DIR = f"{WORK_DIR}/repo"
BANDIT_OUT = f"{WORK_DIR}/bandit.json"

# Stop a stuck scan so it fails cleanly and the PR gets a failure notice.
SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT_SECONDS", "540"))


class ScanTimeout(Exception):
    pass


def on_timeout(signum, frame):
    raise ScanTimeout(f"scan timed out after {SCAN_TIMEOUT} s")


def log(**fields):
    print(json.dumps(fields), flush=True)


def git(*args, timeout):
    subprocess.run(["git", *args], check=True, capture_output=True, text=True, timeout=timeout)


def main():
    start = time.time()
    repo = os.environ["REPO"]
    clone_url = os.environ["CLONE_URL"]
    sha = os.environ["COMMIT_SHA"]
    pr = os.environ["PR_NUMBER"]
    bucket = os.environ.get("REPORT_BUCKET", "")
    skip_upload = os.environ.get("SKIP_UPLOAD") == "1"
    log(stage="start", repo=repo, pr=pr, sha=sha)

    os.makedirs(WORK_DIR, exist_ok=True)
    git("clone", "--quiet", clone_url, REPO_DIR, timeout=SCAN_TIMEOUT)
    git("-C", REPO_DIR, "checkout", "--quiet", sha, timeout=60)
    log(stage="cloned", sha=sha)

    # Bandit exits with 1 when it finds issues, so a non-zero code here is expected.
    subprocess.run(
        ["bandit", "-r", REPO_DIR, "-f", "json", "-o", BANDIT_OUT, "-q"],
        check=False, capture_output=True, text=True, timeout=SCAN_TIMEOUT,
    )
    with open(BANDIT_OUT) as f:
        results = json.load(f).get("results", [])

    findings = [{
        "file": r["filename"].replace(REPO_DIR + "/", ""),
        "line": r["line_number"],
        "test_id": r["test_id"],
        "severity": r["issue_severity"],
        "confidence": r["issue_confidence"],
        "issue": r["issue_text"],
        "cwe": (r.get("issue_cwe") or {}).get("id"),
    } for r in results]

    counts = {s: sum(f["severity"] == s for f in findings) for s in ("HIGH", "MEDIUM", "LOW")}
    result = "FAIL" if counts["HIGH"] else "PASS"

    report = {
        "repo": repo,
        "pr_number": int(pr),
        "commit_sha": sha,
        "tool": "bandit",
        "result": result,
        "rule": "FAIL if any HIGH severity finding",
        "severity_counts": counts,
        "findings": findings,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.time() - start, 1),
    }

    key = f"reports/{repo.replace('/', '_')}/{pr}/{sha}/report.json"
    if skip_upload or not bucket:
        print(json.dumps(report, indent=2))
    else:
        boto3.client("s3").put_object(
            Bucket=bucket, Key=key, ContentType="application/json",
            Body=json.dumps(report, indent=2).encode(),
        )
        log(stage="uploaded", bucket=bucket, key=key)

    log(stage="done", result=result, high=counts["HIGH"], medium=counts["MEDIUM"],
        low=counts["LOW"], duration_seconds=report["duration_seconds"])
    print(f"RESULT={result}", flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, on_timeout)
    signal.alarm(SCAN_TIMEOUT)
    try:
        main()
    except subprocess.TimeoutExpired as e:
        log(stage="error", error=f"timed out running {e.cmd[0]}")
        print("RESULT=ERROR", flush=True)
        sys.exit(1)
    except Exception as e:
        log(stage="error", error=str(e))
        print("RESULT=ERROR", flush=True)
        sys.exit(1)
