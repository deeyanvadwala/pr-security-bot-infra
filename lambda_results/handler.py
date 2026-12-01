"""PR Security Bot - results Lambda.

Two triggers:
  * S3 ObjectCreated on reports/**/report.json  -> post PASS/FAIL status + PR comment
  * EventBridge "ECS Task State Change" STOPPED -> if the scan crashed / failed to start,
    post "Scan failed, push again to retry"
Also updates scan history in DynamoDB and publishes custom metrics (CloudWatch EMF).
The GitHub token lives only here and in the webhook Lambda, never in the scanner container.
"""
import json
import os
import time
import urllib.parse
import urllib.request

import boto3

s3 = boto3.client("s3")
sm = boto3.client("secretsmanager")
ddb = boto3.client("dynamodb")

LINK_TTL = 3600
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_token = None


def log(**fields):
    print(json.dumps(fields))


def token():
    global _token
    if _token is None:
        _token = json.loads(sm.get_secret_value(SecretId=os.environ["SECRET_ID"])["SecretString"])["github_token"]
    return _token


def github(method, path, body):
    req = urllib.request.Request(
        f"https://api.github.com{path}", data=json.dumps(body).encode(), method=method,
        headers={"Authorization": f"Bearer {token()}", "Accept": "application/vnd.github+json",
                 "User-Agent": "pr-security-bot"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status
    except urllib.error.HTTPError as e:
        log(result="github_error", path=path, status=e.code, body=e.read().decode()[:300])
    except Exception as e:  # noqa: BLE001
        log(result="github_error", path=path, error=str(e))
    return None


def metric(**values):
    """CloudWatch Embedded Metric Format: a log line that becomes custom metrics."""
    units = {k: ("Seconds" if k.endswith("Seconds") else "Count") for k in values}
    print(json.dumps({
        "_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [{
            "Namespace": "PRSecurityBot", "Dimensions": [["Service"]],
            "Metrics": [{"Name": k, "Unit": u} for k, u in units.items()]}]},
        "Service": "pr-security-bot", **values}))


def history(repo, sha):
    item = ddb.get_item(TableName=os.environ["TABLE_NAME"],
                        Key={"pk": {"S": f"{repo}#{sha}"}}).get("Item") or {}
    return item


def save(repo, sha, pr, status, **attrs):
    names, values, sets = {"#s": "status"}, {":s": {"S": status}}, ["#s = :s"]
    attrs.update(repo=repo, sha=sha, pr=pr, finished_at=int(time.time()))
    for i, (k, v) in enumerate(attrs.items()):
        names[f"#a{i}"] = k
        values[f":a{i}"] = {"N": str(v)} if isinstance(v, (int, float)) else {"S": str(v)}
        sets.append(f"#a{i} = :a{i}")
    ddb.update_item(TableName=os.environ["TABLE_NAME"], Key={"pk": {"S": f"{repo}#{sha}"}},
                    UpdateExpression="SET " + ", ".join(sets),
                    ExpressionAttributeNames=names, ExpressionAttributeValues=values)


# ---------- S3: a report landed ----------
def on_report(bucket, key):
    report = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    repo, sha, pr = report["repo"], report["commit_sha"], report["pr_number"]
    result, c = report["result"], report["severity_counts"]

    started = history(repo, sha).get("started_at", {}).get("N")
    e2e = round(time.time() - int(started), 1) if started else None

    link = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key},
                                     ExpiresIn=LINK_TTL)
    passed = result == "PASS"

    github("POST", f"/repos/{repo}/statuses/{sha}", {
        "state": "success" if passed else "failure",
        "context": "pr-security-bot",
        "description": (f"PASS: no HIGH issues ({c['MEDIUM']} medium, {c['LOW']} low)" if passed
                        else f"FAIL: {c['HIGH']} HIGH severity issue(s)")})

    findings = sorted(report["findings"], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    lines = [f"## {'✅' if passed else '🔴'} PR Security Bot: **{result}**",
             f"**{c['HIGH']} HIGH** · {c['MEDIUM']} MEDIUM · {c['LOW']} LOW  —  commit `{sha[:7]}`", ""]
    if findings:
        lines += ["| Severity | Rule | Location | Issue |", "|---|---|---|---|"]
        lines += [f"| {f['severity']} | {f['test_id']} | `{f['file']}:{f['line']}` | {f['issue']} |"
                  for f in findings[:10]]
        if len(findings) > 10:
            lines.append(f"\n…and {len(findings) - 10} more in the full report.")
    else:
        lines.append("No issues found.")
    timing = f"Scanned with {report['tool']} in {report['duration_seconds']}s"
    if e2e is not None:
        timing += f" · {e2e}s from push to result"
    lines += ["", timing, f"[View full report]({link}) (link valid for 1 hour)",
              "", "<sub>Rule: any HIGH severity finding fails the PR.</sub>"]
    github("POST", f"/repos/{repo}/issues/{pr}/comments", {"body": "\n".join(lines)})

    save(repo, sha, pr, result, high=c["HIGH"], medium=c["MEDIUM"], low=c["LOW"], report_key=key,
         **({"end_to_end_seconds": e2e} if e2e is not None else {}))
    values = {"ScanCompleted": 1, "ScanPassed": int(passed), "ScanFailed": int(not passed),
              "ScanError": 0, "HighFindings": c["HIGH"], "ScanSeconds": report["duration_seconds"]}
    if e2e is not None:
        values["EndToEndSeconds"] = e2e
    metric(**values)
    log(result="reported", repo=repo, pr=pr, sha=sha, outcome=result, end_to_end_seconds=e2e)


# ---------- EventBridge: a scan task stopped ----------
def on_task_stopped(detail):
    container = next((c for c in detail.get("containers", []) if c.get("name") == "scanner"), {})
    exit_code = container.get("exitCode")
    if exit_code == 0:
        return  # success path is handled by the S3 report event
    env = {}
    for o in detail.get("overrides", {}).get("containerOverrides", []):
        env.update({e["name"]: e["value"] for e in o.get("environment", [])})
    repo, sha, pr = env.get("REPO"), env.get("COMMIT_SHA"), env.get("PR_NUMBER")
    if not (repo and sha and pr):
        log(result="task_failed_unknown_pr", task=detail.get("taskArn"))
        return
    reason = detail.get("stoppedReason") or container.get("reason") or f"exit code {exit_code}"

    github("POST", f"/repos/{repo}/statuses/{sha}", {
        "state": "error", "context": "pr-security-bot",
        "description": "Scan failed, push again to retry"})
    github("POST", f"/repos/{repo}/issues/{pr}/comments", {"body": "\n".join([
        "## ⚠️ PR Security Bot: scan failed",
        f"The security scan for commit `{sha[:7]}` did not complete.",
        f"**Reason:** {reason} (exit code: {exit_code})", "",
        "Push again to retry. The team has been alerted."])})
    save(repo, sha, int(pr), "ERROR", reason=reason[:500])
    metric(ScanError=1, ScanCompleted=0, ScanPassed=0, ScanFailed=0)
    log(result="scan_failed", repo=repo, pr=pr, sha=sha, exit_code=exit_code, reason=reason)


def handler(event, context):
    if event.get("source") == "aws.ecs":
        on_task_stopped(event["detail"])
        return
    for rec in event.get("Records", []):
        bucket = rec["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(rec["s3"]["object"]["key"])
        if key.endswith("report.json"):
            on_report(bucket, key)
