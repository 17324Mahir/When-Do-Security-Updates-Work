"""Freeze a six-advisory npm panel for the five-repository feasibility run."""

import argparse
import csv
import hashlib
import json
import math
import re
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw"
PROCESSED = ROOT / "data/processed"
ERRORS = ROOT / "data/audit/advisory_requests"
ARCHIVE_CUTOFF = "2023-09-30T23:59:59Z"
# Registered before inspecting any repository graph. IDs are the sampling unit.
PANEL = {
    "semver": ("GHSA-c2qf-rxjj-qqgw", "2023/06"),
    "minimist": ("GHSA-xvch-5gv4-984h", "2022/03"),
    "glob-parent": ("GHSA-ww39-953v-wcq6", "2021/06"),
    "json5": ("GHSA-9c47-m6qq-7p4h", "2022/12"),
    "word-wrap": ("GHSA-j8xg-fqg3-53r7", "2023/06"),
    "tough-cookie": ("GHSA-72xf-g2v4-qvf3", "2023/07"),
}


def json_text(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def as_utc(date):
    return datetime.fromisoformat(date.replace("Z", "+00:00"))


def cvss31_base(severity):
    """Compute the historical base score using FIRST CVSS v3.1, sections 7.1 and 7.4."""
    vectors = [entry["score"] for entry in severity if entry["score"].startswith("CVSS:3.1/")]
    if len(vectors) != 1:
        return ""
    metrics = dict(pair.split(":") for pair in vectors[0].split("/")[1:])
    change = metrics["S"] == "C"
    weights = {"N": 0, "L": 0.22, "H": 0.56}
    impact_fraction = 1 - math.prod(1 - weights[metrics[key]] for key in "CIA")
    if change:
        impact = 7.52 * (impact_fraction - 0.029) - 3.25 * (impact_fraction - 0.02) ** 15
    else:
        impact = 6.42 * impact_fraction
    if impact <= 0:
        return 0.0
    vector = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
    complexity = {"L": 0.77, "H": 0.44}[metrics["AC"]]
    privileges = {"N": 0.85, "L": 0.68 if change else 0.62, "H": 0.50 if change else 0.27}[metrics["PR"]]
    interaction = {"N": 0.85, "R": 0.62}[metrics["UI"]]
    total = impact + 8.22 * vector * complexity * privileges * interaction
    capped = min(10.0, total * (1.08 if change else 1.0))
    return math.ceil(round(capped * 100000) / 10000) / 10


def fetch(directory, url, offline):
    """Keep the original response body and receipt together across interruptions."""
    body_path = directory / "response.json"
    receipt_path = directory / "receipt.json"
    if directory.exists():
        body = body_path.read_bytes()
        receipt = json.loads(receipt_path.read_text())
        if receipt["url"] != url or hashlib.sha256(body).hexdigest() != receipt["sha256"]:
            raise ValueError(f"Advisory cache integrity check failed: {directory}")
        return json.loads(body), receipt
    if offline:
        raise FileNotFoundError(f"Missing cached response for {url}")
    now = datetime.now(timezone.utc).isoformat()
    request = Request(url, headers={"User-Agent": "npm-remediation-feasibility-pilot",
                                    "Accept": "application/json"})
    try:
        context = ssl.create_default_context()
        if not context.get_ca_certs() and Path("/etc/ssl/cert.pem").is_file():
            context.load_verify_locations("/etc/ssl/cert.pem")
        with urlopen(request, timeout=30, context=context) as response:
            body = response.read()
            parsed = json.loads(body)
            receipt = {"url": url, "retrieved_at": now, "status": response.status,
                       "sha256": hashlib.sha256(body).hexdigest(), "etag": response.headers.get("ETag")}
    except (HTTPError, URLError, TimeoutError, ValueError) as exc:
        ERRORS.mkdir(parents=True, exist_ok=True)
        entry = {"url": url, "retrieved_at": now, "error": str(exc),
                 "http_status": getattr(exc, "code", None)}
        (ERRORS / f"{time.time_ns()}.json").write_text(json_text(entry) + "\n")
        raise
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as work:
        staging = Path(work) / "bundle"
        staging.mkdir()
        (staging / "response.json").write_bytes(body)
        (staging / "receipt.json").write_text(json_text(receipt) + "\n")
        try:
            staging.rename(directory)
        except OSError:
            if directory.is_dir():  # Another collector committed the same request.
                return fetch(directory, url, offline=True)
            raise
    return parsed, receipt


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", newline="", dir=path.parent, delete=False) as buf:
        writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    Path(buf.name).replace(path)


def npm_intervals(doc, name):
    """Accept only the panel's bounded npm introduced/fixed interval grammar."""
    intervals = []
    for affected in doc["affected"]:
        if affected["package"]["name"] != name or affected["package"]["ecosystem"] != "npm":
            continue
        for group in affected["ranges"]:
            if group["type"] not in {"SEMVER", "ECOSYSTEM"}:
                raise ValueError(f"Unsupported npm range type in {doc['id']}")
            start = None
            for event in group["events"]:
                if set(event) == {"introduced"} and start is None:
                    start = event["introduced"]
                elif set(event) == {"fixed"} and start is not None:
                    intervals.append({"introduced": start, "fixed": event["fixed"]})
                    start = None
                else:
                    raise ValueError(f"Unresolved panel range in {doc['id']}: {event}")
            if start is not None:
                raise ValueError(f"Open range without a panel fix in {doc['id']}")
    if not intervals:
        raise ValueError(f"No npm ranges for {name} in {doc['id']}")
    return intervals


def collect(offline):
    base = RAW / "github/advisory_panel"
    commits, _ = fetch(base / ("archive-index-" + ARCHIVE_CUTOFF[:10]), "https://api.github.com/repos/github/advisory-database/"
                       f"commits?sha=main&until={ARCHIVE_CUTOFF}&per_page=1", offline)
    sha = commits[0]["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or as_utc(commits[0]["commit"]["committer"]["date"]) > as_utc(ARCHIVE_CUTOFF):
        raise ValueError("Invalid historical advisory database commit")
    rows = []
    for name, (ghsa, month) in PANEL.items():
        archive_url = (f"https://raw.githubusercontent.com/github/advisory-database/{sha}/"
                       f"advisories/github-reviewed/{month}/{ghsa}/{ghsa}.json")
        osv_url = f"https://api.osv.dev/v1/vulns/{ghsa}"
        registry_url = f"https://registry.npmjs.org/{name}"
        archive, ah = fetch(base / sha / ghsa, archive_url, offline)
        current, oh = fetch(RAW / "osv/advisory_panel" / ghsa, osv_url, offline)
        registry, nh = fetch(RAW / "npm/advisory_panel" / name, registry_url, offline)
        if not (archive["id"] == current["id"] == ghsa and registry["name"] == name):
            raise ValueError(f"Source identity mismatch for {ghsa}")
        if archive.get("withdrawn") or current.get("withdrawn"):
            raise ValueError(f"Withdrawn panel advisory: {ghsa}")
        intervals = npm_intervals(archive, name)
        current_intervals = npm_intervals(current, name)
        release_dates = {r["fixed"]: registry["time"][r["fixed"]] for r in intervals}
        rows.append({
            "ghsa_id": ghsa, "osv_id": current["id"], "package_name": name,
            "cve_ids": json_text(sorted(a for a in archive.get("aliases", []) if a.startswith("CVE-"))),
            "published": archive["published"], "archive_modified": archive["modified"],
            "archive_sha": sha, "archive_commit_date": commits[0]["commit"]["committer"]["date"],
            "archive_ranges": json_text(intervals), "current_osv_ranges": json_text(current_intervals),
            "fixed_release_dates": json_text(release_dates),
            "severity": archive.get("database_specific", {}).get("severity", ""),
            "cvss_v3_1_base_score": cvss31_base(archive.get("severity", [])),
            "cvss_vectors": json_text(archive.get("severity", [])),
            "cwe_ids": json_text(archive.get("database_specific", {}).get("cwe_ids", [])),
            "current_osv_modified": current["modified"], "archive_url": archive_url,
            "osv_url": osv_url, "registry_url": registry_url, "archive_retrieved_at": ah["retrieved_at"],
            "osv_retrieved_at": oh["retrieved_at"], "registry_retrieved_at": nh["retrieved_at"],
        })
    write_csv(PROCESSED / "advisories.csv", rows[0].keys(), rows)
    print(f"Verified {len(rows)} records against archival GitHub, OSV and npm metadata.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="verify and reprocess existing raw receipts only")
    collect(parser.parse_args().offline)
