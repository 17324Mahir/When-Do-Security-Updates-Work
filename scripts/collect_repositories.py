"""Freeze one historical root snapshot per pilot repository. Uses only the Python stdlib."""
import csv
import hashlib
import json
import os
import re
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
CUTOFF = "2023-12-31T23:59:59Z"
TLS = ssl.create_default_context()
if not TLS.get_ca_certs() and Path("/etc/ssl/cert.pem").is_file():
    TLS.load_verify_locations("/etc/ssl/cert.pem")
RATE_LIMIT_UNTIL = {}
FIELDS = ("repo_id repo_url snapshot_id commit_sha snapshot_date status reason manifest_path "
          "lockfile_path lockfile_version test_available ci_available cutoff_utc "
          "default_branch_at_collection primary_language_at_collection collected_at").split()


class Unavailable(Exception):
    """Retryable source failure; this repository remains in the inventory."""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def capture(directory, filename, url, allow_absent=False, accept=None):
    """Publish body and receipt together. Reuse a verified capture for this request."""
    receipt_path = directory / "receipt.json"
    if not directory.exists():
        github_api = url.startswith("https://api.github.com/")
        bucket = "search" if url.startswith("https://api.github.com/search/") else "core"
        if github_api and time.time() < RATE_LIMIT_UNTIL.get(bucket, 0):
            raise Unavailable(f"GitHub {bucket} requests paused until epoch {RATE_LIMIT_UNTIL[bucket]}")
        request = Request(url, headers={"User-Agent": "npm-thesis-feasibility-pilot",
                                        "Accept": accept or ("application/vnd.github+json" if github_api else "*/*")})
        headers = {}
        status = None
        try:
            with urlopen(request, timeout=35, context=TLS) as response:
                body = response.read()
                status = response.status
                headers = response.headers
        except HTTPError as exc:
            status = exc.code
            headers = exc.headers
            body = exc.read()
        except (URLError, TimeoutError, OSError) as exc:
            body = str(exc).encode()
        if github_api and headers.get("X-RateLimit-Remaining") == "0" and headers.get("X-RateLimit-Reset"):
            RATE_LIMIT_UNTIL[bucket] = int(headers["X-RateLimit-Reset"]) + 1
        if github_api and (status == 429 or headers.get("Retry-After")):
            delay = headers.get("Retry-After", "60")
            until = time.time() + (int(delay) if delay.isdigit() else 60)
            RATE_LIMIT_UNTIL[bucket] = max(until, RATE_LIMIT_UNTIL.get(bucket, 0))
        stamp = utc_now()
        receipt = {"url": url, "collected_at": stamp, "http_status": status,
                   "sha256": sha256(body), "size_bytes": len(body),
                   "server_date": headers.get("Date"), "etag": headers.get("ETag"),
                   "rate_limit_remaining": headers.get("X-RateLimit-Remaining"),
                   "rate_limit_reset": headers.get("X-RateLimit-Reset"),
                   "retry_after": headers.get("Retry-After")}
        valid = status == 200 or (allow_absent and status == 404)
        destination = directory if valid else ROOT / "data/audit/repository_request_errors" / (
            stamp.replace(":", "-") + "-" + sha256(url.encode())[:10])
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
            bundle = Path(tmp) / "record"
            bundle.mkdir()
            (bundle / filename).write_bytes(body)
            (bundle / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            try:
                bundle.rename(destination)
            except OSError:
                if not (destination / "receipt.json").is_file():
                    raise
        if not valid:
            raise Unavailable(f"Request unavailable (HTTP {status}): {url}; see {destination.relative_to(ROOT)}")
    receipt = json.loads(receipt_path.read_text())
    path = directory / filename
    data = path.read_bytes()
    if receipt["url"] != url or receipt["sha256"] != sha256(data) or receipt["size_bytes"] != len(data):
        raise ValueError(f"Capture integrity check failed: {directory}")
    return path, receipt


def web_commit(url, query_dir):
    page, _ = capture(query_dir / "repository-web", "page.json", url, accept="application/json")
    route = json.loads(page.read_bytes())["payload"]["codeViewRepoRoute"]
    branch = route["refInfo"]["name"]
    if route["refInfo"]["refType"] != "branch":
        raise ValueError(f"Default route does not reference a branch: {url}")
    listing, receipt = capture(query_dir / "commits-web", "commits.json",
                               f"{url}/commits/{quote(branch, safe='')}?" + urlencode({"until": CUTOFF}),
                               accept="application/json")
    listing = json.loads(listing.read_bytes())["payload"]["commitsRefRoute"]
    if listing["repo"]["defaultBranch"] != branch or listing["filters"]["until"] != CUTOFF:
        raise ValueError(f"Historical branch or date filter differs: {url}")
    values = [c for group in listing["commitGroups"] for c in group["commits"]]
    commits = []
    if values:
        stamp = datetime.fromisoformat(values[0]["committedDate"]).astimezone(timezone.utc)
        commits.append({"sha": values[0]["oid"], "commit": {"committer": {"date":
            stamp.isoformat(timespec="seconds").replace("+00:00", "Z")}}})
    return branch, commits, receipt


def snapshot(item):
    repo, stage = item["repo_id"], item["stage"]
    row = {k: "" for k in FIELDS}
    row.update(repo_id=repo, repo_url=f"https://github.com/{repo}", cutoff_utc=CUTOFF,
               status="pending", test_available="UNKNOWN", ci_available="UNKNOWN")
    raw = ROOT / "data/raw/github" / repo
    query_dir = raw / "cutoff-2023-12-31"
    api = f"https://api.github.com/repos/{repo}"
    try:
        if stage == "starter":
            metadata, _ = capture(query_dir / "repository", "metadata.json", api)
            meta = json.loads(metadata.read_bytes())
            row.update(default_branch_at_collection=meta["default_branch"],
                       primary_language_at_collection=meta.get("language"))
            query = urlencode({"sha": meta["default_branch"], "until": CUTOFF, "per_page": 1})
            path, commit_receipt = capture(query_dir / "commit-list", "commits.json", f"{api}/commits?{query}")
            commits = json.loads(path.read_bytes())
        else:
            branch, commits, commit_receipt = web_commit(row["repo_url"], query_dir)
            row.update(default_branch_at_collection=branch, primary_language_at_collection="UNKNOWN")
        row["collected_at"] = commit_receipt["collected_at"]
        if not commits:
            row.update(status="excluded", reason="No commit returned on the sampled branch by the cutoff")
            return row
        commit = commits[0]["sha"]
        stamp = commits[0]["commit"]["committer"]["date"]
        if not re.fullmatch(r"[0-9a-f]{40}", commit) or stamp > CUTOFF:
            raise ValueError(f"Invalid commit selection for {repo}")
        row.update(commit_sha=commit, snapshot_date=stamp, snapshot_id=f"{repo}@{commit}")
        revision = raw / commit
        missing = []
        for column, filename in (("manifest_path", "package.json"), ("lockfile_path", "package-lock.json")):
            url = f"https://raw.githubusercontent.com/{repo}/{commit}/{filename}"
            path, receipt = capture(revision / filename.removesuffix(".json"), filename, url, True)
            if receipt["http_status"] == 404:
                missing.append(filename)
                continue
            row[column] = str(path.relative_to(ROOT))
        if row["manifest_path"]:
            manifest = json.loads((ROOT / row["manifest_path"]).read_bytes())
            test = manifest.get("scripts", {}).get("test", "").strip()
            row["test_available"] = str(bool(test and "Error: no test specified" not in test)).lower()
        if missing:
            row.update(status="excluded", reason="Absent at repository root: " + ", ".join(missing))
        elif manifest.get("packageManager") and not manifest["packageManager"].startswith("npm@"):
            row.update(status="excluded", reason="Manifest declares a different package manager: " + manifest["packageManager"])
        else:
            lock = json.loads((ROOT / row["lockfile_path"]).read_bytes())
            row["lockfile_version"] = lock.get("lockfileVersion", "")
            if lock.get("packages") or lock.get("dependencies"):
                row.update(status="eligible", reason="Root npm manifest and populated lockfile retrieved")
            else:
                row.update(status="excluded", reason="Lockfile has no package or dependency records")
        if stage == "starter":
            workflows, receipt = capture(revision / "workflows", "listing.json",
                                         f"{api}/contents/.github/workflows?ref={commit}", True)
            entries = json.loads(workflows.read_bytes()) if receipt["http_status"] == 200 else []
        else:
            workflows, receipt = capture(revision / "workflows-web", "listing.json",
                                         f"{row['repo_url']}/tree/{commit}/.github/workflows",
                                         allow_absent=True, accept="application/json")
            entries = []
            if receipt["http_status"] == 200:
                tree = json.loads(workflows.read_bytes())["payload"]["codeViewTreeRoute"]["tree"]
                entries = [{"name": e["name"], "type": e["contentType"]} for e in tree["items"]]
        row["ci_available"] = str(any(item["type"] == "file" and item["name"].endswith((".yml", ".yaml"))
                                      for item in entries)).lower()
    except Unavailable as exc:
        row["reason"] = (row["reason"] + " | " if row["reason"] else "") + str(exc)
    return row


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", newline="", encoding="utf-8", dir=path.parent, delete=False) as out:
        writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    os.replace(out.name, path)


def main():
    with (ROOT / "data/audit/cohort.csv").open() as source:
        cohort = list(csv.DictReader(source))
    if len({r["repo_id"].lower() for r in cohort}) != len(cohort):
        raise ValueError("Duplicate project in sampling frame")
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(snapshot, cohort))
    for row in rows:
        print(row["repo_id"], row["status"], row["commit_sha"][:12], row["reason"], flush=True)
    write_csv(ROOT / "data/processed/repositories.csv", FIELDS, rows)
    write_csv(ROOT / "data/audit/exclusions.csv", ["repo_id", "snapshot_id", "reason"],
              [r for r in rows if r["status"] == "excluded"])


if __name__ == "__main__":
    main()
