"""Prepare approved public artifacts and run both commits with networking disabled."""
import argparse
import base64
import csv
import fcntl
import hashlib
from http.client import IncompleteRead
import json
import os
import re
import ssl
import shlex
import subprocess
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "node@sha256:e06aae17c40c7a6b5296ca6f942a02e6737ae61bbbf3e2158624bb0f887991b5"


@dataclass(frozen=True)
class Case:
    pr: int
    package: str
    original_version: str
    patched_version: str
    base: str
    head: str

    @property
    def commits(self):
        return {"baseline": self.base, "candidate": self.head}

    @property
    def evidence(self):
        return ROOT / f"data/raw/github/actions/checkout/pr-{self.pr}"

    @property
    def results(self):
        return ROOT / f"experiments/results/actions-checkout-{self.pr}"

    @property
    def replay_id(self):
        return f"replay-actions-checkout-{self.pr}-01"


CASES = {case.pr: case for case in [
    Case(1643, "word-wrap", "1.2.3", "1.2.5", "8eb1f6a495037164bea451156472f35fdd6bafc0",
         "1c514d542e63723a7a86b189d2e67672e0997953"),
    Case(1406, "tough-cookie", "4.0.0", "4.1.3", "b32f140b0c872d58512e0a66172253c302617b90",
         "4a541d6baf06cc4e134a156efc0290542513d870"),
]}

TLS = ssl.create_default_context()
if not TLS.get_ca_certs() and Path("/etc/ssl/cert.pem").is_file():
    TLS.load_verify_locations("/etc/ssl/cert.pem")


def fetch(url):
    if urlsplit(url).scheme != "https" or urlsplit(url).hostname not in {"codeload.github.com", "registry.npmjs.org"}:
        raise ValueError("Unexpected artifact URL")
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "thesis-npm-replay"}), timeout=45, context=TLS) as response:
                return response.read()
        except (OSError, IncompleteRead):
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def cache_dependency(job):
    work, url, integrity = job
    algorithm, digest = integrity.split("-", 1)
    if algorithm not in {"sha1", "sha512", "sha256", "sha384"}:
        raise ValueError("Unsupported SRI algorithm")
    expected = base64.b64decode(digest, validate=True).hex()
    target = work / "cache/_cacache/content-v2" / algorithm / expected[:2] / expected[2:4] / expected[4:]
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        blob = fetch(url)
        if hashlib.new(algorithm, blob).hexdigest() != expected:
            raise ValueError(f"Integrity mismatch for {url}")
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temp:
            temp.write(blob)
        os.replace(temp.name, target)
    if hashlib.new(algorithm, target.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Cached tarball mismatch for {url}")
    return target


def prepare(case, work):
    entries, receipts = {}, []
    work.mkdir(parents=True, exist_ok=True)
    for arm, sha in case.commits.items():
        url = f"https://codeload.github.com/actions/checkout/tar.gz/{sha}"
        source = work / (sha + ".tar.gz")
        if not source.exists():
            source.write_bytes(fetch(url))
        with tarfile.open(source, mode="r:gz") as archive:
            for filename in ["package.json", "package-lock.json"]:
                member = archive.extractfile(f"checkout-{sha}/{filename}")
                original = case.evidence / sha / filename[:-5] / filename
                if member is None or member.read() != original.read_bytes():
                    raise ValueError(f"Source archive differs from the collected {arm} {filename}")
        receipts.append({"arm": arm, "url": url, "sha256": hashlib.sha256(source.read_bytes()).hexdigest()})
        lock = json.loads((case.evidence / sha / "package-lock/package-lock.json").read_bytes())["packages"]
        for name, entry in lock.items():
            if name:
                url, sri = entry["resolved"], entry["integrity"]
                if url in entries and entries[url] != sri:
                    raise ValueError(f"Conflicting integrity metadata for {url}")
                entries[url] = sri
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(cache_dependency, [(work, url, sri) for url, sri in sorted(entries.items())]))
    case.results.mkdir(parents=True, exist_ok=True)
    receipt = {"prepared_utc": datetime.now(timezone.utc).isoformat(), "sources": receipts,
               "verified_tarball_count": len(entries), "tarball_integrities": entries}
    input_record = case.results / "inputs.json"
    if input_record.exists():
        frozen = json.loads(input_record.read_bytes())
        if frozen["sources"] != receipts or frozen["tarball_integrities"] != entries:
            raise ValueError("Inputs differ from the original receipt")
    else:
        input_record.write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Verified {len(entries)} dependency tarballs from both pinned lockfiles")


SHELL = r'''
set -eu
cd /work
tar xf -
mkdir source
tar xzf project.tar.gz --strip-components=1 -C source
cd source
export HOME=/work
export npm_config_cache=/work/cache
export CI=true
export GITHUB_WORKSPACE=/work/source
export RUNNER_TEMP=/tmp
export GITHUB_ACTIONS=true
echo "PILOT_OS $(cat /etc/os-release | head -1) $(uname -m)"
echo "PILOT_VERSIONS $(node --version) npm $(npm --version)"
echo "PILOT_GIT $(git --version)"
echo "PILOT_BEGIN"
set +e
npm ci --offline --no-audit --no-fund
rc=$?
echo "PILOT_PHASE resolver $rc"
if [ "$rc" -ne 0 ]; then exit 0; fi
npm run build
echo "PILOT_PHASE build $?"
npm test -- --runInBand --json --outputFile=/work/jest-results.json
echo "PILOT_PHASE tests $?"
if [ -f /work/jest-results.json ]; then
    printf 'PILOT_JEST '
    node -e "const r=JSON.parse(require('fs').readFileSync('/work/jest-results.json'));const a=r.testResults.flatMap(s=>s.assertionResults.map(t=>[s.name.replace('/work/source/',''),t.fullName,t.status]));console.log(Buffer.from(JSON.stringify(a)).toString('base64'))"
fi
printf 'PILOT_INSTALLED '
npm ls "$1" --all --json > /work/tree.json
node -e "const r=require('fs').readFileSync('/work/tree.json');const v=[];const f=n=>Object.entries(n.dependencies||{}).forEach(([k,c])=>{if(k===process.argv[1]&&c.version)v.push(c.version);f(c)});f(JSON.parse(r));console.log(JSON.stringify([...new Set(v)].sort()))" "$1"
'''


def run_arm(case, work, arm, output_dir, *, shell=SHELL, cache_blobs=None, git_commit=None, pids_limit=256):
    container = f"npm-pilot-{case.pr}-{arm}-{int(time.time())}"
    cmd = ["docker", "run", "--rm", "--interactive", "--name", container, "--pull", "never",
           "--platform", "linux/amd64", "--network", "none", "--user", "1000:1000", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--pids-limit", str(pids_limit),
           "--cpus", "2", "--memory", "4g", "--memory-swap", "4g",
           "--tmpfs", "/work:rw,exec,nosuid,nodev,size=3g,uid=1000,gid=1000",
           "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777", IMAGE, "sh", "-c", shell, "replay", case.package]
    (output_dir / f"{arm}-command.txt").write_text(shlex.join(cmd) + "\n")
    with tempfile.TemporaryFile() as payload:
        with tarfile.open(fileobj=payload, mode="w") as transfer:
            transfer.add(work / (case.commits[arm] + ".tar.gz"), arcname="project.tar.gz")
            if git_commit:
                transfer.add(git_commit, arcname="revision.pack")
            if cache_blobs is None:
                transfer.add(work / "cache", arcname="cache")
            else:
                for blob in sorted(set(cache_blobs)):
                    transfer.add(blob, arcname=str(blob.relative_to(work)))
        payload.seek(0)
        try:
            run = subprocess.run(cmd, stdin=payload, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=720, check=False)
            log = run.stdout.decode(errors="replace")
            exitcode = run.returncode
        except subprocess.TimeoutExpired as exc:
            subprocess.run(["docker", "stop", "--time", "1", container], check=False)
            log = (exc.output or b"").decode(errors="replace") + "\nPilot time limit reached\n"
            exitcode = 124
    (output_dir / f"{arm}.log").write_text(log)
    phases = {phase: str(int(status == "0")) for phase, status in
              re.findall(r"^PILOT_PHASE (\w+) (\d+)$", log, re.M)}
    results = re.search(r"^PILOT_JEST ([A-Za-z0-9+/=]+)$", log, re.M)
    identities = json.loads(base64.b64decode(results[1])) if results else []
    tests = sorted([name, test, status] for name, test, status in identities)
    (output_dir / f"{arm}-tests.json").write_text(json.dumps(tests, indent=2) + "\n")
    versions = re.search(r"^PILOT_INSTALLED (\[.*\])$", log, re.M)
    return {"started": "PILOT_BEGIN" in log, "docker_exit": exitcode, "phases": phases,
            "installed_versions": json.loads(versions[1]) if versions else None, "tests": tests}


def execute(case, work):
    receipt = json.loads((case.results / "inputs.json").read_bytes())
    for source in receipt["sources"]:
        blob = (work / (case.commits[source["arm"]] + ".tar.gz")).read_bytes()
        if hashlib.sha256(blob).hexdigest() != source["sha256"]:
            raise ValueError("Source archive differs from the input receipt")
    output_dir = case.results / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output_dir.mkdir()
    arms = {arm: run_arm(case, work, arm, output_dir) for arm in case.commits}
    before, after = arms.values()
    baseline_pass = {(suite, name) for suite, name, status in before["tests"] if status == "passed"}
    candidate_pass = {(suite, name) for suite, name, status in after["tests"] if status == "passed"}
    preserved = "UNKNOWN"
    if baseline_pass and after["tests"]:
        preserved = str(int(baseline_pass.issubset(candidate_pass)))
    removed = "UNKNOWN"
    if before["installed_versions"] == [case.original_version] and after["installed_versions"] == [case.patched_version]:
        removed = "1"
    verified = (preserved == "1" and removed == "1" and
                all(out["phases"].get(key) == "1" for out in arms.values() for key in ["resolver", "build", "tests"]))
    row = {"replay_id": case.replay_id, "repo_id": "actions/checkout", "pr_number": case.pr,
           "base_sha": case.base, "head_sha": case.head, "selected": 1,
           "attempted": int(any(out["started"] for out in arms.values())), "reproduced": "1" if verified else "UNKNOWN"}
    for arm, out in arms.items():
        for key in ["resolver", "build", "tests"]:
            row[f"{arm}_{key}"] = out["phases"].get(key, "UNKNOWN")
    row.update(baseline_test_identities_preserved=preserved, vulnerability_removed=removed,
               success_label="1" if verified else "UNKNOWN", evidence_path=str(output_dir.relative_to(ROOT)),
               notes=("Both commits passed verified replay criteria" if verified else "Inconclusive; see per-arm logs"))
    (output_dir / "outcome.json").write_text(json.dumps(row, indent=2) + "\n")
    report = ROOT / "data/processed/replay_results.csv"
    lock_fd = os.open(report.parent, os.O_RDONLY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        update_case_table(report, row)
    finally:
        os.close(lock_fd)
    print(json.dumps(row))


def update_case_table(report, row):
    previous = []
    if report.exists():
        with report.open(newline="") as fh:
            previous = [old for old in csv.DictReader(fh) if old["replay_id"] != row["replay_id"]]
    with tempfile.NamedTemporaryFile(mode="w", dir=report.parent, newline="", delete=False) as fh:
        writer = csv.DictWriter(fh, row.keys())
        writer.writeheader()
        writer.writerows(previous + [row])
    os.replace(fh.name, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int, choices=CASES)
    parser.add_argument("stage", choices=["prepare", "execute"])
    parser.add_argument("temporary_work_folder", type=Path)
    args = parser.parse_args()
    if args.stage == "prepare":
        prepare(CASES[args.pr], args.temporary_work_folder)
    else:
        execute(CASES[args.pr], args.temporary_work_folder)
