"""Probe the npm 10 peer resolver, without project source, lifecycle scripts, tarballs or network."""
import argparse
import csv
import hashlib
import json
import re
import shlex
import subprocess
import tempfile
import tarfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from peer_cache import CASES, CUTOFF, ROOT, peer_files
from replay_checkout import IMAGE
from collect_repositories import write_csv


def probe(row, work, arm):
    cid = row["case_id"]
    sha = row["base_sha"] if arm == "baseline" else row["head_sha"]
    raw = ROOT / "data/raw/github/unmerged-panel/actions/checkout" / row["pr_number"] / sha
    name = ("baseline-" + sha[:12]) if arm == "baseline" else cid
    source = ROOT / "data/audit/peer_preflight" / name / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    source.mkdir(parents=True)
    shell = """set -eu
cd /work
tar xf -
export HOME=/work
export npm_config_cache=/work/cache
node --version
npm --version
npm ci --offline --ignore-scripts --dry-run --no-audit --no-fund
"""
    cmd = ["docker", "run", "--rm", "--interactive", "--pull", "never", "--platform", "linux/amd64",
           "--network", "none", "--read-only", "--user", "1000:1000", "--tmpfs",
           "/work:rw,nosuid,nodev,size=384m,uid=1000,gid=1000", "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m",
           "--cpus", "0.6", "--memory", "768m", "--pids-limit", "96", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges=true", IMAGE, "sh", "-c", shell]
    files = peer_files(cid, work)
    with tempfile.TemporaryFile() as tmp:
        with tarfile.open(fileobj=tmp, mode="w") as archive:
            for package_file in ("package", "package-lock"):
                archive.add(raw/package_file/(package_file+".json"),arcname=package_file+".json")
            for blob in files:
                archive.add(blob,arcname=str(blob.relative_to(work)))
        tmp.seek(0)
        cp = subprocess.run(cmd,stdin=tmp,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
    log = cp.stdout.decode(errors="replace")
    (source/"output.log").write_text(log)
    raw_files = [raw / n / (n+".json") for n in ("package", "package-lock")]
    out = {"case_id":cid,"arm":arm,"sha":sha,"image":IMAGE,"versions":log.splitlines()[:2],
           "gate":"offline npm ci --ignore-scripts --dry-run", "peer_release_cutoff":CUTOFF,
           "input_sha256":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in raw_files},
           "cache_sha256":{str(p.relative_to(work)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
           "log_sha256":hashlib.sha256(cp.stdout).hexdigest(),"exit_code":cp.returncode,"command":shlex.join(cmd),
           "npm_codes":sorted(set(re.findall(r"npm ERR! code (\S+)",log))),
           "uncached_urls":sorted(set(re.findall(r"request to (https://[^ ]+) failed: cache mode",log))),
           "peer_conflict":re.findall(r"^npm ERR! (peer(?:Optional)? .+? from .+)$", log, re.M)[:1],
           "installed_peer":re.findall(r"^npm ERR! Found: (.+)$",log,re.M)[:1],
           "evidence_path":str(source.relative_to(ROOT))}
    (source/"result.json").write_text(json.dumps(out,indent=2)+"\n")
    print(name,cp.returncode,out["npm_codes"],out["uncached_urls"],flush=True)
    return out


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    parser.add_argument("cases",nargs="*")
    parser.add_argument("--arm",choices=("both","candidate","baseline"),default="both")
    args=parser.parse_args()
    with (ROOT/"data/audit/expanded_replay_cases.csv").open() as f:
        chosen=[r for r in csv.DictReader(f) if r["case_id"] in (set(args.cases) or CASES)]
    jobs = []
    if args.arm in {"both", "baseline"}:
        baselines = {row["base_sha"]:row for row in reversed(chosen)}
        jobs.extend((r,"baseline") for r in baselines.values())
    if args.arm in {"both", "candidate"}:
        jobs.extend((r,"candidate") for r in chosen)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda job:probe(job[0],args.work,job[1]),jobs))
    if args.arm == "both" and {r["case_id"] for r in chosen} == CASES:
        lookup = {(r["sha"],r["arm"]):r for r in results}
        paired = []
        for row in chosen:
            base, head = (lookup[(row[sha],arm)] for sha,arm in (("base_sha","baseline"),("head_sha","candidate")))
            verified = base["exit_code"] == 0 and not head["uncached_urls"]
            outcome = "0" if verified and head["npm_codes"] == ["ERESOLVE"] else "UNKNOWN"
            if verified and head["exit_code"] == 0:
                outcome = "1"
            paired.append({**{k:row[k] for k in ("case_id","base_sha","head_sha","pr_number")},
                "baseline_exit":base["exit_code"],"candidate_exit":head["exit_code"],"resolver_feasibility":outcome,
                "npm_code":"|".join(head["npm_codes"]),"peer":"|".join(head["installed_peer"]),
                "constraint":"|".join(head["peer_conflict"]),"baseline_evidence":base["evidence_path"],
                "candidate_evidence":head["evidence_path"]})
        write_csv(ROOT / "data/audit/peer_preflight/paired.csv", tuple(paired[0]), paired)
