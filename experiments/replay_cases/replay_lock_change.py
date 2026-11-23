"""Replay selected published lockfile transitions under a fixed, offline build and test environment."""
import argparse
import collections
import csv
import fcntl
import hashlib
from http.client import IncompleteRead
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

from replay_checkout import IMAGE, ROOT, SHELL, TLS, cache_dependency, fetch, run_arm
from peer_cache import peer_files

sys.path.insert(0, str(ROOT / "scripts"))
from collect_repositories import capture, write_csv
from match_advisories import matching_fixes

CATALOG = ROOT / "data/audit/expanded_replay_cases.csv"
OUTPUT = ROOT / "experiments/results/lockfile-replays"
CANVAS_ARCHIVE = "v2.11.2/canvas-v2.11.2-node-v115-linux-glibc-x64.tar.gz"
CANVAS_URL = "https://github.com/Automattic/node-canvas/releases/download/" + CANVAS_ARCHIVE
CANVAS_SHA256 = "ec84ec1b653bc48edf4b12308ef35bad59f33a4f022782b09d85428d32cdf980"


def read_table(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


@dataclass
class RevisionPair:
    pr: str
    package: str
    commits: dict


def prepare(row, work, folder):
    artifacts, locks, manifests = {}, {}, {}
    work.mkdir(parents=True, exist_ok=True)
    urls = collections.defaultdict(dict)
    for arm, sha in (("baseline", row["base_sha"]), ("candidate", row["head_sha"])):
        if not re.fullmatch("[a-f0-9]{40}", sha):
            raise ValueError("A complete commit SHA is required")
        repo = row["repo_id"]
        source_url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
        source = work / (sha + ".tar.gz")
        if not source.is_file():
            data = fetch(source_url)
            with tempfile.NamedTemporaryFile(dir=work, delete=False) as tmp:
                tmp.write(data)
            Path(tmp.name).replace(source)
        artifacts[arm] = {"sha": sha, "source_url": source_url,
                          "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
        with tarfile.open(source, "r:gz") as tar:
            for filename, dest in [("package.json", manifests), ("package-lock.json", locks)]:
                url = f"https://raw.githubusercontent.com/{repo}/{sha}/{filename}"
                path, _ = capture(ROOT / "data/raw/github/replay_snapshots" / repo / sha / filename[:-5], filename, url)
                raw = path.read_bytes()
                member = next(m for m in tar.getmembers() if m.name.partition("/")[2] == filename)
                if tar.extractfile(member).read() != raw:
                    raise ValueError("Archive and raw revision disagree")
                dest[arm] = json.loads(raw)
        for location, entry in locks[arm].get("packages", {}).items():
            if not location or entry.get("link") or not entry.get("integrity") or not entry.get("resolved"):
                continue
            url, integrity = entry["resolved"], entry["integrity"]
            if url.startswith("https://registry.npmjs.org/"):
                algo = integrity.partition("-")[0]
                if algo in urls[url] and urls[url][algo] != integrity:
                    raise ValueError("Conflicting tarball digests for the same URL and algorithm")
                urls[url][algo] = integrity
    if not urls:
        raise ValueError("No registry tarball integrities in this lockfile pair")
    with ThreadPoolExecutor(max_workers=8) as pool:
        blobs = list(pool.map(cache_dependency, [(work, url, sri) for url, digests in sorted(urls.items())
                                                 for sri in sorted(digests.values())]))
    integrities = {url: next(iter(v.values())) if len(v) == 1 else sorted(v.values()) for url,v in urls.items()}
    receipt = {"repo_id": row["repo_id"], "image": IMAGE, "sources": artifacts, "integrities": integrities}
    path = folder / "inputs.json"
    if path.exists() and json.loads(path.read_bytes()) != receipt:
        raise ValueError("Replay input hashes differ from the frozen record")
    if not path.exists():
        path.write_text(json.dumps(receipt, indent=2) + "\n")
    return manifests, locks, blobs


def command(manifest, profile):
    scripts = manifest.get("scripts", {})
    shell = SHELL
    shell = shell.replace('if [ "$rc" -ne 0 ]; then exit 0; fi', '''if [ "$rc" -ne 0 ]; then
    npm ci --offline --ignore-scripts --no-audit --no-fund
    echo "PILOT_PHASE lock_install_no_scripts $?"
    exit 0
fi''')
    if "build" not in scripts:
        shell = shell.replace('npm run build\necho "PILOT_PHASE build $?"', 'echo "PILOT_BUILD_NOT_APPLICABLE"')
    if profile == "jest":
        if "jest" not in scripts.get("test", ""):
            raise ValueError("Test command needs a reviewed Jest adapter")
    elif profile == "mocha":
        if not re.match(r"^(?:npx )?mocha(?:\s|$)", scripts.get("test", "")) or any(
                c in scripts["test"] for c in ("&&", "||", ";", "|")):
            raise ValueError("Expected a direct Mocha test script for the JSON reporter")
        start = shell.index("npm test -- --runInBand")
        end = shell.index("printf 'PILOT_INSTALLED", start)
        shell = shell[:start] + """npm test -- --reporter json > /work/mocha.json
rc=$?
cat /work/mocha.json
printf '\\n'
echo "PILOT_PHASE tests $rc"
node -e "const s=require('fs').readFileSync('/work/mocha.json','utf8');const i=s.search(/^\\{\\s*.stats.\\s*:/m);if(i<0)throw Error('No Mocha JSON');const r=JSON.parse(s.slice(i,s.lastIndexOf('}')+1));const a=['passes','failures','pending'].flatMap((k,i)=>r[k].map(t=>[t.file||'',t.fullTitle,['passed','failed','pending'][i]]));console.log('PILOT_JEST '+Buffer.from(JSON.stringify(a)).toString('base64'))"
""" + shell[end:]
    elif profile in {"project", "jquery"}:
        # Preserve the project's command; successful exit without assertion identities stays unknown.
        start = shell.index("npm test -- --runInBand")
        end = shell.index("printf 'PILOT_INSTALLED", start)
        suite = 'npm test\necho "PILOT_PHASE tests $?"\n'
        if profile == "jquery":
            suite += 'npm run test:promises_aplus\necho "PILOT_PHASE promises_contract $?"\n'
        shell = shell[:start] + suite + shell[end:]
    else:
        raise ValueError(f"Unrecognized test profile {profile}")
    return shell


def git_metadata(row, sha, work):
    # jQuery reads HEAD and checks the index against the tree while constructing its version.
    path = work / (sha + ".pack")
    if not path.exists():
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "--bare", "-q", tmp], check=True)
            url = f"https://github.com/{row['repo_id']}.git"
            subprocess.run(["git", "-C", tmp, "fetch", "-q", "--depth=1", url, sha], check=True)
            with tempfile.NamedTemporaryFile(dir=work, delete=False) as out:
                subprocess.run(["git","-C",tmp,"pack-objects","--stdout","--revs"],input=(sha+"\n").encode(),
                               stdout=out,check=True)
            Path(out.name).replace(path)
    return path


def canvas_binary(work):
    path = work / "auxiliary" / CANVAS_ARCHIVE
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(CANVAS_URL, context=TLS, timeout=100) as r:
            content = r.read()
        if hashlib.sha256(content).hexdigest() != CANVAS_SHA256:
            raise ValueError("Native dependency release digest mismatch")
        path.write_bytes(content)
    if hashlib.sha256(path.read_bytes()).hexdigest() != CANVAS_SHA256:
        raise ValueError("Invalid cached native dependency")
    return path


def run_case(row, work):
    folder = OUTPUT / row["case_id"]
    run_dir = folder / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    run_dir.mkdir(parents=True)
    pair = RevisionPair(row["case_id"], row["package_name"], {"baseline": row["base_sha"], "candidate": row["head_sha"]})
    outcome = dict(row, attempted="0", reproduced="UNKNOWN", success_label="UNKNOWN",
                   vulnerability_removed="UNKNOWN", assertions_preserved="UNKNOWN",
                   evidence_path=str(run_dir.relative_to(ROOT)), notes="")
    try:
        manifests, locks, blobs = prepare(row, work, folder)
        blobs.extend(peer_files(row["case_id"], work))
        arms = {}
        for arm in pair.commits:
            shell = command(manifests[arm], row["test_profile"])
            arm_blobs = blobs
            if (row["repo_id"] == "mochajs/mocha" and any(entry.get("version") == "2.11.2"
                    for path, entry in locks[arm].get("packages",{}).items() if path.endswith("/canvas"))):
                arm_blobs = [*blobs, canvas_binary(work)]
                shell = shell.replace("export CI=true","export npm_config_canvas_binary_host_mirror=file:///work/auxiliary/\nexport CI=true")
                (run_dir / "native-input.json").write_text(json.dumps({"url": CANVAS_URL, "sha256": CANVAS_SHA256})+"\n")
            git_commit = None
            if row["test_profile"] == "jquery" or row["repo_id"] == "axios/axios":
                sha = pair.commits[arm]
                git_commit = git_metadata(row, sha, work)
                setup = (f'git init -q && git index-pack --stdin < /work/revision.pack && echo {sha} > .git/shallow '
                         f'&& git update-ref HEAD {sha} && git read-tree --reset -u HEAD')
                shell = shell.replace("cd source\n", "cd source\n" + setup + "\n")
            # A busy Docker VM can make an otherwise passing baseline fail or time out.
            with (work / ".replay-execution.lock").open("a") as slot:
                fcntl.flock(slot, fcntl.LOCK_EX)
                result = run_arm(pair, work, arm, run_dir, shell=shell, cache_blobs=arm_blobs, git_commit=git_commit,
                                 pids_limit=768 if row["test_profile"] == "jquery" else 256)
            if result["started"]:
                outcome["attempted"] = "1"
            if "build" not in manifests[arm].get("scripts", {}):
                if "PILOT_BUILD_NOT_APPLICABLE" in (run_dir / f"{arm}.log").read_text():
                    result["phases"]["build"] = "NA"
            arms[arm] = result
            for key in ("resolver", "build", "tests"):
                outcome[arm+"_"+key] = result["phases"].get(key, "UNKNOWN")
            outcome[arm+"_install"] = outcome[arm+"_resolver"]
            if outcome[arm+"_install"] == "0":
                outcome[arm+"_resolver"] = "1" if result["phases"].get("lock_install_no_scripts") == "1" else "UNKNOWN"
        (run_dir / "phase_results.json").write_text(json.dumps(arms, indent=2) + "\n")
        before, after = arms["baseline"], arms["candidate"]
        def passed(arm):
            return collections.Counter((p, n) for p, n, s in arm["tests"] if s == "passed")
        pre, post = passed(before), passed(after)
        outcome.update(baseline_passing_tests=sum(pre.values()), candidate_passing_tests=sum(post.values()))
        if pre and after["tests"]:
            outcome["assertions_preserved"] = "0" if pre - post else "1"
        advisory = next(r for r in read_table(ROOT / "data/processed/advisories.csv") if r["ghsa_id"] == row["ghsa_id"])
        ranges = json.loads(advisory["archive_ranges"])
        if before["installed_versions"] and after["installed_versions"] is not None:
            if any(matching_fixes(v, ranges) for v in before["installed_versions"]):
                outcome["vulnerability_removed"] = "0" if any(matching_fixes(v, ranges)
                                      for v in after["installed_versions"]) else "1"
        green = all(a["docker_exit"] == 0 and a["phases"].get("resolver") == a["phases"].get("tests") == "1"
                    and a["phases"].get("build") in {"1","NA"} for a in arms.values())
        if green and outcome["assertions_preserved"] == outcome["vulnerability_removed"] == "1":
            outcome.update(reproduced="1", success_label="1", notes="All paired replay gates passed.")
        else:
            outcome["notes"] = "At least one gate inconclusive or failed. Review both logs for attribution."
    except (ValueError, RuntimeError, OSError, IncompleteRead, KeyError, StopIteration) as exc:
        outcome["notes"] = f"Replay incomplete: {type(exc).__name__}: {exc}"
    (run_dir / "outcome.json").write_text(json.dumps(outcome, indent=2) + "\n")
    print(json.dumps(outcome), flush=True)


def summarize():
    cases = read_table(CATALOG)
    rows = []
    for case in cases:
        records = sorted((OUTPUT / case["case_id"]).glob("*/outcome.json"))
        if not records:
            continue
        row = json.loads(records[-1].read_bytes())
        if any(row[k] != case[k] for k in case):
            raise ValueError("Case record changed after execution")
        rows.append(row)
    fields = list(cases[0]) + ["attempted","baseline_install","baseline_resolver","baseline_build","baseline_tests",
             "candidate_install","candidate_resolver","candidate_build","candidate_tests","baseline_passing_tests","candidate_passing_tests",
             "assertions_preserved","vulnerability_removed","reproduced","success_label","evidence_path","notes"]
    write_csv(ROOT / "data/processed/expanded_replay_results.csv", fields, rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", help="Selected case ID or summarize")
    parser.add_argument("work", nargs="?", type=Path)
    args = parser.parse_args()
    if args.case != "summarize":
        cases = read_table(CATALOG)
        case = next(r for r in cases if r["case_id"] == args.case)
        if args.work is None:
            parser.error("Provide a temporary source and package cache directory")
        run_case(case, args.work)
    summarize()
