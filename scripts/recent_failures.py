"""Collect and verify targeted recent npm security-upgrade failure reviews."""
import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1] / "data/recent_round/failures"
NODE_IMAGE = "node@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d"
CASES = {
    "flightdeck": dict(repo="nathanblatter/flightdeck", pr=16, package="browserslist",
        advisory="GHSA-c83g-rgw3-j3cx", prefix="web/",
        commits={"base": "10d76b799f3d7651436d7207b213afc182ada3ff", "bad": "37c114b4fa4576b857c4d0a2305bc1acd6369968",
                 "repair": "84a087c3d7f4304750b744692a91a8ebc0e2452a"},
        jobs={"base": (40246166131,121328074780), "bad": (41923560448,126901970659), "repair": (41924531221,126905317665)},
        error="Missing: esbuild@0.28.2 from lock file", frame="npm error code EUSAGE",
        lane="Web", gate="npm_ci", evidence="upstream push CI on parent and two sibling lockfile-only attempts; outside package panel"),
    "thinknimble": dict(repo="thinknimble/tn-spa-bootstrapper", pr=666, package="minimatch",
        advisory="GHSA-g3hv-75wg-m249", prefix="{{cookiecutter.project_slug}}/clients/mobile/react-native/",
        commits={"base": "0d3a9b68a6ceb5b4982dc36e70cba1d0cf619ce0", "bad": "7fab5ffbb24fec31517174967049c8cea217cbd8",
                 "repair": "8e5c2943a3c5a94d32fb1d973ad3dce3d787dc92"},
        jobs={"base": (41756222284,126332841452), "bad": (43897784498,133405938099), "repair": (43900509491,133415496887)},
        error="brace_expansion_1.expand) is not a function", frame="@eslint/eslintrc/node_modules/minimatch",
        lane="Lint_Mobile", gate="lint_toolchain", evidence="base, failed intermediate and repair on upstream push CI"),
    "setup-dotnet": dict(repo="KirilsTurkins/lsf-setup-dotnet", pr_repo="actions/setup-dotnet", pr=795, package="minimatch",
        advisory="GHSA-g3hv-75wg-m249", prefix="",
        commits={"base": "0f4a354dd5547a28c70b7853dbd95d5b67886e73", "bad": "2f644cb6b07314110bbf968b1acc98b66d810a06",
                 "repair": "7ee2bd57dcb0941ce594c60ea25e6cde566e6286"},
        jobs={"bad": (41850862944,126646458495), "repair": (41853150839,126654567715)},
        error="minimatch is not a function", frame="node_modules/test-exclude/index.js:99:36",
        lane="qualify", gate="test_harness", evidence="public contributor-fork qualification job and immediate repair"),
    "julinemart": dict(repo="bslyuk240/julinemart-pwa", pr=154, package="brace-expansion",
        advisory="GHSA-q2hr-2g5m-vwhr", prefix="",
        commits={"base": "55aa5b6438967c7437d908bce4edfee0b32f0835", "upgrade": "664eefee4ce7c8b234d9c9be69f80360d3c3c498",
                 "bad": "a555e50c8f9c938025e8015574e1c1463015b477", "repair": "e83bb7306f7f46cb5e802a9337f99140cba927f2"},
        jobs={"bad": (40897911004,123531950353)}, error="brace-expansion@1.1.21 does not satisfy brace-expansion@5.0.12",
        frame="npm error", lane="Build release AAB", gate="npm_ci", evidence="failed upstream dispatch on later commit; repair CI unavailable"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def subset(obj, fields):
    return {key: obj[key] for key in fields.split()}


def request(name, endpoint, kind, raw=False):
    cmd = ["gh", "api"]
    if kind == "log":
        cmd.append("--allow-escape-sequences")  # The subprocess writes directly to gzip, never to a terminal.
    if raw:
        cmd += ["-H", "Accept: application/vnd.github.raw+json"]
    original = subprocess.check_output([*cmd, endpoint], timeout=100)
    data = original
    if kind not in {"log", "input", "test_source"}:
        obj = json.loads(original)
        if kind == "pr":
            out = subset(obj, "number html_url title body state created_at closed_at merged_at")
            out.update(base_sha=obj["base"]["sha"], head_sha=obj["head"]["sha"])
        elif kind == "commit":
            out = dict(sha=obj["sha"], parents=[p["sha"] for p in obj["parents"]], message=obj["commit"]["message"],
                       date=obj["commit"]["committer"]["date"], changed_files=[f["filename"] for f in obj["files"]])
        elif kind == "job":
            out = subset(obj, "id name html_url head_sha run_id status conclusion started_at completed_at")
            out["steps"] = [subset(s, "name conclusion") for s in obj["steps"]]
        elif kind == "run":
            out = subset(obj, "id html_url head_sha path name event conclusion status run_attempt")
        elif kind == "advisory":
            out = subset(obj, "ghsa_id html_url published_at vulnerabilities withdrawn_at")
        elif kind == "runs":
            out = dict(total_count=obj["total_count"], runs=[subset(v, "id name head_sha conclusion html_url") for v in obj["workflow_runs"]])
        else:
            raise ValueError(kind)
        data = (json.dumps(out, indent=2, ensure_ascii=False)+"\n").encode()
    ext = {"log":".log.gz", "test_source":".ts.gz"}.get(kind, ".json.gz")
    path = ROOT / "sources" / (name + ext)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(data, mtime=0))
    return dict(path=path.relative_to(ROOT).as_posix(), url="https://api.github.com/"+endpoint,
                representation="exact response" if data==original else "selected JSON fields", response_sha256=sha(original),
                archived_sha256=sha(data), archived_bytes=len(data))


def collect():
    tasks = {}
    for name, c in CASES.items():
        repo, prefix = c["repo"], c["prefix"]
        api = "repos/"+repo
        tasks[name+"/pr"] = ("repos/"+c.get("pr_repo",repo)+"/pulls/"+str(c["pr"]), "pr")
        tasks[c["advisory"]] = ("advisories/"+c["advisory"], "advisory")
        for arm, rev in c["commits"].items():
            tasks[f"{name}/{arm}-commit"] = (f"{api}/commits/{rev}", "commit")
            for label, filename in [("lock","package-lock.json"),("manifest","package.json")]:
                tasks[f"{name}/{arm}-{label}"] = (f"{api}/contents/{quote(prefix+filename)}?ref={rev}", "input", True)
            if name == "flightdeck" and arm in {"base","repair"}:
                tasks[f"{name}/{arm}-test-source"] = (f"{api}/contents/web/src/lib.test.ts?ref={rev}", "test_source", True)
        for arm,(run,job) in c["jobs"].items():
            tasks[f"{name}/{arm}-run"] = (f"{api}/actions/runs/{run}", "run")
            tasks[f"{name}/{arm}-job"] = (f"{api}/actions/jobs/{job}", "job")
            tasks[f"{name}/{arm}-log"] = (f"{api}/actions/jobs/{job}/logs", "log")
    tasks["julinemart/repair-runs"] = ("repos/bslyuk240/julinemart-pwa/actions/runs?head_sha="+CASES["julinemart"]["commits"]["repair"],"runs")
    tasks["graphty/cited-run"] = ("repos/graphty-org/graphty-monorepo/actions/runs/43542649627","run")
    with ThreadPoolExecutor(max_workers=5) as pool:
        receipts = list(pool.map(lambda kv:request(kv[0],*kv[1]), tasks.items()))
    (ROOT/"sources.json").write_text(json.dumps(sorted(receipts,key=lambda r:r["path"]),indent=2)+"\n")


def read(key, plain=False):
    ext = ".log.gz" if plain else ".json.gz"
    data = gzip.decompress((ROOT/"sources"/(key+ext)).read_bytes())
    return data.decode("utf-8-sig") if plain else json.loads(data)


def replay_julinemart():
    out = ROOT / "julinemart-replay"
    out.mkdir(exist_ok=True)
    command = ["docker","run","--rm","--interactive","--pull=never","--platform","linux/amd64","--network","none",
               "--read-only","--user","1000:1000","--tmpfs","/work:rw,nosuid,nodev,size=128m,uid=1000,gid=1000",
               "--tmpfs","/tmp:rw,nosuid,nodev,size=48m","--memory","768m","--pids-limit","96","--cpus","1",
               "--cap-drop","ALL","--security-opt","no-new-privileges=true",NODE_IMAGE,"sh","-c",
               "set -eu; cd /work; tar xf -; export HOME=/work; node --version; npm --version; "
               "npm ci --ignore-scripts --offline --dry-run --no-audit --no-fund"]
    records = []
    for arm in ("base","bad","repair"):
        stream = io.BytesIO()
        hashes = {}
        with tarfile.open(fileobj=stream,mode="w") as bundle:
            for suffix, filename in (("manifest","package.json"),("lock","package-lock.json")):
                data = gzip.decompress((ROOT/"sources/julinemart"/f"{arm}-{suffix}.json.gz").read_bytes())
                hashes[filename] = sha(data)
                entry = tarfile.TarInfo(filename); entry.size = len(data)
                bundle.addfile(entry,io.BytesIO(data))
        p = subprocess.run(command,input=stream.getvalue(),capture_output=True,timeout=180)
        log = p.stdout+p.stderr
        (out/f"{arm}.log").write_bytes(log)
        records.append(dict(arm=arm,sha=CASES["julinemart"]["commits"][arm],inputs=hashes,exit_code=p.returncode,
                            log_sha256=sha(log)))
    (out/"receipts.json").write_text(json.dumps(dict(command=command,records=records),indent=2)+"\n")


def affected(version, ranges):
    parsed = tuple(map(int,version.split(".")))
    for interval in ranges:
        matches = []
        for term in interval.split(","):
            match = re.fullmatch(r"\s*(>=|<=|<)\s*(\d+\.\d+\.\d+)\s*",term)
            if not match:
                raise ValueError("Unsupported archived range: "+term)
            lower = tuple(map(int,match[2].split(".")))
            matches.append({">=":parsed >= lower, "<=":parsed <= lower, "<":parsed < lower}[match[1]])
        if all(matches):
            return True
    return False


def verify():
    receipts = json.loads((ROOT/"sources.json").read_text())
    for item in receipts:
        data = gzip.decompress((ROOT/item["path"]).read_bytes())
        assert sha(data)==item["archived_sha256"] and len(data)==item["archived_bytes"]
    output = []
    for name,c in CASES.items():
        pr = read(name+"/pr")
        assert "2026-08-24" <= pr["created_at"][:10] <= "2026-11-22"
        upgrade = "upgrade" if "upgrade" in c["commits"] else "bad"
        description = " ".join([pr["title"],pr["body"],read(f"{name}/{upgrade}-commit")["message"]]).lower()
        assert any(word in description for word in ("security","npm audit"))
        adv=read(c["advisory"])
        ranges=[a["vulnerable_version_range"] for a in adv["vulnerabilities"] if a["package"]=={"ecosystem":"npm","name":c["package"]}]
        assert ranges and not adv["withdrawn_at"]
        versions, affected_copies = {}, {}
        for arm,rev in c["commits"].items():
            assert read(f"{name}/{arm}-commit")["sha"]==rev
            manifest=read(f"{name}/{arm}-manifest")
            assert all(c["package"] not in manifest.get(field,{}) for field in ("dependencies","devDependencies","peerDependencies","optionalDependencies"))
            packages=read(f"{name}/{arm}-lock")["packages"]
            installed=[v["version"] for p,v in packages.items() if p.endswith("/node_modules/"+c["package"]) or p=="node_modules/"+c["package"]]
            versions[arm]="|".join(sorted(set(installed))); affected_copies[arm]=sum(affected(v,ranges) for v in installed)
        expected_parent = "base" if name == "flightdeck" else "bad"
        assert c["commits"][expected_parent] in read(name+"/repair-commit")["parents"] and affected_copies["base"]>0
        assert adv["published_at"] < read(name+"/bad-commit")["date"]
        for arm,(run_id,job_id) in c["jobs"].items():
            run=read(f"{name}/{arm}-run"); job=read(f"{name}/{arm}-job"); log=read(f"{name}/{arm}-log",True)
            state="failure" if arm=="bad" else "success"
            assert run["id"]==job["run_id"]==run_id and job["id"]==job_id and job["name"]==c["lane"]
            assert run["head_sha"]==job["head_sha"]==c["commits"][arm] and job["conclusion"]==state and job["status"]=="completed"
            if arm=="bad":
                assert c["error"] in log and c["frame"] in log
            else:
                assert c["error"] not in log
        assert len({(read(f"{name}/{arm}-run")["path"],read(f"{name}/{arm}-run")["event"]) for arm in c["jobs"]})==1
        if name=="flightdeck":
            assert c["commits"]["base"] in read(name+"/bad-commit")["parents"]
            for arm in ("bad","repair"):
                assert read(f"{name}/{arm}-commit")["changed_files"]==["web/package-lock.json"]
            assert "esbuild@0.28.2" in read(name+"/bad-log",True)
            files = [gzip.decompress((ROOT/f"sources/flightdeck/{arm}-test-source.ts.gz").read_bytes()) for arm in ("base","repair")]
            assert files[0] == files[1] and "it.each(" in files[0].decode()
            for arm in ("base","repair"):
                log = re.sub(r"\x1b\[[0-9;]*m", "", read(f"{name}/{arm}-log",True))
                assert all(t in log for t in ("src/lib.test.ts (16 tests)", "16 passed (16)", "tsc -b && vite build", "built in"))
                passed = {s["name"] for s in read(f"{name}/{arm}-job")["steps"] if s["conclusion"]=="success"}
                assert {"Install","Test","Build"} <= passed and "Run npm ci" in log
            assert affected_copies["repair"]==0
        elif name=="thinknimble":
            assert c["commits"]["base"] in read(name+"/bad-commit")["parents"]
            assert read(name+"/repair-commit")["changed_files"] == [c["prefix"]+"package.json"]
            assert read(name+"/bad-lock")==read(name+"/repair-lock")
        elif name=="setup-dotnet":
            assert c["commits"]["base"] in read(name+"/bad-commit")["parents"]
            assert set(read(name+"/repair-commit")["changed_files"]) == {"package-lock.json","package.json"}
            assert all("Hosted Compute Agent" in read(f"{name}/{arm}-log",True) for arm in c["jobs"])
            assert "7 failed, 2 passed, 9 total" in read(name+"/bad-log",True) and "254 passed, 254 total" in read(name+"/repair-log",True)
        else:
            assert read(name+"/bad-manifest")==read(name+"/upgrade-manifest") and read(name+"/bad-lock")==read(name+"/upgrade-lock")
            assert read(name+"/repair-commit")["changed_files"]==["package.json"] and read(name+"/repair-runs")["total_count"]==0
            offline = ROOT/"julinemart-replay"
            if (offline/"receipts.json").is_file():
                supplement=json.loads((offline/"receipts.json").read_text())
                assert NODE_IMAGE in supplement["command"] and "--network" in supplement["command"]
                for item in supplement["records"]:
                    arm=item["arm"]
                    log=(offline/(arm+".log")).read_bytes()
                    assert sha(log)==item["log_sha256"] and item["sha"]==c["commits"][arm]
                    for filename, suffix in (("package.json","manifest"),("package-lock.json","lock")):
                        data=gzip.decompress((ROOT/f"sources/{name}/{arm}-{suffix}.json.gz").read_bytes())
                        assert sha(data)==item["inputs"][filename]
                    if arm in {"base","bad"}:
                        assert item["exit_code"]==1 and b"ENOTCACHED" in log
                    else:
                        assert item["exit_code"]==0
        output.append(dict(case_id=name,pr_url=pr["html_url"],source_repository=c["repo"],pr_created=pr["created_at"][:10],
            package=c["package"],advisory=c["advisory"],affected_range=" OR ".join(ranges),base_sha=c["commits"]["base"],
            upgrade_sha=c["commits"].get("upgrade",c["commits"]["bad"]),failed_sha=c["commits"]["bad"],repair_sha=c["commits"]["repair"],
            base_versions=versions["base"],failed_versions=versions["bad"],repair_versions=versions["repair"],
            affected_base_copies=affected_copies["base"],affected_failed_copies=affected_copies["bad"],affected_repair_copies=affected_copies["repair"],
            job=c["lane"],failed_gate=c["gate"],observed_diagnostic=c["error"],failed_job_url=read(name+"/bad-job")["html_url"],
            baseline_job_url=read(name+"/base-job")["html_url"] if "base" in c["jobs"] else "",
            repaired_job_url=read(name+"/repair-job")["html_url"] if "repair" in c["jobs"] else "",
            verified_ci_failure="1",paired_failure_label="0" if name in {"setup-dotnet","flightdeck"} else "UNKNOWN",
            separate_repair_success_label="1" if name=="flightdeck" else "UNKNOWN",
            evidence_scope=c["evidence"]))
    with (ROOT/"review.csv").open("w",newline="") as fh:
        writer=csv.DictWriter(fh,fieldnames=list(output[0]),lineterminator="\n");writer.writeheader();writer.writerows(output)
    print(f"Verified {len(receipts)} receipts and {len(output)} lockfile/CI reviews.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect",action="store_true",help="Refresh public sources via GitHub CLI; verification is otherwise offline")
    parser.add_argument("--replay-julinemart",action="store_true",help="Run the three script-disabled offline resolution controls in Docker")
    args=parser.parse_args()
    if args.collect:
        collect()
    if args.replay_julinemart:
        replay_julinemart()
    verify()
