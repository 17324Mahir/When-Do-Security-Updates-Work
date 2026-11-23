"""Archive comparable public upstream CI for a selection frozen before inspecting outcomes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import json
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from collect_repositories import ROOT, utc_now, write_csv

OUT = ROOT / "data/followup/ci"
SHA = re.compile(r"^[0-9a-f]{40}$")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z\s?")
CACHE_LOCKS = [threading.Lock() for _ in range(127)]
CHECKOUT = re.compile(r"(?:git(?:\.exe)? (?:log -1|show -s).*%H|git rev-parse HEAD)")
DIAGNOSTIC = re.compile(r"##\[error\]|error TS\d+|npm (?:ERR!|error) (?:code|Missing|Invalid)|(?:Syntax|Type|ModuleNotFound|Reference)Error|Cannot find module|AssertionError| failed [\d/]|✖ fail", re.I)
SUMMARY = re.compile(r"\b\d[\d,]*(?:\s+(?:tests?|specs?,?))?\s+(?:passed|passing|failed)|\b(?:tests?|passed|fail(?:ed)?|pass)\s*[:=]?\s*\d+|\d+ specs?, \d+ failures|successfully compiled|compiled successfully|\bbuilt in \d+|successfully ran target|\badded \d+ packages|\b[1-9]\d* suites?\b", re.I)
RUN_COMMAND = re.compile(r"^##\[group\]Run (?!actions/|github/)|^> (?:.* (?:test|build)|(?:tsc|jest|vitest|npm|rollup|webpack|tap|mocha)\b)", re.I)
ENVIRONMENT = re.compile(r"^(?:node|npm|yarn|pnpm):?\s+v?\d+\.\d+|^(?:node-version|runs-on|Image|Operating System):", re.I)
FIELDS = "repo pr base_sha candidate_sha created_at package advisory".split()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n")


class Archive:
    def __init__(self, repo, online):
        self.repo = repo
        self.online = online

    def get(self, suffix):
        route = f"repos/{self.repo}/{suffix}"
        key = sha256(route.encode())
        folder = OUT / "archive" / self.repo / key[:16]
        receipt = folder / "receipt.json"
        with CACHE_LOCKS[int(key[:8], 16) % len(CACHE_LOCKS)]:
            if not receipt.exists():
                if not self.online:
                    raise FileNotFoundError(f"No frozen record for {route}")
                self.capture(route, folder)
        info = json.loads(receipt.read_bytes())
        raw = gzip.decompress((folder / "response.gz").read_bytes())
        if info["url"] != "https://api.github.com/" + route or sha256(raw) != info["sha256"]:
            raise ValueError(f"Corrupt CI source at {folder}")
        return info["http_status"], raw

    @staticmethod
    def capture(route, folder):
        for attempt in range(3):
            call = subprocess.run(["gh", "api", "--method", "GET", "--allow-escape-sequences", route],
                                  capture_output=True, timeout=120)
            if not call.returncode:
                status, body = 200, call.stdout
                break
            match = re.search(rb"HTTP (\d{3})", call.stderr)
            status = int(match[1]) if match else 0
            if status in (404, 410, 422, 451) or (status == 403 and b"rate limit" not in call.stderr.lower()):
                body = call.stdout or call.stderr
                break
            if attempt == 2:
                raise RuntimeError(f"Public request failed ({status}): {route}. {call.stderr[:200]!r}")
            time.sleep(2 ** attempt)
        folder.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
            bundle = Path(temp) / "bundle"
            bundle.mkdir()
            (bundle / "response.gz").write_bytes(gzip.compress(body, mtime=0))
            json_file(bundle / "receipt.json", {"url": "https://api.github.com/" + route,
                      "captured_at": utc_now(), "http_status": status, "sha256": sha256(body), "bytes": len(body)})
            if not folder.exists():
                bundle.rename(folder)

    def json(self, suffix):
        status, data = self.get(suffix)
        return json.loads(data) if status == 200 else None

    def pages(self, route, key=None):
        values = []
        connector = "&" if "?" in route else "?"
        page = 1
        while True:
            data = self.json(route + f"{connector}per_page=100&page={page}")
            if data is None:
                return values
            group = data[key] if key else data
            values.extend(group)
            if len(group) < 100 or key and len(values) >= data["total_count"]:
                return values
            page += 1

    def tree(self, commit):
        data = self.json(f"git/commits/{commit}")
        return data["tree"]["sha"] if data and data["sha"] == commit else None


def frozen_rows(path, expected_digest):
    raw = path.read_bytes()
    if sha256(raw) != expected_digest:
        raise ValueError("The supplied sample digest differs from the frozen input")
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    for row in rows:
        if set(FIELDS) - row.keys():
            raise ValueError("Missing locked sample fields")
    keys = [(r["repo"].lower(), r["pr"]) for r in rows]
    if len(keys) != len(set(keys)) or len(keys) > 30:
        raise ValueError("Duplicate PR or oversized follow-up sample")
    return rows


def run_record(run):
    return {key: run.get(key) for key in
            ("id", "head_sha", "name", "event", "workflow_id", "path", "head_branch", "conclusion", "html_url")}


def job_record(job, run):
    return dict(id=job["id"], name=job["name"], head_sha=job["head_sha"], workflow=run["name"],
                workflow_id=run["workflow_id"], workflow_path=run["path"], run_id=run["id"], event=run["event"],
                labels=sorted(job.get("labels", [])), conclusion=job.get("conclusion"), url=job["html_url"],
                steps=[[step["name"], step.get("conclusion")] for step in job.get("steps", [])])


def integrity_arms(row, api):
    result = {}
    pr = api.json(f"pulls/{row['pr']}") or {}
    for arm, key in [("baseline", "base_sha"), ("candidate", "candidate_sha")]:
        sha = row[key]
        if not SHA.fullmatch(sha):
            result[arm] = {"revision": sha, "tree": None, "run_heads": {}, "jobs": [], "runs": [], "external": []}
            continue
        tree = api.tree(sha)
        refs = {sha: "exact"}
        linked = []
        if arm == "candidate":
            linked.append(pr)
        else:
            linked.extend(p for p in api.pages(f"commits/{sha}/pulls") if p.get("merge_commit_sha") == sha)
        for linked_pr in linked:
            tip = (linked_pr.get("head") or {}).get("sha")
            merged = linked_pr.get("merge_commit_sha") if linked_pr.get("merged_at") else None
            if merged and merged not in refs and tree and api.tree(merged) == tree:
                refs[merged] = "landed_tree_equal"
            if tip and tip not in refs:
                # Old PRs may have tested a temporary merge identical to our baseline.
                # A head with a different tree is for discovery only until the job checkout is verified.
                if tree and api.tree(tip) == tree:
                    refs[tip] = "pr_head_tree_equal"
                elif arm == "baseline" and linked_pr.get("merge_commit_sha") == sha:
                    refs[tip] = "parent_pr_synthetic_merge_candidate"
        runs, jobs, external = {}, {}, []
        for ref in refs:
            for run in api.pages(f"actions/runs?head_sha={ref}", "workflow_runs"):
                if run["head_sha"] != ref or run["event"] == "dynamic":
                    continue
                runs[run["id"]] = run_record(run)
            checks = api.pages(f"commits/{ref}/check-runs", "check_runs")
            for check in checks:
                app = (check.get("app") or {}).get("slug", "")
                if app not in {"github-actions", "dependabot", "github-code-scanning"}:
                    external.append(dict(sha=ref, provider=app, name=check["name"], url=check.get("details_url")))
            for status in api.pages(f"commits/{ref}/statuses"):
                external.append(dict(sha=ref, provider="commit_status", name=status["context"], url=status.get("target_url")))
        for run in runs.values():
            if re.search("dependabot updates?|codeql|semantic pull request", run["name"] or "", re.I):
                continue
            for job in api.pages(f"actions/runs/{run['id']}/jobs", "jobs"):
                jobs[job["id"]] = job_record(job, run)
        result[arm] = dict(revision=sha, tree=tree, run_heads=refs, runs=list(runs.values()), jobs=list(jobs.values()), external=external)
    return result


def artifact(row, name):
    return OUT / "cases" / row["repo"] / row["pr"] / name


def index_case(row, online):
    api = Archive(row["repo"], online)
    data = integrity_arms(row, api)
    json_file(artifact(row, "index.json"), data)
    counts = [len(data[a]["jobs"]) for a in ("baseline", "candidate")]
    return f"{row['repo']}#{row['pr']}  baseline jobs {counts[0]}, candidate jobs {counts[1]}"


def checkout_shas(lines, repo):
    """Prefer checkout's own git command and next result. Ignore SHA strings elsewhere."""
    result = []
    current_repo = None
    for i, line in enumerate(lines):
        if "Syncing repository:" in line:
            current_repo = line.partition("Syncing repository:")[2].strip().lower()
        if CHECKOUT.search(line) and current_repo == repo.lower():
            for following in lines[i + 1:i + 4]:
                if SHA.fullmatch(following):
                    result.append(following)
                    break
    return list(dict.fromkeys(result))


def signals(raw, repo):
    lines = [STAMP.sub("", ANSI.sub("", l)).strip() for l in raw.decode("utf-8-sig", errors="replace").splitlines()]
    def matching(regex, limit):
        return list(dict.fromkeys(l[:400] for l in lines if regex.search(l)))[:limit]
    return dict(checkout=checkout_shas(lines, repo), commands=matching(RUN_COMMAND, 60), environment=matching(ENVIRONMENT, 20),
                outcomes=matching(SUMMARY, 60), diagnostics=matching(DIAGNOSTIC, 24))


def fetch_console(api, job, tree):
    status, raw = api.get(f"actions/jobs/{job['id']}/logs")
    result = dict(id=job["id"], status=status, url=job["url"], expected_tree=tree)
    if status != 200:
        return result
    result.update(signals(raw, api.repo))
    result["checkout_trees"] = {sha: api.tree(sha) for sha in result["checkout"]}
    result["tree_match"] = bool(tree and result["checkout_trees"] and all(t == tree for t in result["checkout_trees"].values()))
    result["raw_sha256"] = sha256(raw)
    return result


def job_weight(job):
    words = " ".join([job["name"], *[s[0] for s in job["steps"]]]).lower()
    install = bool(re.search(r"install|npm ci|npm i |npm clean-install", words))
    build = bool(re.search(r"build|compil|bundle|rollup|webpack|dist/|package check", words))
    test = bool(re.search(r"\btest|\bunit|vitest|jest|\btap\b|\bc8\b|\bava\b", words))
    unhelpful = bool(re.search(r"codeql|dependabot update|spelling|changelog|dependency review|codeowners", job["name"].lower()))
    return 5 * test + 4 * build + 2 * install - 10 * unhelpful


def pairs(arms):
    choices = []
    for baseline in arms["baseline"]["jobs"]:
        if baseline["conclusion"] in {"skipped", "cancelled", "neutral"}:
            continue
        for candidate in arms["candidate"]["jobs"]:
            if candidate["conclusion"] in {"skipped", "cancelled", "neutral"}:
                continue
            if baseline["name"] != candidate["name"]:
                continue
            score = min(job_weight(baseline), job_weight(candidate))
            same_workflow = baseline["workflow_id"] == candidate["workflow_id"]
            if not same_workflow and baseline["steps"] == []:
                continue
            if score <= 0:
                continue
            score += 4 * same_workflow + int(baseline["labels"] == candidate["labels"])
            score += int(baseline["head_sha"] == arms["baseline"]["revision"])
            score += int(candidate["head_sha"] == arms["candidate"]["revision"])
            choices.append((score, baseline, candidate))
    return sorted(choices, key=lambda c: (-c[0], c[1]["name"], c[1]["id"], c[2]["id"]))


def probe_case(row, online, limit):
    arms = json.loads(artifact(row, "index.json").read_bytes())
    api = Archive(row["repo"], online)
    selected = []
    covered = set()
    for _, b, c in pairs(arms):
        # Prefer one matrix configuration per job family; archive extra pairs explicitly as needed.
        family = b["workflow_id"], b["name"].split(" (")[0], c["conclusion"]
        if family not in covered:
            covered.add(family)
            selected.append((b,c))
        if len(selected) == limit:
            break
    output = {"matched_pairs": len(pairs(arms)), "probed": []}
    for b,c in selected:
        output["probed"].append(dict(job=b["name"], workflow=b["workflow"],
            baseline=fetch_console(api,b,arms["baseline"]["tree"]), candidate=fetch_console(api,c,arms["candidate"]["tree"])))
    json_file(artifact(row,"probe.json"),output)
    return f"{row['repo']}#{row['pr']} matched {output['matched_pairs']}, probed {len(selected)}"


def explicit_pair(row, online, ids):
    arms = json.loads(artifact(row, "index.json").read_bytes())
    api = Archive(row["repo"], online)
    result = {}
    for arm, jid in zip(("baseline", "candidate"), ids):
        job = next(j for j in arms[arm]["jobs"] if j["id"] == jid)
        result[arm] = fetch_console(api, job, arms[arm]["tree"])
    json_file(artifact(row, f"jobs-{ids[0]}-{ids[1]}.json"), result)
    return str(artifact(row, f"jobs-{ids[0]}-{ids[1]}.json"))



def adjudicated(rows, decisions):
    """Validate pre-reviewed console facts and retain missing evidence in the denominator."""
    output = []
    for r in rows:
        k = f"{r['repo']}#{r['pr']}"
        d = decisions[k]
        label = d["label"]
        if label not in {"SUCCESS","FAILURE","UNKNOWN"}:
            raise ValueError(f"Invalid label for {k}")
        api = Archive(r["repo"],False)
        idx = json.loads(artifact(r,"index.json").read_bytes())
        urls = {"baseline":[],"candidate":[]}
        revisions = {"baseline":set(),"candidate":set()}
        confirmed = set()
        for pair in d.get("pairs", []):
            jobs = []
            for arm in ("baseline","candidate"):
                jid = pair[arm]
                job = next(j for j in idx[arm]["jobs"] if j["id"] == jid)
                urls[arm].append(job["url"])
                info = fetch_console(api,job,idx[arm]["tree"])
                if label != "UNKNOWN" and not info.get("tree_match"):
                    raise ValueError(f"Unproven checkout for {k}, {arm} job {jid}")
                revisions[arm].update(sha for sha,t in info.get("checkout_trees",{}).items() if t==idx[arm]["tree"])
                if label == "UNKNOWN" and info["status"] != 200:
                    continue
                raw = api.get(f"actions/jobs/{jid}/logs")[1]
                log = ANSI.sub("",raw.decode("utf-8-sig",errors="replace"))
                for marker in pair.get(arm+"_markers",[]):
                    if marker not in log:
                        raise ValueError(f"Missing historical log evidence {jid}: {marker}")
                if label != "UNKNOWN":
                    if not pair.get(arm+"_markers"):
                        raise ValueError(f"No console output cited for {k}, {arm}")
                    for step, result in pair.get(arm+"_steps",{}).items():
                        if [step,result] not in job["steps"]:
                            raise ValueError(f"Unexpected gate {jid}: {step}")
                jobs.append(job)
            if label != "UNKNOWN":
                b,c = jobs
                if (b["name"],b["workflow_id"],b["labels"]) != (c["name"],c["workflow_id"],c["labels"]):
                    common = set(pair["baseline_markers"]) & set(pair["candidate_markers"])
                    if not pair.get("equivalent_lane_basis") or not common:
                        raise ValueError(f"Different workflows or lanes need matching commands and recorded environment evidence for {k}")
                if label == "SUCCESS":
                    for arm in ("baseline","candidate"):
                        steps = pair.get(arm+"_steps",{})
                        if not steps or any(result != "success" for result in steps.values()):
                            raise ValueError(f"Missing successful {arm} gate step for {k}")
                if label == "FAILURE":
                    if c["conclusion"] != "failure" or "failure" not in pair.get("candidate_steps",{}).values():
                        raise ValueError(f"Failure needs a failing observed candidate gate for {k}")
                    if b["conclusion"] != "success" and not (
                            pair.get("qualified_control_basis") and "success" in pair.get("baseline_steps",{}).values()):
                        raise ValueError(f"Failure needs a passing comparison gate for {k}")
                confirmed.update(pair["gates"])
        if label == "SUCCESS":
            if d.get("clearance") != "complete" or not d.get("clearance_source"):
                raise ValueError(f"Missing advisory-clearance confirmation for {k}")
            clearance_source = ROOT / d["clearance_source"]
            if not clearance_source.is_file():
                raise FileNotFoundError(clearance_source)
            if not d.get("suite_comparison"):
                raise ValueError(f"Missing suite and toolchain comparison for {k}")
            needed = {"install","test"}
            if d.get("build_applicable",True):
                needed.add("build")
            elif not d.get("build_basis"):
                raise ValueError(f"Missing build applicability basis for {k}")
            if not needed <= confirmed:
                raise ValueError(f"Missing success gates for {k}: {needed - confirmed}")
        if label == "FAILURE" and (not d.get("attribution") or not confirmed.intersection({"install","build","test"})):
            raise ValueError(f"Missing attributable failed gate for {k}")
        output.append(dict(repo=r["repo"],pr=r["pr"],base_sha=r["base_sha"],candidate_sha=r["candidate_sha"],
                           baseline_checkout="|".join(sorted(revisions["baseline"])),candidate_checkout="|".join(sorted(revisions["candidate"])),
                           outcome=label,gate=d["gate"],clearance=d.get("clearance","unknown"),
                           baseline_ci="|".join(dict.fromkeys(urls["baseline"])),candidate_ci="|".join(dict.fromkeys(urls["candidate"])),
                           reason=d["reason"],attribution=d.get("attribution","")))
    fields=("repo pr base_sha candidate_sha baseline_checkout candidate_checkout outcome gate clearance "
            "baseline_ci candidate_ci reason attribution").split()
    write_csv(OUT/"adjudicated.csv",fields,output)
    return output

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", choices=("index", "probe", "pair", "verify"))
    p.add_argument("--sample", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--online", action="store_true", help="Collect missing public evidence")
    p.add_argument("--decisions", type=Path, default=OUT/"decisions.json")
    p.add_argument("--only", help="Optional comma-separated repo#PR list for manual review")
    p.add_argument("--jobs", nargs=2, type=int, help="Exact baseline and candidate job IDs for pair stage")
    p.add_argument("--pairs", type=int, default=4, help="First inspection pass per case")
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args()
    rows = frozen_rows(args.sample,args.sha256)
    if args.stage == "verify":
        outcomes=adjudicated(rows,json.loads(args.decisions.read_bytes()))
        print(f"Rebuilt {len(outcomes)} adjudicated outcomes from the locked sample.")
        return
    if args.only:
        allowed = {v.lower() for v in args.only.split(",")}
        rows = [r for r in rows if f"{r['repo']}#{r['pr']}".lower() in allowed]
    if args.stage == "pair" and (len(rows) != 1 or not args.jobs):
        p.error("pair needs one selected PR and two --jobs IDs")
    def work(row):
        if args.stage == "index":
            return index_case(row, args.online)
        if args.stage == "probe":
            return probe_case(row, args.online, args.pairs)
        return explicit_pair(row, args.online, args.jobs)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for info in ex.map(work, rows):
            print(info, flush=True)


if __name__ == "__main__":
    main()
