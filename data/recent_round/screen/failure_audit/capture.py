"""Archive bounded read-only GitHub evidence for three preselected cohort leads."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess

OUT = Path(__file__).resolve().parent
TRIAGE = OUT.parent / "reviews"
CASES = {"mocha": ("mochajs/mocha", 6480), "eslint": ("eslint/eslint", 21476),
         "setup-node": ("actions/setup-node", 1654)}
FIELDS = {"run": "id name event head_sha conclusion html_url run_attempt created_at check_suite_id",
          "job": "id name head_sha conclusion html_url run_id steps",
          "pr": "number html_url merged state commits changed_files merge_commit_sha created_at updated_at",
          "commit": "sha parents files"}
def select(obj, fields):
    return {k: obj[k] for k in fields.split() if k in obj}


def capture(item):
    label, route, kind = item
    store = OUT / (label + ".gz")
    receipt = OUT / (label + ".receipt.json")
    if store.exists() and receipt.exists():
        return
    store.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["gh", "api", "--method", "GET"]
    if kind == "log":
        cmd += ["--allow-escape-sequences"]
    if kind == "file":
        cmd += ["-H", "Accept: application/vnd.github.raw+json"]
    proc = subprocess.run(cmd + [route], capture_output=True, timeout=70)
    info = {"url": "https://api.github.com/" + route, "github_cli_exit": proc.returncode,
            "received_sha256": hashlib.sha256(proc.stdout).hexdigest()}
    if proc.returncode:
        error = re.search(rb"HTTP (\d+)", proc.stderr)
        if not error:
            raise RuntimeError(f"Unable to access {route}: {proc.stderr[:160]!r}")
        info["http_status"] = error[1].decode()
        data = (json.dumps({"unavailable": info["http_status"]}) + "\n").encode()
    elif kind in {"file","log"}:
        data = proc.stdout
    else:
        doc = json.loads(proc.stdout)
        if kind == "pr":
            obj = select(doc, FIELDS["pr"])
            obj.update(base_sha=doc["base"]["sha"], head_sha=doc["head"]["sha"])
        elif kind == "commit":
            obj = {"sha": doc["sha"], "tree": doc["commit"]["tree"]["sha"], "date": doc["commit"]["committer"]["date"],
                   "parents": [p["sha"] for p in doc["parents"]], "files": [f["filename"] for f in doc["files"]]}
        elif kind == "commits":
            obj = [{"sha": v["sha"], "parents": [p["sha"] for p in v["parents"]]} for v in doc]
        elif kind in {"runs","jobs"}:
            key = "jobs" if kind=="jobs" else "workflow_runs"
            field = "job" if kind=="jobs" else "run"
            obj = {"total_count": doc["total_count"], key: [select(v, FIELDS[field]) for v in doc[key]]}
        elif kind == "run":
            obj = select(doc, FIELDS["run"])
            obj["pull_requests"] = [{"number": p["number"], "base_sha": p["base"]["sha"], "head_sha": p["head"]["sha"]} for p in doc["pull_requests"]]
        else:
            raise ValueError(kind)
        data = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()
    info["archived_sha256"] = hashlib.sha256(data).hexdigest()
    store.write_bytes(gzip.compress(data, mtime=0))
    receipt.write_text(json.dumps(info, indent=2) + "\n")


def batch(items):
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(capture, items))


def read(path):
    return json.loads(gzip.decompress((OUT / (path + ".gz")).read_bytes()))


def initial():
    items = []
    for tag,(repo,num) in CASES.items():
        pr = json.loads((TRIAGE/repo/(str(num)+".json")).read_bytes())["data"]
        root=f"repos/{repo}"
        items.extend([(tag+"/pr", f"{root}/pulls/{num}", "pr"),
                      (tag+"/commits", f"{root}/pulls/{num}/commits?per_page=100", "commits"),
                      (tag+"/head", f"{root}/commits/{pr['head_sha']}", "commit")])
        for r in pr["runs"]:
            if r["event"] == "pull_request" and r["conclusion"] == "failure":
                items += [(f"{tag}/run-{r['id']}", f"{root}/actions/runs/{r['id']}", "run"),
                          (f"{tag}/jobs-{r['id']}", f"{root}/actions/runs/{r['id']}/jobs?per_page=100", "jobs")]
    items.append(("mocha/lint-failed", "repos/mochajs/mocha/actions/jobs/136680589622/logs", "log"))
    batch(items)
    items = []
    for tag,(repo,num) in CASES.items():
        commits,head=read(tag+"/commits"),read(tag+"/head")
        if len(commits) != read(tag+"/pr")["commits"] or head["sha"] != commits[-1]["sha"]:
            raise ValueError("PR commit list changed or incomplete")
        base=commits[0]["parents"][0]
        root=f"repos/{repo}"
        items.extend([(tag+"/base", f"{root}/commits/{base}", "commit"),
                      (tag+"/base-runs", f"{root}/actions/runs?head_sha={base}&per_page=100", "runs")])
        for arm,sha in [("base",base),("head",head["sha"])]:
            for kind,name in [("manifest","package.json"),("lock","package-lock.json")]:
                items.append((f"{tag}/{arm}-{kind}",f"{root}/contents/{name}?ref={sha}","file"))
    batch(items)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--extra",nargs=3,metavar=("LABEL","ROUTE","TYPE"),action="append")
    opts=cli.parse_args()
    if opts.extra:
        batch(opts.extra)
    else:
        initial()
