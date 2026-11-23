"""Check two upstream security-upgrade regressions. Default uses archived sources."""
import argparse
import gzip
import hashlib
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from collect_repositories import ROOT, write_csv
from reconstruct_graph import reconstruct

OUT = ROOT / "data/round3/regressions"
ADVISORY = "GHSA-m5mm-p8h7-m29v"
PKG = "serialize-javascript"
CASES = [
    dict(repo="tjarksaul/gliederungskarte", pr=31, base="1ad1b9bf092a5c1e9ef347817098bcf21208ccbc",
         head="57e9b445abf35227c60392dfcae81230293383bc", ci="88861cb22f728e261096d6302505648275be1683",
         baseline_job=136343689918, candidate_job=136344293342, updater=136343805737,
         ancestor="webpack", consumer="html-webpack-plugin", gate="production_build_test",
         lane="Unit tests, type-check and build", diagnostic="Cannot find module 'webpack/lib/LoaderTargetPlugin'"),
    dict(repo="MohammadYounes/rtlcss",pr=358,base="867f1b2f755b011690d659adc78c8070fe3a9649",
         head="006aeeaa6b914ce53416d18c58ed0dfd2a81d0dd",ci="3854cb4e1ceb1e98309313c01c649773a5c9fc76",
         baseline_job=131429562079,candidate_job=131461185220,updater=131430046627,
         ancestor="mocha",consumer="mocha",gate="test_harness",lane="Node 14 on ubuntu-latest",
         diagnostic="SyntaxError: Unexpected token 'with'"),
]
FIELDS = ("repo pr pr_url base_sha candidate_sha ci_revision package advisories outcome ci_repo evidence_scope "
          "baseline_ci candidate_ci review original_cohort_repo in_new_package_panel upstream_ci failed_gate").split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def specs(case):
    repo = "repos/"+case["repo"]
    endpoints = {"pr": (f'{repo}/pulls/{case["pr"]}',"pr"),
                 "advisory": ("advisories/"+ADVISORY,"advisory"),
                 "updater": (f'{repo}/actions/jobs/{case["updater"]}/logs',"updater")}
    for name in ("base","head","ci"):
        sha=case[name]
        endpoints[name+"-commit"]=(f"{repo}/commits/{sha}","commit")
        if name=="ci":
            continue
        for key,name_on_disk in (("manifest","package.json"),("lock","package-lock.json")):
            endpoints[name+"-"+key]=(f"{repo}/contents/{name_on_disk}?ref={sha}","raw")
    for arm in ("baseline","candidate"):
        jid=case[arm+"_job"]
        endpoints[arm+"-job"]=(f"{repo}/actions/jobs/{jid}","job")
        endpoints[arm+"-log"]=(f"{repo}/actions/jobs/{jid}/logs","log")
    return endpoints


def fetch(endpoint, kind):
    args=["gh","api","--allow-escape-sequences"]
    if kind=="raw":
        args+=["-H","Accept: application/vnd.github.raw+json"]
    raw=subprocess.check_output([*args,endpoint],timeout=90)
    if kind in {"raw","log"}:
        return raw,digest(raw)
    if kind=="updater":
        log=raw.decode("utf-8-sig")
        job=json.loads(next(line.split("Job definition: ",1)[1] for line in log.splitlines() if "Job definition: " in line))["job"]
        obj={k:job[k] for k in ("command","dependencies","security-updates-only","security-advisories","source")}
        obj["update_lines"]=[l for l in log.splitlines() if "Updating serialize-javascript," in l]
    else:
        src=json.loads(raw)
        if kind=="commit":
            obj=dict(sha=src["sha"],tree=src["commit"]["tree"]["sha"],parents=[p["sha"] for p in src["parents"]],
                     changed=[f["filename"] for f in src["files"]],date=src["commit"]["committer"]["date"])
        elif kind=="pr":
            obj={k:src[k] for k in ("html_url","number","title","created_at","closed_at","merged_at")}
        elif kind=="advisory":
            obj={k:src[k] for k in ("ghsa_id","html_url","published_at","withdrawn_at","vulnerabilities")}
        else:
            obj={k:src[k] for k in ("id","name","head_sha","html_url","run_id","workflow_name","conclusion","started_at")}
            obj["steps"]=[{k:s[k] for k in ("name","conclusion")} for s in src["steps"]]
    return (json.dumps(obj,indent=2,ensure_ascii=False)+"\n").encode(),digest(raw)


def source(case,key,ep,kind,collect):
    path=OUT/"sources"/case["repo"].split("/")[0]
    path.mkdir(parents=True,exist_ok=True)
    blob=path/(key+(".log.gz" if kind=="log" else ".json.gz"))
    receipt=path/(key+".receipt.json")
    if collect and not receipt.exists():
        data,original_digest=fetch(ep,kind)
        blob.write_bytes(gzip.compress(data,mtime=0))
        receipt.write_text(json.dumps(dict(url="https://api.github.com/"+ep,sha256=digest(data),bytes=len(data),
                                          response_sha256=original_digest),indent=2)+"\n")
    rec=json.loads(receipt.read_bytes())
    data=gzip.decompress(blob.read_bytes())
    assert rec["url"]=="https://api.github.com/"+ep and rec["sha256"]==digest(data) and rec["bytes"]==len(data)
    if kind=="log":
        return re.sub(r"\x1b\[[0-9;]*m","",data.decode("utf-8-sig"))
    return json.loads(data)


def versions(packages,name):
    return sorted({v["version"] for p,v in packages.items() if p.rsplit("node_modules/",1)[-1]==name})


def verify(case,collect):
    items=specs(case)
    with ThreadPoolExecutor(max_workers=5) as pool:
        values=list(pool.map(lambda item:source(case,item[0],*item[1],collect),items.items()))
    s=dict(zip(items,values))
    c,head,base=(s[k+"-commit"] for k in ("ci","head","base"))
    assert head["parents"]==[base["sha"]] and c["parents"]==[case["base"],case["head"]]
    assert c["tree"]==head["tree"] and set(head["changed"])=={"package-lock.json","package.json"}
    assert [base["sha"],head["sha"],c["sha"]]==[case[k] for k in ("base","head","ci")]
    adv=s["advisory"]
    assert adv["published_at"] < head["date"] and not adv["withdrawn_at"] and adv["ghsa_id"]==ADVISORY
    assert any(a["package"]=={"name":PKG,"ecosystem":"npm"} and a["vulnerable_version_range"]=="< 7.1.3" for a in adv["vulnerabilities"])
    update=s["updater"]
    assert update["security-updates-only"] is True and update["source"]["repo"]==case["repo"] and PKG in update["dependencies"]
    assert any(a["dependency-name"]==PKG and "< 7.1.3" in a["affected-versions"] for a in update["security-advisories"])
    assert any(case["ancestor"] in l for l in update["update_lines"])
    locked={}
    paths={}
    for key in ("base","head"):
        manifest=s[key+"-manifest"]
        assert all(PKG not in manifest.get(f,{}) for f in ("dependencies","devDependencies","peerDependencies","optionalDependencies"))
        lock=s[key+"-lock"]
        packages=lock["packages"]
        locked[key]={pkg:versions(packages,pkg) for pkg in {PKG,case["ancestor"],case["consumer"]}}
        context=dict(repo_id=case["repo"],commit_sha=case[key],snapshot_id=case[key])
        edges,_,summary=reconstruct(manifest,lock,context)
        target=[e for e in edges if e["package_name"]==PKG]
        paths[key]=[dict(slot=e["child_location"],version=e["installed_version"],path=json.loads(e["dependency_path"])) for e in target]
        assert summary["status"]=="resolved" and all(e["registry_eligible"]=="true" and e["is_direct"]=="false" for e in target)
        assert {e["version"] for e in paths[key]}==set(locked[key][PKG])
    assert paths["base"] and all(len(e["path"])>=3 for e in paths["base"])
    assert any(tuple(map(int,v.split("."))) < (7,1,3) for v in locked["base"][PKG])
    assert all(tuple(map(int,v.split("."))) >= (7,1,3) for v in locked["head"][PKG])
    assert locked["base"][case["ancestor"]]!=locked["head"][case["ancestor"]]
    for arm,rev,ci_sha,status in [("baseline",case["base"],case["base"],"success"),("candidate",case["head"],case["ci"],"failure")]:
        job=s[arm+"-job"];log=s[arm+"-log"]
        assert job["head_sha"]==rev and job["name"]==case["lane"] and job["conclusion"]==status
        assert re.search(r'git log -1[^\n]*\n[^\n]*'+ci_sha,log) or f"origin +{ci_sha}:" in log
        assert "Run npm ci" in log
    assert s["baseline-job"]["workflow_name"]==s["candidate-job"]["workflow_name"]
    good,bad=s["baseline-log"],s["candidate-log"]
    assert case["diagnostic"] in bad and case["diagnostic"] not in good
    if case["gate"]=="production_build_test":
        assert "46 passed (46)" in good and "1 failed | 45 passed (46)" in bad
        assert "tests/build.test.ts > build > produces a production bundle and index.html" in bad
        assert "✓ produces a production bundle and index.html" in good and "node_modules/html-webpack-plugin/lib/compiler.js" in bad
    else:
        assert "node: v14.21.3" in good and "node: v14.21.3" in bad
        assert re.search(r"\d+ passing",good) and "node_modules/mocha/lib/cli/cli.js:17" in bad
        assert 'with { type: "json" }' in bad and not re.search(r"\d+ passing",bad)
    row=dict(repo=case["repo"],pr=case["pr"],pr_url=s["pr"]["html_url"],base_sha=case["base"],candidate_sha=case["head"],
             ci_revision=case["ci"],package=PKG,advisories=ADVISORY,outcome="FAILURE",ci_repo=case["repo"],
             evidence_scope="upstream_synthetic_merge_tree_equals_candidate",baseline_ci=s["baseline-job"]["html_url"],
             candidate_ci=s["candidate-job"]["html_url"],review="regressions/README.md",original_cohort_repo="false",
             in_new_package_panel="false",upstream_ci="true",failed_gate=case["gate"])
    return row,dict(repo=case["repo"],versions=locked,reachable_target_paths=paths,observed=case["diagnostic"],failed_steps=[
        v["name"] for v in s["candidate-job"]["steps"] if v["conclusion"]=="failure"])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect",action="store_true",help="Fetch missing records using read-only GitHub access")
    args=parser.parse_args()
    data=[verify(c,args.collect) for c in CASES]
    write_csv(OUT/"reviewed_paths.csv",FIELDS,[r for r,_ in data])
    (OUT/"verified.json").write_text(json.dumps([v for _,v in data],indent=2)+"\n")
    print("Verified two upstream security-upgrade failures and four CI job logs.")


if __name__=="__main__":
    main()
