"""Inspect upstream build and test outcomes of recent npm security remediations."""
import csv
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/round3/builds"
WINDOW = "2026-08-24..2026-11-23"
QUERIES = {
    "audit-build": '"npm audit fix" "build failed" in:body',
    "audit-ci": '"npm audit fix" "broke" in:body',
    "vite": '"security" "vite" "broke" in:body',
    "rollup": '"security" "rollup" "revert" in:body',
    "esbuild": '"security" "esbuild" "failed to resolve" in:body',
    "typescript": '"security" "TS2307" in:body',
    "audit-types": '"npm audit fix" "TypeScript" "failed" in:body',
}

def api(route, *, raw=False, log=False):
    cmd=["gh","api","--method","GET"]
    if log:cmd+=["--allow-escape-sequences"]
    if raw:cmd+=["-H","Accept: application/vnd.github.raw+json"]
    r=subprocess.run(cmd+[route],capture_output=True,timeout=75)
    if r.returncode:
        raise RuntimeError(f"{route}: {r.stderr[:200].decode(errors='replace')}")
    return r.stdout

def search(item):
    key,q=item
    query=f"is:pr created:{WINDOW} {q}"
    route="search/issues?"+urlencode({"q":query,"per_page":40,"sort":"updated","order":"desc"})
    raw=api(route); data=json.loads(raw)
    rows=[{"repo":r["repository_url"].split("repos/")[-1],"pr":r["number"],"title":r["title"],
           "url":r["html_url"],"created":r["created_at"]}
          for r in data["items"]]
    return {"query":query,"url":"https://api.github.com/"+route,"source_sha256":hashlib.sha256(raw).hexdigest(),
            "total":data["total_count"],"incomplete":data["incomplete_results"],"rows":rows}

def search_prs():
    with ThreadPoolExecutor(max_workers=3) as w:
        results=list(w.map(search,QUERIES.items()))
    (OUT/"search.json").write_text(json.dumps(results,indent=2)+"\n")
    for k,r in zip(QUERIES,results):print(k,r["total"],len(r["rows"]))

def store(tag, route, kind):
    path=OUT/(tag+".gz")
    receipt=OUT/(tag+".receipt.json")
    if path.exists() and receipt.exists():
        return json.loads(gzip.decompress(path.read_bytes())) if kind!="log" else None
    raw=api(route,raw=kind=="raw",log=kind=="log")
    data=raw
    if kind not in ("raw","log"):
        ob=json.loads(raw)
        if kind=="commit":
            prj={"sha":ob["sha"],"parents":[x["sha"] for x in ob["parents"]],"tree":ob["commit"]["tree"]["sha"],
                 "date":ob["commit"]["committer"]["date"],"files":[x["filename"] for x in ob["files"]]}
        elif kind=="pr":
            prj={k:ob[k] for k in ("number","title","html_url","state","merged","merge_commit_sha")}
            prj["advisory_ids"]=sorted(set(re.findall(r"GHSA-[a-z0-9-]{14}",ob.get("body") or "")))
            prj.update(head=ob["head"]["sha"],base=ob["base"]["sha"])
        elif kind=="runs":
            prj={k:ob[k] for k in ["total_count"]};prj["runs"]=[{k:x[k] for k in ("id","head_sha","name","event","path","conclusion")} for x in ob["workflow_runs"]]
        elif kind=="jobs":
            prj={k:ob[k] for k in ["total_count"]};prj["jobs"]=[{k:x[k] for k in ("id","name","head_sha","conclusion","steps","html_url")} for x in ob["jobs"]]
        else:raise ValueError(kind)
        data=(json.dumps(prj,indent=2)+"\n").encode()
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(gzip.compress(data,mtime=0))
    receipt.write_text(json.dumps({"url":"https://api.github.com/"+route,"raw_sha256":hashlib.sha256(raw).hexdigest(),
                                  "saved_sha256":hashlib.sha256(data).hexdigest()},indent=2)+"\n")
    return None if kind=="log" else json.loads(data)


def batch(tasks):
    with ThreadPoolExecutor(max_workers=6) as w: return list(w.map(lambda t:store(*t),tasks))


def revision(tag,repo,arm,rev,prefix):
    root="repos/"+repo
    return [(tag+"/"+arm+"-commit",root+"/commits/"+rev,"commit"),
            (tag+"/"+arm+"-manifest",root+"/contents/"+prefix+"package.json?ref="+rev,"raw"),
            (tag+"/"+arm+"-lock",root+"/contents/"+prefix+"package-lock.json?ref="+rev,"raw"),
            (tag+"/"+arm+"-runs",root+"/actions/runs?head_sha="+rev+"&per_page=100","runs")]

def data(tag):
    return json.loads(gzip.decompress((OUT/(tag+".gz")).read_bytes()))


def console(tag):
    text=gzip.decompress((OUT/(tag+".gz")).read_bytes()).decode("utf-8-sig",errors="replace")
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]","",text)


def graph_matches(tag, arm, cutoff, advisories):
    from recent_panel import affected_version
    from reconstruct_graph import reconstruct
    rev=data(f"{tag}/{arm}-commit")["sha"]
    edges,_,summary=reconstruct(data(f"{tag}/{arm}-manifest"),data(f"{tag}/{arm}-lock"),
                                dict(repo_id=tag,snapshot_id=rev,commit_sha=rev))
    if summary["status"]!="resolved":
        raise ValueError(f"Unsupported dependency graph for {tag}/{arm}")
    nodes={e["child_location"]:e for e in edges if e["registry_eligible"]=="true"}
    matches={}
    for (name,ghsa), rec in advisories.items():
        matches[(name,ghsa)]=[e for e in nodes.values() if e["package_name"]==name and affected_version(rec,e["installed_version"])[0]]
    return matches


def clearances(tag, arms):
    from recent_panel import load_panel
    cutoff=data(f"{tag}/bad-commit")["date"]
    panel=load_panel("recent",cutoff)
    graphs=[graph_matches(tag,a,cutoff,panel) for a in arms]
    output=[]
    for (name,ghsa), baseline in graphs[0].items():
        trans=[r for r in baseline if r["is_direct"]=="false"]
        if trans and not graphs[1][(name,ghsa)]:
            output.append(dict(case=tag,package=name,advisory=ghsa,baseline_installed=json.dumps(
                sorted({z["installed_version"] for z in baseline})),
                baseline_transitive_locations=json.dumps(sorted(r["child_location"] for r in trans)),
                example_path=min(trans,key=lambda r:int(r["dependency_depth"]))["dependency_path"],
                affected_baseline=len(baseline),affected_candidate=0,affected_repair=len(graphs[-1][(name,ghsa)])))
    return output


def check_job(tag, ar, job_id, expected, marker):
    job=next(j for j in data(f"{tag}/{ar}-jobs")["jobs"] if j["id"]==job_id)
    assert job["conclusion"]==expected
    transcript=console(f"{tag}/{ar}-log")
    revision=data(f"{tag}/{ar}-commit")
    assert job["head_sha"]==revision["sha"]
    if (OUT/f"{tag}/{ar}-integrated.gz").exists():
        checkout=data(f"{tag}/{ar}-integrated")
        assert revision["tree"]==checkout["tree"] and revision["sha"] in checkout["parents"]
    else: checkout=revision
    assert re.search(r'(?m)Z '+checkout["sha"]+r'\s*$',transcript) and marker in transcript
    return checkout["sha"],job["html_url"]


def write(name, rows):
    from collect_repositories import write_csv
    write_csv(OUT/name,list(rows[0]),rows)


def verify():
    for r in OUT.glob("*/*.receipt.json"):
        record=json.loads(r.read_bytes());file=r.with_name(r.name.replace(".receipt.json",".gz"))
        assert hashlib.sha256(gzip.decompress(file.read_bytes())).hexdigest()==record["saved_sha256"]
    tag="sharpticker"
    changes=clearances(tag,["base","bad","repair"])
    assert len(changes)==9 and all(r["affected_repair"]==0 for r in changes)
    assert any(r["advisory"]=="GHSA-g3hv-75wg-m249" for r in changes)
    # Inspect every raw lockfile slot, including bundled, unpublished and
    # unreachable nodes that are excluded from the discovery graph.
    from reconstruct_graph import package_name
    from recent_panel import load_panel, affected_version
    panel=load_panel("recent",data(f"{tag}/bad-commit")["date"])
    for arm in ("bad","repair"):
        packages=data(f"{tag}/{arm}-lock")["packages"]
        for r in changes:
            targets=(entry for loc,entry in packages.items() if loc and package_name(loc,entry)==r["package"])
            advisory=panel[(r["package"],r["advisory"])]
            assert all(not affected_version(advisory,entry["version"])[0] for entry in targets)
    base,bad,repair=[data(f"{tag}/{ar}-commit") for ar in ("base","bad","repair")]
    original,replacement=[data(tag+"/"+k) for k in ("original-pr","superseding-pr")]
    for pr,number,candidate in [(original,242,bad),(replacement,243,repair)]:
        assert pr["number"]==number and pr["html_url"]==f"https://github.com/msx752/SharpTicker/pull/{number}"
        assert pr["head"]==candidate["sha"] and pr["base"]==base["sha"] and "security" in pr["title"].lower()
    assert "GHSA-g3hv-75wg-m249" in replacement["advisory_ids"]
    first,minimal=[data(f"{tag}/{ar}-commit") for ar in ("intermediate","minimal")]
    assert bad["parents"]==first["parents"]==[base["sha"]] and first["tree"]==bad["tree"]
    assert minimal["parents"]==[first["sha"]] and repair["parents"]==[minimal["sha"]]
    inputs={"src/SharpTicker.Dashboard/wwwroot/"+n for n in ["package.json","package-lock.json"]}
    assert all(set(v["files"])<=inputs for v in [bad,first,minimal,repair])
    ci_base,base_url=check_job(tag,"base",136884238550,"success","328 passed")
    ci_bad,bad_url=check_job(tag,"bad",136885750744,"failure","error TS2339: Property 'selection' does not exist on type '{}'")
    ci_good,good_url=check_job(tag,"repair",136901014280,"success","328 passed")
    assert "error TS7006:" in console(tag+"/bad-log")
    assert all("vue-tsc" in console(tag+"/"+a+"-log") for a in ["base","bad","repair"])
    advisories="|".join(sorted(x["advisory"] for x in changes)); row=dict(repo="msx752/SharpTicker",pr=242,base_sha=base["sha"],
        candidate_sha=bad["sha"],ci_revision=ci_bad,package="|".join(sorted({x["package"] for x in changes})),advisories=advisories,
        outcome="failure",gate="build",baseline_ci=base_url,candidate_ci=bad_url,
        repair_context="Superseding package-only PR #243 passed dashboard build and all 328 dashboard tests.",
        role="original security update",related_pr=243)
    improved=dict(row,pr=243,candidate_sha=repair["sha"],ci_revision=ci_good,outcome="success",gate="build_and_test",
        candidate_ci=good_url,repair_context="Same pre-upgrade baseline; retained clearance of the nine advisories. Sibling repair of #242.",
        role="paired alternative repair",related_pr=242)
    write("verified_builds.csv",[row,improved])
    write("advisory_clearances.csv",changes)
    secondary=[]
    for name,repo,number,scope in [
        ("bifrost","paragmraw/bifrost",26,"observed install failure; later rollback"),
        ("biggerfish","jared-the-automator/biggerfish.io",24,"maintainer-documented Vite build failure"),
        ("zirek","ZirekHQ/docs-ui-bundle",7,"maintainer-documented Gulp build failure"),
    ]:
        arms=["base","bad","repair"]
        revisions={a:data(f"{name}/{a}-commit")["sha"] for a in arms}
        affected=clearances(name,arms)
        if name=="bifrost":
            assert len(affected)==10 and all(v["affected_repair"]>0 for v in affected)
            _,failure_url=check_job(name,"bad",100949146255,"failure","does not provide an export named 'default'")
            _,repair_url=check_job(name,"repair",137263369235,"success","tsc --noEmit --strict")
            assert "node_modules/@railway/cli/npm-install/postinstall.js:7" in console(name+"/bad-log")
            assert data(name+"/bad-commit")["parents"]==[revisions["base"]]
            reason="npm ci failed in @railway/cli postinstall. Type checking was skipped. The rollback restored the affected tar version."
        else:
            assert data(name+"/bad-runs")["total_count"]==0
            failure_url=""
            if name=="biggerfish":
                assert len(affected)==3 and data(name+"/repair-runs")["total_count"]==0
                reason="The maintainer reports the Vite failure and repair. No candidate or repair build job was available for independent attribution."
                repair_url="https://github.com/"+repo+"/commit/"+revisions["repair"]
            else:
                assert not affected
                reason="The maintainer reports a broken Gulp bundle. The tested main candidates have no retained failed build and the paired panel scan found no completely cleared transitive advisory."
                repair_url="https://github.com/"+repo+"/actions/runs/35330436322"
        secondary.append(dict(repo=repo,pr=number,base_sha=revisions["base"],candidate_sha=revisions["bad"],
                              repair_sha=revisions["repair"],gate=scope,advisories_cleared=len(affected),
                              candidate_ci=failure_url,repair_evidence=repair_url,reason=reason))
    write("screened_build_leads.csv",secondary)
    checksum_file=OUT/"evidence.sha256"
    if checksum_file.exists():
        for line in checksum_file.read_text().splitlines():
            expected,filename=line.split("  ",1)
            assert hashlib.sha256((OUT/filename).read_bytes()).hexdigest()==expected,filename
    print("Verified original failed build and related successful repair on the same unchanged test suite.")


if __name__=="__main__":
    import argparse
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument("action",choices=["search","verify"],default="verify",nargs="?")
    if cli.parse_args().action=="search":search_prs()
    else:verify()
