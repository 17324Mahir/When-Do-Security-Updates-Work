"""Verify shortlisted cases and export their frozen-panel copy changes, offline."""
from collections import defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from recent_panel import affected_version, load_panel
from reconstruct_graph import reconstruct
from collect_advisories import write_csv
from match_advisories import matching_fixes


def raw(tag):
    return gzip.decompress((HERE/(tag+".gz")).read_bytes())


def doc(tag):
    return json.loads(raw(tag))


def graph(tag, arm):
    revision = doc(f"{tag}/{arm}")["sha"]
    edges, _, summary = reconstruct(doc(f"{tag}/{arm}-manifest"), doc(f"{tag}/{arm}-lock"),
                                    {"snapshot_id": revision, "repo_id": tag, "commit_sha": revision})
    assert summary["status"] == "resolved"
    return {r["child_location"]: r for r in edges if r["registry_eligible"] == "true"}


def affected_copies(tag, arm):
    records = defaultdict(list)
    for (name, advisory), r in load_panel("recent", doc(tag+"/head")["date"]).items():
        records[name].append((advisory, r, "expanded"))
    with (ROOT/"data/processed/advisories.csv").open() as f:
        for r in csv.DictReader(f):
            records[r["package_name"]].append((r["ghsa_id"], json.loads(r["current_osv_ranges"]), "original"))
    matches = defaultdict(dict)
    for loc, node in graph(tag, arm).items():
        for ghsa, record, panel in records[node["package_name"]]:
            version = node["installed_version"]
            yes = affected_version(record, version)[0] if panel == "expanded" else bool(matching_fixes(version, record))
            if yes:
                matches[(panel, node["package_name"], ghsa, node["is_direct"])][loc] = version
    return matches


def main():
    receipts = sorted(HERE.rglob("*.receipt.json"))
    for p in receipts:
        r = json.loads(p.read_bytes())
        blob = gzip.decompress(p.with_suffix("").with_suffix(".gz").read_bytes())
        assert hashlib.sha256(blob).hexdigest() == r["archived_sha256"]
        if p.name.startswith("lint-"):
            assert r["received_sha256"] == r["archived_sha256"]
    rows = []
    for tag in ("mocha", "setup-node"):
        pre, post = (affected_copies(tag, arm) for arm in ("base","head"))
        for key in sorted(pre.keys() | post.keys()):
            old, new = pre[key], post[key]
            if old == new:
                continue
            panel, name, ghsa, is_direct = key
            rows.append(dict(case=tag,panel=panel,package=name,ghsa_id=ghsa,is_direct=is_direct,
                             baseline_count=len(old),candidate_count=len(new),
                             baseline_affected_locations=json.dumps(old,sort_keys=True),
                             candidate_affected_locations=json.dumps(new,sort_keys=True)))
        assert not any(pre[k] and not post[k] for k in pre if k[-1] == "false")
        if tag == "mocha":
            key=("expanded","minimatch","GHSA-g3hv-75wg-m249")
            assert (len(pre[(*key,"true")]),len(post[(*key,"true")])) == (1,0)
            assert (len(pre[(*key,"false")]),len(post[(*key,"false")])) == (1,5)
            assert sum(len(pre[k])==2 and len(post[k])==1 for k in pre if k[1]=="brace-expansion")==4
        else:
            assert pre == post
    b,h = [doc("setup-node/"+a+"-lock")["packages"] for a in ("base","head")]
    assert set(b) == set(h)
    assert [(k, b[k].get("version"), h[k].get("version")) for k in b if b[k].get("version")!=h[k].get("version")] == [
        ("node_modules/eslint-plugin-n","18.1.0","18.3.0")]
    jobs = list((HERE/"setup-node").glob("jobs-*.gz"))
    assert len(jobs)==7 and all(doc("setup-node/"+p.stem)["total_count"]==0 for p in jobs)
    assert doc("eslint/base-manifest")["dependencies"]["minimatch"]=="^10.2.6"
    assert doc("eslint/head-manifest")["dependencies"]["minimatch"]=="^11.0.0"
    assert all(doc("eslint/"+a+"-lock")=={"unavailable":"404"} for a in ("base","head"))
    assert doc("eslint/head")["files"] == ["package.json"]
    base = doc("mocha/base")["sha"]
    failedjobs = [j for j in doc("mocha/jobs-44850524933")["jobs"] if j["conclusion"]=="failure"]
    assert len(failedjobs)==1 and failedjobs[0]["id"]==136680589622
    for prefix, log in [("", "lint-failed"),("control-","lint-control")]:
        merge, head = doc(f"mocha/{prefix}merge"), doc(f"mocha/{prefix}head")
        assert merge["tree"]==head["tree"] and merge["parents"]==[base,head["sha"]]
        assert head["parents"]==[base]
        txt=raw("mocha/"+log).decode("utf-8-sig")
        for needle in (merge["sha"],"cd docs && npm run lint:knip","Unused dependencies (1)",
                       "satteri  package.json:20:6",'ERROR: "lint:knip-docs" exited with 1.'):
            assert needle in txt
    assert doc("mocha/docs-manifest")["dependencies"]["satteri"] == "^0.10.5"
    assert doc("mocha/control-lock")["packages"]["node_modules/minimatch"]["version"]=="10.2.5"
    assert doc("mocha/control-run")["pull_requests"][0]["number"]==6418
    write_csv(HERE/"copy_changes.csv",list(rows[0]),rows)
    print(f"Verified {len(receipts)} source hashes, two merge trees, two matching lint diagnostics and "
          f"{len(rows)} changed advisory/scope rows. Zero attributable in-cohort failures from these three leads.")


if __name__ == "__main__":
    main()
