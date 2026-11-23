"""Join reviewed historical upgrades to their sampled instances and exact PR revisions."""
import hashlib
import json
from collections import defaultdict

from collect_repositories import ROOT, write_csv
from find_upgrade_history import read_csv
from match_advisories import matching_fixes
from reconstruct_graph import reconstruct
from review_pilot_prs import metadata as web_pr_metadata

PROCESSED = ROOT / "data/processed"
AUDIT = ROOT / "data/audit"
UNKNOWN = "UNKNOWN"
CI_GATES = ("resolver_success", "build_success", "test_success", "baseline_test_success",
            "same_test_suite", "failure_attributable")
ATTEMPT_FIELDS = ("attempt_id instance_id candidate_path_id repo_id cohort_commit_sha snapshot_id "
                  "base_sha head_sha ghsa_id package_name current_version target_version dependency_depth "
                  "dependency_path pr_number pr_url pr_author pr_status created_at merged_at "
                  "merge_commit_sha changed_files additions deletions evidence_directory revision_pair_id "
                  "linked_instance_ids before_versions after_versions mechanism").split()
LABEL_FIELDS = ["attempt_id", "instance_id", "candidate_path_id", "vulnerability_removed", *CI_GATES,
                "success_label", "notes"]
MASTER_FIELDS = ("candidate_path_id instance_id source repo_id snapshot_id commit_sha cohort_commit_sha "
                 "ghsa_id package_name current_version first_fixed_version target_version dependency_depth "
                 "dependency_path path_type attempt_id pr_url attempt_commit resolver_success build_success "
                 "test_success vulnerability_removed success_label revision_pair_id linked_instance_ids").split()


def disposition(gates):
    failed = gates["resolver_success"] == "0" or gates["build_success"] == "0"
    regression = gates["test_success"] == "0" and gates["baseline_test_success"] == gates["same_test_suite"] == "1"
    if (failed or regression) and gates["failure_attributable"] == "1":
        return "0"
    if (gates["vulnerability_removed"] == gates["resolver_success"] == gates["test_success"] ==
            gates["baseline_test_success"] == gates["same_test_suite"] == "1"
            and gates["build_success"] in {"1", "NA"} and gates["failure_attributable"] != "1"):
        return "1"
    return UNKNOWN


def package_graph(directory, repo, sha, name):
    manifest = json.loads((directory / sha / "package/package.json").read_bytes())
    lock = json.loads((directory / sha / "package-lock/package-lock.json").read_bytes())
    snapshot = {"repo_id": repo, "snapshot_id": repo + "@" + sha, "commit_sha": sha}
    edges, _, summary = reconstruct(manifest, lock, snapshot)
    if summary["status"] != "resolved":
        raise ValueError(f"Manual lock review required for {repo}@{sha}")
    relevant = [e for e in edges if e["package_name"] == name]
    if any(e["registry_eligible"] != "true" for e in relevant):
        raise ValueError(f"Unverified package identity for {name} at {sha}")
    return relevant


def main():
    instances = read_csv(PROCESSED / "vulnerabilities.csv")
    by_id = {r["instance_id"]: r for r in instances}
    index = {(r["repo_id"], r["ghsa_id"], r["package_name"], r["current_version"]): r for r in instances}
    if len(index) != len(instances):
        raise ValueError("Multiple discovery snapshots need explicit assignment before linking attempts")
    advisories = {r["ghsa_id"]: r for r in read_csv(PROCESSED / "advisories.csv")}
    lineage = {(r["repo_id"], r["pr_number"]): r for r in read_csv(AUDIT / "candidate_pr_lineage.csv")}
    reviews = defaultdict(list)
    for r in read_csv(AUDIT / "historical_ci_reviews.csv"):
        reviews[r["attempt_id"]].append(r)
    attempts, labels, master, evidence, links = [], [], [], [], []
    for p in read_csv(PROCESSED / "candidate_paths.csv"):
        inst = by_id[p["instance_id"]]
        master.append({**inst, **p, "source": "proposed", "cohort_commit_sha": inst["commit_sha"],
                       "first_fixed_version": inst["fixed_version"], "build_success": UNKNOWN,
                       "test_success": UNKNOWN, "vulnerability_removed": UNKNOWN})

    for reviewed in read_csv(AUDIT / "reviewed_upgrades.csv"):
        repo, number, name = (reviewed[k] for k in ("repo_id", "pr_number", "package_name"))
        base, head, advisory = (reviewed[k] for k in ("base_sha", "head_sha", "ghsa_id"))
        old_versions = reviewed["old_version"].split("|")
        linked = [index[(repo, advisory, name, old)] for old in old_versions]
        inst = linked[0]
        folder = ROOT / "data/raw/github" / repo / ("pr-" + number)
        if reviewed.get("source_kind") == "web":
            folder = ROOT / "data/raw/github/unmerged-panel" / repo / number
            chain = lineage[(repo, number)]
            if (chain["ancestry"] != "verified" or chain["cohort_sha"] != inst["commit_sha"] or
                    chain["base_sha"] != base or not (ROOT / chain["object_chain"]).is_file()):
                raise ValueError(f"Missing cohort-to-baseline ancestry for {repo}#{number}")
            doc = web_pr_metadata(folder / "pr/page.html")
            commit = json.loads((folder/"head/commit.json").read_bytes())["payload"]["commitRoute"]["commit"]
            if commit["oid"] != head or base not in commit["parents"]:
                raise ValueError("Reviewed candidate and parent differ from the archived Git objects")
            pr = dict(number=doc["number"], head={"sha":doc["headSha"]}, html_url=f"https://github.com/{repo}/pull/{number}",
                      user=doc["author"], state=doc["state"].lower(), created_at=doc["createdTime"],
                      merged_at=doc["mergedTime"], merge_commit_sha=doc["mergeCommitSha"])
        else:
            pr = json.loads((folder / "pull/pull.json").read_bytes())
        if pr["head"]["sha"] != head or pr["number"] != int(number):
            raise ValueError("PR metadata disagrees with reviewed revision")
        if reviewed.get("source_kind") == "web":
            expected_base = doc["baseSha"] if len(commit["parents"]) > 1 else commit["parents"][0]
        elif (folder / "candidate-merge-base/compare.json").exists():
            expected_base = json.loads((folder / "candidate-merge-base/compare.json").read_bytes())["merge_base_commit"]["sha"]
        elif (folder / "pr-commits/commits.json").exists():
            commits = json.loads((folder / "pr-commits/commits.json").read_bytes())
            if len(commits) != 1 or commits[0]["sha"] != head or len(commits[0]["parents"]) != 1:
                raise ValueError("PR revision is ambiguous")
            expected_base = commits[0]["parents"][0]["sha"]
        else:
            commit = json.loads((folder / "head-commit-page/commit.json").read_bytes())["payload"]["commitRoute"]["commit"]
            if commit["oid"] != head or len(commit["parents"]) != 1:
                raise ValueError("Commit page has an ambiguous candidate revision")
            expected_base = commit["parents"][0]
        if expected_base != base:
            raise ValueError("Reviewed baseline differs from the recorded commit history")
        before = package_graph(folder, repo, base, name)
        after = package_graph(folder, repo, head, name)
        versions = {r["installed_version"] for r in after}
        source_edges = [r for r in before if r["is_direct"] == "false"
                        and r["installed_version"] in old_versions]
        if {r["installed_version"] for r in source_edges} != set(old_versions):
            raise ValueError("Each linked cohort version must exist transitively in the PR base")
        path = min(source_edges, key=lambda r: (r["dependency_depth"], r["dependency_path"]))
        mechanism = reviewed.get("mechanism") or "version_update"
        targets = set(filter(None,reviewed["target_version"].split("|")))
        if (not targets <= versions or set(old_versions) & versions
                or (mechanism != "parent_replacement" and not targets)):
            raise ValueError("Lockfile differs from reviewed transition")
        ranges = json.loads(advisories[advisory]["archive_ranges"])
        if not all(matching_fixes(v, ranges) for v in old_versions):
            raise ValueError("Reported baseline is outside the historical advisory range")
        removed = "0" if any(matching_fixes(v, ranges) for v in versions) else "1"
        attempt_id = f"{repo}#{number}@{head}/{advisory}"
        key = json.dumps([repo, base, head, advisory, name, reviewed["target_version"]])
        path_id = "observed-" + hashlib.sha256(key.encode()).hexdigest()[:20]
        attempt = {**inst, "snapshot_id": repo + "@" + base, "base_sha": base, "head_sha": head,
                   "candidate_path_id": path_id, "attempt_id": attempt_id, "cohort_commit_sha": inst["commit_sha"],
                   "dependency_path": path["dependency_path"], "dependency_depth": path["dependency_depth"],
                   "pr_number": number, "pr_url": pr["html_url"], "pr_author": pr["user"]["login"],
                   "pr_status": "merged" if pr.get("merged_at") else pr["state"],
                   "target_version": reviewed["target_version"], "evidence_directory": str(folder.relative_to(ROOT)),
                   "revision_pair_id": f"{repo}@{base}..{head}", "mechanism": mechanism,
                   "linked_instance_ids": "|".join(x["instance_id"] for x in linked),
                   "before_versions": "|".join(sorted({r["installed_version"] for r in before})),
                   "after_versions": "|".join(sorted(versions)),
                   **{k: pr.get(k) for k in ("created_at", "merged_at", "merge_commit_sha", "changed_files",
                                            "additions", "deletions")}}
        gates = dict.fromkeys(CI_GATES, UNKNOWN)
        gates["vulnerability_removed"] = removed
        for receipt in sorted(folder.rglob("receipt.json")):
            raw = json.loads(receipt.read_bytes())
            evidence.append(dict(attempt_id=attempt_id, gate="source", value="", source_url=raw["url"],
                                 evidence_file=str(receipt.relative_to(ROOT)), notes=receipt.parent.name))
        evidence.append(dict(attempt_id=attempt_id, gate="vulnerability_removed", value=removed,
                             source_url=inst["advisory_url"], evidence_file=str((folder / head /
                             "package-lock/package-lock.json").relative_to(ROOT)),
                             notes="Checked every reachable installation of the named package against the advisory."))
        for r in reviews.pop(attempt_id, []):
            allowed_values = {"1", "0", "NA"} if r["gate"] == "build_success" else {"1", "0"}
            if (r["gate"] not in CI_GATES or gates[r["gate"]] != UNKNOWN or r["value"] not in allowed_values
                    or not r["notes"].strip() or not (ROOT / r["evidence_file"]).is_file()):
                raise ValueError(f"Invalid reviewed CI evidence: {r}")
            gates[r["gate"]] = r["value"]
            evidence.append({**r, "source_url": pr["html_url"]})
        links.extend({"attempt_id": attempt_id, "revision_pair_id": attempt["revision_pair_id"],
                      "instance_id": i["instance_id"], "current_version": i["current_version"],
                      "first_fixed_version": i["fixed_version"]} for i in linked)
        if len(linked) > 1:
            # A collective upgrade has no single old version or representative installed path.
            attempt.update(instance_id="", current_version=reviewed["old_version"], dependency_depth="", dependency_path="")
        label = {**attempt, **gates, "success_label": disposition(gates), "notes": reviewed["review_notes"]}
        attempts.append(attempt)
        labels.append(label)
        master.append({**label, "source": "historical", "commit_sha": base,
                       "first_fixed_version": "|".join(dict.fromkeys(i["fixed_version"] for i in linked)),
                       "attempt_commit": head, "path_type": mechanism})
    if reviews or len({r["candidate_path_id"] for r in master}) != len(master):
        raise ValueError("Unmatched CI review or duplicate path")
    write_csv(PROCESSED / "remediation_attempts.csv", ATTEMPT_FIELDS, attempts)
    write_csv(PROCESSED / "attempt_instances.csv", "attempt_id revision_pair_id instance_id current_version first_fixed_version".split(), links)
    write_csv(PROCESSED / "labels.csv", LABEL_FIELDS, labels)
    write_csv(PROCESSED / "master_dataset.csv", MASTER_FIELDS, master)
    write_csv(AUDIT / "label_evidence.csv", "attempt_id gate value evidence_file source_url notes".split(), evidence)
    distinct_pairs = len({r["revision_pair_id"] for r in attempts})
    print(f"{len(instances)} discovery instances, {distinct_pairs} historical revision pairs, "
          f"{len(attempts)} advisory-level reviews")


if __name__ == "__main__":
    main()
