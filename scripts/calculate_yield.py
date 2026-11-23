"""Measure cohort, revision-pair and advisory outcomes with explicit denominators."""
from collections import Counter

from collect_repositories import ROOT, write_csv
from find_upgrade_history import read_csv


def replay_ledger(processed):
    import hashlib
    import json
    import re

    rows = []
    for r in read_csv(processed / "replay_results.csv"):
        rows.append({**r, "case_id": r["replay_id"], "scope": "primary", "intent": "documented_security",
                     "ghsa_id": {"1406":"GHSA-72xf-g2v4-qvf3","1643":"GHSA-j8xg-fqg3-53r7"}[r["pr_number"]]})
    extra = {r["case_id"]:r for r in read_csv(processed / "expanded_replay_results.csv")}
    for case in read_csv(ROOT / "data/audit/expanded_replay_cases.csv"):
        r = extra.get(case["case_id"], {})
        intent = "documented_security" if case["case_id"] in {"jquery-559bc5a","mocha-5071","checkout-1413"} else "unestablished"
        rows.append({**case, **r, "intent":intent, "selected":"1", "attempted":r.get("attempted","0"),
                     "reproduced":r.get("reproduced","UNKNOWN"), "success_label":r.get("success_label","UNKNOWN")})
    preflights = {r["case_id"]:r for r in read_csv(ROOT / "data/audit/peer_preflight/paired.csv")}
    reviewed_locks = {(r["repo_id"], r["base_sha"], r["head_sha"], r["ghsa_id"]): r
                      for r in read_csv(processed / "unmerged_advisory_attempts.csv")}
    reviews = {r["case_id"]:r for r in read_csv(ROOT / "data/audit/replay_failure_reviews.csv")}
    for case in rows:
        if case.get("evidence_path"):
            for arm in ("baseline", "candidate"):
                log = ROOT / case["evidence_path"] / f"{arm}.log"
                if not case.get(f"{arm}_install") and log.is_file():
                    # In older runs the resolver marker recorded the regular npm ci exit code.
                    match = re.search(r"^PILOT_PHASE resolver (\d+)$", log.read_text(), re.MULTILINE)
                    if match:
                        case[f"{arm}_install"] = "1" if match[1] == "0" else "0"
        pair = preflights.pop(case["case_id"], None)
        if pair:
            # A resolver-only execution and a full replay contribute one revision pair.
            lock = reviewed_locks[(case["repo_id"], case["base_sha"], case["head_sha"], case["ghsa_id"])]
            case["candidate_lock_removes_vulnerability"] = lock["vulnerability_removed"]
            receipts = []
            for arm, sha_field in (("baseline", "base_sha"), ("candidate", "head_sha")):
                path = ROOT / pair[f"{arm}_evidence"]
                receipt = json.loads((path / "result.json").read_text())
                log = (path / "output.log").read_bytes()
                inputs = ROOT / lock["evidence_dir"] / case[sha_field]
                digests = {name: hashlib.sha256((inputs / name.removesuffix(".json") / name).read_bytes()).hexdigest()
                           for name in ("package.json", "package-lock.json")}
                if (case[sha_field] != pair[sha_field] or receipt["sha"] != case[sha_field]
                        or receipt["arm"] != arm or receipt["input_sha256"] != digests
                        or receipt["exit_code"] != int(pair[f"{arm}_exit"]) or receipt["uncached_urls"]
                        or receipt["log_sha256"] != hashlib.sha256(log).hexdigest()):
                    raise ValueError(f'Invalid {arm} resolver evidence for {case["case_id"]}')
                receipts.append(receipt)
                case[f"{arm}_resolver_evidence"] = pair[f"{arm}_evidence"]
                case[f"full_{arm}_resolver"] = case.get(f"{arm}_resolver", "UNKNOWN")
            baseline, candidate = receipts
            candidate_log = (ROOT / pair["candidate_evidence"] / "output.log").read_text()
            same_execution = all(baseline[k] == candidate[k] for k in
                                 ("image", "versions", "gate", "command", "cache_sha256", "peer_release_cutoff"))
            infeasible = (candidate["exit_code"] == 1 and candidate["npm_codes"] == ["ERESOLVE"]
                          and pair["constraint"] in candidate["peer_conflict"] and pair["peer"] in candidate["installed_peer"]
                          and "code ERESOLVE" in candidate_log and pair["constraint"] in candidate_log
                          and pair["peer"] in candidate_log)
            feasible = candidate["exit_code"] == 0 and not candidate["npm_codes"]
            if (not same_execution or "npm ci --offline --ignore-scripts --dry-run" not in baseline["command"]
                    or baseline["exit_code"] != 0 or baseline["npm_codes"] or not (infeasible or feasible)
                    or pair["resolver_feasibility"] != str(int(feasible))
                    or case["full_baseline_resolver"] == "0"
                    or (case["full_candidate_resolver"] in {"0", "1"}
                        and case["full_candidate_resolver"] != pair["resolver_feasibility"])
                    or (infeasible and any(case.get(k) == "1" for k in
                                           ("candidate_install", "candidate_build", "candidate_tests", "success_label")))):
                raise ValueError(f'Conflicting or inconclusive resolver evidence for {case["case_id"]}')
            case.update(attempted="1", baseline_resolver="1", candidate_resolver=pair["resolver_feasibility"])
        if case["case_id"] not in reviews:
            continue
        review = reviews.pop(case["case_id"])
        gate = review.get("failed_gate", "build")
        harness_failed = False
        if gate == "test_harness":
            directory = ROOT / case["evidence_path"]
            baseline_tests = json.loads((directory / "baseline-tests.json").read_text())
            candidate_tests = json.loads((directory / "candidate-tests.json").read_text())
            log = (directory / "candidate.log").read_text()
            suites = {path for path, _, status in baseline_tests if status == "passed"}
            failures = re.findall(r"^FAIL (.+)$", log, re.MULTILINE)
            signatures = [review["diagnostic"], review["stack_frame"], "Test suite failed to run"]
            harness_failed = (bool(suites) and not candidate_tests and set(failures) == suites
                              and len(failures) == len(suites)
                              and all(line and log.count(line) == len(suites) for line in signatures)
                              and case["baseline_install"] == case["candidate_install"] == "1"
                              and case["baseline_build"] == case["candidate_build"] == "1"
                              and case["baseline_tests"] == "1" and case["candidate_tests"] == "0"
                              and case["assertions_preserved"] == "UNKNOWN")
        confirmed = ((gate == "build" and case.get("baseline_build") == "1" and case.get("candidate_build") == "0")
                     or (gate == "tests" and case.get("baseline_tests") == "1" and case.get("candidate_tests") == "0"
                         and case.get("assertions_preserved") == "0")
                     or (gate == "resolver" and pair and case["candidate_resolver"] == "0") or harness_failed)
        if (case["base_sha"] != review["base_sha"] or case["head_sha"] != review["head_sha"] or not confirmed
                or (gate != "resolver" and not (case["baseline_resolver"] == case["candidate_resolver"] == "1"))
                or not (ROOT / review["evidence_file"]).is_file()
                or not review["rationale"].strip()):
            raise ValueError(f'Inconsistent {gate} failure review for {case["case_id"]}')
        case.update(success_label="0", reproduced="1", failed_gate=gate, notes=review["rationale"],
                    attribution_evidence=review["evidence_file"])
    keys = {(r["repo_id"],r["base_sha"],r["head_sha"]) for r in rows}
    if reviews or preflights or len(keys) != len(rows):
        raise ValueError("Unmatched review, unmatched resolver evidence or duplicate selected revision pair")
    fields = ("case_id scope intent repo_id pr_number base_sha head_sha ghsa_id selected attempted baseline_resolver "
              "candidate_resolver baseline_install candidate_install full_baseline_resolver full_candidate_resolver "
              "baseline_build candidate_build baseline_tests candidate_tests baseline_passing_tests candidate_passing_tests "
              "assertions_preserved reproduced candidate_lock_removes_vulnerability "
              "vulnerability_removed success_label failed_gate evidence_path baseline_resolver_evidence "
              "candidate_resolver_evidence attribution_evidence notes").split()
    write_csv(processed/"replay_ledger.csv",fields,rows)
    return rows


def calculate():
    processed = ROOT / "data/processed"
    repos = read_csv(processed / "repositories.csv")
    graphs = read_csv(ROOT / "data/audit/graph_summary.csv")
    instances = read_csv(processed / "vulnerabilities.csv")
    attempts = read_csv(processed / "remediation_attempts.csv")
    labels = read_csv(processed / "labels.csv")
    replays = replay_ledger(processed)
    links = read_csv(processed / "attempt_instances.csv")
    transitions = read_csv(processed / "lockfile_transitions.csv")
    coverage = read_csv(ROOT / "data/audit/lockfile_history_coverage.csv")
    usable = {r["repo_id"] for r in graphs if r["status"] == "resolved"}
    found_repos = {r["repo_id"] for r in instances}
    matched = {r["instance_id"] for r in links}
    paired = {r["revision_pair_id"] for r in attempts}
    totals = Counter(row["success_label"] for row in labels)
    verified = totals["0"] + totals["1"]
    assert found_repos <= usable and {r["attempt_id"] for r in labels} == {r["attempt_id"] for r in attempts}
    assert len({r["attempt_id"] for r in labels}) == len(labels) == len(attempts)
    verified_ids = {r["attempt_id"] for r in labels if r["success_label"] in {"0","1"}}
    verified_instances = {r["instance_id"] for r in links if r["attempt_id"] in verified_ids}
    linked_reductions = {i for r in transitions for i in r["candidate_instance_ids"].split("|") if i}
    linked_clearances = {i for r in transitions if r["transition"] == "all_affected_copies_cleared"
                         for i in r["candidate_instance_ids"].split("|") if i}
    assert sum(totals.values()) == verified + totals["UNKNOWN"]
    measures = [
        ("historical", "usable_repositories / selected_repositories", len(usable), len(repos)),
        ("historical", "repositories_with_panel_findings / usable_repositories", len(found_repos), len(usable)),
        ("historical", "instances_with_traced_attempt / vulnerable_instances", len(matched), len(instances)),
        ("historical", "instances_with_binary_label / vulnerable_instances", len(verified_instances), len(instances)),
        ("historical", "binary_labels / reviewed_advisory_outcomes", verified, len(attempts)),
        ("historical", "unknown_labels / reviewed_advisory_outcomes", totals["UNKNOWN"], len(attempts)),
        ("historical", "reviewed_revision_pairs_with_a_binary_label / reviewed_security_revision_pairs",
         len({a["revision_pair_id"] for a in attempts if a["attempt_id"] in verified_ids}), len(paired)),
        ("historical", "success_labels / binary_labels", totals["1"], verified),
        ("historical", "failure_labels / binary_labels", totals["0"], verified),
        ("lockfile_trace", "screened_changes / changes_in_covered_lineages",
         sum(int(r["screened"]) for r in coverage), sum(int(r["first_parent_lock_changes"]) for r in coverage)),
        ("lockfile_trace", "commits_changing_affected_copy_counts / screened_changes",
         len({r["change_id"] for r in transitions}),sum(int(r["screened"]) for r in coverage)),
        ("lockfile_trace", "instances_linked_to_reductions / vulnerable_instances", len(linked_reductions), len(instances)),
        ("lockfile_trace", "instances_linked_to_clearances / vulnerable_instances", len(linked_clearances), len(instances)),
    ]
    for source, selected in [
        ("replay_2024", [r for r in replays if r["scope"] == "primary"]),
        ("replay_2024_security_intent", [r for r in replays if r["scope"] == "primary" and r["intent"] == "documented_security"]),
        ("replay_supplemental", [r for r in replays if r["scope"] == "supplemental"]),
    ]:
        executed = [r for r in selected if r["attempted"] == "1"]
        measures.extend([
            (source,"executed_cases / selected_cases",len(executed),len(selected)),
            (source,"reproduced_cases / selected_cases",sum(r["reproduced"]=="1" for r in selected),len(selected)),
            (source,"success_labels / executed_cases",sum(r["success_label"]=="1" for r in executed),len(executed)),
            (source,"failure_labels / executed_cases",sum(r["success_label"]=="0" for r in executed),len(executed)),
            (source,"unknown_labels / executed_cases",sum(r["success_label"]=="UNKNOWN" for r in executed),len(executed)),
        ])
    rows = [dict(dataset=source, metric=name, numerator=n, denominator=d,
                 percent=f"{100*n/d:.1f}" if d else "NA") for source, name, n, d in measures]
    write_csv(processed / "yield.csv", "dataset metric numerator denominator percent".split(), rows)
    return rows


if __name__ == "__main__":
    for r in calculate():
        print(f'{r["dataset"]}  {r["metric"]}  {r["numerator"]}/{r["denominator"]}  {r["percent"]}')
