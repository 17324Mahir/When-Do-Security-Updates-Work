"""Discover newly opened PRs and preserve their first observation and expiring upstream CI."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/prospective"
WORK_LIST = ROOT / "reports/pilot_summary.md"
START_MARKER = "<!-- prospective-study:start -->"
END_MARKER = "<!-- prospective-study:end -->"


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clock():
    return iso(datetime.now(timezone.utc))


def read(path, default=None):
    return json.loads(path.read_bytes()) if path.is_file() else default


def save_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    previous_mode = path.stat().st_mode & 0o777 if path.exists() else None
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
        if previous_mode is not None:
            os.fchmod(f.fileno(), previous_mode)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
        name = f.name
    os.replace(name, path)


def save(path, value):
    save_text(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def frozen():
    p = read(DATA / "protocol.json")
    for field in ("frame", "eligibility"):
        source = ROOT / p[field + "_source"]
        if hashlib.sha256(source.read_bytes()).hexdigest() != p[field + "_source_sha256"]:
            raise ValueError(f"The frozen {field} source changed: {source}")
    frame = read(ROOT / p["frame_source"])
    if p["repositories"] != frame["repositories"]:
        raise ValueError("The prospective frame differs from the frozen repository list")
    return p


def read_review(case):
    """A reviewer supplies a local evidence trail before a PR enters a labeled denominator."""
    review = read(case / "review.json", {})
    if not review:
        return {}
    if review.get("eligibility") not in {"eligible", "excluded", "unresolved"}:
        raise ValueError(f"Invalid eligibility in {case}/review.json")
    if not review.get("reason") or not isinstance(review.get("evidence"), list) or not review["evidence"]:
        raise ValueError(f"Missing review reason or archived evidence in {case}")
    for entry in review["evidence"]:
        path = (case / entry).resolve()
        if not path.is_relative_to(case.resolve()) or not path.is_file():
            raise ValueError(f"Missing case evidence {entry!r} in {case}")
    outcome = review.get("outcome", "pending")
    if outcome not in {"pending", "inconclusive", "success", "failure"}:
        raise ValueError(f"Invalid outcome in {case}")
    if review["eligibility"] != "eligible" and outcome != "pending":
        raise ValueError(f"Only eligible cases can receive an outcome in {case}")
    if review["eligibility"] == "eligible":
        for field in ("advisory_ids", "component", "prior_transitive_path", "intent_evidence"):
            if not review.get(field):
                raise ValueError(f"Eligible case lacks {field} in {case}")
    if outcome in {"success", "failure"}:
        if not all(review.get(f) for f in ("identity_evidence", "parent_gates", "candidate_gates", "scope_evidence")):
            raise ValueError(f"Verified outcome lacks baseline, candidate, checkout or scope evidence in {case}")
        if outcome == "success" and review.get("clearance") != "cleared":
            raise ValueError(f"Verified success lacks clearance in {case}")
        if outcome == "failure" and not review.get("failure_attribution"):
            raise ValueError(f"Verified failure lacks attribution in {case}")
    return review


def cases():
    return sorted(p.parent for p in (DATA / "cases").glob("*/*/*/first_seen.json"))


def process(case, pr, now, capture_opening, capture_ci, api):
    tracker = read(case / "tracking.json", {})
    review = read_review(case)
    if review.get("eligibility") == "excluded":
        if "error" in tracker:
            del tracker["error"]
            save(case / "tracking.json", tracker)
        return
    terminal = review.get("outcome") in {"success", "failure"}
    if terminal and tracker.get("ci_state") in {"needs_scope_review", "component_tests_observed"} and not tracker.get("error"):
        return
    # Revisit old unresolved records at a lower cadence; the opening-time sample stays intact.
    age = datetime.fromisoformat(now) - datetime.fromisoformat(pr["created_at"])
    if age > timedelta(days=3) and tracker.get("last_checked"):
        if datetime.fromisoformat(now) - datetime.fromisoformat(tracker["last_checked"]) < timedelta(hours=24):
            return
    old = read(case / "opening.json", {})
    if old.get("screen") == "out_of_scope" and review.get("eligibility") != "eligible":
        return
    # Retries start from the very first observation even when current GitHub refs have moved.
    if not old or old.get("screen") == "unresolved" or old.get("errors") or old.get("retry_needed"):
        opening = capture_opening(pr["repo"], pr, case, api)
        opening.update(repo=pr["repo"], number=pr["number"])
        save(case / "opening.json", opening)
    else:
        opening = old
    ci_state = ""
    if opening["screen"] != "out_of_scope" or review.get("eligibility") == "eligible":
        if opening.get("parent_sha") or opening.get("candidate_sha"):
            ci = capture_ci(pr["repo"], case, opening, api)
            ci_state = ci["state"]
    save(case / "tracking.json", {"last_checked": now, "screen": opening["screen"], "ci_state": ci_state})


def publish(p, state):
    rows = []
    for case in cases():
        pr = read(case / "first_seen.json")
        opening = read(case / "opening.json", {})
        track = read(case / "tracking.json", {})
        try:
            review = read_review(case)
            review_error = ""
        except (ValueError, TypeError, OSError) as exc:
            review, review_error = {}, f"Invalid review: {exc}"
        ci = read(case / "ci/latest.json", {})
        arms = ci.get("arms", {})
        lockfiles, log_counts = {}, {}
        for side in ("parent", "candidate"):
            lockfiles[side] = sum(a["side"] == side and Path(a["path"]).name in {"npm-shrinkwrap.json", "package-lock.json"}
                                  for a in opening.get("artifacts", []))
            log_counts[side] = sum(j.get("log", {}).get("status") == "saved"
                                   for j in arms.get(side, {}).get("jobs", {}).values())
        default = "excluded_by_screen" if opening.get("screen") == "out_of_scope" else "awaiting_review"
        rows.append({"repo": pr["repo"], "number": pr["number"], "url": pr["url"],
                     "opened_at": pr["created_at"], "first_seen_at": pr["observed_at"],
                     "eligibility": review.get("eligibility", default), "outcome": review.get("outcome", "pending"),
                     "screen": opening.get("screen", "pending"), "reason": review.get("reason", opening.get("reason", "")),
                     "components": opening.get("changed_components", []), "ci_state": track.get("ci_state", ""),
                     "capture_error": review_error or track.get("error", ""), "capture_retry": bool(opening.get("retry_needed")),
                     "lockfiles": lockfiles, "saved_job_consoles": log_counts,
                     "component_test_evidence": ci.get("components", {}), "bundle": str(case.relative_to(DATA))})
    rows.sort(key=lambda v: (v["opened_at"], v["repo"].lower(), v["number"]))
    eligible = [r for r in rows if r["eligibility"] == "eligible"]
    counts = Counter(r["outcome"] for r in eligible)
    pending = sum(r["eligibility"] in {"awaiting_review", "unresolved"} for r in rows)
    save(DATA / "ledger.json", rows)
    stats = {"started_at": p["opened_from_inclusive"], "repositories": len(p["repositories"]),
             "last_complete_discovery_until_exclusive": state.get("complete_until"),
             "openings": len(rows), "awaiting_eligibility": pending, "eligible": len(eligible),
             "excluded": len(rows) - len(eligible) - pending,
             "outcomes": {key: counts[key] for key in ("pending", "inconclusive", "success", "failure")},
             "case_errors": sum(bool(r["capture_error"]) for r in rows),
             "cases_with_paired_lockfiles": sum(all(r["lockfiles"].values()) for r in rows),
             "cases_with_both_ci_consoles": sum(all(r["saved_job_consoles"].values()) for r in rows),
             "cases_with_partial_ci": sum(r["ci_state"] == "partial" for r in rows),
             "cases_pending_revision_or_file_retry": sum(r["capture_retry"] for r in rows),
             "last_poll": state.get("last_poll")}
    save(DATA / "status.json", stats)
    cutoff = state.get("complete_until") or "no complete poll yet"
    text = (f"{START_MARKER}\n## Prospective tracking of new security pull requests\n\n"
            f"The prospective cohort opened at {p['opened_from_inclusive']} across {len(p['repositories'])} fixed repositories. "
            f"The latest complete discovery pass covers openings before {cutoff}.\n\n"
            f"| Openings recorded | Awaiting eligibility review | Excluded | Eligible | Verified successes | Verified failures | Inconclusive | Eligible awaiting outcome |\n"
            f"| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n"
            f"| {len(rows)} | {pending} | {stats['excluded']} | {len(eligible)} | {counts['success']} | {counts['failure']} | {counts['inconclusive']} | {counts['pending']} |\n\n"
            f"Paired lockfile snapshots are available for {stats['cases_with_paired_lockfiles']} openings. "
            f"At least one job console on both revisions is available for {stats['cases_with_both_ci_consoles']} openings. "
            "The collector preserves the first observed PR record, before-and-after npm evidence and upstream CI logs, and checks whether the tests exercised the changed package. "
            "The first 30 eligible openings form an interim comparison with the earlier pilot. "
            "[Protocol and operating notes](../data/prospective/README.md) · [Opening ledger](../data/prospective/ledger.json) · [Latest collection status](../data/prospective/status.json)\n"
            f"{END_MARKER}")
    current = WORK_LIST.read_text()
    if START_MARKER in current:
        a, _, tail = current.partition(START_MARKER)
        if END_MARKER not in tail:
            raise ValueError("Incomplete work-list markers")
        current = a + text + tail.partition(END_MARKER)[2]
    else:
        title, nl, rest = current.partition("\n")
        current = title + nl + "\n" + text + "\n" + rest
    save_text(WORK_LIST, current)
    return stats


def poll(p, discover, incomplete, capture_opening, capture_ci, api, until):
    state_path = DATA / "poll_state.json"
    state = read(state_path, {})
    fingerprint = hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()
    if state.get("protocol_sha256", fingerprint) != fingerprint:
        raise ValueError("The enrollment protocol changed after collection began")
    state["protocol_sha256"] = fingerprint
    floor = p["opened_from_inclusive"]
    if until <= floor or (state.get("complete_until") and until <= state["complete_until"]):
        raise ValueError("Poll cutoff must advance beyond launch and the last complete pass")
    previous = datetime.fromisoformat(state.get("complete_until", floor))
    since = max(floor, iso(previous - timedelta(hours=p["overlap_hours"])))
    complete_repos = list(p["repositories"])
    errors = {}
    try:
        rows = discover(p["repositories"], since, until)
    except incomplete as e:
        rows, complete_repos, errors = e.rows, list(e.completed_repos), e.errors
    except Exception as e:
        rows, complete_repos, errors = [], [], {"discovery": str(e)[:1000]}
    for pr in rows:
        if pr["repo"] not in p["repositories"] or not isinstance(pr["number"], int) or pr["number"] <= 0:
            raise ValueError("Unexpected PR identity in discovery response")
        if not since <= pr["created_at"] < until:
            raise ValueError("Discovery returned an opening outside its interval")
        case = DATA / "cases" / pr["repo"] / str(pr["number"])
        if not (case / "first_seen.json").exists():
            save(case / "first_seen.json", pr)
    discovery_complete = not errors and set(complete_repos) == set(p["repositories"])
    # Advance only after every returned opening has been durably saved.
    if discovery_complete:
        state["complete_until"] = until
    report = {"protocol_sha256": fingerprint, "since_inclusive": since, "until_exclusive": until, "discovery_complete": discovery_complete,
              "repositories_completed": sorted(complete_repos), "openings_in_query": len(rows),
              "discovery_errors": errors, "case_errors": {}}
    receipt = DATA / "polls" / (until.replace(":", "") + ".json")
    state["last_poll"] = str(receipt.relative_to(DATA))
    save(receipt, report)
    save(state_path, state)
    for case in cases():
        try:
            process(case, read(case / "first_seen.json"), until, capture_opening, capture_ci, api)
        except Exception as e:
            message = f"{type(e).__name__}: {str(e)[:1000]}"
            report["case_errors"][str(case.relative_to(DATA))] = message
            tracker = read(case / "tracking.json", {})
            tracker["error"] = message
            save(case / "tracking.json", tracker)
    report["finished_at"] = clock()
    save(receipt, report)
    stats = publish(p, state)
    print(json.dumps(stats, indent=2))
    if errors or report["case_errors"] or not discovery_complete:
        print(f"Incomplete collection; see {receipt}", file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("poll", "status"))
    args = parser.parse_args()
    p = frozen()
    with (DATA / "collector.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Another collector holds the workspace lock.", file=sys.stderr)
            return 1
        if args.action == "status":
            stats = publish(p, read(DATA / "poll_state.json", {}))
            print(json.dumps(stats, indent=2))
            return 0
        from prospective_capture import capture_opening
        from prospective_ci import capture_ci
        from prospective_discovery import api, discover, DiscoveryIncomplete
        return poll(p, discover, DiscoveryIncomplete, capture_opening, capture_ci, api, clock())


if __name__ == "__main__":
    sys.exit(main())
