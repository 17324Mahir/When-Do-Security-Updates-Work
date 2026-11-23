"""Match the frozen advisory panel to historical npm lockfile graphs."""

import csv
import hashlib
import json
import re
from collections import defaultdict

from collect_advisories import PROCESSED, ROOT, as_utc, json_text, write_csv


FIELDS = ["instance_id", "repo_id", "snapshot_id", "commit_sha", "ghsa_id", "osv_id",
          "package_name", "current_version", "fixed_version", "dependency_depth", "dependency_path",
          "installation_count", "installation_locations", "advisory_url"]
REVIEW = ["snapshot_id", "ghsa_id", "package_name", "installed_version", "installation_location", "reason"]
SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?")


def rows(path):
    with path.open(encoding="utf-8", newline="") as source:
        yield from csv.DictReader(source)


def semver_key(value):
    match = SEMVER.fullmatch(value)
    if not match:
        raise ValueError(f"Unsupported semantic version: {value}")
    pre = tuple((0, int(part)) if part.isdigit() else (1, part)
                for part in (match[4] or "").split(".") if part)
    return tuple(map(int, match.groups()[:3])), not pre, pre


def matching_fixes(version, intervals):
    key = semver_key(version)
    return {r["fixed"] for r in intervals
            if (r["introduced"] == "0" or semver_key(r["introduced"]) <= key)
            and key < semver_key(r["fixed"])}


def classify(version, row, snapshot_date):
    """Require agreement on the installed version and a historically available branch fix."""
    if as_utc(row["published"]) > snapshot_date or as_utc(row["archive_commit_date"]) > snapshot_date:
        return None, "historical advisory archive postdates project snapshot"
    if not SEMVER.fullmatch(version) or SEMVER.fullmatch(version)[4]:
        return None, "version requires prerelease or nonstandard range review"
    historical = matching_fixes(version, json.loads(row["archive_ranges"]))
    retrospective = matching_fixes(version, json.loads(row["current_osv_ranges"]))
    if historical != retrospective:
        return None, "archived and current advisory disagree on this installed version or its branch fix"
    if not historical:
        return None, None
    dates = json.loads(row["fixed_release_dates"])
    available = [v for v in historical if as_utc(dates[v]) <= snapshot_date]
    if not available:
        return None, "npm publication of the recorded fix postdates the project snapshot"
    return min(available, key=semver_key), None


def main():
    by_package = defaultdict(list)
    for advisory in rows(PROCESSED / "advisories.csv"):
        by_package[advisory["package_name"]].append(advisory)
    snapshot_dates = {r["snapshot_id"]: as_utc(r["snapshot_date"])
                      for r in rows(PROCESSED / "repositories.csv") if r["snapshot_date"]}
    validated = {r["snapshot_id"] for r in rows(ROOT / "data/audit/graph_validation.csv")
                 if int(r["missing_edges"]) == 0 and int(r["extra_edges"]) == 0}
    usable = {r["snapshot_id"] for r in rows(ROOT / "data/audit/graph_summary.csv")
              if r["status"] == "resolved"}
    if not usable <= validated:
        raise ValueError("Verify the resolved graphs with npm Arborist before advisory matching")
    seen_locations = set()
    registry_count = 0
    instances = defaultdict(list)
    review = []
    for node in rows(PROCESSED / "dependency_graphs.csv"):
        name = node["package_name"]
        if node["snapshot_id"] not in usable or name not in by_package or node["is_direct"] != "false":
            continue
        loc = node["snapshot_id"], node["child_location"]
        if loc in seen_locations:
            continue
        seen_locations.add(loc)
        if node["registry_eligible"] != "true":
            for advisory in by_package[name]:
                review.append(dict(zip(REVIEW, [node["snapshot_id"], advisory["ghsa_id"], name,
                                   node["installed_version"], node["child_location"],
                                   "installation has no verified registry identity in the root lockfile"])))
            continue
        registry_count += 1
        for advisory in by_package[name]:
            version = node["installed_version"]
            fix, reason = classify(version, advisory, snapshot_dates[node["snapshot_id"]])
            if reason:
                review.append(dict(zip(REVIEW, [node["snapshot_id"], advisory["ghsa_id"], name, version,
                                                node["child_location"], reason])))
            if fix:
                key = node["snapshot_id"], advisory["ghsa_id"], name, version
                instances[key].append((node, fix))
    records = []
    for key, installations in sorted(instances.items()):
        snapshot, ghsa, name, version = key
        node, fix = min(installations, key=lambda item: (int(item[0]["dependency_depth"]),
                        item[0]["dependency_path"], item[0]["child_location"]))
        locations = sorted(n["child_location"] for n, _ in installations)
        identifier = "inst-" + hashlib.sha256(json_text(list(key)).encode()).hexdigest()[:20]
        records.append(dict(zip(FIELDS, [
            identifier, node["repo_id"], snapshot, node["commit_sha"], ghsa, ghsa, name, version, fix,
            node["dependency_depth"], node["dependency_path"], len(locations), json_text(locations),
            f"https://github.com/advisories/{ghsa}",
        ])))
    write_csv(PROCESSED / "vulnerabilities.csv", FIELDS, records)
    write_csv(ROOT / "data/audit/advisory_match_review.csv", REVIEW, review)
    print(f"{registry_count} registry-identified transitive panel package installations checked; "
          f"{len(records)} unique affected instances; {len(review)} installations require review.")


if __name__ == "__main__":
    main()
