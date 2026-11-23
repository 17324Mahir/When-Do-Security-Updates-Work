"""Extract reviewed npm advisory metadata and match the frozen panel offline."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
from urllib.request import Request, urlopen

from collect_advisories import ROOT, as_utc, json_text, write_csv
from collect_repositories import TLS
from match_advisories import rows, semver_key, SEMVER


PANEL = ROOT / "data/recent_round/panel"
SELECTION = json.loads((PANEL / "selection.json").read_text())
NAMES = set(SELECTION["package_names"])
EDITIONS = SELECTION["editions"]


def fetch_times():
    def publication_times(package):
        url = "https://registry.npmjs.org/" + package
        request = Request(url, headers={"Accept": "application/json", "User-Agent": "npm-pilot-panel"})
        with urlopen(request, timeout=75, context=TLS) as response:
            raw = response.read()
            source_date = response.headers.get("Date")
        metadata = json.loads(raw)
        if metadata["name"] != package:
            raise ValueError(f"Unexpected registry package: {package}")
        times = {v: date for v, date in metadata["time"].items() if v not in {"created", "modified"}
                 and as_utc(date) <= as_utc(EDITIONS["recent"]["cutoff"])}
        return package, {"source_url": url, "response_date": source_date,
                         "source_sha256": hashlib.sha256(raw).hexdigest(), "versions": times}

    with ThreadPoolExecutor(max_workers=4) as workers:
        registry = dict(workers.map(publication_times, sorted(NAMES)))
    path = PANEL / "registry_times.json"
    if path.exists():
        frozen = json.loads(path.read_bytes())
        if {k: v["versions"] for k, v in frozen.items()} != {k: v["versions"] for k, v in registry.items()}:
            raise ValueError("Registry publication chronology differs from the frozen artifact")
        return
    path.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n")


def git_id(kind, contents):
    return hashlib.sha1(f"{kind} {len(contents)}\0".encode() + contents).digest()


def git_tree_id(files):
    children = defaultdict(dict)
    for path, mode, blob in files:
        parent = PurePosixPath(path).parent
        children[parent][PurePosixPath(path).name] = (mode, blob)
        while parent != PurePosixPath("."):
            children[parent.parent].setdefault(parent.name, (b"40000", None))
            parent = parent.parent
    for directory in sorted(children, key=lambda p: len(p.parts), reverse=True):
        items = children[directory]
        names = sorted(items, key=lambda n: (n + ("/" if items[n][0] == b"40000" else "")).encode())
        contents = b"".join(items[n][0] + b" " + n.encode() + b"\0" + items[n][1] for n in names)
        digest = git_id("tree", contents)
        if directory == PurePosixPath("."):
            return digest.hex()
        children[directory.parent][directory.name] = (b"40000", digest)
    raise ValueError("Empty advisory tree")


def extract(edition, archive):
    """Read the reviewed subtree without unpacking archives or running upstream code."""
    source = EDITIONS[edition]
    prefix = f"advisory-database-{source['commit']}/{SELECTION['source_directory']}/"
    files, records = [], []
    with tarfile.open(archive, "r|gz", bufsize=512 * 1024) as tar:
        for member in tar:
            if not member.name.startswith(prefix):
                if files:
                    break
                continue
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"Unsupported archive member: {member.name}")
            data = tar.extractfile(member).read()
            path = member.name[len(prefix):]
            oid = git_id("blob", data)
            files.append((path, b"100755" if member.mode & 0o111 else b"100644", oid))
            if not path.endswith(".json"):
                continue
            doc = json.loads(data)
            affected = defaultdict(list)
            for entry in doc.get("affected", []):
                pkg = entry["package"]
                if pkg["ecosystem"] != "npm" or pkg["name"] not in NAMES:
                    continue
                item = {k: entry[k] for k in ("ranges", "versions") if k in entry}
                spec = entry.get("database_specific", {}).get("last_known_affected_version_range")
                if spec:
                    item["last_known_affected_version_range"] = spec
                affected[pkg["name"]].append(item)
            for name, entries in affected.items():
                if not doc.get("database_specific", {}).get("github_reviewed"):
                    raise ValueError(f"Missing GitHub review flag: {doc['id']}")
                records.append({"ghsa_id": doc["id"], "package": name, "aliases": doc.get("aliases", []),
                                "published": doc["published"], "withdrawn": doc.get("withdrawn"),
                                "severity": doc["database_specific"].get("severity"), "entries": entries,
                                "source_path": SELECTION["source_directory"] + "/" + path,
                                "git_blob": oid.hex(), "source_sha256": hashlib.sha256(data).hexdigest()})
    if git_tree_id(files) != source["reviewed_tree"]:
        raise ValueError("Reviewed tree does not match the GitHub tree for the frozen commit")
    artifact = {"edition": edition, "source": source, "total_reviewed_json_files": sum(
                path.endswith(".json") for path, _, _ in files),
                "records": sorted(records, key=lambda r: (r["package"], r["ghsa_id"]))}
    path = PANEL / (edition + ".json")
    payload = (json.dumps(artifact, indent=2, ensure_ascii=False) + "\n").encode()
    path.write_bytes(payload)
    print(f"{edition}: {artifact['total_reviewed_json_files']} verified reviewed records; "
          f"{len(records)} package/advisory rows; sha256 {hashlib.sha256(payload).hexdigest()}")


def load_panel(edition, as_of=None):
    archive = json.loads((PANEL / (edition + ".json")).read_bytes())
    if archive["source"] != EDITIONS[edition] or archive["edition"] != edition:
        raise ValueError("Archive does not match selection")
    cutoff = as_utc(EDITIONS[edition]["cutoff"])
    if as_of:
        cutoff = min(cutoff, as_utc(as_of))
    eligible = {}
    for rec in archive["records"]:
        if (as_utc(rec["published"]) > cutoff or
                rec["withdrawn"] and as_utc(rec["withdrawn"]) <= as_utc(EDITIONS[edition]["cutoff"])):
            continue
        key = rec["package"], rec["ghsa_id"]
        if key in eligible or key[0] not in NAMES:
            raise ValueError(f"Invalid panel identity: {key}")
        eligible[key] = rec
    return eligible


def intervals(entry):
    """Return lower boundary, upper event kind and upper value for each OSV interval."""
    for block in entry.get("ranges", []):
        if block["type"] not in {"ECOSYSTEM", "SEMVER"} or not block["events"]:
            raise ValueError("Unsupported OSV range")
        lower = None
        for event in block["events"]:
            if len(event) != 1:
                raise ValueError("Expected a single OSV event")
            kind, value = next(iter(event.items()))
            if kind == "introduced" and lower is None:
                if value != "0":
                    semver_key(value)
                lower = value
                continue
            if lower is None or kind not in {"fixed", "last_affected", "limit"}:
                raise ValueError(f"Unsupported OSV event order: {event}")
            semver_key(value)
            yield lower, kind, value
            lower = None
        if lower is not None:
            hint = entry.get("last_known_affected_version_range")
            if hint:
                match = re.fullmatch(r"\s*(<=|<)\s*(\S+)\s*", hint)
                if not match:
                    raise ValueError(f"Unrecognized open-range upper bound: {hint}")
                semver_key(match[2])
                yield lower, "last_affected" if match[1] == "<=" else "limit", match[2]
            else:
                yield lower, "open", None


def affected_version(record, version):
    """Return (affected flag, sorted fixed boundaries for matching branches)."""
    match = SEMVER.fullmatch(version)
    if not match or match[4]:
        raise ValueError("Prerelease or nonstandard installed version")
    key = semver_key(version)
    matched, fixes = False, set()
    for entry in record["entries"]:
        if not entry.get("versions") and not entry.get("ranges"):
            raise ValueError("Missing version or range evidence")
        if version in entry.get("versions", []):
            matched = True
        for lower, kind, upper in intervals(entry):
            if lower != "0" and key < semver_key(lower):
                continue
            if upper is not None and (key > semver_key(upper) or
                                      key == semver_key(upper) and kind != "last_affected"):
                continue
            matched = True
            if kind == "fixed":
                fixes.add(upper)
    return matched, sorted(fixes, key=semver_key)


def check(args):
    if args.package not in NAMES:
        raise ValueError("Package outside the frozen panel")
    eligible = load_panel(args.edition, args.as_of)
    results = []
    for (name, ghsa), rec in eligible.items():
        if name != args.package or args.ghsa and args.ghsa != ghsa:
            continue
        result = {"ghsa_id": ghsa, "published": rec["published"]}
        try:
            result["affected"], result["fixed_boundaries"] = affected_version(rec, args.version)
        except ValueError as err:
            result["affected"], result["review_reason"] = None, str(err)
        results.append(result)
    cutoff = min(as_utc(EDITIONS[args.edition]["cutoff"]), as_utc(args.as_of)) if args.as_of else as_utc(
        EDITIONS[args.edition]["cutoff"])
    print(json.dumps({"edition": args.edition, "archive_commit": EDITIONS[args.edition]["commit"],
                      "publication_cutoff": cutoff.isoformat(),
                      "package": args.package, "version": args.version, "advisories": results}, indent=2))


def scan():
    panels = {e: load_panel(e) for e in EDITIONS}
    registry = json.loads((PANEL / "registry_times.json").read_bytes())
    snapshots = {r["snapshot_id"]: r for r in rows(ROOT / "data/processed/repositories.csv")}
    validated = {r["snapshot_id"] for r in rows(ROOT / "data/audit/graph_validation.csv")
                 if r["missing_edges"] == r["extra_edges"] == "0"}
    usable = {r["snapshot_id"] for r in rows(ROOT / "data/audit/graph_summary.csv")
              if r["status"] == "resolved"}
    if not usable <= validated or set(registry) != NAMES:
        raise ValueError("Missing graph validation or npm package chronology")
    for snap in usable:
        if as_utc(snapshots[snap]["snapshot_date"]) < as_utc(EDITIONS["historical"]["committed"]):
            raise ValueError("Historical advisory archive postdates the project snapshot")
    locations = {}
    for row in rows(ROOT / "data/processed/dependency_graphs.csv"):
        if row["snapshot_id"] in usable and row["package_name"] in NAMES and row["is_direct"] == "false":
            locations.setdefault((row["snapshot_id"], row["child_location"]), row)
    findings, review, coverage = [], [], []
    for edition, panel in panels.items():
        grouped = defaultdict(list)
        for (name, _), record in panel.items():
            grouped[name].append(record)
        by_finding = defaultdict(list)
        affected_locations = defaultdict(set)
        counts = defaultdict(Counter)
        for (snap, loc), row in locations.items():
            name, version = row["package_name"], row["installed_version"]
            stat = counts[snap]
            stat["panel_locations"] += 1
            if row["registry_eligible"] != "true":
                review.append([edition, snap, loc, name, version, "", "unverified registry identity"])
                continue
            stat["registry_locations"] += 1
            for rec in grouped[name]:
                ghsa = rec["ghsa_id"]
                try:
                    affected, fixes = affected_version(rec, version)
                except ValueError as err:
                    review.append([edition, snap, loc, name, version, ghsa, str(err)])
                    continue
                if affected:
                    by_finding[(snap, name, ghsa, version, tuple(fixes))].append(row)
                    affected_locations[snap].add(loc)
        for (snap, name, ghsa, version, fixes), matched_rows in sorted(by_finding.items()):
            snapshot = snapshots[snap]
            reference = snapshot["snapshot_date"] if edition == "historical" else EDITIONS[edition]["cutoff"]
            available = [f for f in fixes if f in registry[name]["versions"] and
                         as_utc(registry[name]["versions"][f]) <= as_utc(reference)]
            published = panel[(name, ghsa)]["published"]
            published_by_snapshot = str(as_utc(published) <= as_utc(snapshot["snapshot_date"])).lower()
            modern_evidence = ""
            if edition == "historical":
                other = panels["recent"].get((name, ghsa))
                modern = affected_version(other, version) if other else (False, [])
                modern_evidence = json_text({"active_record": bool(other), "affected": modern[0],
                                             "fixed_boundaries": modern[1]})
                agrees = modern == (True, list(fixes))
                stable = str(bool(available and agrees)).lower()
                counts[snap]["historical_stable_fixable"] += int(stable == "true")
            else:
                stable = ""
            counts[snap]["findings"] += 1
            counts[snap]["fixable"] += bool(available)
            exemplar = min(matched_rows, key=lambda n: (int(n["dependency_depth"]), n["dependency_path"]))
            locs = sorted(n["child_location"] for n in matched_rows)
            findings.append([edition, snapshot["repo_id"], snap, name, version, ghsa, published,
                             published_by_snapshot, json_text(fixes), json_text(available), modern_evidence,
                             stable, len(locs), json_text(locs),
                             exemplar["dependency_path"]])
        for snap in sorted(usable):
            c = counts[snap]
            coverage.append([edition, snapshots[snap]["repo_id"], snap, c["panel_locations"],
                             c["registry_locations"], len(affected_locations[snap]), c["findings"],
                             c["fixable"], c["historical_stable_fixable"] if edition == "historical" else ""])
    def table(name, fields, values):
        fields = fields.split()
        write_csv(PANEL / name, fields, (dict(zip(fields, v, strict=True)) for v in values))
    table("cohort_findings.csv", "edition repo_id snapshot_id package version ghsa_id published "
          "published_by_snapshot fixed_boundaries fixes_published_by_reference modern_comparison "
          "historical_stable_fixable installation_count locations example_path", findings)
    table("cohort_coverage.csv", "edition repo_id snapshot_id panel_locations registry_locations "
          "affected_locations findings fixable historical_stable_fixable", coverage)
    table("review.csv", "edition snapshot_id location package version ghsa_id reason", sorted(review))
    table("package_counts.csv", "package historical_advisories recent_advisories",
          [[n, *(sum(k[0] == n for k in panels[e]) for e in EDITIONS)] for n in sorted(NAMES)])


def verify():
    """Independently match every eligible graph location with npm's semver library."""
    from propose_paths import SEMVER_VERSION, evaluate

    for line in (PANEL / "evidence.sha256").read_text().splitlines():
        expected, filename = line.split("  ", 1)
        if hashlib.sha256((ROOT / filename).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Evidence checksum changed: {filename}")
    usable = {r["snapshot_id"] for r in rows(ROOT / "data/audit/graph_summary.csv") if r["status"] == "resolved"}
    nodes = defaultdict(set)
    for row in rows(ROOT / "data/processed/dependency_graphs.csv"):
        if (row["snapshot_id"] in usable and row["is_direct"] == "false" and
                row["registry_eligible"] == "true" and row["package_name"] in NAMES):
            nodes[row["package_name"]].add((row["snapshot_id"], row["child_location"], row["installed_version"]))
    clauses = defaultdict(list)
    explicitly_affected = defaultdict(set)
    for edition in EDITIONS:
        for (name, ghsa), rec in load_panel(edition).items():
            identity = edition, name, ghsa
            for entry in rec["entries"]:
                explicitly_affected[identity].update(entry.get("versions", []))
                for block in entry["ranges"]:
                    # All ranges in these two archives have this grammar. Refuse to
                    # validate an expanded format using this independent comparator.
                    if len(block["events"]) != 2:
                        raise ValueError("Independent comparison needs a new OSV grammar")
                    start, end = block["events"]
                    lo, hi = start["introduced"], end["fixed"]
                    clauses[identity].append((f">={lo if lo != '0' else '0.0.0'} <{hi}", hi))
    queries = {(ver, constraint) for (_, name, _), ranges in clauses.items()
               for _, _, ver in nodes[name] for constraint, _ in ranges}
    answers = evaluate(queries)
    if "UNKNOWN" in answers.values():
        raise ValueError("Npm could not evaluate a version comparator")
    expected = defaultdict(set)
    for (edition, name, ghsa), ranges in clauses.items():
        for snap, loc, ver in nodes[name]:
            fixes = tuple(sorted({hi for constraint, hi in ranges if answers[(ver, constraint)] == "true"},
                                 key=semver_key))
            if fixes or ver in explicitly_affected[(edition, name, ghsa)]:
                expected[(edition, name, ghsa, snap, ver, fixes)].add(loc)
    actual = {}
    for f in rows(PANEL / "cohort_findings.csv"):
        key = (f["edition"], f["package"], f["ghsa_id"], f["snapshot_id"], f["version"],
               tuple(json.loads(f["fixed_boundaries"])))
        if key in actual:
            raise ValueError(f"Duplicate finding: {key}")
        actual[key] = set(json.loads(f["locations"]))
        if len(actual[key]) != int(f["installation_count"]):
            raise ValueError(f"Location count differs: {key}")
    if actual != expected:
        raise ValueError("Independent npm matcher disagrees on findings, locations, or fixed versions")
    print(f"Verified {len(actual)} findings using {len(queries)} distinct version/comparator pairs "
          f"under node-semver {SEMVER_VERSION}.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    ex = sub.add_parser("extract")
    ex.add_argument("edition", choices=EDITIONS)
    ex.add_argument("archive", type=Path)
    sub.add_parser("fetch-times", help="Retrieve npm publication dates for the package list")
    sub.add_parser("scan", help="Scan the original cohort's validated graphs offline")
    sub.add_parser("verify", help="Verify receipt hashes and independently check results using npm semver")
    query = sub.add_parser("check", help="Evaluate one package/version against a frozen advisory edition")
    query.add_argument("edition", choices=EDITIONS)
    query.add_argument("package")
    query.add_argument("version")
    query.add_argument("--ghsa")
    query.add_argument("--as-of", help="Optional disclosure cutoff, e.g. 2025-06-01T00:00:00Z")
    args = cli.parse_args()
    if args.action == "extract":
        extract(args.edition, args.archive)
    elif args.action == "fetch-times":
        fetch_times()
    elif args.action == "scan":
        scan()
    elif args.action == "verify":
        verify()
    elif args.action == "check":
        check(args)
