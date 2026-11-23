#!/usr/bin/env python3
"""Read npm lockfile locations and declarations without loading project code."""

import argparse
import csv
import fnmatch
import hashlib
import json
import os
import re
import tempfile
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
KEY = ["repo_id", "snapshot_id", "commit_sha"]
EDGE_COLUMNS = KEY + [
    "edge_id", "parent_location", "child_location", "dependency_name", "declared_range",
    "dependency_type", "package_name", "installed_version", "is_direct", "dependency_depth",
    "dependency_path", "parent_count", "registry_eligible",
]
GAP_COLUMNS = KEY + ["parent_location", "dependency_name", "reason", "detail"]
SUMMARY_COLUMNS = KEY + [
    "status", "lockfile_version", "reachable_nodes", "resolved_edges", "direct_nodes",
    "transitive_nodes", "unreachable_entries", "gap_records",
]
NAME = re.compile(r"^(?:@[^/@]+/)?[^/@]+$")
REGISTRIES = {"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"}


def boolean(value):
    return str(bool(value)).lower()


def declarations(package, *, include_dev=False):
    result = {}
    fields = ["peerDependencies", "devDependencies", "dependencies", "optionalDependencies"]
    for field in fields:
        if field == "devDependencies" and not include_dev:
            continue
        for name, spec in package.get(field, {}).items():
            kind = field
            if field == "peerDependencies" and package.get("peerDependenciesMeta", {}).get(name, {}).get("optional"):
                kind = "optionalPeer"
            result[name] = (str(spec), kind)
    return result


def normalize_packages(lock, manifest):
    if lock.get("lockfileVersion") in (2, 3):
        packages = lock.get("packages")
        if not isinstance(packages, dict) or "" not in packages:
            raise ValueError("missing lockfile packages map or root entry")
        return packages
    if lock.get("lockfileVersion") != 1:
        raise ValueError("unsupported lockfileVersion")
    # In v1, nesting describes install locations. The 'requires' map describes edges.
    packages = {"": manifest}
    queue = deque([("", lock.get("dependencies", {}))])
    while queue:
        parent, children = queue.popleft()
        for name, entry in children.items():
            location = str(PurePosixPath(parent) / "node_modules" / name)
            record = {**entry, "dependencies": entry.get("requires", {})}
            version = str(record.get("version", ""))
            if version.startswith("npm:"):
                alias, sep, alias_version = version[4:].rpartition("@")
                if sep and NAME.fullmatch(alias):
                    record.update(name=alias, version=alias_version)
            packages[location] = record
            queue.append((location, entry.get("dependencies", {})))
    return packages


def install_slot(parent, name, kind, packages):
    if not NAME.fullmatch(name) or any(p in {".", ".."} for p in name.split("/")):
        return None
    # A peer must be available at or above the containing package's install level.
    current = PurePosixPath(parent)
    if kind in ("peerDependencies", "optionalPeer") and parent:
        current = current.parent
    for directory in (current, *current.parents):
        if directory.name == "node_modules":
            continue
        location = str(directory / "node_modules" / name)
        if location in packages:
            return location
    return None


def package_name(location, entry):
    return entry.get("name") or location.split("node_modules/")[-1]


def registry_version(entry):
    parsed = urlparse(entry.get("resolved") or "")
    return (not entry.get("link") and parsed.hostname in REGISTRIES and
            parsed.scheme in ("http", "https") and
            bool(re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.\-]+)?(?:\+[\w.\-]+)?", str(entry.get("version", "")))))


def workspace_members(manifest, packages, gap):
    patterns = manifest.get("workspaces", [])
    if isinstance(patterns, dict):
        patterns = patterns.get("packages", [])
    valid_patterns = []
    for pattern in patterns:
        if "**" in pattern or any(char in pattern for char in "!{}()"):
            gap("", "", "unsupported_workspace_glob", pattern)
        else:
            valid_patterns.append(PurePosixPath(pattern).parts)
    result = {}
    for location, entry in sorted(packages.items()):
        if not entry.get("link"):
            continue
        target = entry.get("resolved", "")
        parts = PurePosixPath(target).parts
        if any(len(p) == len(parts) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts, p)) for p in valid_patterns):
            if target in packages:
                result[location] = target
            else:
                gap("", location, "workspace_target_missing", target)
    return result


def reconstruct(manifest, lock, snapshot):
    """Return resolved edges, traceable limitations, and a per-snapshot summary."""
    gaps = []

    def gap(parent, name, reason, detail):
        gaps.append({**snapshot, "parent_location": parent or ".", "dependency_name": name,
                     "reason": reason, "detail": detail})

    packages = normalize_packages(lock, manifest)
    if lock["lockfileVersion"] == 1:
        gap("", "", "v1_metadata_limit", "v1 requires maps do not enumerate peers or retain every edge type")
    if declarations(packages[""], include_dev=True) != declarations(manifest, include_dev=True):
        gap("", "", "manifest_lock_disagreement", "Root edges use the manifest; lockfile root declarations differ")
    workspaces = workspace_members(manifest, packages, gap)
    members = set(workspaces.values())
    root_name = manifest.get("name") or snapshot["repo_id"]
    root_label = f'{root_name}@{manifest["version"]}' if manifest.get("version") else root_name
    paths = {"": [root_label]}
    parents = defaultdict(set)
    edges = []
    queue = deque([""])
    direct = set()
    seen_links = set()

    while queue:
        parent = queue.popleft()
        package = packages[parent] if parent else manifest
        deps = declarations(package, include_dev=not parent or parent in members)
        slots = [(name, spec, kind, install_slot(parent, name, kind, packages))
                 for name, (spec, kind) in sorted(deps.items())]
        if not parent:
            occupied = {location for _, _, _, location in slots}
            for slot, target in sorted(workspaces.items()):
                if slot not in occupied:
                    slots.append((package_name(slot, packages[target]), target, "workspace", slot))

        for name, spec, kind, slot in slots:
            if slot is None:
                reason = "optional_absent" if kind in ("optionalDependencies", "optionalPeer") else "unresolved_dependency"
                gap(parent, name, reason, spec)
                continue
            child = slot
            if packages[slot].get("link"):
                seen_links.add(slot)
                child = packages[slot].get("resolved")
                if not child or child not in packages or packages[child].get("link"):
                    gap(parent, name, "unresolved_link", str(child))
                    continue
            entry = packages[child]
            actual_name = package_name(child, entry)
            version = str(entry.get("version", ""))
            if spec.startswith("npm:") and not entry.get("name"):
                gap(parent, name, "alias_identity_missing", spec)
            edges.append((parent, child, name, spec, kind))
            parents[child].add(parent)
            if not parent or parent in members:
                direct.add(child)
            if child not in paths:
                label = f"{actual_name}@{version}" if version else actual_name
                paths[child] = [*paths[parent], label]
                queue.append(child)

    rows = []
    unresolved_alias_nodes = {child for _, child, _, spec, _ in edges
                              if spec.startswith("npm:") and not packages[child].get("name")}
    for parent, child, name, spec, kind in edges:
        entry = packages[child]
        identity = [snapshot["snapshot_id"], parent, child, name, kind]
        edge_id = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
        rows.append({**snapshot, "edge_id": edge_id, "parent_location": parent or ".", "child_location": child,
                     "dependency_name": name, "declared_range": spec, "dependency_type": kind,
                     "package_name": package_name(child, entry), "installed_version": entry.get("version", ""),
                     "is_direct": boolean(child in direct), "dependency_depth": len(paths[child]) - 1,
                     "dependency_path": json.dumps(paths[child], ensure_ascii=False, separators=(",", ":")),
                     "parent_count": len(parents[child]),
                     "registry_eligible": boolean(child not in members and child not in unresolved_alias_nodes
                                                  and registry_version(entry))})
    unreachable = sorted(packages.keys() - paths.keys() - seen_links)
    for location in unreachable:
        gap(location, "", "unreachable_entry", "No path from the project root was verified")
    incomplete = any(g["reason"] != "optional_absent" for g in gaps)
    summary = {**snapshot, "status": "partial" if incomplete else "resolved",
               "lockfile_version": lock["lockfileVersion"], "reachable_nodes": len(paths) - 1,
               "resolved_edges": len(rows), "direct_nodes": len(direct),
               "transitive_nodes": len(paths) - 1 - len(direct),
               "unreachable_entries": len(unreachable), "gap_records": len(gaps)}
    return rows, gaps, summary


def save_csv(file, fields, rows):
    file.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=file.parent, mode="w", encoding="utf-8", newline="", delete=False) as out:
        writer = csv.DictWriter(out, fields)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(out.name, file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="pilot folder containing data/")
    args = parser.parse_args()
    data = args.root / "data"
    edges, gaps, summaries = [], [], []
    with (data / "processed/repositories.csv").open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            if row["status"] != "eligible":
                continue
            snapshot = {key: row[key] for key in KEY}
            try:
                manifest = json.loads((args.root / row["manifest_path"]).read_bytes())
                lock = json.loads((args.root / row["lockfile_path"]).read_bytes())
                resolved, issues, summary = reconstruct(manifest, lock, snapshot)
                edges.extend(resolved)
                gaps.extend(issues)
            except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
                gaps.append({**snapshot, "parent_location": ".", "dependency_name": "",
                             "reason": "unprocessed_snapshot", "detail": str(exc)})
                summary = {**snapshot, "status": "unprocessed", "gap_records": 1}
            summaries.append(summary)
    save_csv(data / "processed/dependency_graphs.csv", EDGE_COLUMNS, edges)
    save_csv(data / "audit/graph_gaps.csv", GAP_COLUMNS, gaps)
    save_csv(data / "audit/graph_summary.csv", SUMMARY_COLUMNS, summaries)
    print(f"{len(summaries)} eligible snapshots, {len(edges)} resolved edges, {len(gaps)} audit records")


if __name__ == "__main__":
    main()
