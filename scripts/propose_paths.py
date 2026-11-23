"""Describe the local parent constraints for one hypothetical fix per affected version."""

import hashlib
import json
import os
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from collect_advisories import PROCESSED, json_text, write_csv
from match_advisories import rows


SEMVER_VERSION = "7.7.4"
FIELDS = ["candidate_path_id", "instance_id", "repo_id", "snapshot_id", "commit_sha",
          "ghsa_id", "package_name", "current_version", "target_version", "path_type",
          "installation_count", "parent_edge_count", "compatible_parent_edges", "incompatible_parent_edges",
          "unknown_parent_edges", "parent_constraints", "semver_version", "resolver_success", "success_label"]


def evaluate(pairs):
    """Use the active npm distribution's pinned semver implementation, without loading project code."""
    npm_cli, node = shutil.which("npm"), shutil.which("node")
    if not npm_cli or not node:
        raise RuntimeError("This stage requires Node and an npm distribution with node-semver " + SEMVER_VERSION)
    npm_dir = Path(npm_cli).resolve().parents[1]
    semver_dir = npm_dir / "node_modules/semver"
    package = json.loads((semver_dir / "package.json").read_text())
    if package["name"] != "semver" or package["version"] != SEMVER_VERSION:
        raise RuntimeError(f"The pilot pins npm's bundled node-semver {SEMVER_VERSION} at {semver_dir}")
    program = """
const fs = require('node:fs');
const semver = require(process.argv[1]);
const pairs = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = pairs.map(([version, range]) => {
  if (!range || !semver.valid(version) || semver.validRange(range) === null) return 'UNKNOWN';
  return semver.satisfies(version, range) ? 'true' : 'false';
});
process.stdout.write(JSON.stringify(results));
"""
    pairs = sorted(pairs)
    proc = subprocess.run([node, "-e", program, str(semver_dir)], cwd=npm_dir, check=True,
                          env={"PATH": os.defpath}, input=json_text(pairs), capture_output=True, text=True)
    return dict(zip(pairs, json.loads(proc.stdout), strict=True))


def main():
    nodes = {}
    incoming = defaultdict(list)
    for edge in rows(PROCESSED / "dependency_graphs.csv"):
        key = edge["snapshot_id"], edge["child_location"]
        nodes[key] = edge["package_name"], edge["installed_version"]
        incoming[key].append(edge)
    instances = list(rows(PROCESSED / "vulnerabilities.csv"))
    ranges = set()
    for instance in instances:
        for location in json.loads(instance["installation_locations"]):
            edges = incoming[instance["snapshot_id"], location]
            if not edges:
                raise ValueError(f"Missing source edges for {instance['instance_id']} at {location}")
            ranges.update((instance["fixed_version"], edge["declared_range"]) for edge in edges)
    results = evaluate(ranges)
    output = []
    for instance in instances:
        snapshot = instance["snapshot_id"]
        target = instance["fixed_version"]
        locations = json.loads(instance["installation_locations"])
        constraints = {}
        counts = Counter()
        for location in sorted(locations):
            parents = []
            for edge in sorted(incoming[snapshot, location], key=lambda r: r["edge_id"]):
                parent_location = edge["parent_location"]
                parent_name, parent_version = nodes[snapshot, parent_location]
                result = results[target, edge["declared_range"]]
                counts[result] += 1
                parents.append({"edge_id": edge["edge_id"], "parent_location": parent_location,
                                "parent_name": parent_name, "parent_version": parent_version,
                                "dependency_type": edge["dependency_type"], "declared_range": edge["declared_range"],
                                "satisfies": result})
            constraints[location] = parents
        if counts["false"]:
            path_type = "parent_changes_require_investigation"
        elif counts["UNKNOWN"]:
            path_type = "constraint_review_required"
        else:
            path_type = "lockfile_update_within_parent_ranges"
        key = [instance["instance_id"], target, sorted(locations)]
        path_id = "path-" + hashlib.sha256(json_text(key).encode()).hexdigest()[:20]
        output.append({
            **{field: instance[field] for field in ["instance_id", "repo_id", "snapshot_id", "commit_sha",
                                                      "ghsa_id", "package_name", "current_version"]},
            "candidate_path_id": path_id, "target_version": target, "path_type": path_type,
            "installation_count": len(locations), "parent_edge_count": sum(counts.values()),
            "compatible_parent_edges": counts["true"], "incompatible_parent_edges": counts["false"],
            "unknown_parent_edges": counts["UNKNOWN"], "parent_constraints": json_text(constraints),
            "semver_version": SEMVER_VERSION, "resolver_success": "UNKNOWN", "success_label": "UNKNOWN",
        })
    write_csv(PROCESSED / "candidate_paths.csv", FIELDS, output)
    print(dict(Counter(row["path_type"] for row in output)))


if __name__ == "__main__":
    main()
