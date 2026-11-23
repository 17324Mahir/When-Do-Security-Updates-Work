"""Cross-check pilot edges with the Arborist library bundled in a local npm CLI."""
import argparse
import csv
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from reconstruct_graph import ROOT, save_csv

LOAD_VIRTUAL = """
const Arborist = require(process.argv[1]);
(async () => {
    const tree = await new Arborist({path: process.argv[2], offline: true, ignoreScripts: true}).loadVirtual();
    const edges = [];
    for (const node of tree.inventory.values()) {
        for (const [name, edge] of node.edgesOut) {
            if (edge.to) edges.push([node.location || ".", edge.to.target.location, name]);
        }
    }
    console.log(JSON.stringify(edges));
})().catch(error => { console.error(error); process.exit(1); });
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arborist", type=Path, help="path to installed @npmcli/arborist package")
    args = parser.parse_args()
    if args.arborist:
        library = args.arborist.resolve()
    else:
        npm_entry = shutil.which("npm")
        if not npm_entry:
            parser.error("No npm command on PATH")
        library = Path(npm_entry).resolve().parents[1] / "node_modules/@npmcli/arborist"
    version = json.loads((library / "package.json").read_bytes())["version"]
    data = ROOT / "data"
    with (data / "processed/repositories.csv").open(newline="") as f:
        repos = [r for r in csv.DictReader(f) if r["status"] == "eligible"]
    graph = {}
    with (data / "processed/dependency_graphs.csv").open(newline="") as f:
        for row in csv.DictReader(f):
            graph.setdefault(row["snapshot_id"], set()).add(
                (row["parent_location"], row["child_location"], row["dependency_name"]))
    results = []
    for row in repos:
        with tempfile.TemporaryDirectory() as workspace:
            for field in ["manifest_path", "lockfile_path"]:
                shutil.copy(ROOT / row[field], workspace)
            raw = subprocess.check_output(["node", "-e", LOAD_VIRTUAL, str(library), workspace])
        reference = {tuple(edge) for edge in json.loads(raw)}
        observed = graph.get(row["snapshot_id"], set())
        results.append({"repo_id": row["repo_id"], "snapshot_id": row["snapshot_id"],
                        "arborist_version": version, "reference_edges": len(reference),
                        "observed_edges": len(observed), "missing_edges": len(reference - observed),
                        "extra_edges": len(observed - reference)})
    save_csv(data / "audit/graph_validation.csv",
             ["repo_id", "snapshot_id", "arborist_version", "reference_edges", "observed_edges",
              "missing_edges", "extra_edges"], results)
    if any(r["missing_edges"] or r["extra_edges"] for r in results):
        raise SystemExit("Edge sets differ. See graph_validation.csv.")
    print(f"Matched Arborist edge sets for all {len(results)} eligible snapshots.")


if __name__ == "__main__":
    main()
