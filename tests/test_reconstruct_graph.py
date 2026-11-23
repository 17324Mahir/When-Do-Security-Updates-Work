"""Regression fixtures for npm install-slot resolution, using synthetic package names."""

import unittest
from scripts.reconstruct_graph import reconstruct


SNAPSHOT = {"repo_id": "fixture/pilot", "snapshot_id": "fixture@abc", "commit_sha": "abc"}


class ReconstructGraphTests(unittest.TestCase):
    def test_nested_hoisted_and_shared_instances(self):
        root = {"name": "fixture", "dependencies": {"@scope/a": "1", "b": "1", "shared": "1"}}
        packages = {"": root,
                    "node_modules/@scope/a": {"version": "1.0.0", "dependencies": {"b": "2", "shared": "1"}},
                    "node_modules/b": {"version": "1.0.0", "dependencies": {"hoisted": "1"}},
                    "node_modules/@scope/a/node_modules/b": {"version": "2.0.0", "dependencies": {"hoisted": "1"}},
                    "node_modules/shared": {"version": "1.0.0"},
                    "node_modules/hoisted": {"version": "1.0.0", "dependencies": {"b": "1"}}}
        edges, issues, summary = reconstruct(root, {"lockfileVersion": 2, "packages": packages}, SNAPSHOT)
        self.assertEqual(issues, [])
        self.assertEqual(summary["direct_nodes"], 3)
        self.assertEqual(summary["transitive_nodes"], 2)
        shared = [e for e in edges if e["package_name"] == "shared"]
        self.assertTrue(all(e["is_direct"] == "true" and e["parent_count"] == 2 for e in shared))
        hoisted = [e for e in edges if e["package_name"] == "hoisted"]
        self.assertTrue(all(e["is_direct"] == "false" and e["parent_count"] == 2 for e in hoisted))
        self.assertEqual(hoisted[0]["dependency_path"], '["fixture","b@1.0.0","hoisted@1.0.0"]')
        self.assertTrue(any(e["parent_location"] == "node_modules/@scope/a" and
                            e["child_location"] == "node_modules/@scope/a/node_modules/b" for e in edges))
        self.assertEqual(len({e["edge_id"] for e in edges}), len(edges))

    def test_workspace_alias_optional_and_peer(self):
        root = {"name": "fixture", "workspaces": ["packages/*"]}
        packages = {"": root,
                    "packages/one": {"name": "@scope/one", "version": "1.0.0",
                                     "devDependencies": {"runner": "1"}},
                    "node_modules/@scope/one": {"link": True, "resolved": "packages/one"},
                    "node_modules/runner": {"version": "1.0.0", "dependencies": {"compat": "npm:dep@1"},
                                            "peerDependencies": {"peer": "1"},
                                            "optionalDependencies": {"missing": "1"}},
                    "node_modules/compat": {"name": "dep", "version": "1.0.0",
                                            "resolved": "https://registry.npmjs.org/dep/-/dep-1.0.0.tgz"},
                    "node_modules/peer": {"version": "1.0.0"},
                    "node_modules/runner/node_modules/peer": {"version": "2.0.0"}}
        edges, gaps, summary = reconstruct(root, {"lockfileVersion": 3, "packages": packages}, SNAPSHOT)
        self.assertEqual(summary["direct_nodes"], 2)
        by_name = {e["dependency_name"]: e for e in edges}
        self.assertEqual(by_name["runner"]["is_direct"], "true")
        self.assertEqual(by_name["compat"]["package_name"], "dep")
        self.assertEqual(by_name["compat"]["is_direct"], "false")
        self.assertEqual(by_name["compat"]["registry_eligible"], "true")
        self.assertEqual(by_name["peer"]["installed_version"], "1.0.0")
        self.assertEqual({g["reason"] for g in gaps}, {"optional_absent", "unreachable_entry"})

    def test_v1_requires_with_hoisting(self):
        root = {"dependencies": {"parent": "1"}}
        lock = {"lockfileVersion": 1, "dependencies": {
            "parent": {"version": "1.0.0", "requires": {"leaf": "2"}},
            "leaf": {"version": "2.0.0"}}}
        edges, gaps, summary = reconstruct(root, lock, SNAPSHOT)
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(edges[-1]["dependency_depth"], 2)
        self.assertEqual(gaps[0]["reason"], "v1_metadata_limit")


if __name__ == "__main__":
    unittest.main()
