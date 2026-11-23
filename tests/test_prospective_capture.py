import base64
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from prospective_capture import capture_opening


BASE, HEAD = "a" * 40, "b" * 40
OLD_TREE, NEW_TREE = "c" * 40, "d" * 40
NOW = "2026-11-23T09:05:00Z"
PR = dict(number=1, created_at=NOW, updated_at=NOW, title="Update packages", body="",
          head_sha=HEAD, base_sha=BASE)


class GithubFixture:
    def __init__(self, before, after):
        base_commit = {"sha": BASE, "commit": {"committer": {"date": NOW}}}
        candidate = {"sha": HEAD, "parents": [{"sha": BASE}], "commit": {"committer": {"date": NOW}}}
        self.results = {
            "events?per_page=100&page=1": [],
            "issues/1/timeline?per_page=100&page=1": [],
            f"compare/{BASE}...{HEAD}?per_page=100": {"base_commit": base_commit,
                "merge_base_commit": {"sha": BASE}, "commits": [candidate], "total_commits": 1}}
        for sha, tree, index in [(BASE, OLD_TREE, before), (HEAD, NEW_TREE, after)]:
            nodes = []
            for path, data in index.items():
                blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
                self.results["git/blobs/" + blob] = {"sha": blob, "encoding": "base64",
                    "content": base64.b64encode(data).decode()}
                nodes.append(dict(path=path, mode="100644", type="blob", sha=blob))
            self.results["git/commits/" + sha] = {"sha": sha, "tree": {"sha": tree}}
            self.results["git/trees/" + tree + "?recursive=1"] = {"sha": tree, "tree": nodes}

    def __call__(self, path):
        return self.results[path.removeprefix("repos/owner/repo/")]


class OpeningTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.before = {"package.json": b'{"name":"root","workspaces":["packages/*"]}',
                       "package-lock.json": b'{"packages":{"packages/ui":{},"node_modules/x":{"version":"1.0.0"}}}\n',
                       "packages/ui/package.json": b'{"name":"ui","dependencies":{"x":"^1"}}'}
        self.after = dict(self.before)
        self.after["packages/ui/package.json"] = b'{"name":"ui","dependencies":{"x":"^2"}}'

    def capture(self, source, pr=PR):
        return capture_opening("owner/repo", pr, self.folder, source)

    def test_manifest_only_archives_shared_lock_on_both_sides(self):
        row = self.capture(GithubFixture(self.before, self.after))
        self.assertEqual(row["screen"], "needs_review")
        self.assertFalse(row["security_text_signal"])
        self.assertEqual(row["changed_components"], ["packages/ui"])
        self.assertEqual(row["manifest_locks"]["packages/ui/package.json"]["candidate"], ["package-lock.json"])
        locked = [item for item in row["artifacts"] if item["path"] == "package-lock.json"]
        self.assertEqual([item["side"] for item in locked], ["parent", "candidate"])
        for item in locked:
            self.assertEqual((self.folder / item["file"]).read_bytes(), self.before["package-lock.json"])
        self.assertEqual(row["component_names"]["packages/ui"]["candidate"], "ui")

    def test_shared_lock_only_is_flagged_for_attribution(self):
        after = dict(self.before, **{"package-lock.json": b'{"lockfileVersion":3}'})
        row = self.capture(GithubFixture(self.before, after))
        self.assertEqual(row["ambiguous_shared_locks"], ["package-lock.json"])
        self.assertEqual(row["screen"], "needs_review")

    def test_new_nested_lock_keeps_enclosing_baseline_lock(self):
        after = dict(self.before, **{"packages/ui/package-lock.json": b'{"lockfileVersion":3}'})
        row = self.capture(GithubFixture(self.before, after))
        self.assertEqual(row["screen"], "needs_review")
        mapping = row["lock_context"]["packages/ui/package-lock.json"]
        self.assertEqual(mapping["parent"], ["package-lock.json"])
        self.assertEqual(mapping["candidate"], ["packages/ui/package-lock.json"])
        self.assertEqual(row["changed_components"], ["packages/ui"])

    def test_force_pushed_or_post_opening_commit_cannot_supply_original_identity(self):
        api = GithubFixture(self.before, self.after)
        events = api.results["issues/1/timeline?per_page=100&page=1"]
        events.append({"event": "head_ref_force_pushed", "created_at": NOW})
        row = self.capture(api)
        self.assertEqual(row["screen"], "unresolved")
        self.assertFalse(row["identity_verified"])
        self.assertTrue(row["artifacts"])
        events.clear()
        api.results[f"compare/{BASE}...{HEAD}?per_page=100"]["commits"][0]["commit"]["committer"]["date"] = "2026-11-24T09:05:00Z"
        self.assertFalse(self.capture(api)["identity_verified"])

    def test_opened_event_recovers_original_despite_later_head(self):
        api = GithubFixture(self.before, self.after)
        api.results["events?per_page=100&page=1"].append(dict(type="PullRequestEvent", id="1", created_at=NOW,
            payload=dict(action="opened", number=1, pull_request={"number":1, "created_at":NOW, "head":{"sha":HEAD},"base":{"sha":BASE}})))
        row = self.capture(api, dict(PR, head_sha="e" * 40, updated_at="2026-11-24T09:05:00Z"))
        self.assertEqual((row["identity_status"], row["candidate_sha"]), ("opened_event", HEAD))
        self.assertTrue(row["identity_verified"])
        api.results["events?per_page=100&page=1"].clear()
        self.assertEqual(self.capture(api)["identity_status"], "opened_event")

    def test_non_npm_change_screened(self):
        self.assertEqual(self.capture(GithubFixture(self.before, self.before))["screen"], "out_of_scope")

    def test_blob_tamper_recovered_only_from_verified_remote(self):
        api = GithubFixture(self.before, self.after)
        result = self.capture(api)
        item = result["artifacts"][0]
        saved = self.folder / item["file"]
        original = saved.read_bytes()
        saved.write_bytes(b"bad")
        blob = api.results["git/blobs/" + item["git_blob_sha"]]
        good = blob["content"]
        blob["content"] = base64.b64encode(b"also bad").decode()
        partial = self.capture(api)
        self.assertEqual(partial["screen"], "unresolved")
        self.assertTrue(any("integrity" in e["error"] for e in partial["errors"]))
        self.assertTrue(partial["artifacts"])
        self.assertTrue(partial["retry_needed"])
        blob["content"] = good
        self.assertEqual(self.capture(api)["screen"], "needs_review")
        self.assertEqual(saved.read_bytes(), original)

    def test_unavailable_parent_index_does_not_discard_candidate_lockfiles(self):
        api = GithubFixture(self.before, self.after)
        route = "git/commits/" + BASE
        parent = api.results.pop(route)
        partial = self.capture(api)
        self.assertEqual(partial["screen"], "unresolved")
        self.assertEqual((partial["parent_sha"], partial["candidate_sha"]), (BASE, HEAD))
        self.assertEqual(partial["complete_inventory"], {"parent": False, "candidate": True})
        self.assertEqual(partial["changed_components"], [])
        self.assertIsNone(partial["locks"]["package-lock.json"]["parent"])
        self.assertTrue(any(a["path"] == "package-lock.json" and a["side"] == "candidate" for a in partial["artifacts"]))
        api.results[route] = parent
        restored = self.capture(api)
        self.assertEqual(restored["screen"], "needs_review")
        self.assertFalse(restored["retry_needed"])

    def test_missing_comparison_retains_candidate_without_substituting_base_for_parent(self):
        api = GithubFixture(self.before, self.after)
        del api.results[f"compare/{BASE}...{HEAD}?per_page=100"]
        partial = self.capture(api)
        self.assertEqual(partial["screen"], "unresolved")
        self.assertFalse(partial["identity_verified"])
        self.assertTrue(partial["retry_needed"])
        self.assertEqual((partial["parent_sha"], partial["candidate_sha"]), ("", HEAD))
        self.assertTrue(any(a["side"] == "candidate" for a in partial["artifacts"]))

    def test_missing_timeline_retains_both_revisions_without_certifying_their_opening(self):
        api = GithubFixture(self.before, self.after)
        del api.results["issues/1/timeline?per_page=100&page=1"]
        partial = self.capture(api)
        self.assertEqual(partial["screen"], "unresolved")
        self.assertFalse(partial["identity_verified"])
        self.assertTrue(partial["retry_needed"])
        self.assertEqual({a["side"] for a in partial["artifacts"]}, {"parent", "candidate"})


if __name__ == "__main__":
    unittest.main()
