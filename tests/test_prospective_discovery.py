import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prospective_discovery as d


def stamp(second):
    return f"2026-11-23T10:00:{second:02d}Z"


def pr(number, second):
    return dict(number=number, url=f"https://github.com/a/b/pull/{number}", title="Routine change",
                body="", createdAt=stamp(second), updatedAt=stamp(second), lastEditedAt=None,
                author=None, headRefOid="1"*40, baseRefOid="2"*40, headRefName="topic",
                baseRefName="main", headRepository=None)


def page(repo, nodes, cursor=None):
    return {"nameWithOwner": repo, "isPrivate": False, "pullRequests": {
        "nodes": nodes, "pageInfo": {"hasNextPage": cursor is not None, "endCursor": cursor}}}


class DiscoveryTests(unittest.TestCase):
    def test_unfiltered_window_and_ties_across_page_boundary(self):
        responses = [
            {"data": {"r0": page("test/b", [pr(20, 15), pr(19, 10)], "next"),
                      "r1": page("test/A", [pr(3, 13), pr(2, 10)])}},
            {"data": {"r0": page("test/b", [pr(18, 10), pr(17, 9)], "older")}},
        ]
        with patch.object(d, "_query_batch", side_effect=responses) as query:
            got = d.discover(["test/b", "test/A"], stamp(10), stamp(15))
        self.assertEqual([row["number"] for row in got], [2, 18, 19, 3])
        self.assertEqual(query.call_args.args[0], [("test/b", "next")])
        self.assertTrue(all(row["observed_at"] and "head_sha" in row for row in got))

    def test_partial_graphql_failure_preserves_observations_but_fails_scan(self):
        partial = {"errors": [{"message": "Unavailable", "path": ["r1", "pullRequests"]}],
                   "data": {"r0": page("a/b", [pr(2, 12)]), "r1": None}}
        with patch.object(d, "_query_batch", return_value=partial):
            with self.assertRaises(d.DiscoveryIncomplete) as result:
                d.discover(["a/b", "a/c"], stamp(10), stamp(20))
        self.assertEqual(result.exception.completed_repos, ["a/b"])
        self.assertEqual(result.exception.errors, {"a/c": "Unavailable"})
        self.assertEqual(result.exception.rows[0]["number"], 2)

    def test_rate_limited_after_first_page_keeps_rows_and_no_completion(self):
        with patch.object(d, "_query_batch", side_effect=[
            {"data": {"r0": page("a/b", [pr(9, 19)], "more")}},
            d.ApiError("rate limit", 429),
        ]):
            with self.assertRaises(d.DiscoveryIncomplete) as result:
                d.discover(["a/b"], stamp(1), stamp(20))
        self.assertEqual(result.exception.completed_repos, [])
        self.assertEqual([row["number"] for row in result.exception.rows], [9])

    def test_errors_and_partial_gh_output(self):
        response = {"data": {"r0": None}, "errors": [{"message": "denied", "path": ["r0"]}]}
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 1, json.dumps(response).encode(), b"gh: denied"
        )):
            self.assertEqual(d._query_batch([("a/b", None)]), response)
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 1, b"{}", b"gh: not found (HTTP 404)"
        )):
            with self.assertRaises(d.ApiError) as result:
                d.api("repos/a/b/commits/missing")
        self.assertEqual(result.exception.status, 404)


if __name__ == "__main__":
    unittest.main()
