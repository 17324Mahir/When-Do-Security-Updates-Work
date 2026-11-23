"""Trace every first-parent root npm lockfile change in 2024 for the affected cohort."""
import argparse
import gzip
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from collect_repositories import ROOT, TLS, utc_now, write_csv
from find_upgrade_history import read_csv
from match_advisories import matching_fixes
from reconstruct_graph import normalize_packages, package_name, reconstruct

RAW = ROOT / "data/raw/lockfile_history"
AUDIT = ROOT / "data/audit"
PROCESSED = ROOT / "data/processed"
LIMIT = 100
END = "2024-12-31T23:59:59Z"
COVER = "repo_id status start_sha end_sha first_parent_lock_changes screened screen_gaps eligible_changes notes".split()
SCREEN = "repo_id base_sha head_sha committed_at title pr_reference base_lock head_lock base_manifest head_manifest status".split()
EVENT = ("event_id change_id repo_id base_sha head_sha committed_at pr_reference commit_url package_name ghsa_id "
         "transition before_affected after_affected before_versions after_versions candidate_instance_ids "
         "intent_signal intent_review intent_evidence before_graph after_graph subject evidence_index").split()


def git(repo_dir, *args, input_bytes=None):
    cmd = ["git", "-c", "credential.helper=", "-c", "log.showSignature=false",
           "--git-dir=" + str(repo_dir), *args]
    return subprocess.check_output(cmd, input=input_bytes, stderr=subprocess.PIPE, timeout=200)


def write_frozen(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        if path.read_bytes() != data:
            raise ValueError(f"Frozen artifact conflicts with new content: {path}")
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            f.write(data)
            tmp = Path(f.name)
        tmp.replace(path)


def root_files(repo_dir, sha):
    files = {}
    for record in git(repo_dir, "ls-tree", "-z", sha, "--", "package.json", "package-lock.json").split(b"\x00"):
        if record:
            attrs, name = record.split(b"\t")
            mode, kind, oid = attrs.decode().split()
            if kind == "blob" and mode in {"100644", "100755"}:
                files[name.decode()] = oid
    return files


def blob_path(oid):
    if not re.fullmatch(r"[0-9a-f]{40}", oid):
        raise ValueError("Invalid Git object ID")
    return RAW / "blobs" / oid[:2] / (oid + ".gz")


def digest_blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def get_blob(oid):
    data = gzip.decompress(blob_path(oid).read_bytes())
    if digest_blob(data) != oid:
        raise ValueError("Corrupt cached Git blob " + oid)
    return json.loads(data)


def freeze(repo, row, temp, previous=None):
    directory = RAW / repo
    if previous:
        directory = directory / "continuation"
    receipt = directory / "index.json"
    if receipt.exists():
        index = json.loads(receipt.read_bytes())
        payload = (directory / "commits.json").read_bytes()
        if index["start_sha"] != row["commit_sha"] or index["changes_sha256"] != hashlib.sha256(payload).hexdigest():
            raise ValueError("Historical index identity or checksum mismatch")
        return index, json.loads(payload)
    branch = row["default_branch_at_collection"]
    checkout = temp / repo.replace("/", "--")
    url = "https://github.com/" + repo + ".git"
    if not checkout.exists():
        subprocess.run(["git", "-c", "credential.helper=", "clone", "--bare", "--no-tags", "--single-branch",
                        "--filter=blob:none", "--branch", branch, "--shallow-since=2023-01-01", url, str(checkout)],
                       check=True, capture_output=True, timeout=300)
    if git(checkout, "remote", "get-url", "origin").decode().strip() != url:
        raise ValueError("Wrong clone origin")
    tip = previous["branch_tip"] if previous else git(checkout, "rev-parse", "refs/heads/" + branch).decode().strip()
    start = row["commit_sha"]
    end = git(checkout, "rev-list", "--first-parent", "-1", "--before=" + END, tip).decode().strip()
    anchor = start
    if not end or start not in git(checkout, "rev-list", "--first-parent", end).decode().splitlines():
        # Older/dormant projects may have few commits in the shallow date range.
        if git(checkout, "rev-parse", "--is-shallow-repository").strip() == b"true":
            git(checkout, "fetch", "--filter=blob:none", "--unshallow", "--no-tags", "origin", branch)
            end = git(checkout, "rev-list", "--first-parent", "-1", "--before=" + END, tip).decode().strip()
        # A time-filtered commit listing can select a side-branch revision.
        # Resume when it demonstrably joins the default branch. Count subsequent
        # matches separately, since the intervening dependency history can differ.
        chain = git(checkout, "rev-list", "--first-parent", "--reverse", end).decode().splitlines()
        if start not in chain:
            git(checkout, "merge-base", "--is-ancestor", start, end)
            lo, hi = 0, len(chain) - 1
            while lo < hi:
                mid = (lo + hi) // 2
                try:
                    git(checkout, "merge-base", "--is-ancestor", start, chain[mid])
                    hi = mid
                except subprocess.CalledProcessError as err:
                    if err.returncode != 1:
                        raise
                    lo = mid + 1
            anchor = chain[lo]
    changes = git(checkout, "rev-list", "--first-parent", "--reverse", anchor+".."+end,
                  "--", "package-lock.json").decode().splitlines()
    if previous and previous["all_lock_change_shas"] != changes:
        raise ValueError("Continuation differs from the frozen first-parent index")
    files = {}
    records = []
    for head in (changes[LIMIT:] if previous else changes[:LIMIT]):
        raw = git(checkout, "cat-file", "commit", head)
        headers, msg = raw.split(b"\n\n", 1)
        parents = re.findall(rb"^parent (\w+)$", headers, re.M)
        base = parents[0].decode()
        stamp = int(re.search(rb"^committer .+ (\d+) [+-]\d{4}$", headers, re.M)[1])
        for sha in (base, head):
            if sha not in files:
                files[sha] = root_files(checkout, sha)
        record = {"head": head, "parents": [p.decode() for p in parents], "base": base,
                  "committed_at": datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                  "before": files[base], "after": files[head],
                  "message": msg.decode(errors="replace").strip()}
        records.append(record)
    # Blob IDs are content-addressed and shared between consecutive locks, repos, and manifests.
    objects = {oid: (sha, name) for sha, f in files.items() for name, oid in f.items()}
    needed = sorted(oid for oid in objects if not blob_path(oid).exists())
    transport = "git"
    if needed:
        try:
            git(checkout, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--filter=blob:none",
                "--stdin", "origin", input_bytes=("\n".join(needed)+"\n").encode())
        except subprocess.CalledProcessError:
            transport = "pinned raw GitHub files verified against Git blob IDs"

    def store_blob(oid):
        if transport == "git":
            data = git(checkout, "cat-file", "blob", oid)
        else:
            sha, name = objects[oid]
            url = f"https://raw.githubusercontent.com/{repo}/{sha}/{name}"
            with urlopen(Request(url, headers={"User-Agent": "npm-thesis-pilot"}), timeout=45, context=TLS) as response:
                data = response.read()
        if digest_blob(data) != oid:
            raise ValueError("Downloaded Git object does not match requested blob")
        write_frozen(blob_path(oid), gzip.compress(data, compresslevel=5, mtime=0))
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(store_blob, needed))
    payload = json.dumps(records, ensure_ascii=False, indent=2).encode()
    index = {"repo_id": repo, "git_origin": url, "branch_at_collection": branch, "branch_tip": tip,
             "start_sha": start, "end_sha": end, "window_end_utc": END, "first_parent_lock_changes": len(changes),
             "trace_anchor_sha": anchor, "blob_transport": transport, "chronological_offset": LIMIT if previous else 0,
             "captured_changes": len(records), "collected_at": utc_now(),
             "changes_sha256": hashlib.sha256(payload).hexdigest(), "all_lock_change_shas": changes}
    write_frozen(directory / "commits.json", payload)
    write_frozen(receipt, json.dumps(index, indent=2).encode())
    return index, records


def pr_reference(message):
    # A closure reference can refer to an issue. Keep it as a reference, distinct from a verified PR.
    for pattern in (r"\(#(\d+)\)\s*$", r"^Merge pull request #(\d+)\b", r"^Closes gh-(\d+)\s*$"):
        match = re.search(pattern, message, re.I | re.M)
        if match:
            return match[1]
    return ""


def inspect(files, repo, sha, names):
    if "package.json" not in files or "package-lock.json" not in files:
        return None, "missing manifest or lock"
    manifest, lock = (get_blob(files[n]) for n in ("package.json", "package-lock.json"))
    if lock.get("lockfileVersion") not in (1, 2, 3):
        return None, "unsupported lock format"
    edges, _, summary = reconstruct(manifest, lock, {"repo_id":repo,"snapshot_id":repo+"@"+sha,"commit_sha":sha})
    installed = defaultdict(dict)
    for e in edges:
        if e["package_name"] in names and e["registry_eligible"] == "true":
            installed[e["package_name"]][e["child_location"]] = (e["installed_version"], e["is_direct"] == "false")
    # A partial graph can still establish removal when every physical slot for each tracked package is covered.
    all_slots = normalize_packages(lock, manifest)
    gaps = set()
    for loc, entry in all_slots.items():
        if loc and (name := package_name(loc, entry)) in names and loc not in installed[name]:
            gaps.add(name)
    return (installed, gaps), summary["status"]


def version_counts(entries):
    return Counter(version for version, _ in entries.values())


def affected(counts, advisor):
    res = Counter()
    for v, n in counts.items():
        if "-" in v or not re.fullmatch(r"\d+\.\d+\.\d+(?:\+[\w.\-]+)?", v):
            return None
        historic = bool(matching_fixes(v, json.loads(advisor["archive_ranges"])))
        current = bool(matching_fixes(v, json.loads(advisor["current_osv_ranges"])))
        if historic != current:
            return None
        if historic:
            res[v] = n
    return res


def dumps(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def trace(row, candidates, advisors, td, intent_reviews=None):
    repo, start = row["repo_id"], row["commit_sha"]
    coverage = dict(repo_id=repo, status="pending", start_sha=start, end_sha="", screened=0,
                    first_parent_lock_changes="", screen_gaps=0, eligible_changes=0, notes="")
    screens, events = [], []
    try:
        index, changes = freeze(repo, row, td)
        if len(changes) < index["first_parent_lock_changes"]:
            continuation, rest = freeze(repo, row, td, previous=index)
            changes += rest
            if len(changes) != index["first_parent_lock_changes"]:
                raise ValueError("Incomplete chronological continuation")
        coverage.update(end_sha=index["end_sha"], first_parent_lock_changes=index["first_parent_lock_changes"],
                        status="complete" if len(changes) == index["first_parent_lock_changes"] else "capped")
        anchored = index.get("trace_anchor_sha", start) == start
        if not anchored:
            coverage.update(status="from_incorporation", notes=(
                "Side-branch cohort entered default first-parent history at " + index["trace_anchor_sha"]
                + ". Earlier transitions are outside coverage; later observations are not attributed to cohort instances."))
        names = {r["package_name"] for r in candidates}
        lookup = defaultdict(list)
        for r in candidates:
            lookup[r["package_name"], r["ghsa_id"]].append(r)
        # Once lost completely, a baseline version's later reintroduction is a separate episode.
        continuous = {r["instance_id"] for r in candidates} if anchored else set()
        cache = {}
        for offset, c in enumerate(changes):
            base, head = c["base"], c["head"]
            title = c["message"].splitlines()[0] if c["message"] else ""
            pr = pr_reference(c["message"])
            common = dict(repo_id=repo, base_sha=base, head_sha=head, committed_at=c["committed_at"])
            screen = {**common, "title":title, "pr_reference":pr, "status":"screened"}
            for prefix, side, sha in (("base", "before", base), ("head", "after", head)):
                files = c[side]
                screen[prefix+"_lock"] = files.get("package-lock.json", "")
                screen[prefix+"_manifest"] = files.get("package.json", "")
                key = tuple(sorted(files.items()))
                if key not in cache:
                    cache[key] = inspect(files, repo, sha, names)
            before, b_status = cache[tuple(sorted(c["before"].items()))]
            after, a_status = cache[tuple(sorted(c["after"].items()))]
            screens.append(screen)
            coverage["screened"] += 1
            if before is None or after is None:
                screen["status"] = f"inconclusive: {b_status} to {a_status}"
                coverage["screen_gaps"] += 1
                continuous.clear()
                continue
            for (name, ghsa), group in sorted(lookup.items()):
                a, b = before[0][name], after[0][name]
                va, vb = version_counts(a), version_counts(b)
                fa, fb = affected(va, advisors[ghsa]), affected(vb, advisors[ghsa])
                if name in before[1] or name in after[1] or fa is None or fb is None:
                    screen["status"] = "one or more tracked packages require range or graph review"
                    continuous.difference_update(r["instance_id"] for r in group)
                    continue
                transitive_before = Counter(v for v, transitive in a.values() if transitive)
                transitive_after = Counter(v for v, transitive in b.values() if transitive)
                linked = [r["instance_id"] for r in group if r["instance_id"] in continuous
                          and transitive_before[r["current_version"]] > transitive_after[r["current_version"]]]
                continuous.difference_update(r["instance_id"] for r in group if not transitive_after[r["current_version"]])
                if fa == fb:
                    continue
                if fa and not fb:
                    kind = "all_affected_copies_cleared"
                elif fb and not fa:
                    kind = "affected_copies_introduced"
                elif sum(fa.values()) > sum(fb.values()):
                    kind = "affected_copies_reduced"
                elif sum(fa.values()) < sum(fb.values()):
                    kind = "affected_copies_increased"
                else:
                    kind = "affected_versions_changed"
                change = f"{repo}@{head}"
                if re.search(r"\b(?:GHSA-[a-z0-9-]+|CVE-\d{4}-\d+|securit(?:y|ies)|vulnerab\w*|npm audit)\b",
                             c["message"], re.I):
                    signal = "security_language_in_commit"
                elif re.search(r"(?<![\w-])"+re.escape(name)+r"(?![\w-])", title, re.I):
                    signal = "package_named_in_title"
                else:
                    signal = "intent_unestablished"
                review = (intent_reviews or {}).get((repo,head,ghsa), {})
                events.append({**common, "change_id":change,"event_id":change+":"+ghsa, "pr_reference":pr,
                               "commit_url":f"https://github.com/{repo}/commit/{head}", "package_name":name,
                               "ghsa_id":ghsa,"transition":kind,"before_affected":dumps(fa),"after_affected":dumps(fb),
                               "before_versions":dumps(va),"after_versions":dumps(vb),
                               "candidate_instance_ids":"|".join(sorted(linked)),"intent_signal":signal,
                               "intent_review":review.get("intent_review","unestablished"),
                               "intent_evidence":review.get("evidence",""),
                               "before_graph":b_status,"after_graph":a_status,"subject":title,
                               "evidence_index":str((RAW/repo/("continuation" if offset >= LIMIT else "")/"index.json").relative_to(ROOT))})
            if screen["status"] != "screened":
                coverage["screen_gaps"] += 1
        coverage["eligible_changes"] = len({e["head_sha"] for e in events if e["candidate_instance_ids"]})
        print(repo, coverage["screened"], "lock changes,", len(events), "advisory changes", flush=True)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        msg = str(exc) if not getattr(exc,"stderr",None) else exc.stderr.decode(errors="replace")[-1600:]
        coverage.update(status="collection_error",notes=msg)
        audit = ROOT/"data/audit/lockfile_history_errors"
        path = audit / (repo.replace("/", "--") + "-" + utc_now().replace(":", "-") + ".json")
        write_frozen(path, json.dumps(coverage, indent=2).encode())
        print(repo, "ERROR", msg, flush=True)
    return coverage, screens, events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--git-cache", type=Path, default=Path(tempfile.gettempdir())/"thesis-lock-history-git")
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    args.git_cache.mkdir(parents=True, exist_ok=True)
    inventory = read_csv(PROCESSED / "repositories.csv")
    candidates = defaultdict(list)
    for r in read_csv(PROCESSED / "vulnerabilities.csv"):
        candidates[r["repo_id"]].append(r)
    advisors = {r["ghsa_id"]:r for r in read_csv(PROCESSED / "advisories.csv")}
    intent_reviews = {(r["repo_id"],r["head_sha"],r["ghsa_id"]):r
                      for r in read_csv(AUDIT / "lockfile_intent_reviews.csv")}
    selection = [r for r in inventory if r["repo_id"] in candidates]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        bundles = list(pool.map(lambda r: trace(r, candidates[r["repo_id"]], advisors, args.git_cache,
                                              intent_reviews), selection))
    write_csv(AUDIT / "lockfile_history_coverage.csv", COVER, [b[0] for b in bundles])
    write_csv(AUDIT / "lockfile_history_changes.csv", SCREEN, [r for b in bundles for r in b[1]])
    write_csv(PROCESSED / "lockfile_transitions.csv", EVENT, [r for b in bundles for r in b[2]])


if __name__ == "__main__":
    main()
