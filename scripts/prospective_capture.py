"""Preserve read-only, revision-pinned npm evidence for a newly observed pull request."""
import base64
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path, PurePosixPath

from collect_repositories import utc_now

LOCKS = {"package-lock.json", "npm-shrinkwrap.json"}
NPM_FILES = LOCKS | {"package.json"}
SHA = re.compile(r"[0-9a-f]{40}")
SECURITY = re.compile(r"\b(?:security|vulnerab\w*|advisory|advisories|CVE-\d{4}-\d+|GHSA-[\w-]+|npm\s+audit)\b", re.I)


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content)
    os.replace(f.name, path)


def store_json(path, value):
    atomic_write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def utc(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def opened_event(repo, pr, api):
    """GitHub's recent events can lag and sometimes omit commit identities."""
    number = int(pr["number"])
    for page in range(1, 4):  # GitHub's repository events endpoint exposes up to 300.
        route = f"repos/{repo}/events?per_page=100&page={page}"
        events = api(route)
        for event in events:
            payload = event.get("payload") or {}
            info = payload.get("pull_request") or {}
            if (event["type"] != "PullRequestEvent" or payload.get("action") != "opened"
                    or (payload.get("number") or info.get("number")) != number):
                continue
            if info.get("created_at") and utc(info["created_at"]) != utc(pr["created_at"]):
                continue
            base = (info.get("base") or {}).get("sha") or ""
            head = (info.get("head") or {}).get("sha") or ""
            if SHA.fullmatch(base) and SHA.fullmatch(head):
                return dict(id=event["id"], created_at=event["created_at"], base=base,
                            head=head, source="https://api.github.com/" + route)
        if len(events) < 100 or utc(events[-1]["created_at"]) < utc(pr["created_at"]):
            break
    return None


def timeline_edits(repo, number, api):
    changes = []
    for page in range(1, 11):
        events = api(f"repos/{repo}/issues/{number}/timeline?per_page=100&page={page}")
        for event in events:
            kind = event.get("event")
            if kind in {"head_ref_force_pushed", "base_ref_force_pushed", "base_ref_changed"}:
                changes.append({"kind": kind, "created_at": event.get("created_at"),
                                "commit_id": event.get("commit_id")})
        if len(events) < 100:
            return changes, True
    return changes, False


def attempt(errors, stage, operation, *args):
    """Keep independent evidence when one public source is unavailable or malformed."""
    try:
        return operation(*args)
    except (RuntimeError, OSError, KeyError, ValueError, TypeError) as exc:
        errors.append({"stage": stage, "error": str(exc)[:500]})
        return None


def identity(repo, pr, directory, api, errors):
    event_path = directory / "opened-event.json"
    event = (json.loads(event_path.read_bytes()) if event_path.exists()
             else attempt(errors, "opened_event", opened_event, repo, pr, api))
    if event:
        if not event_path.exists():
            store_json(event_path, event)
        head, base = event["head"], event["base"]
    else:
        head, base = pr.get("head_sha") or "", pr.get("base_sha") or ""
    provisional = dict(identity_status="missing_observed_revision", identity_verified=False, parent_sha="",
                       candidate_sha=head if SHA.fullmatch(head) else "", source_base_sha=base,
                       opening_event=event, changed_npm_hints=[])
    if not SHA.fullmatch(head) or not SHA.fullmatch(base):
        return provisional
    compare = f"repos/{repo}/compare/{base}...{head}?per_page=100"
    def read_comparison():
        data = api(compare)
        parent = data["merge_base_commit"]["sha"]
        if not SHA.fullmatch(parent) or data["base_commit"]["sha"] != base:
            raise ValueError("GitHub comparison disagrees with the source revisions")
        chain = [{"sha": c["sha"], "parents": [p["sha"] for p in c["parents"]],
                  "committed_at": c["commit"]["committer"]["date"]} for c in data["commits"]]
        return parent, chain, data
    compared = attempt(errors, "revision_comparison", read_comparison)
    if compared is None:
        # The observed target branch tip may have advanced beyond the common parent.
        return dict(provisional, identity_status="comparison_unavailable")
    parent, chain, comparison = compared
    hints = {f[k] for f in comparison.get("files", []) for k in ("filename", "previous_filename")
             if isinstance(f.get(k), str) and PurePosixPath(f[k]).name in NPM_FILES}
    edits, complete = [], False
    if not event:
        timeline = attempt(errors, "opening_timeline", timeline_edits, repo, pr["number"], api)
        if timeline is not None:
            edits, complete = timeline
    observed = pr.get("observed_at") or pr.get("recorded_at")
    # Events after the saved observation cannot have altered the already archived head.
    if observed and utc(observed) >= utc(pr["created_at"]):
        edits = [e for e in edits if not e["created_at"] or utc(e["created_at"]) <= utc(observed)]
    result = dict(parent_sha=parent, candidate_sha=head, source_base_sha=base, opening_event=event,
                  comparison="https://api.github.com/" + compare, compared_commits=chain,
                  total_commits=comparison["total_commits"], observed_pr_updated_at=pr.get("updated_at"),
                  timeline_edits=edits, timeline_checked=complete, changed_npm_hints=sorted(hints))
    ordered = bool(chain) and chain[-1]["sha"] == head and len(chain) == comparison["total_commits"]
    prev = parent
    for c in chain:
        ordered = ordered and c["parents"] == [prev]
        prev = c["sha"]
    if event:
        status = "opened_event" if ordered else "opened_event_with_ambiguous_parent"
        return dict(result, identity_verified=ordered, identity_status=status)
    # Without an opened event, reconstruct only an unedited, linear proposal observed
    # against its direct branch parent. Commit dates alone cannot establish its opening tip.
    preopening = all(utc(c["committed_at"]) <= utc(pr["created_at"]) for c in chain)
    unchanged = pr.get("updated_at") and utc(pr["updated_at"]) == utc(pr["created_at"])
    base_time = comparison["base_commit"]["commit"]["committer"]["date"]
    if (not errors and complete and not edits and unchanged and ordered and preopening and parent == base
            and utc(base_time) <= utc(pr["created_at"])):
        return dict(result, identity_verified=True, identity_status="reconstructed_linear_opening")
    return dict(result, identity_verified=False, identity_status="observed_pair_only")


def file_index(repo, revision, directory, api, errors):
    """Cache complete immutable inventories. Preserve available entries on partial walks."""
    cache = directory / "indexes" / (revision + ".json")
    def index_hash(files):
        content = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(content).hexdigest()

    def persist(files):
        store_json(cache, {"revision": revision, "tree": tree, "files": files, "sha256": index_hash(files)})

    if cache.exists():
        try:
            saved = json.loads(cache.read_bytes())
            if (saved["revision"] == revision and SHA.fullmatch(saved["tree"])
                    and saved["sha256"] == index_hash(saved["files"])):
                return saved["files"], True
        except (ValueError, KeyError, TypeError):
            pass  # Rebuild an older or damaged inventory from the pinned Git tree.
    commit = api(f"repos/{repo}/git/commits/{revision}")
    if commit["sha"] != revision:
        raise ValueError("Unexpected commit in Git database response")
    tree = commit["tree"]["sha"]
    url = f"repos/{repo}/git/trees/"
    files = {}

    def lookup(oid, suffix=""):
        node = api(url + oid + suffix)
        if node["sha"] != oid:
            raise ValueError("Unexpected Git tree")
        return node

    def record(path, entry):
        if entry["type"] == "blob" and PurePosixPath(path).name in NPM_FILES:
            files[path] = {"sha": entry["sha"], "mode": entry["mode"]}

    doc = attempt(errors, f"tree/{revision}", lookup, tree, "?recursive=1")
    for entry in (doc or {}).get("tree", []):
        record(entry["path"], entry)
    if doc is not None and not doc.get("truncated"):
        persist(files)
        return files, True
    complete = True
    stack = [(tree, "")]
    while stack:
        oid, prefix = stack.pop()
        node = attempt(errors, f"directory/{revision}/{prefix}", lookup, oid)
        if node is None:
            complete = False
            continue
        if node.get("truncated"):
            complete = False
            errors.append({"stage": f"directory/{revision}/{prefix}", "error": "Incomplete directory listing"})
        for entry in node["tree"]:
            path = prefix + entry["path"]
            if entry["type"] == "tree":
                stack.append((entry["sha"], path + "/"))
            else:
                record(path, entry)
    if complete:
        persist(files)
    return files, complete


def capture_blob(repo, directory, oid, api):
    if not SHA.fullmatch(oid):
        raise ValueError("Invalid blob identifier")
    dest = directory / "objects" / oid
    def matches(data):
        return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid
    if dest.exists():
        data = dest.read_bytes()
        if matches(data):
            return data, str(dest.relative_to(directory))
    result = api(f"repos/{repo}/git/blobs/{oid}")
    if result["sha"] != oid or result["encoding"] != "base64":
        raise ValueError("Unexpected Git blob response")
    data = base64.b64decode("".join(result["content"].split()), validate=True)
    if not matches(data):
        raise ValueError("Git blob integrity check failed")
    atomic_write(dest, data)
    return data, str(dest.relative_to(directory))


def capture_opening(repo: str, pr: dict, case_dir: Path, api) -> dict:
    """Shortlist without CI. needs_review never implies confirmed security intent or exposure."""
    directory = Path(case_dir)
    snapshot = directory / "first-observed-pr.json"
    if not snapshot.exists():
        store_json(snapshot, dict(pr, repo=repo, recorded_at=utc_now()))
    frozen = json.loads(snapshot.read_bytes())
    if frozen["repo"] != repo or frozen["number"] != pr["number"]:
        raise ValueError("Case directory belongs to a different PR")
    errors = []
    record = identity(repo, frozen, directory, api, errors)
    record.update(errors=errors, retry_needed=bool(errors))
    record.update(changed_components=[], changed_manifest_paths=[], component_names={}, artifacts=[],
                  ambiguous_shared_locks=[], manifest_locks={}, lock_context={}, locks={}, security_text_signal=bool(
                      SECURITY.search((frozen.get("title") or "") + " " + (frozen.get("body") or ""))))
    if not record["candidate_sha"]:
        record.update(screen="unresolved", reason="The first observation has no recoverable source pair.")
        store_json(directory / "opening-evidence.json", record)
        return record
    # GitHub's base repository exposes fork commits associated with the PR.
    revs = {"parent": record["parent_sha"], "candidate": record["candidate_sha"]}
    indexes, complete = {}, {}
    for side, revision in revs.items():
        result = (attempt(errors, f"{side}_inventory/{revision}", file_index, repo, revision, directory, api, errors)
                  if revision else None)
        indexes[side], complete[side] = result if result is not None else ({}, False)
    record["complete_inventory"] = complete
    before, after = indexes["parent"], indexes["candidate"]
    changed = set(record["changed_npm_hints"])
    for path in before.keys() | after.keys():
        if (path in before or complete["parent"]) and (path in after or complete["candidate"]):
            if before.get(path) != after.get(path):
                changed.add(path)
    manifests = sorted(p for p in changed if PurePosixPath(p).name == "package.json")
    locks = {p for p in changed if PurePosixPath(p).name in LOCKS}
    selected = set(manifests)
    components = {str(PurePosixPath(p).parent) for p in manifests}
    # A PR can introduce a nested lock for an existing workspace, or delete one
    # and leave the workspace under a shared lock. Archive both layouts.
    for path in sorted(set(manifests) | locks):
        manifest = path in manifests
        mapping = {}
        for side, index in indexes.items():
            covering = []
            if not manifest or path in index:
                for folder in PurePosixPath(path).parents:
                    covering = sorted(str(folder / name) for name in LOCKS if str(folder / name) in index)
                    if covering:
                        break
            locks.update(covering)
            mapping[side] = covering if covering or complete[side] else None
        record["manifest_locks" if manifest else "lock_context"][path] = mapping
    components.update(str(PurePosixPath(p).parent) for p in locks if p in changed)
    # If the path difference is incomplete, retain available lock bytes now even
    # when their role in the change cannot yet be inferred.
    if not all(complete.values()) and not changed:
        locks.update(p for p in before.keys() | after.keys() if PurePosixPath(p).name in LOCKS)
    selected.update(locks)
    selected.update(str(PurePosixPath(p).parent / "package.json") for p in locks)
    for path in sorted(locks):
        record["locks"][path] = {side: path in index if complete[side] or path in index else None
                                 for side, index in indexes.items()}
    record.update(changed_manifest_paths=manifests, changed_components=sorted(components))
    ambiguous = set()
    irregular = []
    for side, index in indexes.items():
        for path in sorted(selected & index.keys()):
            item = index[path]
            captured = attempt(errors, f"{side}_blob/{path}", capture_blob, repo, directory, item["sha"], api)
            if captured is None:
                continue
            data, archive = captured
            receipt = dict(side=side, revision=revs[side], path=path, git_blob_sha=item["sha"], mode=item["mode"],
                           sha256=hashlib.sha256(data).hexdigest(), file=archive,
                           source=f"https://api.github.com/repos/{repo}/git/blobs/{item['sha']}")
            record["artifacts"].append(receipt)
            try:
                doc = json.loads(data)
                if not isinstance(doc, dict) or item["mode"] not in {"100644","100755"}:
                    raise ValueError("Expected regular npm JSON file")
            except (ValueError, UnicodeError):
                irregular.append([side,path])
                continue
            if PurePosixPath(path).name == "package.json":
                component = str(PurePosixPath(path).parent)
                if isinstance(doc.get("name"),str):
                    record["component_names"].setdefault(component,{})[side] = doc["name"]
                if doc.get("workspaces"):
                    ambiguous.update(p for p in locks if p in changed and str(PurePosixPath(p).parent) == component)
            else:
                # v2/v3 workspace locks list local package entries outside node_modules.
                packages = doc.get("packages") or {}
                if not isinstance(packages, dict):
                    irregular.append([side, path])
                    continue
                if path in changed and any(k and "node_modules" not in k.split("/") for k in packages):
                    ambiguous.add(path)
    record["ambiguous_shared_locks"] = sorted(ambiguous)
    record["nonstandard_artifacts"] = irregular
    record["retry_needed"] = bool(errors) or not all(complete.values())
    if record["retry_needed"]:
        screen, reason = "unresolved", "Part of the opening evidence is unavailable; retained revisions and files will be retried."
    elif not record["identity_verified"]:
        screen, reason = "unresolved", "First observed pair archived; the original submitted revisions are unconfirmed."
    elif irregular:
        screen, reason = "unresolved", "The npm inputs include a symlink or nonstandard JSON and need review."
    elif not any(record["locks"][p]["parent"] for p in locks):
        screen, reason = "out_of_scope", "The opening change has no affected npm manifest or lock with a baseline npm lockfile."
    else:
        screen, reason = "needs_review", "Check documented security intent, contemporaneous advisory and affected indirect path."
    record.update(screen=screen, reason=reason)
    # Keep provisional revision evidence if a delayed opened event later proves a different pair.
    receipt = directory / "opening-history" / f"{revs['parent']}-{revs['candidate']}.json"
    if not receipt.exists():
        store_json(receipt, record)
    store_json(directory / "opening-evidence.json", record)
    return record
