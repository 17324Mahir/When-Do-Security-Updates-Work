"""Enumerate every new PR in a fixed public GitHub frame, independent of its CI."""
import json
import re
import subprocess
from collections import deque
from datetime import datetime
from urllib.parse import urlsplit

from collect_repositories import utc_now


class ApiError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = self.status_code = status


class DiscoveryIncomplete(RuntimeError):
    """The caller can retain observed rows but must not advance a whole-frame watermark."""
    def __init__(self, rows, completed_repos, errors):
        self.rows = rows
        self.completed_repos = sorted(completed_repos, key=str.casefold)
        self.errors = errors
        example = next(iter(errors.items()))
        super().__init__(f"Incomplete PR discovery in {len(errors)} repositories. {example[0]}: {example[1]}")


def _request(args, body=None, allow_partial=False):
    command = ["gh", "api", "--hostname", "github.com", *args]
    try:
        result = subprocess.run(command, input=body, capture_output=True, timeout=100)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ApiError(f"GitHub request unavailable: {exc}") from exc
    try:
        data = json.loads(result.stdout)
    except (ValueError, UnicodeDecodeError):
        data = None
    if result.returncode:
        if allow_partial and isinstance(data, dict) and data.get("data") and data.get("errors"):
            return data
        message = result.stderr.decode(errors="replace").strip()[:500]
        match = re.search(r"HTTP (\d{3})", message)
        raise ApiError(message or "GitHub request failed", int(match[1]) if match else None)
    if data is None:
        raise ApiError("GitHub returned no JSON response")
    return data


def api(path):
    """Read JSON from one relative GitHub REST API route."""
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or not parts.path.strip("/") or parts.path.lstrip("/").startswith("-"):
        raise ValueError("Expected a relative GitHub REST route")
    return _request(["--method", "GET", path.lstrip("/")])


def _query_batch(group):
    # Repository connections bypass the search index. Short first pages make empty
    # polls inexpensive, and opaque cursors handle any backlog after missed polls.
    fields = []
    for index, (repo, cursor) in enumerate(group):
        owner, name = repo.split("/")
        count = 25 if cursor else 5
        fields.append(f"""r{index}:repository(owner:{json.dumps(owner)},name:{json.dumps(name)}) {{
          nameWithOwner isPrivate
          pullRequests(first:{count}, after:{json.dumps(cursor)}, orderBy:{{field:CREATED_AT,direction:DESC}}) {{
            pageInfo {{ hasNextPage endCursor }}
            nodes {{ number url title body createdAt updatedAt lastEditedAt
              author {{ login }} headRefOid baseRefOid headRefName baseRefName headRepository {{ nameWithOwner }}
            }}
          }}
        }}""")
    query = "query ProspectiveOpenings {" + "\n".join(fields) + "}"
    return _request(["--method", "POST", "graphql", "--input", "-"],
                    json.dumps({"query": query}).encode(), allow_partial=True)


def _instant(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.utcoffset() is None:
        raise ValueError("Discovery timestamps must include a UTC offset")
    return stamp


def _record(repo, node, observed_at):
    return {
        "repo": repo, "number": node["number"], "url": node["url"], "title": node["title"],
        "body": node["body"], "created_at": node["createdAt"], "updated_at": node["updatedAt"],
        "last_edited_at": node["lastEditedAt"], "observed_at": observed_at,
        "user": (node["author"] or {}).get("login"), "head_repo": (node["headRepository"] or {}).get("nameWithOwner"),
        "head_sha": node["headRefOid"], "base_sha": node["baseRefOid"],
        "head_ref": node["headRefName"], "base_ref": node["baseRefName"],
    }


def _read_page(repo, page, rows, oldest, start, end, observed_at):
    if not page or page["nameWithOwner"].casefold() != repo.casefold() or page["isPrivate"]:
        raise ValueError("Frozen public repository unavailable or renamed")
    connection = page["pullRequests"]
    for node in connection["nodes"]:
        created = _instant(node["createdAt"])
        if oldest is not None and created > oldest:
            raise ValueError("Repository PR connection out of creation order")
        oldest = created
        if start <= created < end:
            key = (repo, node["number"])
            if key in rows:
                raise ValueError(f"PR repeated across pages: {repo}#{node['number']}")
            rows[key] = _record(repo, node, observed_at)
    info = connection["pageInfo"]
    if not info["hasNextPage"] or (oldest is not None and oldest < start):
        return oldest, None
    if not connection["nodes"] or not info["endCursor"]:
        raise ValueError("Invalid PR pagination cursor")
    return oldest, info["endCursor"]


def discover(repos, since, until):
    """Return openings in [since, until), sorted by time, repository and PR number.

    A sample spanning downtime can use the previous successful watermark as its
    lower bound. Re-reading a small overlap is safe if the caller deduplicates
    by repository and number and preserves first-observed evidence.
    """
    start, end = _instant(since), _instant(until)
    if end < start or not repos or len(set(repo.casefold() for repo in repos)) != len(repos):
        raise ValueError("Invalid discovery window or empty/duplicated repository frame")
    if any(not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) for repo in repos):
        raise ValueError("Invalid GitHub repository name")
    pending = deque((repo, None) for repo in repos)
    cursors = {repo: set() for repo in repos}
    oldest = {}
    rows, errors, complete = {}, {}, []
    while pending:
        group = [pending.popleft() for _ in range(min(15, len(pending)))]
        try:
            batch = _query_batch(group)
        except ApiError as exc:
            # Leave failed and unattempted repositories for the next poll. In
            # particular, do not continue hammering a rate-limited GitHub API.
            errors.update((repo, str(exc)) for repo, _ in group)
            errors.update((repo, "Poll interrupted by GitHub request failure") for repo, _ in pending)
            break
        observed_at = utc_now()
        graphql_errors = batch.get("errors", [])
        for idx, (repo, _) in enumerate(group):
            alias = f"r{idx}"
            message = next((e["message"] for e in graphql_errors
                            if not e.get("path") or e["path"][0] == alias), None)
            if message:
                errors[repo] = message
                continue
            try:
                page = (batch.get("data") or {}).get(alias)
                oldest[repo], cursor = _read_page(repo, page, rows, oldest.get(repo), start, end, observed_at)
                if cursor is None:
                    complete.append(repo)
                elif cursor in cursors[repo]:
                    raise ValueError("PR pagination cursor repeated")
                else:
                    cursors[repo].add(cursor)
                    pending.append((repo, cursor))
            except (KeyError, TypeError, ValueError) as exc:
                errors[repo] = str(exc)
    ordered = sorted(rows.values(), key=lambda row: (_instant(row["created_at"]), row["repo"].casefold(), row["number"]))
    if errors:
        raise DiscoveryIncomplete(ordered, complete, errors)
    return ordered
