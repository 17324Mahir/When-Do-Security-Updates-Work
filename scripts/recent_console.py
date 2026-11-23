"""Cache a read-only GitHub API response and verify its source and digest on every read."""
import gzip
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from collect_repositories import utc_now


def read_github(folder, route, offline=False):
    target = folder / "response.gz"
    receipt = folder / "receipt.json"
    if not receipt.exists():
        if offline:
            raise FileNotFoundError(receipt)
        raw = subprocess.check_output(["gh", "api", "--allow-escape-sequences", route])
        folder.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
            bundle = Path(temp) / "response"
            bundle.mkdir()
            (bundle / target.name).write_bytes(gzip.compress(raw, mtime=0))
            (bundle / receipt.name).write_text(json.dumps({
                "url": "https://api.github.com/" + route,
                "retrieved_at": utc_now(),
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }, indent=2) + "\n")
            bundle.rename(folder)
    body = gzip.decompress(target.read_bytes())
    source = json.loads(receipt.read_bytes())
    if source["url"] != "https://api.github.com/" + route or source["sha256"] != hashlib.sha256(body).hexdigest():
        raise ValueError(f"Cached response failed verification at {folder}")
    return body
