"""Build historical npm registry responses for metadata requested in offline checkout replays."""
import argparse
import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from collect_repositories import TLS, utc_now

RAW = ROOT / "data/raw/npm/replay_peer_metadata"
CASES = {"checkout-1698", "checkout-1699", "checkout-1700", "checkout-1702"}
# Earliest candidate of the four. Each result uses the same frozen metadata response
# so concurrent arms can safely share one content-addressed npm cache.
CUTOFF = "2024-04-23T17:04:36.000Z"
NAMES = ("eslint", "@typescript-eslint/eslint-plugin", "@typescript-eslint/parser")
FIELDS = ("name", "version", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
          "peerDependenciesMeta", "bundleDependencies", "bundledDependencies", "bin", "engines", "os", "cpu",
          "libc", "dist", "hasInstallScript", "scripts", "directories", "_hasShrinkwrap")
NODE = r"""
const fs = require('node:fs')
const path = require('node:path')
const [lib, cache, url, timestamp] = process.argv.slice(1)
const cacache = require(path.join(lib, 'cacache'))
const bucket = require(path.join(lib,'cacache/lib/entry-index.js')).bucketPath
const content = require(path.join(lib,'cacache/lib/content/path.js'))
const key = 'make-fetch-happen:request-cache:' + url
const blob = fs.readFileSync(0)
const now = Date.parse(timestamp)
Date.now = () => now
async function run() {
  let integrity
  for (const accept of ['application/json','application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*']) {
    const metadata = {time:now,url,reqHeaders:{accept},resHeaders:{
      'cache-control':'public, max-age=300','content-type':'application/json',
      date:new Date(now).toUTCString(),vary:'accept'}, options:{compress:true}}
    integrity = await cacache.put(cache,key,blob,{metadata})
  }
  process.stdout.write(JSON.stringify([bucket(cache,key),content(cache,integrity)]))
}
run().catch(err => { console.error(err);process.exitCode=1 })
"""


def source_url(name):
    return "https://registry.npmjs.org/" + name.replace("/", "%2f")


def source(name):
    directory = RAW / name.replace("/", "--")
    if not directory.exists():
        req = Request(source_url(name), headers={"Accept": "application/json",
                     "Accept-Encoding": "gzip", "User-Agent": "thesis-npm-pilot"})
        with urlopen(req, context=TLS, timeout=65) as response:
            encoding = response.headers.get("Content-Encoding")
            data = response.read()
        blob = data if encoding == "gzip" else gzip.compress(data, mtime=0)
        receipt = dict(url=source_url(name), collected_at=utc_now(), http_status=200, response_encoding=encoding,
                       stored_sha256=hashlib.sha256(blob).hexdigest(), size=len(blob))
        directory.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            bundle = Path(tmp)/"source"
            bundle.mkdir()
            (bundle/"source.json.gz").write_bytes(blob)
            (bundle/"receipt.json").write_text(json.dumps(receipt, indent=2)+"\n")
            bundle.rename(directory)
    receipt = json.loads((directory/"receipt.json").read_bytes())
    blob = (directory/"source.json.gz").read_bytes()
    if receipt["url"] != source_url(name) or hashlib.sha256(blob).hexdigest() != receipt["stored_sha256"]:
        raise ValueError("npm metadata source failed integrity verification")
    return json.loads(gzip.decompress(blob))


def utc(stamp):
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)


def asof(name):
    pack = source(name)
    if pack["name"] != name:
        raise ValueError("Registry package identity mismatch")
    versions, times = {}, {}
    cutoff = utc(CUTOFF)
    for version, manifest in pack["versions"].items():
        released = pack["time"].get(version)
        if not released or utc(released) > cutoff:
            continue
        if manifest["name"] != name or manifest["version"] != version:
            raise ValueError("npm version metadata identity mismatch")
        versions[version] = {k:manifest[k] for k in FIELDS if k in manifest}
        times[version] = released
    if not versions:
        raise ValueError(f"No versions released by {CUTOFF} for {name}")
    # Dist-tags and deprecations mutate after publication. Their historical state
    # is unknown. The checkout peer requests resolve explicit semver ranges.
    return json.dumps({"name":name,"versions":versions,"time":times,"dist-tags":{}},
                      ensure_ascii=False, sort_keys=True, separators=(",",":")).encode()


def peer_files(case_id, work):
    """Return transferable content AND index paths under work/cache for the four selected PRs."""
    if case_id not in CASES:
        return []
    work = Path(work)
    source_cache = work / "cache/_cacache"
    npm = shutil.which("npm")
    if not npm:
        raise ValueError("A trusted local npm CLI is required")
    lib = Path(npm).resolve().parents[1] / "node_modules"
    paths = []
    for name in NAMES:
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp)
            cp = subprocess.run(["node","-e",NODE,str(lib),str(staged),source_url(name),CUTOFF],
                                input=asof(name), stdout=subprocess.PIPE, check=True)
            for src in map(Path,json.loads(cp.stdout)):
                dest = source_cache / src.relative_to(staged)
                dest.parent.mkdir(parents=True, exist_ok=True)
                data = src.read_bytes()
                if not dest.exists() or dest.read_bytes() != data:
                    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
                        f.write(data)
                    Path(f.name).replace(dest)
                paths.append(dest)
    return paths


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case_id",choices=sorted(CASES))
    parser.add_argument("work",type=Path)
    args=parser.parse_args()
    for path in peer_files(args.case_id,args.work):
        print(path.relative_to(args.work))
