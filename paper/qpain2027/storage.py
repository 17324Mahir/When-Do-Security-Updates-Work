"""Small immutable release assets are the checkpoints for this collection."""
import gzip
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTOCOL = json.loads((HERE / 'protocol.json').read_text())
REPOSITORY = '17324Mahir/When-Do-Security-Updates-Work'
TAG = PROTOCOL['release_tag']
WORK = Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'qpain-network-work'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()


def pack(obj):
    return gzip.compress(encoded(obj), compresslevel=6, mtime=0)


def gh(args, payload=None):
    for attempt in range(6):
        try:
            cmd = subprocess.run(['gh', *args], input=payload, capture_output=True, timeout=120)
            if not cmd.returncode:
                return cmd.stdout
            message = cmd.stderr.decode(errors='replace')
        except subprocess.TimeoutExpired:
            message = 'GitHub request timeout'
        if any(t in message.lower() for t in ('rate limit', 'abuse', 'secondary', '502', '503', '504', 'timeout', 'temporarily', 'something went wrong', 'connection reset', 'connection refused', 'unexpected eof')) and attempt < 5:
            time.sleep(min(60, 8 * 2**attempt))
            continue
        raise RuntimeError(message[:600] or 'GitHub request failed')


def graphql(query, variables):
    result = json.loads(gh(['api', 'graphql', '--input', '-'], encoded(dict(query=query, variables=variables))))
    if result.get('errors') or not result.get('data'):
        raise RuntimeError('Incomplete GraphQL response')
    return result['data']


class Store:
    def __init__(self):
        WORK.mkdir(parents=True, exist_ok=True)
        endpoint = f'repos/{REPOSITORY}/releases/tags/{TAG}'
        try:
            release = json.loads(gh(['api', endpoint]))
        except RuntimeError as error:
            if '404' not in str(error) and 'not found' not in str(error).lower():
                raise
            gh(['release', 'create', TAG, '-R', REPOSITORY, '--target', os.environ['GITHUB_SHA'], '--prerelease',
                '--title', 'Network dependency security updates · evidence collection v1',
                '--notes', 'Historical public npm security proposals. Start with STATUS.md and cases.csv. The frozen search frame, screening checkpoints and compressed evidence bundles are included. Counts distinguish candidates, eligible projects and verified integration.'])
            release = json.loads(gh(['api', endpoint]))
        self.names = set(gh(['api','--paginate', f'repos/{REPOSITORY}/releases/{release["id"]}/assets?per_page=100', '--jq','.[].name']).decode().splitlines())

    def read(self, name):
        path = WORK / name
        gh(['release','download',TAG,'-R',REPOSITORY,'-p',name,'-D',str(WORK),'--clobber'])
        return path.read_bytes()

    def put(self, name, content, replace=False):
        if not replace and name in self.names:
            if self.read(name) != content:
                raise RuntimeError(f'Immutable asset differs: {name}')
            return
        path = WORK / name
        path.write_bytes(content)
        args = ['release','upload',TAG,'-R',REPOSITORY,str(path)]
        if replace:
            args.append('--clobber')
        gh(args)
        self.names.add(name)
