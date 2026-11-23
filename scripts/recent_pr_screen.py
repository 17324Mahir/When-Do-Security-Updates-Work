"""Repeat the two status-blind title searches across the original 30 repositories."""
import argparse
import csv
import hashlib
import json
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from collect_repositories import ROOT, TLS, utc_now, write_csv

OUT = ROOT / 'data/recent_round/screen'
DATES = '2026-08-24..2026-11-22'
TERMS = ('security', 'vulnerability')


def groups(repos):
    group = []
    for repo in repos:
        if len(group) == 5:
            yield group
            group = []
        group.append(repo)
    if group:
        yield group


def page(url, dest, offline):
    if not dest.exists():
        if offline:
            raise FileNotFoundError(dest)
        for attempt in range(5):
            try:
                with urlopen(Request(url, headers={'User-Agent': 'npm-remediation-pilot',
                                                   'Accept': 'application/vnd.github+json'}), context=TLS, timeout=35) as f:
                    data = f.read()
                break
            except HTTPError as exc:
                if exc.code not in {403, 429, 502, 503} or attempt == 4:
                    raise
                delay = int(exc.headers.get('Retry-After', 0)) or int(exc.headers.get('X-RateLimit-Reset', 0))-int(time.time())+1
                time.sleep(min(60, max(7, delay)))
        doc = json.loads(data)
        hits = [{k: item[k] for k in ('id','title','html_url','repository_url','number','state','created_at','updated_at','closed_at')}
                for item in doc['items'] if 'pull_request' in item]
        selected = dict(total_count=doc['total_count'], incomplete_results=doc['incomplete_results'], items=hits)
        raw = json.dumps(selected, sort_keys=True, separators=(',',':')).encode()
        record = dict(url=url, captured_at=utc_now(), response_sha256=hashlib.sha256(data).hexdigest(),
                      projection_sha256=hashlib.sha256(raw).hexdigest(), data=selected)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(record, indent=2)+'\n')
    record = json.loads(dest.read_bytes())
    canonical = json.dumps(record['data'], sort_keys=True, separators=(',',':')).encode()
    if record['url'] != url or record['projection_sha256'] != hashlib.sha256(canonical).hexdigest():
        raise ValueError(f'Search evidence mismatch for {dest}')
    return record['data']


def main(offline):
    with (ROOT/'data/audit/cohort.csv').open() as f:
        repos = [r['repo_id'] for r in csv.DictReader(f)]
    queries, unique = [], {}
    for group_no, group in enumerate(groups(repos), 1):
        for term in TERMS:
            q = ' '.join([term, 'in:title', 'is:pr', 'created:'+DATES, *['repo:'+repo for repo in group]])
            hits, index, total, incomplete, error = set(), 1, None, False, ''
            while True:
                url = 'https://api.github.com/search/issues?' + urlencode(dict(q=q, sort='created', order='asc', per_page=100, page=index))
                try:
                    data = page(url,OUT/'responses'/f'{group_no}-{term}-{index}.json',offline)
                except (OSError,ValueError) as exc:
                    error = str(exc)
                    break
                total = data['total_count']
                incomplete |= data['incomplete_results']
                for item in data['items']:
                    repo = item['repository_url'].split('/repos/')[-1]
                    assert repo.lower() in {r.lower() for r in group}
                    hits.add(item['id'])
                    row = unique.setdefault(item['id'], dict(repo_id=repo,pr=item['number'],created_at=item['created_at'],
                        title=item['title'],pr_url=item['html_url'],terms=set()))
                    row['terms'].add(term)
                if index >= 10 or index*100 >= total:
                    break
                index += 1
            queries.append(dict(group=group_no, repos='|'.join(group),query=q,
                                total=total, captured=len(hits),complete=str(not error and not incomplete and len(hits)==total).lower(),
                                error=error))
            print(group_no,term,len(hits),error,flush=True)
    leads=sorted(unique.values(),key=lambda r:(r['repo_id'],r['pr']))
    for r in leads:
        r['terms']='|'.join(sorted(r['terms']))
    write_csv(OUT/'queries.csv', list(queries[0]), queries)
    write_csv(OUT/'leads.csv', ['repo_id','pr','created_at','title','pr_url','terms'], leads)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    main(parser.parse_args().offline)
