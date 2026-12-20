# Copyright 2026 Digital Tsunami LLC
"""The false-positive report of refresh_blocklist.py --review.

Lists the most visited sites (Tranco, https://tranco-list.eu) that the other
lists block and UT1 doesn't. A name that says what it is gets "looks correct";
every other one gets "NEEDS REVIEW", for a person to decide. Nothing here
changes the blocklist: to keep a site open, add it to FIXED in
make_allowlist.py.
"""

import os
import re
import zipfile

import build_blocklist

TRANCO_URL = 'https://tranco-list.eu/top-1m.csv.zip'
TRANCO_ID_URL = 'https://tranco-list.eu/top-1m-id'
TOP = 10000

_OBVIOUS = {
    'adult': re.compile(
        r'sex|porn|xxx|xnxx|xnx|xvideo|xham|xh[a-z]|hentai|rule34|escort|'
        r'nude|naked|fuck|boob|milf|erot|camgirl|livecam|bokep|jav|antarvasna'
    ),
    'gambling': re.compile(
        r'bet|casino|poker|bingo|slot|lotto|jackpot|vegas|gambl'
    ),
}


def find(names, host):
    """The listed name that blocks `host`, or None."""
    labels = host.split('.')
    for i in range(len(labels) - 1):
        name = '.'.join(labels[i:])
        if name in names:
            return name
    return None


def flagged(names_by_source, hosts):
    """[(rank, host, [source ids], category)] for hosts only the other lists
    block."""
    ut1 = [names_by_source[s] for s in names_by_source if s.startswith('ut1-')]
    others = [
        s
        for s in build_blocklist.SOURCES
        if s['id'] in names_by_source and not s['id'].startswith('ut1-')
    ]
    rows = []
    for rank, host in enumerate(hosts, 1):
        hits = [s for s in others if find(names_by_source[s['id']], host)]
        if hits and not any(find(names, host) for names in ut1):
            rows.append(
                (rank, host, [s['id'] for s in hits], hits[0]['category'])
            )
    return rows


def verdict(host, category):
    if _OBVIOUS[category].search(host):
        return 'looks correct'
    return 'NEEDS REVIEW'


def render(rows, tranco_id):
    review = [r for r in rows if verdict(r[1], r[3]) == 'NEEDS REVIEW']
    lines = [
        '# Blocklist review: popular sites only the added lists block',
        '',
        f'Tranco list {tranco_id}, top {TOP:,}. UT1 alone blocks none of '
        'these.',
        '',
        f'{len(rows)} flagged, {len(review)} NEEDS REVIEW.',
        '',
        '| Rank | Site | Flagged by | Verdict |',
        '|---|---|---|---|',
    ]
    for rank, host, source_ids, category in rows:
        lines.append(
            f'| {rank} | {host} | {", ".join(source_ids)} | '
            f'{verdict(host, category)} |'
        )
    return '\n'.join(lines) + '\n'


def write(path, names_by_source, download_dir):
    zip_path = os.path.join(download_dir, 'tranco.zip')
    id_path = os.path.join(download_dir, 'tranco-id.txt')
    print(f'Downloading {TRANCO_URL}', flush=True)
    build_blocklist.download(TRANCO_URL, zip_path)
    build_blocklist.download(TRANCO_ID_URL, id_path)
    with zipfile.ZipFile(zip_path) as archive:
        with archive.open(archive.namelist()[0]) as f:
            hosts = [
                next(f).decode('utf-8').strip().split(',')[1]
                for _ in range(TOP)
            ]
    with open(id_path, encoding='utf-8') as f:
        tranco_id = f.read().strip()
    rows = flagged(names_by_source, hosts)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(render(rows, tranco_id))
    print(f'{len(rows)} popular sites to look through: {path}', flush=True)
