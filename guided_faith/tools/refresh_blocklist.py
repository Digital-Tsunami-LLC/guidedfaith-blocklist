#!/usr/bin/env python3
# Copyright 2026 Digital Tsunami LLC
"""Refreshes the bundled blocklist from the newest source lists.

A required step of every browser update, before the build (see
guided_faith/docs/security_update_routine.md):

  vpython3 -I guided_faith/tools/refresh_blocklist.py

It downloads the lists in blocklist/build_blocklist.py (SOURCES: UT1 and one
more per category) from their official sites, takes out the names in
guided_faith/data/blocklist/allowlist.txt, merges the rest, checks the result,
encodes it in a temporary folder, and only then replaces
guided_faith/data/blocklist. It also updates what names the lists: BUILD.gn's
shard list, version.json (dates and counts) and the version in each list's
guided_faith/third_party/<credit>/README.chromium.

Nothing in the tree changes, and the exit code is 1, if
  - a list is empty, or a list or a category has over 5% fewer sites than
    last time,
  - a list is older than the one we have,
  - a well-known adult or gambling site is missing (MUST_BLOCK), or
  - an everyday site (MUST_ALLOW) or an allowlisted one would be blocked.

Rules of our own (such as the blocked search engines,
content_filter/blocked_search_engines.cc) are in the code, and this script
doesn't touch them.

--check downloads and checks, and changes nothing.
--review FILE also writes a report of popular sites that the other lists
  block and UT1 doesn't, for a person to look through.
--save-inputs FILE.zip is where the downloaded lists are kept: they are the
  source of the GPL-3.0 data we ship (guided_faith/docs/blocklist_sources.md).
  Without it, a refresh saves blocklist-inputs-DATE.zip in the current folder.
--publish-inputs DIR also writes them to DIR/DATE, one .txt.gz per list, for
  the sources folder of the public repo. Only when the refresh succeeds.
"""

import argparse
import datetime
import gzip
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'blocklist'))
import blocklist_review  # pylint: disable=wrong-import-position
import build_blocklist  # pylint: disable=wrong-import-position

GUIDED_FAITH = os.path.dirname(HERE)
DATA_DIR = os.path.join(GUIDED_FAITH, 'data', 'blocklist')
THIRD_PARTY = os.path.join(GUIDED_FAITH, 'third_party')
ALLOWLIST = os.path.join(DATA_DIR, 'allowlist.txt')
VERSION_FILE = 'version.json'
# GitHub refuses files over 100 MB.
MAX_PUBLISHED_BYTES = 90 * 1000 * 1000

MAX_SHRINK = 0.05
MUST_BLOCK = {
    'adult': ['pornhub.com', 'xvideos.com', 'xnxx.com', 'xhamster.com'],
    'gambling': ['bet365.com', 'pokerstars.com', '888casino.com'],
}
MUST_ALLOW = [
    'google.com',
    'youtube.com',
    'bing.com',
    'duckduckgo.com',
    'wikipedia.org',
    'amazon.com',
    'facebook.com',
    'microsoft.com',
    'blogspot.com',
    'guidedfaithbrowser.org',
    'dt.support',
    'biblegateway.com',
]


def match(entries, host):
    """The category bits of `host`, as the browser finds them: the host or
    any parent domain."""
    labels = host.split('.')
    bits = 0
    for i in range(len(labels) - 1):
        bits |= entries.get('.'.join(labels[i:]), 0)
    return bits


def list_problems(name, new, old):
    """Problems with one list, or one category, compared to last time."""
    count, old_count = new['domains'], old['domains']
    if not count:
        return [f'{name}: the list is empty']
    if count < old_count * (1 - MAX_SHRINK):
        return [
            f'{name}: {count:,} sites, over {MAX_SHRINK:.0%} fewer than last '
            f'time ({old_count:,})'
        ]
    return []


def find_problems(entries, new, old, allowlist):
    """Reasons not to use the new lists. `new` and `old`: category ->
    {'domains', 'sources': {id: {'date', 'domains'}}}."""
    problems = []
    nothing = {'domains': 0, 'date': ''}
    for category, bit in build_blocklist.CATEGORIES.items():
        sources = new[category]['sources']
        old_sources = old[category]['sources']
        for source_id, source in sources.items():
            # A list we didn't have before can only be checked for names.
            was = old_sources.get(source_id, nothing)
            problems += list_problems(source_id, source, was)
            if source['date'] < was['date']:
                problems.append(
                    f'{source_id}: dated {source["date"]}, older than ours '
                    f'({was["date"]})'
                )
        # Switching a list off in SOURCES makes its category shrink on purpose.
        was = old[category] if set(old_sources) <= set(sources) else nothing
        problems += list_problems(category, new[category], was)
        for host in MUST_BLOCK[category]:
            if not match(entries, host) & bit:
                problems.append(f'{category}: {host} is missing')
    for host in MUST_ALLOW:
        if match(entries, host):
            problems.append(f'{host} is listed and would be blocked')
    for name, host in build_blocklist.listed_subdomains(entries, allowlist):
        problems.append(f'{name} would be blocked: {host} is in the allowlist')
    for host in allowlist:
        host = host.removeprefix('*.')
        if match(entries, host) or match(entries, 'www.' + host):
            problems.append(f'{host} is in the allowlist and would be blocked')
    return problems


def old_categories(version):
    """version.json's categories. Until 2026-12-17 it had UT1 only, without
    'sources'."""
    categories = version['categories']
    for name, category in categories.items():
        category.setdefault(
            'sources',
            {
                'ut1-' + name: {
                    'date': category.get('date', ''),
                    'domains': category['domains'],
                }
            },
        )
    return categories


def replace_once(text, pattern, replacement, path):
    text, count = re.subn(pattern, lambda _: replacement, text, flags=re.S)
    if count != 1:
        raise RuntimeError(f'{path}: {count} matches for {pattern!r}')
    return text


def read_text(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def write_text(path, text):
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def save_inputs(path, source_ids, downloads):
    """Keeps the downloaded lists in a zip."""
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for source_id in source_ids:
            name = source_id + '.txt'
            archive.write(os.path.join(downloads, name), name)
    print(f'Saved the downloaded lists: {path}')


def compress_inputs(out_dir, source_ids, downloads):
    """Writes each downloaded list to `out_dir` as .txt.gz, without its path
    or time. Raises if one is too large for the public repo."""
    os.makedirs(out_dir, exist_ok=True)
    for source_id in source_ids:
        path = os.path.join(out_dir, source_id + '.txt.gz')
        with (
            open(os.path.join(downloads, source_id + '.txt'), 'rb') as src,
            open(path, 'wb') as raw,
            gzip.GzipFile('', 'wb', 9, raw, mtime=0) as dst,
        ):
            shutil.copyfileobj(src, dst)
        if os.path.getsize(path) > MAX_PUBLISHED_BYTES:
            raise RuntimeError(f'{path}: too large for the public repo')


def install(staging, version):
    """Replaces the checked-in list with the one in `staging`."""
    shards = sorted(f for f in os.listdir(staging) if f.endswith('.dafsa'))
    # Both edits are worked out first, so a mismatch changes nothing.
    gn_path = os.path.join(DATA_DIR, 'BUILD.gn')
    lines = ''.join(f'    "{name}",\n' for name in ['index.json'] + shards)
    gn = replace_once(
        read_text(gn_path),
        r'  sources = \[\n.*?  \]\n',
        f'  sources = [\n{lines}  ]\n',
        gn_path,
    )
    versions = {}
    dates = {}
    for source in build_blocklist.SOURCES:
        used = version['categories'][source['category']]['sources']
        if source['id'] in used:
            credit = source['credit']
            entry = used[source['id']]
            versions[credit] = max(versions.get(credit, ''), entry['version'])
            dates[credit] = max(dates.get(credit, ''), entry['date'])
    readmes = {}
    for credit, date in dates.items():
        path = os.path.join(THIRD_PARTY, credit, 'README.chromium')
        readme = read_text(path)
        for field, value in (('Version', versions[credit]), ('Date', date)):
            readme = replace_once(
                readme, rf'(?<=\n){field}: [0-9.-]+', f'{field}: {value}', path
            )
        readmes[path] = readme

    for name in os.listdir(DATA_DIR):
        if name.endswith('.dafsa'):
            os.remove(os.path.join(DATA_DIR, name))
    for name in ['index.json', build_blocklist.INDEX_HASH_FILE] + shards:
        shutil.copyfile(
            os.path.join(staging, name), os.path.join(DATA_DIR, name)
        )
    write_text(
        os.path.join(DATA_DIR, VERSION_FILE),
        json.dumps(version, indent=1) + '\n',
    )
    write_text(gn_path, gn)
    for path, readme in readmes.items():
        write_text(path, readme)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument(
        '--check',
        action='store_true',
        help='download and check only; change nothing',
    )
    parser.add_argument('--review', metavar='FILE', help='write the report')
    parser.add_argument(
        '--save-inputs',
        metavar='FILE.zip',
        help='where to keep the downloaded lists',
    )
    parser.add_argument(
        '--publish-inputs',
        metavar='DIR',
        help='also write them to DIR/DATE for the public repo',
    )
    parser.add_argument('--jobs', type=int, default=8)
    args = parser.parse_args()

    old = json.loads(read_text(os.path.join(DATA_DIR, VERSION_FILE)))
    old_by_category = old_categories(old)
    allowlist = build_blocklist.read_allowlist(ALLOWLIST)

    with tempfile.TemporaryDirectory(prefix='gf-blocklist-') as temp:
        downloads = os.path.join(temp, 'downloads')
        staging = os.path.join(temp, 'staging')
        os.mkdir(downloads)
        stats = {'dropped_invalid': 0, 'dropped_redundant': 0}
        names = {}
        sources = []
        categories = {
            category: {'domains': 0, 'sources': {}}
            for category in build_blocklist.CATEGORIES
        }
        for source in build_blocklist.SOURCES:
            if not source['enabled']:
                print(f'{source["id"]}: switched off')
                continue
            got = build_blocklist.fetch_source(source, downloads)
            names[source['id']] = build_blocklist.read_list(got['path'], stats)
            info = {key: got[key] for key in ('url', 'date', 'version')}
            sources.append(
                {'id': source['id'], 'category': source['category'], **info}
            )
            categories[source['category']]['sources'][source['id']] = {
                **info,
                'domains': len(names[source['id']]),
            }

        removed = build_blocklist.remove_allowlisted(names, allowlist)
        print(f'Allowlist: {len(allowlist)} names, {len(removed)} removed')
        for name, source_id, host in removed:
            print(f'  {name} removed from {source_id} (allowlist: {host})')
        entries = build_blocklist.merge(names)
        for category, bit in build_blocklist.CATEGORIES.items():
            categories[category]['domains'] = sum(
                1 for bits in entries.values() if bits & bit
            )
        build_blocklist.drop_redundant(entries, stats)
        version = {
            'refreshed': datetime.date.today().isoformat(),
            'categories': categories,
            'allowlist': {
                'names': len(allowlist),
                'removed': [
                    {'name': name, 'source': source_id, 'for': host}
                    for name, source_id, host in removed
                ],
            },
            'entries': len(entries),
        }

        for category, now in categories.items():
            was = old_by_category[category]
            print(
                f'{category}: {was["domains"]:,} -> {now["domains"]:,}, '
                f'{now["domains"] - was["domains"]:+,}'
            )
            for source_id, source in now['sources'].items():
                before = was['sources'].get(source_id)
                before = f'{before["domains"]:,}' if before else 'new'
                print(
                    f'  {source_id}: {before} -> {source["domains"]:,} '
                    f'(version {source["version"]})'
                )
        print(
            f'in the browser: {old["entries"]:,} -> {len(entries):,} (dropped '
            f'{stats["dropped_invalid"]:,} invalid, '
            f'{stats["dropped_redundant"]:,} already covered)',
            flush=True,
        )
        today = version['refreshed']
        inputs_zip = args.save_inputs
        if not inputs_zip and not args.check:
            inputs_zip = f'blocklist-inputs-{today}.zip'
        if inputs_zip:
            save_inputs(inputs_zip, names, downloads)
        if args.review:
            blocklist_review.write(args.review, names, downloads)

        problems = find_problems(
            entries, categories, old_by_category, allowlist
        )
        if problems:
            print('REFUSED, nothing changed:')
            for problem in problems:
                print(f'  {problem}')
            return 1
        print('All checks passed.', flush=True)
        if args.check:
            return 0
        if args.publish_inputs:
            # First, so that a failure here leaves the old list in place.
            out_dir = os.path.join(args.publish_inputs, today)
            compress_inputs(out_dir, names, downloads)
            print(f'For the public repo: {out_dir}')
        build_blocklist.build(
            entries,
            build_blocklist.DEFAULT_SHARD_SIZE,
            args.jobs,
            staging,
            sources,
        )
        install(staging, version)
    print('Updated guided_faith/data/blocklist. Next: build, then the tests.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
