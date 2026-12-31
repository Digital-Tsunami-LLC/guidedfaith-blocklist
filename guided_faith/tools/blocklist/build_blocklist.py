#!/usr/bin/env python3
# Copyright 2026 Digital Tsunami LLC
"""Builds the Guided Faith blocklist shards (DAFSA) from the source lists.

Offline code: the build never runs it on the real lists. refresh_blocklist.py
downloads them, merges them and calls build(); the output is checked in under
//guided_faith/data/blocklist. The build does run this file with --input-list
on a small fixture list to make the shards the tests use.

The lists (SOURCES below), their licences and why they were chosen:
guided_faith/docs/blocklist_sources.md. The merged shards are an adaptation
of all of them, under GPL-3.0.

Output (in --out-dir):
  shard_NN.dafsa  make_dafsa.py byte graphs of reversed host names. Each
                  name's value is a category bit mask (1 adult, 2 gambling).
  index.json      Shard files, their first/last reversed name, SHA-256 and
                  entry counts, plus where the lists came from.
  index.sha256    SHA-256 of index.json (hex). The build compiles it into
                  the browser, which refuses (fails closed on) any other
                  index.json.

A lookup reverses each label suffix of a host, finds the one shard whose
[first, last] range holds it and looks it up there. Shards are contiguous
ranges of the sorted reversed names.

Usage (run with -I):
  python3 -I build_blocklist.py --input-list fixture.txt --shard-size 8 \\
      --out-dir <dir>
"""

import argparse
import datetime
import hashlib
import ipaddress
import json
import multiprocessing
import os
import re
import shutil
import sys
import tarfile
import time
import urllib.request

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, os.path.join(SRC, 'net', 'tools', 'dafsa'))
import make_dafsa  # pylint: disable=wrong-import-position

# Category name -> bit in each entry's value. Values must stay in 0-7
# (make_dafsa); keep in sync with guided_faith::content_filter::Category.
CATEGORIES = {'adult': 1, 'gambling': 2}
INDEX_FORMAT = 1
INDEX_HASH_FILE = 'index.sha256'

# The source lists. 'id' names the list in version.json and its credit in
# //guided_faith/third_party/<credit>. To stop using a list, set 'enabled' to
# False and refresh. Licences: guided_faith/docs/blocklist_sources.md (read it
# before adding a list).
UT1_URL = 'https://dsi.ut-capitole.fr/blacklists/download/'
SOURCES = [
    {
        'id': 'ut1-adult',
        'category': 'adult',
        'credit': 'ut1',
        'url': UT1_URL + 'adult.tar.gz',
        'member': 'adult/domains',
        'enabled': True,
    },
    {
        'id': 'oisd-nsfw',
        'category': 'adult',
        'credit': 'oisd',
        'url': 'https://nsfw.oisd.nl/domainswild2',
        'enabled': True,
    },
    {
        'id': 'ut1-gambling',
        'category': 'gambling',
        'credit': 'ut1',
        'url': UT1_URL + 'gambling.tar.gz',
        'member': 'gambling/domains',
        'enabled': True,
    },
    {
        # Medium, not full: the full list has many ordinary names that only
        # contain "bet"; see blocklist_sources.md.
        'id': 'hagezi-gambling',
        'category': 'gambling',
        'credit': 'hagezi',
        'url': 'https://raw.githubusercontent.com/hagezi/dns-blocklists/'
        'main/wildcard/gambling.medium-onlydomains.txt',
        'enabled': True,
    },
]
LICENSE = (
    'GPL-3.0 (adapted from UT1, OISD and HaGeZi, see '
    '//guided_faith/docs/blocklist_sources.md)'
)
# make_dafsa link offsets are 21 bits; one graph fails at ~500k names.
DEFAULT_SHARD_SIZE = 200000

# Looser than RFC 1123: GURL accepts (and sites use) labels that start or
# end with '-' or contain '_'.
_LABEL_RE = re.compile(r'^[a-z0-9_-]{1,63}$')


def download(url, path):
    req = urllib.request.Request(
        url, headers={'User-Agent': 'guided-faith-blocklist'}
    )
    with (
        urllib.request.urlopen(req, timeout=300) as resp,
        open(path, 'wb') as f,
    ):
        while chunk := resp.read(1 << 20):
            f.write(chunk)


def fetch_source(source, download_dir):
    """Downloads one list. Returns {'path', 'url', 'date', 'version'}."""
    url = source['url']
    print(f'Downloading {url}', flush=True)
    path = os.path.join(download_dir, source['id'] + '.txt')
    if 'member' not in source:
        download(url, path)
        return {'path': path, 'url': url, **read_header(path)}
    # UT1: a tarball with one file we want.
    tar_path = os.path.join(download_dir, source['id'] + '.tar.gz')
    download(url, tar_path)
    with tarfile.open(tar_path, 'r:gz') as tar:
        member = tar.getmember(source['member'])
        if not member.isfile():
            raise RuntimeError(f'{member.name} is not a file')
        with tar.extractfile(member) as src, open(path, 'wb') as dst:
            shutil.copyfileobj(src, dst)
        date = time.strftime('%Y-%m-%d', time.gmtime(member.mtime))
    return {'path': path, 'url': url, 'date': date, 'version': date}


def read_header(path):
    """The date and version in a list's leading comments. Raises if they are
    missing, or if the list doesn't have as many names as it says (cut off)."""
    fields = {}
    names = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.startswith('#'):
                key, _, value = line[1:].partition(':')
                fields.setdefault(key.strip().lower(), value.strip())
            elif line.strip():
                names += 1
    stated = fields.get('entries') or fields.get('number of entries')
    if not stated or int(stated) != names:
        raise RuntimeError(f'{path}: {names} names, but it says {stated}')
    modified = fields['last modified']
    try:
        date = datetime.datetime.fromisoformat(modified)
    except ValueError:
        date = datetime.datetime.strptime(modified, '%d %b %Y %H:%M UTC')
    return {
        'date': date.date().isoformat(),
        'version': fields['version'],
    }


def clean_line(raw):
    """One list line without comments, a hosts-file address ("0.0.0.0 name")
    or a leading "*."."""
    words = raw.split('#', 1)[0].split()
    if len(words) > 1 and words[0] in ('0.0.0.0', '127.0.0.1', '::', '::1'):
        words = words[1:]
    return words[0].removeprefix('*.') if len(words) == 1 else ' '.join(words)


def normalize(raw):
    """Returns the canonical host for one list line, or None to drop it.

    Matches what GURL gives the browser: lowercase ASCII (IDNA for
    non-ASCII), no trailing dot, IPv4 in dotted-decimal form.
    """
    name = raw.strip().lower().rstrip('.')
    if not name or name.startswith('#'):
        return None
    try:
        ip = ipaddress.ip_address(name)
        # GURL brackets IPv6 hosts; the lists have none, so drop them.
        return str(ip) if ip.version == 4 else None
    except ValueError:
        pass
    if not name.isascii():
        try:
            name = name.encode('idna').decode('ascii')
        except UnicodeError:
            return None
    if len(name) > 253:
        return None
    labels = name.split('.')
    if len(labels) < 2 or not all(_LABEL_RE.match(l) for l in labels):
        return None
    # An all-numeric name that isn't a valid IPv4 address can't be a host.
    if all(l.isdigit() for l in labels):
        return None
    return name


def read_list(path, stats):
    """The valid names in a list, as a set."""
    names = set()
    with open(path, 'rb') as f:
        for raw in f:
            line = clean_line(raw.decode('utf-8', errors='replace'))
            if not line:
                continue
            name = normalize(line)
            if name is None or name == '0.0.0.0':
                stats['dropped_invalid'] += 1
            else:
                names.add(name)
    return names


def merge(names_by_source):
    """{source id: names} -> {name: category bits}."""
    entries = {}
    for source in SOURCES:
        bit = CATEGORIES[source['category']]
        for name in names_by_source.get(source['id'], ()):
            entries[name] = entries.get(name, 0) | bit
    return entries


def read_allowlist(path):
    """allowlist.txt: one host per line, "# why" after it. "*.host" also
    covers every subdomain of the host. Returns the lines' hosts."""
    hosts = []
    with open(path, encoding='utf-8') as f:
        for line in f:
            host = line.split('#', 1)[0].strip()
            if not host:
                continue
            name = host.removeprefix('*.')
            if normalize(name) != name:
                raise ValueError(f'{path}: bad host {host!r}')
            hosts.append(host)
    return hosts


def listed_subdomains(names, hosts):
    """[(name, host)]: the names that are subdomains of a "*.host"."""
    wide = tuple(host[1:] for host in hosts if host.startswith('*.'))
    if not wide:
        return []
    return [
        (name, next(w[1:] for w in wide if name.endswith(w)))
        for name in sorted(n for n in names if n.endswith(wide))
    ]


def remove_allowlisted(names_by_source, hosts):
    """Removes every name that would block an allowlisted host or its www.
    name: the host itself and its parent domains. A listed subdomain of an
    allowlisted host stays listed, unless the allowlist has "*.host". Returns
    [(name, source id, host)]."""
    removed = []
    seen = set()
    for source_id, names in names_by_source.items():
        for name, host in listed_subdomains(names, hosts):
            seen.add((name, source_id))
            removed.append((name, source_id, host))
    for host in hosts:
        host = host.removeprefix('*.')
        labels = host.split('.')
        blockers = ['www.' + host]
        blockers += ['.'.join(labels[i:]) for i in range(len(labels) - 1)]
        for source_id, names in names_by_source.items():
            for name in blockers:
                if name in names and (name, source_id) not in seen:
                    seen.add((name, source_id))
                    removed.append((name, source_id, host))
    for name, source_id, _ in removed:
        names_by_source[source_id].discard(name)
    return removed


def read_fixture(path, entries, stats):
    """Fixture format: "host category[,category]" per line."""
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            host, cats = line.split()
            name = normalize(host)
            if name is None:
                raise ValueError(f'invalid fixture host: {host}')
            bits = 0
            for c in cats.split(','):
                bits |= CATEGORIES[c]
            entries[name] = entries.get(name, 0) | bits


def drop_redundant(entries, stats):
    """Drops names covered by a listed parent with the same categories.

    Suffix matching blocks every subdomain of a listed name, so these add
    nothing. A child with a category its parent lacks is kept.
    """
    for name in list(entries):
        try:
            ipaddress.ip_address(name)
            continue
        except ValueError:
            pass
        bits = entries[name]
        labels = name.split('.')
        for i in range(1, len(labels) - 1):
            parent = '.'.join(labels[i:])
            if (entries.get(parent, 0) & bits) == bits:
                del entries[name]
                stats['dropped_redundant'] += 1
                break


def encode_shard(words):
    """make_dafsa.words_to_cxx without the C++ text: the graph bytes."""
    sys.setrecursionlimit(100000)
    dafsa = make_dafsa.to_dafsa(words)
    for fun in (
        make_dafsa.reverse,
        make_dafsa.join_suffixes,
        make_dafsa.reverse,
        make_dafsa.join_suffixes,
        make_dafsa.join_labels,
    ):
        dafsa = fun(dafsa)
    return bytes(make_dafsa.encode(dafsa))


def build(entries, shard_size, jobs, out_dir, sources):
    keys = sorted(name[::-1] for name in entries)
    chunks = [keys[i : i + shard_size] for i in range(0, len(keys), shard_size)]
    words = [[k + str(entries[k[::-1]]) for k in chunk] for chunk in chunks]
    print(
        f'Encoding {len(keys):,} names in {len(chunks)} shards ({jobs} jobs)',
        flush=True,
    )
    if jobs > 1 and len(chunks) > 1:
        with multiprocessing.Pool(min(jobs, len(chunks))) as pool:
            graphs = pool.map(encode_shard, words)
    else:
        graphs = [encode_shard(w) for w in words]

    os.makedirs(out_dir, exist_ok=True)
    # Remove shards from an earlier run with more shards.
    for f in os.listdir(out_dir):
        if re.fullmatch(r'shard_\d+\.dafsa', f):
            os.remove(os.path.join(out_dir, f))
    shards = []
    for i, (chunk, graph) in enumerate(zip(chunks, graphs)):
        file_name = f'shard_{i:02d}.dafsa'
        with open(os.path.join(out_dir, file_name), 'wb') as f:
            f.write(graph)
        shards.append(
            {
                'file': file_name,
                'first': chunk[0],
                'last': chunk[-1],
                'entries': len(chunk),
                'bytes': len(graph),
                'sha256': hashlib.sha256(graph).hexdigest(),
            }
        )
    index = {
        'format': INDEX_FORMAT,
        'license': LICENSE,
        'sources': sources,
        'categories': CATEGORIES,
        'entries': len(keys),
        'shards': shards,
    }
    index_path = os.path.join(out_dir, 'index.json')
    with open(index_path, 'w', newline='\n') as f:
        json.dump(index, f, indent=1, sort_keys=True)
        f.write('\n')
    # The browser checks index.json against this hash, built into the program
    # (make_index_hash_header.py), and each shard against index.json.
    with open(index_path, 'rb') as f:
        index_hash = hashlib.sha256(f.read()).hexdigest()
    hash_path = os.path.join(out_dir, INDEX_HASH_FILE)
    with open(hash_path, 'w', newline='\n') as f:
        f.write(index_hash + '\n')
    total = sum(s['bytes'] for s in shards)
    print(f'Wrote {len(shards)} shards, {total / 2**20:.2f} MB, to {out_dir}')


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--input-list', required=True, help='fixture list')
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--shard-size', type=int, default=DEFAULT_SHARD_SIZE)
    parser.add_argument('--jobs', type=int, default=8)
    args = parser.parse_args()

    stats = {'dropped_invalid': 0, 'dropped_redundant': 0}
    entries = {}
    read_fixture(args.input_list, entries, stats)
    drop_redundant(entries, stats)
    build(
        entries,
        args.shard_size,
        args.jobs,
        args.out_dir,
        [{'category': 'fixture', 'url': 'test data'}],
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
