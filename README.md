# Guided Faith blocklist

This is the blocklist data used by the Guided Faith browser (Digital Tsunami
LLC). It is published to meet the GPL-3.0 terms of the OISD and HaGeZi lists.
Updated with every browser release.

## Licence

The merged data files, and the scripts by Digital Tsunami LLC that make them,
are licensed under the GNU General Public License v3.0: see `LICENSE`. The
sources and their licences are in `NOTICE`.

## What is here

| Path | What it is |
|---|---|
| `guided_faith/data/blocklist/` | The data files exactly as the browser ships them: `index.json` and `shard_NN.dafsa` |
| `guided_faith/data/blocklist/index.sha256` | SHA-256 of `index.json`. The browser has this value built in and runs its filter only with these exact files: if any file is changed or missing it blocks all websites and asks to be reinstalled. To use changed data, rebuild with your own `index.json` and `index.sha256` |
| `guided_faith/data/blocklist/version.json` | Sources, dates and counts of this version |
| `guided_faith/data/blocklist/allowlist.txt` | Names taken out of the lists, so that they are never blocked |
| `guided_faith/tools/refresh_blocklist.py` | Downloads the lists, merges them, checks them and writes the data files |
| `guided_faith/tools/blocklist/` | The modules it uses |
| `sources/` | The original downloaded lists, one folder per refresh date |
| `guided_faith/third_party/` | Credit and licence of each source list |
| `net/tools/dafsa/` | The encoder, from the Chromium project, with its licence |

The folders are laid out as in the browser's source, because the scripts find
each other by these paths.

## Original lists

Original downloaded lists used to build this release (GPL-3.0 source):
[sources/2026-12-21](https://github.com/Digital-Tsunami-LLC/guidedfaith-blocklist/tree/main/sources/2026-12-21)

UT1 (adult, gambling), OISD NSFW and HaGeZi Gambling medium, unchanged, each
compressed with gzip. Dates, versions and counts: `sources/README.md`.

## Data format

Each shard is a compact graph (DAFSA, made by `make_dafsa.py`) of host names
written backwards, with a number after each name: 1 adult, 2 gambling, 3 both.
`index.json` has every shard's first and last name, number of names and
SHA-256. A name also covers its subdomains.

## Making the files again

With Python 3.11 or newer, from the top folder:

```
python3 -I guided_faith/tools/refresh_blocklist.py
```

It downloads the newest lists from the addresses in `version.json`, so the
result is as new as those lists. It keeps the downloaded lists in a zip file in
the current folder. Add `--check` to download and check without
changing anything.
