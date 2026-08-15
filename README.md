# security-log-analysis

Detection and log-analysis tooling written in Python against public log
datasets. Each numbered directory is a self-contained tool with its own
README documenting detection logic, threshold rationale, expected false
positives, and known limitations.

The goal of this repository is not to reimplement a SIEM. It is to show
the reasoning behind a detection: what signal is being used, why a
particular cutoff was chosen, what that cutoff will get wrong, and what it
cannot see at all.

## Tools

| # | Tool | Detects | Dataset |
|---|------|---------|---------|
| 01 | [`bruteforce-detector`](01-bruteforce-detector/) | SSH brute-force and password spraying | [LogHub SSH](https://github.com/logpai/loghub) |
| 02 | [`ioc-extractor`](02-ioc-extractor/) | IPs, domains, URLs, file hashes; defang/refang | any text or report |

## Quick start

```bash
git clone https://github.com/<your-username>/security-log-analysis.git
cd security-log-analysis
pip install -r requirements.txt

python 01-bruteforce-detector/detect_bruteforce.py \
    --input 01-bruteforce-detector/sample_data/ssh_sample.log \
    --threshold 5 --window 60 --format json
```

Requires Python 3.10 or later. Only `pytest` is needed, and only to run the
tests; every tool runs on the standard library alone.

## Design principles

These constraints apply to every tool in the repository.

**Streaming input.** Logs are consumed line by line. No tool loads a file
into memory in full, so all of them run against multi-gigabyte logs on a
laptop without swapping.

**Documented thresholds.** Every numeric cutoff — attempt counts, time
windows, entropy scores — is stated in the tool's README together with the
reasoning behind it. A threshold nobody can defend is a threshold nobody
should trust.

**Malformed-line tolerance.** Real logs contain truncated writes,
interleaved multi-line output, and encoding damage. Unparseable lines are
counted and reported in the run summary, never raised as fatal errors.

**Pipeable output.** Results go to stdout as JSON or CSV so they can be
fed into `jq`, a dataframe, or a ticketing system without an export step.
Diagnostics go to stderr.

**Tested.** Each tool ships tests covering at minimum one well-formed line
and one malformed line, because malformed input is the common case in
production and the usual source of silent detection gaps.

## Repository layout

```
security-log-analysis/
├── README.md
├── SETUP.md                       local setup and contribution workflow
├── requirements.txt
├── .gitignore
├── 01-bruteforce-detector/
│   ├── README.md
│   ├── detect_bruteforce.py
│   ├── test_detect.py
│   └── sample_data/
└── 02-ioc-extractor/
    ├── README.md
    ├── extract_iocs.py
    ├── test_extract.py
    └── sample_data/
```

## A note on sample data

Sample logs are short excerpts of public research datasets, included so
each tool can be run immediately after cloning. Full datasets are linked
from the per-tool READMEs and are deliberately not vendored here.

Where an excerpt contained a live routable source address, that address has
been rewritten into the RFC 5737 documentation range (`192.0.2.0/24`). No
sample file in this repository contains a live indicator of compromise.
