# 02 — IOC Extractor

Extracts indicators of compromise — IPv4 and IPv6 addresses, domains, URLs,
and MD5/SHA1/SHA256 hashes — from arbitrary text, and converts between
live and defanged representations.

**Input**: any text — threat reports, email bodies, pasted log excerpts,
sandbox output

## Usage

```bash
# extract indicators
python extract_iocs.py --input sample_data/report_sample.txt --format json

# rewrite live indicators into a safe-to-paste form
python extract_iocs.py --input report.txt --defang

# restore defanged indicators from a report so they can be queried
python extract_iocs.py --input defanged.txt --refang
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--input` | *(required)* | path to the text file; `-` reads stdin |
| `--format` | `json` | `json` or `csv` |
| `--defang` | off | rewrite live indicators into defanged form |
| `--refang` | off | restore defanged indicators to live form |
| `--types` | all | comma-separated subset: `ipv4,ipv6,domain,url,md5,sha1,sha256` |
| `--include-private` | off | keep RFC 1918 and other reserved addresses |
| `--no-dedupe` | off | emit every occurrence rather than unique values |

### Example output

```json
{
  "ipv4": ["192.0.2.147", "198.51.100.23"],
  "domain": ["malicious-update.example"],
  "url": ["http://malicious-update.example/payload.bin"],
  "sha256": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  "stats": {"lines_read": 412, "unique_indicators": 5}
}
```

## Detection logic

**IPv4.** Matched as four dotted octets with each octet range-validated
via `ipaddress`, rather than accepting any `\d{1,3}` group. Pattern-only
matching admits `999.1.1.1` and, more damagingly, software version strings.
Reserved and private ranges are dropped by default because a report
mentioning `10.0.0.5` is describing the victim network, not an attacker.

**IPv6.** Delegated entirely to `ipaddress.ip_address` on candidate tokens.
IPv6 has enough valid compressed forms that a hand-written regex is more
likely to be wrong than right.

**Domains.** Validated against a public suffix list rather than a generic
`\w+\.\w+` pattern. Without suffix validation, every `file.txt`,
`module.py`, and sentence lacking a space after the full stop becomes a
domain, which is the single largest source of noise in naive extractors.

**URLs.** Matched on scheme, then parsed with `urllib.parse` for the host,
so the extracted host is reconciled with the domain and IP sets rather than
double-counted.

**Hashes.** Distinguished by length of a hex run: 32 for MD5, 40 for SHA1,
64 for SHA256, with word boundaries required so that a longer hex blob does
not yield a spurious substring match.

**Defang and refang.** Both directions handle `.` → `[.]`, `http` → `hxxp`,
`://` → `[://]`, and `@` → `[@]`. Refang is deliberately conservative: it
converts only the recognised defanging conventions, because aggressive
substitution corrupts legitimate text that happens to contain brackets.

## Threshold rationale

This tool has no numeric threshold. Its equivalent decision is *what counts
as an indicator*, and three inclusion rules carry that weight.

**Private and reserved addresses are excluded by default.** In an incident
report they almost always denote internal infrastructure. Including them
by default would mean every extraction needs manual pruning, which is the
failure mode that makes tools like this go unused. `--include-private`
covers the lateral-movement case where internal addresses are the point.

**Domains require a valid public suffix.** The alternative — accepting any
dot-separated token — was tested against sample reports and produced more
false entries than real ones, mostly filenames and unspaced sentences.

**Hashes require exact length with word boundaries.** A hex run of 64
characters is a SHA256; a 64-character substring of a longer blob is not.
Requiring boundaries trades a small number of legitimate catches for a
large reduction in noise from base64 and encoded payloads.

## False positives

**Version strings read as IPv4.** `1.2.3.4` in a changelog is
indistinguishable from an address by pattern alone. Range validation
removes the impossible cases but not the plausible ones. Surrounding
context — the words "version" or "v" nearby — is the practical mitigation
and is not implemented here.

**Documentation and example domains.** `example.com`, `test.local`, and
vendor placeholder domains parse as valid. They are extracted. Whether
they matter is a judgement the analyst makes, and the tool deliberately
does not decide it.

**Filenames with domain-like suffixes.** Public-suffix validation removes
most, but genuine collisions remain — `.sh`, `.pl`, and `.py` are all
country-code TLDs as well as script extensions.

**Encoded data yielding hash-length hex runs.** Base64 and hex-encoded
payload dumps occasionally contain runs of exactly the right length at a
word boundary.

## Limitations

**No maliciousness judgement.** The tool extracts indicators; it does not
score, enrich, or classify them. An extracted domain is a domain that
appeared in the text, nothing more. Reputation lookup is deliberately a
separate step so extraction stays offline and deterministic.

**Obfuscation beyond common defanging.** Only the widely used conventions
are recognised. Custom obfuscation, indicators split across lines, and
homoglyph substitution all pass through unmatched.

**Text only.** Indicators embedded in images, PDFs rendered as scans, or
binary attachments require an extraction step upstream of this tool.

**Internationalised domains.** IDN and Punycode handling is not
implemented; non-ASCII domains are not reliably matched.

**No context capture.** Output is a flat set of indicators without the
sentence each appeared in, so an analyst cannot tell attacker
infrastructure from a mentioned victim address without returning to the
source document.

## Testing

```bash
python -m pytest test_extract.py -v
```

Covers each indicator type, a version string that must not be read as an
IPv4 address, a filename that must not be read as a domain, private-address
exclusion and its `--include-private` override, and a defang/refang
round-trip.
