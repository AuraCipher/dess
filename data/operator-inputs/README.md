# Operator-supplied candidate inputs

This directory is for **local, operator-selected candidate lists** only.

- `domains-emails.txt` is the general-purpose local input file. It is
  **Git-ignored**; real lists and personal email addresses must never be
  committed.
- `domains-emails.example.txt` is a harmless committed template.

## What this input is

Operator input is a request to inspect domains:

`OPERATOR_PROVIDED_CANDIDATE_INPUT`

It is **not** a qualified intelligence source, has no `DESS-SRC-*` identity,
and creates no source snapshot or source evidence. It can never populate
`blocked_domains`, `blocked_mx_hosts`, `blocked_mx_ips`, `allowed_domains` or
temporary restrictions.

An email record is reduced to its exact canonical hostname for a single
infrastructure assessment. The local part is discarded immediately and is
never logged, persisted or reported. Extracting `example.org` from
`alice@example.org` does **not** mean the mailbox exists, the address is
deliverable, the domain is disposable, or the domain is blocked.

## Supported formats

The format is detected from content, never from the file extension:

- one value per line (`.txt`, `.conf`, `.list`, or no extension);
- UTF-8 BOM, LF/CRLF/CR line endings, blank lines and whole-line `#` comments;
- unambiguous comma-, semicolon- or tab-separated records;
- CSV with a header containing `domain`, `email`, or `value` (quoted fields
  supported);
- JSON: array of strings, array of `{ "domain": ... }` / `{ "email": ... }`
  objects, or an object with `domains` and/or `emails` string arrays.

HTML, archives, executables, MaxMind MMDB/binary data and unknown structured
formats are rejected with `UNSUPPORTED_INPUT_FORMAT` (or a more specific
controlled error).

## CLI

```bash
# Dry-run is the default: parse, normalize, deduplicate, print statistics.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt

# Explicit execution through the existing Phase 6C assessment engine.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt --execute

# Repeatable batches.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt \
  --offset 25 --limit 25 --json
```

Dry-run performs **no DNS, no SMTP and no database writes**. SMTP remains
disabled unless both `--smtp-probe`, a valid `--helo <fqdn>` and `--execute`
are supplied.

## Limits

- maximum file size: 64 MiB (checked before reading);
- maximum record/field length: 4 KiB;
- maximum accepted records: 1,000,000;
- default batch: 25; maximum batch: 500 (existing assessment bound).

Oversized inputs are rejected explicitly; they are never truncated silently.

Do not place `GeoLite2-ASN.mmdb` here. MaxMind data belongs in
`data/maxmind/` and is documented there.
