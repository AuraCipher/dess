# MaxMind GeoLite2-ASN database

`GeoLite2-ASN.mmdb` is an **independent binary ASN database**, not a
disposable-domain list, not an email list and not seed data.

## Expected location

```text
data/maxmind/GeoLite2-ASN.mmdb
```

The operator obtains it through MaxMind's official account/download process.
This repository does not download it, does not store license keys, and does
not commit `.mmdb` files (`*.mmdb` and `data/maxmind/*` are Git-ignored).

## Runtime consumption

The existing `EmailShield` option `asnDbPath` overrides the default location;
`DnsIntel` receives it as `mmdbPath` and opens the database lazily once per
engine instance. A missing, unreadable or corrupt database is non-fatal: DNS
checks continue, `asnDatabaseAvailable` is false, ASN values stay null, and a
one-time diagnostic is emitted.

`npm run build` copies only `.sql` and `.txt` assets into `dist/`; MMDB files
are deliberately excluded from build artifacts. ASN data is never parsed as
domains or emails and is never treated as disposable-domain evidence.
