# ADR-0002: API key lookup by prefix, verification by hash

Status: accepted · Date: 2027-01-01

## Context
/verify must resolve the site from a presented key; a pure hash cannot be an
index key without scanning.

## Decision
Keys are `mg_<sitePrefix>_<secret>`: lookup by the non-secret prefix
(non-guessable: 8 chars of UUIDv4 = 32 bits), then scrypt-verify the full key
against the stored hash. Plaintext is never stored, shown once at creation.

## Consequences
- DB lookup is O(1) by prefix; verification cost is one scrypt (~50ms) per
  verify — acceptable at 10k/day and included in the ≤80ms p95 budget only at
  cold paths; batched caching is a v1 lever.
- Prefix exposure is harmless: knowing it cannot authenticate a request.
