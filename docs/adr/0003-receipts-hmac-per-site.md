# ADR-0003: HMAC-SHA256 receipts with per-site secrets (not asymmetric JWTs)

Status: accepted · Date: 2027-01-01

One-line justification: site owners verify receipts offline with their own
per-site secret (already provisioned at site creation); RSA/Ed25519 key
distribution adds a public-key infrastructure this product does not need in
v0. The token format is JWT-compatible (HS256) and swappable to asymmetric
signing per-site later without changing the receipt payload.
