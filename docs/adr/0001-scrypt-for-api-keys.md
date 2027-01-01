# ADR-0001: scrypt for API key + password hashing (not bcrypt/argon2id)

Status: accepted · Date: 2027-01-01

One-line justification: node:crypto ships scrypt natively — same memory-hard
KDF family, zero native build dependencies on serverless — while argon2/bcrypt
would add native modules that break function bundling. Parameters (N=16384,
r=8, p=1, 64-byte output) match OWASP guidance for interactive verification.
