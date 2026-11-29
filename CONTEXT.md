# Authorizer crate

Rust library for JWT verification and Authress permission checks. The shop, atelier, and Learn authorizer Lambdas depend on it. The Authress HTTP client is the fork at `third_party/authress-sdk.rs`.

## Language

**Authorizer crate**:
Shared `authorize`, JWT, REST policy, and socket-connect helpers. Route tables for Pattynologies and Umut Çolak live in this crate. Each Lambda picks its own entry.
_Avoid_: a deployable Lambda in this repository

## Boundaries

- Owns `src/` and `tests/`.
- Does not own the Lambda binaries. Those are the three `apps/backend/rust/*-authorizer` gitlinks.
