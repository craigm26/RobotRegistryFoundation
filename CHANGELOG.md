# Changelog

All notable changes to the Robot Registry Foundation are documented here.

---

## Hybrid root log signatures (pqc-hybrid-v1), 2026-12-02

The registry's own transparency-log key now signs with Ed25519 and ML-DSA-65
(FIPS 204) over the same bytes, matching the `pqc-hybrid-v1` profile it already
required from registrants. Both halves must verify.

### Added

- `RRF_ROOT_MLDSA_SEED` (Pages secret, 32-byte FIPS 204 seed) and
  `RRF_ROOT_MLDSA_SINCE` (cutover time). With the seed set, `rrf_log_signature`
  on compliance-bundle, cert-intake and run-bundle log entries is
  `{kid: "rrf-root", alg: "pqc-hybrid-v1", sig: "pqc-hybrid-v1.<ed>.<ml>", pq_kid}`.
  Without it, signing stays Ed25519 and each signature, and each 201 response,
  says "classical signature only".
- `GET /.well-known/rrf-root-mldsa-pubkey.json` and `GET /v2/keys/rrf-root`
  publish the root ML-DSA-65 key, `pq_kid` and `hybrid_since`.
- Cert-intake rig and witness kids, and orchestrators, can register an
  ML-DSA-65 key (`pq_signing_pub`, `orchestrator_pq_key`). Their signatures are
  then accepted only as `pqc-hybrid-v1`; an Ed25519-only signature from them is
  rejected (no downgrade). Kids without one keep verifying as classical-only.
- SBOM countersignature (`x-rcan.rrf_countersig`) is `pqc-hybrid-v1` when the
  root seed is set, with `rrf_countersig_alg` and `rrf_countersig_pq_kid`.
- `scripts/init-rrf-root-mldsa-seed.ts` mints the seed locally.

### Unchanged

- Log entries written before the cutover keep their Ed25519-only signatures.
  They cannot be re-signed without changing what was logged when.
- M2M_TRUSTED JWTs stay EdDSA; see `functions/v2/orchestrators/[id]/token.ts`.

---

## Physical assurance, honest status, 2026-09-29

Aligns the registry with RCAN Appendix C (Physical Assurance Profile, informative;
RobotRegistryFoundation/rcan-spec#221). Audit: `docs/alignment/bounded-embodiment-audit.md`.

### Added

- Robot records: optional `assurance_level` (`A1`/`A2`/`A3`), `envelope_hash`,
  `assurance_evidence_url`. Accepted at registration inside the signed body and via
  `PATCH /v2/robots/:rrn` (`null` clears). A3 requires an https evidence URL.
- `assurance` view on `GET`/`PATCH /v2/robots/:rrn` and in `/v2/registry` robot
  summaries: A1/A2 labelled self-declared; A3 shown only with an evidence URL; a note
  that RRF does not test robots or review evidence. No KV migration: absent fields read
  as `assurance: null`.
- `POST /v2/robots/:rrn/safety-benchmark` accepts an optional signed
  `ev_tests_covered` list (`EV-01`..`EV-09`), echoed back as self-reported.
- `/physical-assurance/` page; Governance and neutrality section on `/about/`
  (one maintainer, conflicts of interest, AAIF proposal status, ITU talk).

### Changed

- Home, about, footer and README copy no longer imply endorsements, a board, partners,
  certification, DNSSEC trust chains or registry audits that do not exist. README record
  schema, endpoint table and verification tiers now match the code.
- Badge component and content schema use the implemented verification tiers.

### Fixed

- Registry list and entity pages HTML-escape API fields and the `id` query parameter
  before inserting them with `innerHTML` (registrant-chosen text could inject markup).

## Submission receipts point at a host that answers, 2026-09-14

Seven compliance submission routes returned `*_url` values in their 201 bodies
against an `api.` subdomain of the registry's `rcan.dev` name. Neither that
subdomain nor its parent has a DNS record, while `robotregistryfoundation.org`
and `rcan.dev` both resolve, so a third party following a link out of an RRF
response reached nothing.

### Added

- `functions/v2/_lib/api-base.ts`: one `API_BASE` constant,
  `https://robotregistryfoundation.org`, for every URL the registry hands out.
- `tests/no-dead-hostnames.test.ts`: scans `functions/` and `src/` for any host
  under the registry's `rcan.dev` name and fails unless it resolves at test time
  or `tests/dead-hostname-allowlist.json` records that file with a reason. The
  DNS half is skipped when the network is unavailable; the allowlist half always
  runs.
- `tests/dead-hostname-allowlist.json`: the single allowlist entry, and why.

### Changed

- `incident-report.ts`, `fria.ts`, `sbom.ts`, `firmware-manifest.ts`,
  `safety-benchmark.ts`, `ifu.ts` and `models/[rmn]/eu-register.ts` build their
  receipt URLs from `API_BASE`.

### Unchanged, deliberately

- The JWT `iss` claim in `orchestrators/[id]/token.ts` and the assertion in
  `_lib/jwt-verify.ts`. `iss` is an opaque issuer identifier, compared for
  equality and never dereferenced, so it hands nobody a URL. Verifiers outside
  this repository assert the same literal, so changing the mint alone would
  reject every token at every deployed runtime, and changing both here would
  still break already-issued tokens for the rest of their 24 hour life. Both
  docstrings now say so.

---

## Orchestrator authentication + authority minting cap — 2026-09-12

All four orchestrator routes previously accepted any string beginning with
`Bearer `, and the docstrings named a CREATOR credential (`rcan_role=5`) that
this registry has no issuer for. The routes now enforce what the registry can
actually check, and the docstrings say only that.

### Changed

- `GET /v2/orchestrators/:id/token` — now requires proof of possession of the
  Ed25519 key already on the orchestrator record: headers `X-RRF-Nonce`
  (base64url, >= 16 bytes) and `X-RRF-Timestamp` (ISO-8601, +/- 300 s) plus
  `Authorization: Signature <b64url>` over `id:nonce:timestamp`. An unknown id
  answers 401, not 404, so the route is no longer an existence oracle.
- `GET /v2/orchestrators/:id/token` — the keyless SHA-256 "development mock
  signature" branch is DELETED. With `RRF_SIGNING_KEY` unset the route answers
  503 and mints nothing.
- Minted tokens are now standards-compliant RFC 7515 compact JWS: the third
  segment signs `${segment0}.${segment1}` exactly as transmitted, and the
  `rrf_sig` payload claim is gone. `functions/v2/_lib/jwt-verify.ts` moved to
  the same format in the same commit, so `/v2/cert-intake/:cert_id` and
  `/v2/compliance-bundle/:bundle_id` keep working and a stock EdDSA verifier
  now accepts an RRF token.
- `POST /v2/orchestrators/:id/consent` — now requires an RCAN hybrid-signed
  body verified against the `pq_signing_pub` registered for the RRN named in
  the signed body. Bearer strings are no longer accepted. This is a breaking
  API-shape change; no third-party consumer exists.
- `POST /v2/orchestrators/register` and `DELETE /v2/orchestrators/:id` — gated
  on `Authorization: Bearer <RRF_ADMIN_TOKEN>`, matching
  `DELETE /v2/authorities/:ran`. Interim custody story.
- `POST /v2/authorities/register` — a published per-organization cap of 25
  registrations per UTC day; past the cap the endpoint answers 429. The
  endpoint stays open and self-attested by design; the cap is the control.
  Successful mints are appended to `authority-mint-events:{YYYY-MM-DD}` in KV.

### Added

- `functions/v2/_lib/orchestrator-auth.ts` — `verifyOrchestratorProof`.
- Tests: `functions/v2/orchestrators/register.test.ts`,
  `functions/v2/orchestrators/[id]/token.test.ts`,
  `functions/v2/orchestrators/[id]/consent.test.ts`,
  `functions/v2/orchestrators/[id]/index.test.ts`,
  `functions/v2/authorities/register.test.ts`.

### Note

Revocation remains identity-layer only: RRF publishes `/v2/revocations` and the
robot polls and refuses locally. RRF enforces nothing and certifies nothing.

---

## Compliance Intake §26 (Release D3) — 2026-04-24

Ships the fifth and final compliance intake endpoint — §26 EU Register,
deferred from D2 pending upstream rcan-ts 3.3.0.

### Added

- `POST|GET /v2/models/:rmn/eu-register` — §26 EU Register intake
  (Art. 49, per-model, public GET). Requires `X-Submitter-RRN` header
  on POST to identify the signing robot. Binding: `doc.rmn === URL rmn`.
  Stored doc carries `_submitted_by_rrn` for provenance.

### Changed

- `rcan-ts` dependency bumped to `^3.3.0` (rcan-spec v3.1 compatible).
  Adds top-level `rmn` field to §26 EuRegisterEntry for per-model routing.

### Completes

- D2 four endpoints (§22 FRIA, §23 Safety Benchmark, §24 IFU, §25 Incident Report)
  + this D3 fifth (§26 EU Register) = all five RCAN §22-26 artifacts now
  have full RRF intake coverage.

---

## Compliance Intake (Release D2) — 2026-04-23

Four RCAN §22-25 compliance intake endpoints, all using signed-body auth
against the robot's registered `pq_signing_pub` via `verifyBody` from
rcan-ts 3.2.0. 10-year KV TTL per Art. 72 record-keeping obligations.

### Added

- `POST|GET /v2/robots/:rrn/fria` — §22 FRIA intake (Bearer-gated GET, `doc.system.rrn` binding)
- `POST|GET /v2/robots/:rrn/safety-benchmark` — §23 Safety Benchmark intake (public GET, URL+sig binding)
- `POST|GET /v2/robots/:rrn/ifu` — §24 IFU intake (Art. 13(3), public GET, URL+sig binding)
- `POST|GET /v2/robots/:rrn/incident-report` — §25 Post-Market Incident Report intake (Art. 72, Bearer-gated GET, `doc.rrn` binding)
- Shared `verifyComplianceSubmission` helper (`functions/v2/_lib/compliance-auth.ts`)
- Test-signing helpers (`functions/v2/_lib/test-helpers.ts`)
- End-to-end smoke test (`tests/compliance-intake.smoke.test.ts`)

### Changed

- `rcan-ts` bumped to `^3.2.0` to pick up compliance builders and schema constants
- Added `@noble/curves` as dev dependency for test-signing helper

### Deferred to D3

- `POST|GET /v2/models/:rmn/eu-register` — §26 EU Register intake needs an `rmn` field added to the rcan-ts `EuRegisterEntry` envelope upstream. Bookmarked for rcan-ts 3.3.0.

---

## [1.11.0] — 2026-04-23

**rcan-ts 3.1.0 consolidation.** Replaces local hybrid verifier with
imports from the npm-published `rcan-ts` SDK. No wire-format change.
All 5 endpoint-level Python-signed cross-language fixture tests pass
through the new code path.

### Changed

- All 5 register endpoints (`/v2/robots/register`, `/v2/robots/[rrn]`
  PATCH, `/v2/harnesses/register`, `/v2/components/register`,
  `/v2/models/register`) now call `verifyBody` from `rcan-ts` instead
  of the local `_lib/verify.ts` `verifyHybrid`.
- Base64 decode for the ML-DSA pubkey moved inline using `atob` with
  a try/catch fallback to `verified = false` — preserves the previous
  silent-on-malformed-input behavior while `verifyBody` requires a
  typed `Uint8Array`.

### Removed

- `functions/_lib/verify.ts` — superseded by `rcan-ts` imports.
- `functions/_lib/verify.test.ts` — the canonicalJson / verifyHybrid
  unit tests. Redundant: the 5 endpoint-level tests now exercise
  `verifyBody` against Python-signed fixtures end-to-end, and
  `rcan-ts`'s own test suite holds the cross-language byte-parity gate
  against `rcan-spec/fixtures/canonical-json-v1.json`.
- `functions/_lib/fixtures/hybrid-fixture.json` — obsolete signing
  convention (signature preimage did not include `pq_signing_pub`,
  predating current `rcan.sign_body` / `rcan-ts.verifyBody` behavior).
- `@noble/post-quantum` from direct `dependencies` — pulled in
  transitively via `rcan-ts`.

### Unchanged

- Signed preimage: whitelisted `signedFields` subset (includes
  `pq_signing_pub` and `pq_kid`). RRF reconstructs the signed blob as
  `{...signedFields, sig}` when calling `verifyBody`.
- All endpoint validation (unsigned rejection, required fields), KV
  record shape, and RCN/RMN/RHN sibling ID persistence.
- The 5 production endpoint fixtures in `functions/_lib/fixtures/`
  (register, component, model, harness, patch) are untouched.

---

## [1.10.0] - 2026-04-23

### Added
- `POST /v2/robots/register` now accepts optional operator-declared
  `rcn_ids[]`, `rmn`, `rhn_ids[]` fields in the body. When present,
  they are included in the signed-fields block, verified, and
  persisted on the `RobotRecord`. These capture what the operator
  SAYS the robot is made of (at register time) — independent of the
  server-side `components[]` field, which tracks RCNs minted via
  `/v2/components/register` pointing back at this RRN.
- `RobotRecord.rcn_ids` / `rmn` / `rhn_ids` (all optional) in
  `functions/v2/_lib/types.ts`.

### Migration
- Fully backward compatible. Existing v1.9.0 clients that don't send
  these fields continue to work. Pairs with `robot-md@0.9.7`, which
  populates them from `ROBOT.md` `metadata.{rcn_ids,rmn,rhn_ids}`.

---

## [1.9.0] - 2026-04-23

### Changed (BREAKING)
- `POST /v2/components/register`, `POST /v2/models/register`,
  `POST /v2/harnesses/register` — all three now require the same
  hybrid signing pattern as `/v2/robots/register` (shipped in 1.8.0).
  Body MUST include `pq_signing_pub`, `pq_kid`, and `sig{ml_dsa,
  ed25519, ed25519_pub}` over the canonical signed-fields block.
  Unsigned POSTs return `400 Unsigned registration not permitted
  (RCAN 3.0 §2.2)`. Closes the v0.9.x ecosystem gap where robot-md
  v0.9.6 accepts RCN/RMN/RHN references pointing at entities that
  could have been registered without a signature.

### Added
- `ComponentRecord`, `ModelRecord`, `HarnessRecord` now persist
  `pq_signing_pub` + `pq_kid` so downstream queries can verify the
  register-time identity of each entity.
- `functions/v2/{components,models,harnesses}/register.test.ts` —
  vitest suites covering unsigned rejection, tampered-body rejection,
  missing-sig-subfield rejection, and happy-path minting. Uses
  Python-signed cross-language fixtures at
  `functions/_lib/fixtures/{component,model,harness}-fixture.json`.
- `scripts/gen-{component,model,harness}-fixture.py` — regenerators.

### Migration
- Existing records already minted under 1.6.0–1.8.0 remain valid.
  No record migration needed; only the `register` endpoints tighten.
- Any tooling that POSTs to `/v2/{components,models,harnesses}/register`
  must now sign via `rcan.crypto.sign_hybrid` (same shape as robots).

---

## [1.8.0] - 2026-04-22

### Added
- `PATCH /v2/robots/[rrn]` — upgrade an unsigned record to signed by submitting
  `{pq_signing_pub, pq_kid, sig}` with a valid hybrid signature over canonical
  `{rrn, pq_signing_pub, pq_kid}` bytes. Bearer-authed via the robot's API key.
  Returns 409 if the record is already signed (key rotation is a later release).
- `GET /v2/robots/[rrn]` — fetch a single robot record by RRN (existing handler
  preserved; now colocated with PATCH in the dynamic route).
- Shared `functions/_lib/verify.ts` — ML-DSA-65 + Ed25519 hybrid verification
  using `@noble/post-quantum@0.6.1` (FIPS 204) and WebCrypto Ed25519.
- `vitest` test suite (21 tests); cross-language fixtures (Python-signed via
  `rcan.crypto`, TS-verified) at `functions/_lib/fixtures/hybrid-fixture.json`
  (register-style), `patch-fixture.json` (PATCH-style),
  `register-fixture.json` (signed POST body).
- `scripts/gen-patch-fixture.py`, `scripts/gen-register-fixture.py` —
  regenerators for the cross-language fixtures.

### Changed (BREAKING)
- `POST /v2/robots/register` now requires `pq_signing_pub`, `pq_kid`, and a
  valid ML-DSA-65 + Ed25519 hybrid signature over the canonical signed-fields
  block. Unsigned registration returns 400 per RCAN 3.0 §2.2. Prod registry
  had 1 existing robot (RRN-000000000001, already signed) — no migration.

### Dependencies
- Added: `@noble/post-quantum@^0.6.1`, `vitest@^2`, `@types/node`.

### Coordinated release
- Pairs with `robot-md@0.9.1` (in-flight at time of RRF 1.8.0 deploy). See
  `robot-md/docs/superpowers/specs/2026-04-22-v0.9.1-hybrid-signing-design.md`
  for the cross-repo design.

---

## [1.7.0] - 2026-03-28

### Added
- RCAN v2.2 multi-type entity registry: RRN / RCN / RMN / RHN
- `POST/GET /v2/robots/register` — full v2 registration with ML-DSA-65 support
- `POST /v2/components/register`, `/v2/models/register`, `/v2/harnesses/register`
- `GET /v2/registry` — unified entity listing (all types, client-side rendered)
- `GET /v2/robots/:rrn` — individual robot lookup
- `/registry/entity/?type=&id=` query-param entity detail page
- Live registry page — client-side fetch from `/v2/registry` API
- KV key patterns: `counter:rrn|rcn|rmn|rhn`, `robot:{RRN}`, `component:{RCN}`, `model:{RMN}`, `harness:{RHN}`
- Entity type color system: RRN=accent, RCN=cyan, RMN=purple, RHN=yellow
- Stitch-generated navbar redesign

### Changed
- **API v1 fully deprecated** — all `/v1/*` endpoints return `410 Gone` (sunset: 2026-03-27)
- All pages updated to RCAN v2.2 content (spec version, entity numbers, PQ signing)
- Registry seed data removed — all display data served from live KV
- Comprehensive UX + data accuracy pass (15 issues)
- `entity_types_count` uses live KV `get()` (not stale list keys)

### Fixed
- No double `v` prefix in model/harness display names
- Registry `summarize` — only prepend `v` prefix if version starts with a digit
- Removed temporary admin endpoints (wipe, clear)

## [1.6.0] - 2026-03-18

- Initial RCAN v2.1 Cloudflare Pages Functions release
- Orchestrator registry, firmware manifests, SBOM, revocation endpoints
