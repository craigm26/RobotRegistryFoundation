# CLAUDE.md — RobotRegistryFoundation

The **Robot Registry Foundation (RRF)** website — the governance body for Robot Registration Numbers (RRNs). Astro + Tailwind static site at **robotregistryfoundation.org**, deployed via Cloudflare Pages. Branch `main`.

## The registry is dynamic now

**`src/content/robots/` is intentionally empty.** The registry was redesigned to read from the live `/v2/registry` API — see `[rrn].astro:1-7`. Don't add per-robot JSON files back into the content collection, and don't infer the robot schema from leftovers there; the API is the source of truth.

Registered robots include **Bob** (`RRN-000000000001`, Raspberry Pi 5 + Hailo-8 + SO-ARM101 6-DOF arm) and **Alex** (`RRN-000000000005`, Raspberry Pi 5 + OAK-D). For versions, read the live API or PyPI — never hardcode them here.

**Numeric RRN format**: `RRN-XXXXXXXXXXXX`, exactly 12 digits, zero-padded.

## Verification tiers (domain glossary)

| Badge | Name | Meaning |
|---|---|---|
| ⬜ | Community | Self-reported; no independent verification |
| 🟡 | Verified | Identity verified via registry process |
| 🔵 | Manufacturer-claimed | DNS TXT record proves domain ownership |
| ✅ | Manufacturer-verified | Signed attestation reviewed by RRF (gold standard) |

**Tier transitions are strictly ⬜ → 🟡 → 🔵 → ✅ — no skipping.** This is a governance rule, not a UI convention.

## Styling

**Tailwind only — no inline styles.** Same token set as rcan-spec: `bg-bg`, `bg-bg-card`, `text-text`, `text-text-muted`, `text-accent`, `border-border`.

## ⚠️ Verify the deploy path before relying on it

This file used to claim `git push origin main` triggers a Cloudflare Pages deploy. That contradicts the standing house rule that every Pages project here is **direct-upload, not git-connected**, deployed by hand with `wrangler`. Confirm which is actually true for this project before trusting a push to publish — then correct this section.

## Cross-references

- RCAN spec §21 (Registry Integration): https://rcan.dev/spec/section-21/
- OpenCastor (productized open-core RCAN runtime, Layer 4 per spec §3): https://opencastor.com
- rcan.dev — the RRN authority
