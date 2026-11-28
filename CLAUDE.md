# CLAUDE.md — RobotRegistryFoundation Development Guide

> **Agent context file.** Read this before making any changes.

## What Is This?

The **Robot Registry Foundation (RRF)** website — the governance body for Robot Registration Numbers (RRNs). Deployed at **robotregistryfoundation.org** via Cloudflare Pages. Astro + Tailwind static site.

**Repo**: craigm26/RobotRegistryFoundation | **Branch**: main

## Repository Layout

```
RobotRegistryFoundation/
├── src/
│   ├── pages/
│   │   ├── index.astro              # Homepage
│   │   ├── registry/
│   │   │   ├── index.astro          # Robot registry listing (search + filter)
│   │   │   └── submit.astro         # Submit a robot form
│   │   ├── api/index.astro          # API documentation
│   │   ├── about/index.astro        # About + OpenCastor cross-link
│   │   ├── federation/index.astro   # Federation protocol docs
│   │   ├── governance/index.astro   # Governance structure
│   │   ├── verification/index.astro # Verification tiers
│   │   └── rcan-integration/        # How RRF integrates with RCAN §21
│   └── content/
│       └── robots/                  # One JSON per registered robot
│           ├── opencastor-bob.json  # Bob: RRN-000000000001
│           ├── opencastor-alex.json # Alex: RRN-000000000005
│           └── ...
└── public/                          # Static assets
```

## Robot JSON Schema

Each robot in `src/content/robots/` must have:

```json
{
  "rrn": "RRN-000000000001",
  "rrn_uri": "rrn://org/category/model/id",
  "name": "Human-readable name",
  "manufacturer": "github-username-or-org",
  "model": "model-slug",
  "description": "One or two sentences.",
  "status": "active | inactive | retired",
  "production_year": 2026,
  "specs": {
    "compute": "...",
    "sensors": ["..."],
    "actuators": ["..."]
  },
  "verification_status": "unverified | community | manufacturer_claimed | manufacturer_verified",
  "ruri": "rcan://host:port/robot-id",
  "rcan_version": "3.2",
  "opencastor_version": "see PyPI",
  "tags": ["..."],
  "submitted_by": "github-username",
  "submitted_date": "YYYY-MM-DD",
  "registered_at": "ISO 8601 UTC"
}
```

**Numeric RRN format**: `RRN-XXXXXXXXXXXX` (exactly 12 digits, zero-padded)

## Verification Tiers

| Badge | Name | Meaning |
|---|---|---|
| ⬜ | `unverified` | Self-registered via API; no independent verification |
| 🟡 | `community` | Maintainer-curated via PR against `src/content/robots/<slug>.json` |
| 🔵 | `manufacturer_claimed` | DNS TXT record proves domain ownership |
| ✅ | `manufacturer_verified` | DNS TXT + signed attestation + RURI manifest verified by RRF (gold standard) |

Tier transitions: `unverified` → `community` → `manufacturer_claimed` → `manufacturer_verified` (no downgrades)

## Registry Search/Filter (registry/index.astro)

The registry page has client-side search + filter:
- Search input debounced 200ms — matches `data-name`, `data-manufacturer`, `data-model`, `data-tags`
- Verification filter pills: `all | unverified | community | manufacturer_claimed | manufacturer_verified`
- Robot cards have `data-verification` attribute for filter matching
- Empty state shown when no results match

## Styling Rules

**Tailwind CSS only — no inline styles.**

Same token set as rcan-spec: `bg-bg`, `bg-bg-card`, `text-text`, `text-text-muted`, `text-accent`, `border-border`.

## Build & Deploy

```bash
npm run build    # Must build clean
git push origin main  # Triggers Cloudflare Pages deploy
```

## Key Cross-References

- RCAN spec §21 (Registry Integration): https://rcan.dev/spec/section-21/
- OpenCastor (productized open-core RCAN runtime, Layer 4 per spec §3): https://opencastor.com
- rcan.dev (RRN authority): https://rcan.dev

## When Updating Registered Robots

Always update both:
1. `src/content/robots/<robot-slug>.json` — the JSON data
2. If OpenCastor version changes: update `opencastor_version` and `rcan_version` fields

Current registered robots (per the live `/v2/registry` API; `src/content/robots/` is intentionally empty since the registry was redesigned to dynamic — see `[rrn].astro:1-7`):
- **Bob**: RRN-000000000011 (`bob-spec-b-pick-place`, SO-ARM101), the RRN Bob's discovery service advertises
- **Rover**: RRN-000000000012 (`rover-spec-a-drive`, RC car), signers RAN-000000000334 (manifest) and RAN-000000000335 (gateway attestation)

### Registry reset, 2026-10-13

The KV binding now points at `rrf-registry-2026-10-13` (`d5cdd8c5a99d429bbe31d7cfd584a050`). The previous namespace, `0f2b391c4ea541c7b6e89e9eb95a44b3`, is kept unchanged as the archive: test registrations from development, including RRN-000000000001 (bob-baseline), RAN-000000000777 and the 330 repeated "bob — envelope signer" authorities. Carried over: the root keypair, the counters (no number is reused; next mints are RRN-000000000013, RAN-000000000778, RPN-000000000004), packages RPN-000000000002 and RPN-000000000003, the two robots above and the rover's two signers. RRN slots below 10 stay reserved for manual assignment (`RESERVED_FLOORS` in `functions/v2/_lib/id.ts`).
