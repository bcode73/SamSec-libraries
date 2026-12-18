# samsec-lab — Architecture & Roadmap

Status: **draft for discussion** (not yet built). This describes the target
architecture for evolving samsec-lab from an offline LLM-security MVP into a
full, **real-vulnerability** security lab that runs both locally and hosted
online on its own domain.

---

## 1. Vision & positioning

samsec-lab is a hands-on security lab where learners exploit **genuinely
vulnerable** applications — a bank, an e-commerce shop, a login system, an AI
assistant — then learn the fix. It is local-first (one offline binary) and can
also be hosted online, multi-tenant, on an isolated domain.

**Positioning — own the intersection, don't clone the incumbents.**
DVWA, OWASP Juice Shop and PortSwigger's Web Security Academy already own
generic web-vuln training and are free and mature. Competing head-on is a
treadmill. samsec-lab's edge is **security for AI-native applications**: the
classic vuln classes *as they appear in LLM- and agent-powered products*. The
bank and shop are the *settings*; the throughline is that modern apps now have
an AI layer that introduces — and amplifies — real vulnerabilities.

- An assistant that writes SQL from user input → **real SQL injection**.
- An agent with an HTTP tool → **real SSRF**.
- An AI checkout flow that trusts a client-supplied `user_id` → **real IDOR**.
- An LLM that reflects its output into the DOM → **real XSS**.

Nobody owns that intersection yet. That is the moat.

### Non-goals
- Not a generic "thousands of web vulns" DVWA clone. Depth and the AI angle over breadth.
- Not a CTF platform or scoreboard product (progress tracking, yes; competitive infra, no — at least not early).
- Not a hosting control plane for per-user VMs in v1 (see isolation tiers).

---

## 2. Core principle: vulns are *real*, not simulated

The current MVP uses a **deterministic simulator** for LLM levels — the right
call there, because an LLM vuln is conceptual (a leaked system prompt, a
poisoned document) and must stay solvable offline with no model.

For web/app vulns, simulation is **not** acceptable. Learners must land a real
`' OR 1=1 --`, a real stored `<script>`, a real `user_id` swap against a real
request. So the engine runs **actually vulnerable apps**, and the exploit
succeeds because the code is genuinely flawed — not because a rule matched.

**Two execution paths under one roof:**

| Path | Used by | Mechanism |
| --- | --- | --- |
| Deterministic engine | LLM / agent levels | Rule-based mock model, offline, no real attack surface |
| Real vulnerable apps | Web/API levels (bank, shop, login…) | Genuinely exploitable Go handlers over a seeded datastore |

Both are exposed through one `Scenario` contract and share progress, hints,
flags and the UI.

---

## 3. Two run modes

The same binary runs in one of two modes. Mode changes the **runtime and
isolation**, never the scenario content.

### Solo (local) — default
- Single user, binds `127.0.0.1`, file-based progress (`~/.samsec-lab`).
- This is today's MVP, extended with real-vuln scenarios.
- For offline / low-RAM learners. No accounts, no network exposure.

### Hosted (server) — online, multi-tenant
- Many concurrent users on an **isolated domain** (see §7).
- Accounts + sessions; progress in a real database.
- **Per-session ephemeral vulnerable state** (see §4) so one user's real exploit
  can never touch another user's data.
- Sandboxed and egress-locked (see §8).

```
          ┌─────────────── one codebase ───────────────┐
          │                                             │
   mode=solo (local)                            mode=hosted (server)
   127.0.0.1, 1 user                            isolated domain, N users
   file progress                                DB progress + accounts
   per-process vuln state                       per-SESSION vuln state
```

---

## 4. The real-vuln engine

### Scenario contract
Generalize today's `Challenge` into a `Scenario`. A scenario owns:

- **Metadata** — title, category, difficulty, brief, objective, hints, flag,
  the write-up + fix (already exists).
- **A mounted app** — an `http.Handler` (the vulnerable bank/shop/login), mounted
  under the scenario's path. For LLM scenarios this is the deterministic console
  instead.
- **A datastore factory** — `Seed(ctx) (Store, error)` that builds a **fresh,
  isolated** datastore for one play session and seeds it with the scenario's
  world (accounts, products, the planted secret / flag).
- **A solve check** — how a flag is proven (submitted `FLAG{}`, or a server-side
  invariant like "attacker read account #1002's balance").

### Per-session isolation (the key to real + multi-tenant)
Each play session gets its **own** datastore instance:

- Default store = **SQLite**, either `:memory:` or a per-session temp file,
  seeded fresh and destroyed on session end / TTL.
- The vulnerable app for that session reads/writes only that store.
- Therefore a real `DROP TABLE`, a real row tamper, a real auth bypass affects
  **only that session**. Reset = throw away the store and re-seed.

This is what lets **one process serve thousands of users** with real,
destructive vulnerabilities and no cross-tenant bleed. It also makes "reset
this level" trivial and instantaneous.

### Why the vuln is real, not matched
The scenario's handler contains the actual flaw, e.g. a login that does:

```go
// INTENTIONALLY VULNERABLE — string-built SQL, no parameterization.
q := "SELECT id FROM users WHERE user='" + name + "' AND pass='" + pass + "'"
```

The learner's `' OR '1'='1` works because the query is genuinely injectable.
The flag is whatever the exploit actually yields (the admin row, account #1002's
balance), not a canned string.

---

## 5. Isolation tiers — *this answers "do we need a VPS?"*

Vuln classes differ in how far the exploit can reach. Tier the platform by that.

### Tier 1 — contained-state (shared process, per-session datastore)
The exploit stays **inside the app and its database**. One container serves
everyone; isolation is the per-session store.

- SQL injection, IDOR / BOLA, broken access control, auth bypass, business-logic
  flaws, JWT/session flaws, CSRF, stored/reflected/DOM XSS, mass assignment,
  rate-limit/enumeration, and all LLM levels.
- **Runs on Cloud Run / Fly.io / a small container. No VPS, no per-user VM.**
- **A real bank lab is entirely Tier 1.** Its signature bugs — transfer from
  another user's account (IDOR), bypass the balance check (business logic),
  negative-amount transfer, `alg:none` JWT, login SQLi — are all contained-state.

### Tier 2 — host-reaching (per-user ephemeral container/VM)
The exploit **escapes the app into the machine**: real RCE, real filesystem
read/write & path traversal, real SSRF to internal services, container escape,
real SSTI-to-shell.

- Needs an isolated, disposable machine **per user**, launched on demand and
  torn down (Fly Machines, Firecracker/gVisor microVMs, or k8s-per-session), or
  **local-only** (solo mode, where the user owns the box).
- **This is the only place a VPS/VM tier is required** — and it's deferred.

**Design rule:** the hosted launch set is **Tier 1 only**. Tier-2 scenarios ship
**local-only** first, and graduate to hosted later behind a per-user microVM
launcher. That keeps online hosting cheap, safe, and single-container at launch.

---

## 6. Scenario-pack content model

Content is the real cost, not code. Do **not** hand-write thousands of scenarios
in Go.

- A scenario is a **pack**: a manifest (`scenario.json` — metadata, category,
  flag spec, seed data) plus its handler/app and a seed definition.
- Packs are **embedded** in the binary (`go:embed`) for the offline story, and
  the registry is data-driven so adding a scenario is adding a pack, not editing
  the core.
- A documented pack format enables a **curated launch set (~15–20 great
  scenarios)** now and **community contributions** later — quality over count.
- LLM scenarios and real-app scenarios share the manifest; they differ only in
  whether they mount a deterministic console or a vulnerable app.

---

## 7. Hosting & domain topology

### Separate domain is required, not cosmetic
A lab with **real XSS/CSRF must never share an origin or cookie scope** with
`samsec.com.ng`. A learner's payload would otherwise run against the real brand
site's cookies. So:

- The lab lives on its **own domain** (e.g. a dedicated `samsec-lab.*`), isolated
  from all SamSec brand properties.
- Per-scenario or per-session **subdomains** (`<session>.lab.example`) give each
  vulnerable app its own origin — strong isolation for XSS/cookie scenarios and
  clean CORS boundaries.

### Where it runs
- **Not a Cloudflare Worker/Pages** — those can't run the persistent Go server.
- The server runs on **Cloud Run or Fly.io** (container) for Tier 1; a VM/VPS or
  Fly Machines only if/when Tier 2 goes hosted.
- **Cloudflare (existing account) fronts the lab domain**: DNS, TLS, WAF, rate
  limiting, bot controls — pointing at the container's URL. This is the same
  Cloudflare account already used for `get.samsec.com.ng`.

```
   learner ──▶ Cloudflare (lab domain, WAF, rate-limit)
                   │
                   ▼
            Cloud Run / Fly  ── samsec-lab (mode=hosted)
                   │
         per-session ephemeral SQLite  +  progress DB (Postgres)
```

---

### Brand & SEO linkage (separate domain, one identity)

A separate domain is required for origin isolation — but the lab must still
clearly **belong to SamSec** for both humans and search/AI engines. Origin
isolation (cookies, JS, CORS) and brand association (links, structured data,
verification) are different layers; you get both.

- **Structured-data entity linking (primary).** The lab emits JSON-LD whose
  `publisher` / `creator` / `author` reference the **same `@id` anchors** the
  portfolio already defines — `https://samsec.com.ng/#organization` and
  `…/#person`. Google's Knowledge Graph merges signals across domains by `@id`,
  so the lab resolves to the existing SamSec / Samuel Omobusuyi entity. Add
  `isPartOf` → the SamSec Organization, and on `samsec.com.ng` list the lab in
  the Organization's `owns` / `sameAs`. Bi-directional = unambiguous ownership.
- **Cross-links.** `samsec.com.ng` links to the lab (the `/open-source` and
  `/tools` entries); the lab's shell header/footer reads "A SamSec project · by
  Samuel Omobusuyi" linking back.
- **Shared verification & branding.** One Google Search Console account verifies
  both domains; consistent logo, author, `og:site_name = SamSec`, and an
  `llms.txt` naming SamSec as publisher so AI answer engines attribute it too.
- **Caveat — shell vs sandbox.** Brand-link only the trusted **shell** on
  `samsec-lab.xyz`. The per-session vulnerable **sandboxes** (`*.samsec-lab.xyz`)
  are `noindex` with no brand trust signals — the intentionally-vulnerable origin
  must never become the brand's SEO face. Shell = SEO asset; sandboxes =
  uncrawled throwaway.

## 8. Security & abuse model (hosted)

A publicly-exposed, deliberately-vulnerable app is an abuse magnet. Non-negotiable
guardrails for the hosted tier:

- **No outbound egress** from the sandbox by default (blocks SSRF→metadata,
  crypto-mining, using the host as a launchpad). Explicit allowlist only where a
  scenario needs it.
- **No cloud metadata access** (`169.254.169.254` blocked at the network layer).
- **Per-session TTL** and resource/rate limits (CPU, memory, request rate, body
  size); denial-of-wallet protection on any AI-backed scenario.
- **Ephemeral state only** — nothing a user does persists beyond their session.
- **Isolated origin per session** for XSS/cookie safety (§7).
- **Loud framing** — "authorized learning only; every target is simulated/sandboxed."
- Tier-2 (host-reaching) scenarios stay **off the shared host** — per-user microVM
  or local-only.

Solo mode inherits the existing stance: binds localhost, probes nothing external.

---

## 9. Progress & accounts

- **Solo:** local JSON file (today). No account.
- **Hosted:** lightweight accounts (email/OAuth), progress in Postgres —
  solved scenarios, hints unlocked, timestamps, per-category completion.
- Optional later: sync a local profile to an account; per-category "tracks" and
  completion certificates.
- Keep v1 simple: local = file, hosted = account. No leaderboards at launch.

---

## 10. Tech stack

- **Language:** Go (keeps the single-binary, cross-platform, `go:embed` story).
- **Local store:** SQLite via a pure-Go driver (`modernc.org/sqlite`) to preserve
  CGO-free cross-compilation; `:memory:`/temp DBs per session.
- **Hosted progress DB:** Postgres (managed).
- **Frontend:** the existing embedded single-page UI, extended; each real-app
  scenario is served as its own mounted app the learner browses directly.
- **Hosting:** Cloud Run / Fly.io + Cloudflare front (existing account).
- **No Docker required for solo**; hosting uses one container image.

---

## 11. Phased roadmap

**Phase 0 — done.** Offline MVP: deterministic LLM levels (1, 4, 7, 10),
embedded UI, local progress, distributed via `get.samsec.com.ng`.

**Phase 1 — generalize the engine. Done.** Renamed the core contract from
`Challenge` to `Scenario` and grouped scenarios into **tracks** (learning
paths): AI & LLM Security is live with the existing ten levels; Web App, Auth,
Banking and E-commerce are published as upcoming. Added `GET /api/tracks` and
`GET /api/tracks/{id}` with per-track progress, and rebuilt the frontend so the
lab opens on a **path picker** — pick a track, then a level — instead of a
single level. The per-session datastore factory and the documented
**scenario-pack format** move to Phase 2, where the first real-vuln scenarios
need them.

**Phase 2 — first real-vuln scenarios (Tier 1, local).** Build the bank and a
login scenario as genuinely vulnerable apps over seeded SQLite: login SQLi,
IDOR/BOLA, broken access control, business logic, JWT. Prove the "real exploit,
per-session reset" loop end-to-end locally.

**Phase 3 — hosted mode.** Accounts + Postgres progress, per-session ephemeral
stores, sandbox hardening (§8), deploy to Cloud Run/Fly behind the isolated lab
domain on Cloudflare. Launch with the Tier-1 set.

**Phase 4 — breadth with focus.** Expand the curated set along the AI-native
theme (e-commerce, API, agent/tool scenarios); open the pack format for
contributions; category tracks.

**Phase 5 — Tier 2 (host-reaching), hosted.** Per-user microVM launcher
(Fly Machines / Firecracker) for RCE/SSRF/filesystem scenarios that can't share a
host. Until then these are local-only.

---

## 12. Open decisions

- Lab domain: one dedicated domain vs a subdomain tree of an existing one — and
  whether each session gets its own subdomain origin at launch or later.
- Hosting target: Cloud Run vs Fly.io (Fly is friendlier for the eventual
  per-user microVM tier; Cloud Run is simplest for stateless Tier 1).
- Account system: build vs an auth provider (Clerk/Auth0/self-hosted).
- How much of the launch content is AI-native vs classic — the ratio that best
  signals the positioning without feeling narrow.

---

*This is a living document. It defines the target; we build toward it in the
phases above, keeping the offline single-binary experience intact throughout.*
