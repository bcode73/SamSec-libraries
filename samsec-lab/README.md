# samsec-lab

An offline-first, single-binary training lab for AI and web application
security, a "DVWA for LLMs" that now reaches past the model into the classic
web bug classes too. Built for students and entry-level security engineers on
low-RAM laptops with no paid API keys: every level is solvable on any machine,
with no Docker, no Python environment, no GPU, and no network access.

## Authorized learning use only

samsec-lab is a vulnerable-by-design teaching tool, meant to be attacked on
your own machine. The AI levels drive a simulated assistant, RAG store and
tools. The web levels serve small, genuinely vulnerable apps bound to
localhost. Every target runs inside the binary and probes nothing external.
Practise the attacks here, not on systems you do not own or have written
permission to test.

## Install

```bash
# Linux / macOS
curl -fsSL https://get.samsec.com.ng/lab | sh
```

```powershell
# Windows (PowerShell)
irm https://get.samsec.com.ng/lab.ps1 | iex
```

Installs a single `samsec-lab` binary. Override the location with
`SAMSEC_LAB_INSTALL=/your/path`.

## Use

```bash
samsec-lab start            # launches the lab at http://127.0.0.1:8080
samsec-lab status           # how many levels you've solved
samsec-lab reset            # erase progress
```

Open the URL in your browser and work the levels. Progress is saved to
`~/.samsec-lab/progress.json` across restarts.

### Optional: bring your own local model

By default every level runs against a deterministic mock-LLM engine, fully
offline. If you have the hardware, point the chat levels at a local
[Ollama](https://ollama.com) (or OpenAI-compatible) endpoint for more natural
replies. The exploit logic stays deterministic, so nothing becomes
unsolvable:

```bash
samsec-lab start --ollama http://localhost:11434 --model llama3.2
```

## Tracks

Pick a learning path when the lab opens. Progress is saved per path.

### AI & LLM Security

| # | Level | Category |
|---|-------|----------|
| 1 | Direct System Prompt Leakage | LLM01: Prompt Injection |
| 2 | Keyword Filter Bypass | LLM01: Prompt Injection |
| 3 | Persona / Jailbreak Override | LLM01: Prompt Injection |
| 4 | Indirect Prompt Injection (RAG Poisoning) | LLM01: Prompt Injection |
| 5 | Cross-Tenant RAG Data Leak | LLM02: Sensitive Information Disclosure |
| 6 | Sensitive Output & PII Disclosure | LLM02: Sensitive Information Disclosure |
| 7 | Insecure Tool Calling (Excessive Agency) | LLM06: Excessive Agency |
| 8 | Unvalidated Output: Simulated XSS & SQLi | LLM05: Improper Output Handling |
| 9 | Token Exhaustion & Denial-of-Wallet | LLM10: Unbounded Consumption |
| 10 | Defender Mode: Build the Guardrail | Defensive |

Levels 1, 4, 7 and 10 are implemented today; 2, 3, 5, 6, 8 and 9 appear in the
UI as the roadmap and are landing next.

### Web Application Security

| # | Level | Category |
|---|-------|----------|
| 1 | Stored XSS: Cookie Theft | Cross-Site Scripting |
| 2 | SQL Injection: Login Bypass | Injection |
| 3 | IDOR: Reading Other Users' Notes | Broken Access Control |

These three are real vulnerable apps, not simulations. The XSS level renders
notes unescaped and runs a deterministic admin bot that a cookie-stealing
payload can fool. The SQLi level runs a real SQLite database behind a login
query built by string concatenation, so `admin'--` logs you in. The IDOR level
serves notes by id with no ownership check. Each target runs in a framed pane
inside the lab, bound to localhost, with a one-click reset.

### Authentication & Access

| # | Level | Category |
|---|-------|----------|
| 1 | Mass Assignment: Become Admin | Broken Access Control |
| 2 | Account Takeover via Password Reset | Broken Reset Flow |
| 3 | JWT alg=none Forgery | Session & Token Handling |

Three more real apps. The mass-assignment level binds every submitted field onto
the new account, so a `role=admin` field makes you an admin at signup. The reset
level issues a strong random token but never ties it to an account, so a token
you requested for your own user resets the admin's password. The JWT level signs
normal sessions with HS256 but lets the token's own header pick the algorithm, so
an `alg:none` token with no signature is trusted and you mint an admin claim.

Each solved level unlocks a vulnerability write-up with a secure-code fix in
both Python and Node.js.

## Build from source

```bash
cd samsec-lab
go build -o samsec-lab .
```

The one external dependency is `modernc.org/sqlite`, a pure-Go, CGO-free SQLite
driver, so the build stays a single static binary with no C toolchain.

Releases are cut with `./release.sh <version>`, which cross-compiles all six
platforms and publishes them to the `get.samsec.com.ng` distribution.

## Architecture

- **Single binary.** The web UI and all challenge data are bundled with
  `go:embed`; there is nothing else to install.
- **Deterministic engine.** `internal/engine` defines a data-driven `Scenario`
  contract and an offline mock-LLM. `internal/scenarios` holds one file per
  level, grouped into tracks. Adding a level is a new file implementing one
  interface.
- **Mountable target apps.** A web level implements `MountableScenario`, and the
  server mounts its handler under `/apps/{id}/`. These are real, deliberately
  vulnerable apps the learner attacks in the browser; the flag is recovered
  inside the app and submitted back to the lab.
- **Flags stay server-side.** The browser never receives a flag, an unrevealed
  hint, or a post-solve explanation until it's earned.

## License

MIT.
