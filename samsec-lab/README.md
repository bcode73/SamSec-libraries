# samsec-lab

An offline-first, single-binary training lab for LLM and AI security, a
"DVWA for LLMs." Built for students and entry-level security engineers on
low-RAM laptops with no paid API keys: every challenge is deterministically
solvable on any machine, with no Docker, no Python environment, no GPU, and no
network access.

## Authorized learning use only

samsec-lab is a vulnerable-by-design teaching tool. Every target is simulated
inside the binary: the assistant, the RAG store, the tools, the records. It
probes nothing external. Practise the attacks here, not on systems you do not
own or have written permission to test.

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

## Levels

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

Each solved level unlocks a vulnerability write-up with a secure-code fix in
both Python and Node.js.

**Levels 1, 4, 7 and 10 are implemented today** (the MVP); 2, 3, 5, 6, 8 and 9
appear in the UI as the roadmap and are landing next.

## Build from source

```bash
cd samsec-lab
go build -o samsec-lab .     # pure stdlib, no external dependencies
```

Releases are cut with `./release.sh <version>`, which cross-compiles all six
platforms and publishes them to the `get.samsec.com.ng` distribution.

## Architecture

- **Single binary.** The web UI and all challenge data are bundled with
  `go:embed`; there is nothing else to install.
- **Deterministic engine.** `internal/engine` defines a data-driven `Scenario`
  contract and an offline mock-LLM. `internal/scenarios` holds one file per
  level, grouped into tracks. Adding a level is a new file implementing one
  interface.
- **Flags stay server-side.** The browser never receives a flag, an unrevealed
  hint, or a post-solve explanation until it's earned.

## License

MIT.
