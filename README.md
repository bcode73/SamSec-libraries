# SamSec

External reconnaissance for security testers. Point it at a domain and get back
a graded report you can hand to a client, instead of a wall of terminal output.

## Authorized use only

SamSec actively probes the targets you give it. Only run it against domains and
hosts you own or have written permission to test. Unauthorized scanning is
illegal in most places, and how you use this tool is your responsibility.

## Install

### Debian, Ubuntu, Kali (APT)

```bash
curl -fsSL https://get.samsec.com.ng/apt/key.asc | sudo gpg --dearmor -o /usr/share/keyrings/samsec.gpg
echo "deb [signed-by=/usr/share/keyrings/samsec.gpg] https://get.samsec.com.ng/apt stable main" | sudo tee /etc/apt/sources.list.d/samsec.list
sudo apt update && sudo apt install samsec
```

After this one-time setup, `apt upgrade` keeps samsec current.

### macOS and Linux (Homebrew)

```bash
brew install https://get.samsec.com.ng/brew/samsec.rb
```

### Windows (Scoop)

```powershell
scoop install https://get.samsec.com.ng/scoop/samsec.json
```

### Install script (any Linux or macOS)

```bash
curl -fsSL https://get.samsec.com.ng | sh
```

Installs a single `samsec` binary into `/usr/local/bin` (override with
`SAMSEC_INSTALL=/your/path`).

### Windows (PowerShell script)

```powershell
irm https://get.samsec.com.ng/install.ps1 | iex
```

PDF export from `samsec report` needs a headless Chrome or Chromium on your
PATH; everything else works without it.

## Quick start

```bash
samsec report example.com
```

That runs the full assessment and writes `samsec-report-example_com.html`. Add
`--pdf` to get a PDF alongside it.

## Commands

| Command | What it does |
|---------|--------------|
| `report` | Full external assessment as a graded HTML or PDF report |
| `recon` | DNS records, subdomains and open ports, printed to the terminal |
| `enum` | Resolve a wordlist of subdomains against DNS |
| `probe` | HTTP probe with technology fingerprinting |
| `fuzz` | Content and endpoint discovery against a web root |
| `perms` | DNS permutation with wildcard filtering |
| `api` | API weakness scan with gated, audited exploitation |
| `proxy` | Intercepting HTTP/HTTPS proxy with history, live edit and AI request rewrite |
| `repeat` | Replay and modify a request captured by the proxy |
| `ai` | Choose an AI provider and save your API key for proxy and repeat |
| `scan` | Concurrent port scan with service fingerprinting and banner grabbing |
| `tlsscan` | TLS versions, ciphers and certificate review |
| `audit` | HTTP security headers and TLS configuration |
| `takeover` | Find dangling CNAMEs that leave a subdomain open to takeover |
| `secrets` | Search a directory for leaked credentials |
| `scope` | Check targets against an engagement scope file |

Common flags: `-t` sets the number of concurrent workers, `-v` turns on verbose
output.

## The report command

`samsec report` is the one most people will use. It runs five passes and folds
the results into a single graded report:

1. **Subdomain discovery** from certificate transparency logs (crt.sh) and a
   built-in wordlist.
2. **Live-host probing** of every subdomain, with technology fingerprinting.
3. **Takeover checks**, looking for CNAMEs that point at unclaimed
   Pages, S3, Heroku, Azure and other services.
4. **Exposed services and files**, flagging databases, RDP, VNC and similar
   ports reachable from the public internet, plus exposed `.git`, `.env`,
   backups and API schemas.
5. **TLS and header review**, catching weak protocol versions, expired or
   expiring certificates, and missing security headers.

Each finding carries a severity and a concrete fix. The report opens with an A
to F grade and a score out of 100 so a non-technical reader can see where things
stand at a glance.

## Example

```bash
# Full report with a PDF copy, 60 workers
samsec report acme.com --pdf -t 60

# Just the takeover check
samsec takeover acme.com

# Scan a specific port range on a host you control
samsec scan 10.0.0.5 -p 1-1024
```

## Intercepting proxy

`samsec proxy` is a man-in-the-middle proxy for authorized web and API testing.
It records every request and response, and in intercept mode it pauses each
in-scope request so you can forward, drop, hand-edit, or ask an AI to rewrite it
before it reaches the target.

```bash
# Export the CA and trust it in your browser or client, so HTTPS can be read
samsec proxy --export-ca samsec-ca.pem

# Record all traffic on :8080
samsec proxy

# Pause each request to edit it, scoped to one engagement, with AI rewrite on
samsec proxy --intercept --ai --scope engagement.txt --authorize "SOW-123"
```

Point your browser or tool at `http://127.0.0.1:8080`. Passive recording needs
no authorization; editing or AI-rewriting a request requires `--authorize` and
is marked in the history.

AI rewrite works with any of ten providers (DeepSeek, OpenAI, Anthropic, Gemini,
Groq, Mistral, OpenRouter, Together, xAI, Perplexity; DeepSeek is the default).
Set it up once:

```bash
samsec ai        # pick a provider by number and paste your key
```

Your choice is saved to `~/.samsec/ai.json` (readable only by you).

`samsec repeat` is the repeater: it replays a captured request so you can change
one thing and watch the response.

```bash
samsec repeat --list
samsec repeat --index 12
samsec repeat --index 12 --ai "change the id to 1001" --authorize "SOW-123"
```

## Continuous monitoring

A report is a snapshot of one moment. Attack surfaces drift: a subdomain gets
forgotten, a certificate lapses, a new port opens. [SamSec Cloud](https://samsec.com.ng)
runs these same checks on a schedule, compares each run to the last, and tells
you the moment something changes.

## License

MIT. See [LICENSE](LICENSE).
