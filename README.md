# SamSec

External reconnaissance for security testers. Point it at a domain and get back
a graded report you can hand to a client, instead of a wall of terminal output.

## Authorized use only

SamSec actively probes the targets you give it. Only run it against domains and
hosts you own or have written permission to test. Unauthorized scanning is
illegal in most places, and how you use this tool is your responsibility.

## Install

```bash
git clone https://github.com/bcode73/SamSec-libraries
cd SamSec-libraries
go build -o samsec .
sudo mv samsec /usr/local/bin/
```

You need Go 1.22 or newer. PDF export also needs a headless Chrome or Chromium
on your PATH.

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
| `scan` | Concurrent port scan with service fingerprinting and banner grabbing |
| `audit` | HTTP security headers and TLS configuration |
| `takeover` | Find dangling CNAMEs that leave a subdomain open to takeover |
| `secrets` | Search a directory for leaked credentials |

Common flags: `-t` sets the number of concurrent workers, `-v` turns on verbose
output.

## The report command

`samsec report` is the one most people will use. It runs four passes and folds
the results into a single graded report:

1. **Subdomain discovery** from certificate transparency logs (crt.sh) and a
   built-in wordlist.
2. **Takeover checks** on every subdomain, looking for CNAMEs that point at
   unclaimed GitHub Pages, S3, Heroku, Azure and other services.
3. **Exposed services**, flagging databases, RDP, VNC and similar ports that are
   reachable from the public internet.
4. **TLS and header review**, catching weak protocol versions, expired or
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

## Continuous monitoring

A report is a snapshot of one moment. Attack surfaces drift: a subdomain gets
forgotten, a certificate lapses, a new port opens. [SamSec Cloud](https://samsec.io)
runs these same checks on a schedule, compares each run to the last, and tells
you the moment something changes.

## License

MIT. See [LICENSE](LICENSE).
