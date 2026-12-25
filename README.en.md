# netcheck

**Language:** [Русский](README.md) | English

A single-file Python script (standard library only, zero dependencies) for quick diagnostics of IP addresses, ranges and mail servers. Runs in PowerShell on Windows, in bash on Linux, and anywhere Python 3.10+ is available.

> **Important:** all IP addresses, domains and ASNs in the examples are **fictional placeholders**: IPs are shown as `000.000.000.000` (replace them with your real addresses), domains as `example.com`, ASNs as `AS64512`. **Replace everything with your own data before running.** The script knows nothing about your servers — all data is passed via command-line arguments only.

## 🚀 Quick Start: download and run

> The script installs nothing and changes nothing on your system. root/sudo is **not required** — only Python 3.10+.

### Option 1. Download a single file (all you need to run it)

**Linux / server (bash):**

```bash
wget -O netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
python3 netcheck.py scan 000.000.000.000 --domain example.com
```

or with curl:

```bash
curl -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
./netcheck.py scan 000.000.000.000 --domain example.com
```

**Windows (PowerShell):**

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py -OutFile netcheck.py
python netcheck.py scan 000.000.000.000 --domain example.com
```

or with curl.exe:

```powershell
curl.exe -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
python netcheck.py scan 000.000.000.000 --domain example.com
```

### Option 2. Clone the whole repository (README, tests, uv.lock)

```bash
git clone https://github.com/saym101/netcheck.git
cd netcheck
python3 netcheck.py scan 000.000.000.000 --domain example.com
```

Or download the ZIP archive: <https://github.com/saym101/netcheck/archive/refs/heads/main.zip> (on Windows, unzip it and run `python netcheck.py ...` from that folder).

Replace `000.000.000.000` and `example.com` with your real IP and domain.

## What it checks

### `scan` — check an address/range from the current machine

- **PTR** (reverse DNS) and checks that the forward lookup resolves back to the same IP;
- **DNSBL**: Spamhaus, SpamCop, Barracuda, SORBS, SPFBL, DroneBL, UCEPROTECT, etc.; UCEPROTECT L3 is shown separately (it lists an entire hosting ASN and is usually ignored);
- **RKN registry**: checks IP/subnet via the public `cheburcheck.ru` API (one lookup per `/24` group);
- **GEO/ASN**: country and ASN via `ipinfo.io` (one lookup per `/24`);
- **ports** (default `25,80,443`):
  - `25` — real SMTP dialogue: `220` banner, `EHLO`, `QUIT`;
  - `80` — TCP connect, sends `GET /` and checks whether an HTTP response comes back;
  - `443` — TCP connect + TLS handshake;
  - `tcp-only` / `reset` mean the TCP connection was established but data did not pass (possible DPI/filtering).
- **`--domain`** — additionally: MX, A records for MX hosts, SPF (and whether tested IPs are present as explicit `ip4:`), DMARC, DKIM by selector, PTR for MX addresses.

### `mail` — run ON the mail server itself

- public IP (auto-detected via `api.ipify.org`, or `--ip`);
- PTR and whether it matches the local hostname;
- RKN registry and DNSBL;
- whether port 25 is listening locally (and its banner);
- outbound delivery: TCP/SMTP to `gmail-smtp-in.l.google.com:25`, `mx.yandex.net:25`, `mxs.mail.ru:25`, `smtp.gmail.com:587`, `smtp.yandex.ru:465`;
- `--domain` — the same DNS checks for the domain (MX/SPF/DMARC/DKIM/PTR).

## Requirements

- Python 3.10+ (Windows/Linux);
- HTTPS access to the internet (`dns.google`, `cheburcheck.ru`, `ipinfo.io`, `api.ipify.org`); DNSBL lookups go through the system resolver.

## Usage

### Interactive mode (no arguments)

```powershell
python netcheck.py        # menu: choose what to check and enter your own values
python netcheck.py --ru   # force Russian
python netcheck.py --en   # force English
```

The script shows a menu (IP/range/subnet, mail server, domain DNS), then prompts for your values (address, domain, ports; Enter = default). Press `L` in the menu to switch the language on the fly. The default output language comes from the system locale; `--ru` / `--en` work both before and after the command (`python netcheck.py scan 000.000.000.000 --en`).

### Windows (PowerShell)

```powershell
cd C:\Dev\netcheck   # folder where you downloaded/copied the project (any folder works)

# single IP + domain DNS checks (replace zeros and example.com with your own data!)
python netcheck.py scan 000.000.000.000 --domain example.com

# a /24 subnet
python netcheck.py scan 000.000.000.0/24 --ports 25,80,443

# last-octet range and a list
python netcheck.py scan 000.000.000.10-20,000.000.000.25

# run on the mail server
python netcheck.py mail --domain example.com
```

### Linux server (bash)

```bash
python3 netcheck.py scan 000.000.000.000 --domain example.com
python3 netcheck.py mail --domain example.com
python3 netcheck.py scan 000.000.000.0/24 --no-ports --no-dnsbl
```

### Options

- `--ru` / `--en` — output language (Russian / English; default: system locale);
- `--ports 25,80,443` / `--no-ports` — ports to probe or skip port probing;
- `--no-dnsbl`, `--no-rkn`, `--no-geo` — skip individual checks;
- `--workers N` — parallelism for ranges (default: 32);
- `--timeout SEC` — network timeout (default: 3 s for `scan`, 5 s for `mail`);
- `--dkim-selector mail` — DKIM selector (default: `mail`).

Sample output (addresses and domains are placeholders):

```text
IP               PTR                    DNSBL       RKN    GEO          PORTS
---------------  ---------------------  ----------  -----  -----------  ----------------------------------
000.000.000.000  mail.example.com (ok)  clean+UCE3  clean  NL AS64512   25:refused 80:http=200 443:refused
```

```text
== Mail server check: 000.000.000.000 ==
PTR (rDNS)     : mail.example.com (forward resolves to IP: yes)
Local hostname : mail.example.com | matches PTR: YES
RKN registry   : clean
DNSBL          : clean; UCE-L3 (whole-ASN, usually ignored)
Inbound :25    : LISTENING locally - 220 mail.example.com ESMTP
Outbound SMTP  :
  gmail-smtp-in.l.google.com:25       OK - 220 mx.google.com ESMTP ... (120 ms)
```

## Limitations

- No guarantees: these are signals (registry, DNSBL, PTR, port reachability), not a 100% verdict.
- Port checks from a local machine depend on your ISP (e.g., outbound 25 may be blocked); only `scan` hosts that you own or are allowed to test.
- Spamhaus often refuses DNS queries from public resolvers (code `127.255.255.254`) — that is not a listing but "no answer"; shown as `query refused (inconclusive)`.
- UDP/53 for DNSBL may be blocked — then some lists simply cannot be checked (they will look `clean`, with no listing recorded).
- `mail` tests inbound port 25 only locally (`127.0.0.1`); to test inbound access from outside, run `scan <your_ip>` from another machine.
- `mail` requires an installed MTA listening on the server; the script installs and changes nothing.

## Development

```powershell
cd C:\Dev\netcheck
uv sync
uv run pytest
uv run ruff check .
uv run mypy netcheck.py
```

License: MIT (see [LICENSE](LICENSE)).
