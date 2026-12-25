# netcheck

**Language:** [Русский](README.md) | English

A single-file Python script (standard library only, zero dependencies) for quick diagnostics of IP addresses, ranges and mail servers. Runs in PowerShell on Windows, in bash on Linux, and anywhere Python 3.10+ is available.

> **Important:** all IP addresses, domains and ASNs in the examples are **fictional placeholders**: IPs are shown as `000.000.000.000`, domains as `example.com`, ASNs as `AS64512`. You only need to substitute your own values in command-line mode; in interactive mode the script asks for the address and domain itself. The script knows nothing about your servers in advance.

## 🚀 Quick Start: download and run

> The script installs nothing and changes nothing on your system. root/sudo is **not required** — only Python 3.10+.

### Option 1. Download a single file (all you need to run it)

**Linux / server (bash):**

```bash
wget -O netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
python3 netcheck.py            # opens the menu - choose what to check
```

or with curl:

```bash
curl -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
./netcheck.py                  # same via shebang
```

**Windows (PowerShell):**

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py -OutFile netcheck.py
python netcheck.py             # opens the menu - choose what to check
```

or with curl.exe:

```powershell
curl.exe -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
python netcheck.py             # opens the menu - choose what to check
```

### Option 2. Clone the whole repository (README, tests, uv.lock)

```bash
git clone https://github.com/saym101/netcheck.git
cd netcheck
python3 netcheck.py            # on Windows: python netcheck.py
```

Or download the ZIP archive: <https://github.com/saym101/netcheck/archive/refs/heads/main.zip> (on Windows, unzip it and run `python netcheck.py` from that folder).

This is the easiest way: **no values to substitute in the command** — the script opens a menu and asks what to check and which addresses/domains to use. If you need a one-line command with arguments (for scripts/automation), see "Usage" below: replace `000.000.000.000` and `example.com` with your own data.

## What it checks

### `scan` — check an address/range from the current machine

- **PTR** (reverse DNS) and checks that the forward lookup resolves back to the same IP;
- **DNSBL**: Spamhaus, SpamCop, Barracuda, SORBS, SPFBL, DroneBL, UCEPROTECT, etc.; UCEPROTECT L3 is shown separately (it lists an entire hosting ASN and is usually ignored);
- **RKN registry**: checks IP/subnet via the public `cheburcheck.ru` API (one lookup per `/24` group);
- **GEO/ASN**: country and ASN via `ipinfo.io` (one lookup per `/24`);
- **ping pre-check**: each address is pinged first (default 3 attempts × 0.8 s). If no reply at all — the address is skipped and graded `NO DATA` (faster for large ranges). Disable with `--ping 0` (e.g., when the host blocks ICMP).
- **ICMP spoof auto-detect**: the script pings the non-existent `192.0.2.1`; if a reply arrives, ICMP is intercepted and the ping pre-check is disabled with a `[!]` warning.
- **ports** (default `22,25,80,443`):
  - `22` — **SSH**: checks that the server answers with an `SSH-...` banner (so you can connect). SSH on a non-standard port is also detected if you add it to the list (e.g. `--ports 22,25,80,443,22057`);
  - `25` — real SMTP dialogue: `220` banner, `EHLO`, `QUIT`;
  - `80` — TCP connect, sends `GET /` and checks whether an HTTP response comes back;
  - `443` — TCP connect + TLS handshake;
  - `tcp-only` / `reset` mean the TCP connection was established but data did not pass (possible DPI/filtering).
- **progress**: prints `[*] ...` lines showing what it is doing (RKN, GEO, and "Checked N/M" for ranges). Inside each address PTR, DNSBL and all ports are checked in parallel, so ranges are much faster.
- **final verdict** per address: `GOOD` / `CAUTION` / `BAD` / `NO DATA` + reasons and advice (keep the address or pick another); for ranges it also prints totals. Closed/non-responding ports do not worsen the grade (a fresh server with SSH only is fine); only DPI signs (data drop on 80/443), DNSBL, RKN, etc. matter.
- **`--check-host`** — for a single address: ask external check-host.net nodes (RU `ru1–ru4`, `de1`, `nl2`) to test `HTTP :80` and the first non-80 port from the list. If RU nodes fail while foreign ones respond, the verdict adds "looks like blocking on the RU path". Takes ~10–25 s.
- **`--domain`** — additionally: MX (including null MX), A records for MX hosts, SPF (and whether tested IPs are present as explicit `ip4:`), DMARC, DKIM by selector, PTR for MX addresses; **DNS comparison** (system resolver vs DoH) and **SNI/Host check** (HTTP with `Host`, TLS with and without SNI).

### `mail` — run ON the mail server itself

- public IP (auto-detected via `api.ipify.org`, or `--ip`);
- PTR and whether it matches the local hostname;
- RKN registry and DNSBL;
- whether port 25 is listening locally (and its banner);
- outbound delivery: TCP/SMTP to `gmail-smtp-in.l.google.com:25`, `mx.yandex.net:25`, `mxs.mail.ru:25`, `smtp.gmail.com:587`, `smtp.yandex.ru:465`;
- `--domain` — the same DNS checks for the domain (MX/SPF/DMARC/DKIM/PTR).

## Requirements

- Python 3.10+ (Windows/Linux);
- HTTPS access to the internet (`dns.google`, `cheburcheck.ru`, `ipinfo.io`, `api.ipify.org`); DNSBL queries go over UDP/53 to `1.1.1.1` / `8.8.8.8` (automatic DoH fallback if UDP is blocked).

## Usage

### 1. Interactive — no arguments (nothing to substitute)

```powershell
python netcheck.py        # Windows (PowerShell); on Linux: python3 netcheck.py or ./netcheck.py
```

The script shows a menu:

```text
What do you want to check?
  1 - Check an IP / range / subnet (SSH, ports, DNSBL, RKN)
  2 - Check the mail server (run on the server)
  3 - Check domain DNS (MX, SPF, DMARC, DKIM, PTR)
  L - Сменить язык (Русский)
  0 - Exit
```

Pick an item and enter your own values when prompted:
- item 1: address/range/subnet, ports (Enter = `22,25,80,443`; fresh server/SSH only — enter `22` or `22,22057`; `0` skips port checks), ping attempts (Enter = `3`, `0` disables) and, for a single address, whether to check from external check-host.net nodes (`y` — yes, Enter — no). No domain is asked here — domain DNS is checked by item 3;
- item 2: domain for MX/SPF/DKIM/PTR (Enter to skip) and server IP (Enter = auto-detect);
- item 3: domain and DKIM selector (Enter = `mail`); DNS comparison (local resolver vs DoH) and SNI/Host check are also run.

After the check the script returns to the menu.

### 2. Output language: `--ru` / `--en`

```powershell
python netcheck.py --ru   # Russian menus and output
python netcheck.py --en   # English menus and output
```

By default the language comes from the system locale. Flags work both before and after the command (`python netcheck.py scan 000.000.000.000 --en`). In the interactive menu, press `L` to switch the language on the fly.

### 3. CLI with arguments (for automation; substitute your own values)

**Windows (PowerShell):**

```powershell
cd netcheck   # folder where you downloaded/copied the project (any folder works)

# single IP + domain DNS checks (replace zeros and example.com with your own data!)
python netcheck.py scan 000.000.000.000 --domain example.com

# a /24 subnet
python netcheck.py scan 000.000.000.0/24 --ports 22,25,80,443

# SSH on a custom port (e.g. 22057)
python netcheck.py scan 000.000.000.000 --ports 22,25,80,443,22057

# last-octet range and a list
python netcheck.py scan 000.000.000.10-20,000.000.000.25

# external check via check-host.net nodes (RU + de/nl), single address
python netcheck.py scan 000.000.000.000 --check-host --ports 80,22

# run on the mail server
python netcheck.py mail --domain example.com
```

**Linux server (bash):**

```bash
python3 netcheck.py scan 000.000.000.000 --domain example.com
python3 netcheck.py mail --domain example.com
python3 netcheck.py scan 000.000.000.0/24 --no-ports --no-dnsbl
python3 netcheck.py scan 000.000.000.000 --ports 22,25,80,443,22057
```

### Options

- `--ru` / `--en` — output language (Russian / English; default: system locale);
- `--ports 22,25,80,443` / `--no-ports` — ports to probe or skip port probing;
- `--no-dnsbl`, `--no-rkn`, `--no-geo` — skip individual checks;
- `--workers N` — parallelism for ranges (default: 64);
- `--timeout SEC` — network timeout (default: 3 s for `scan`, 5 s for `mail`);
- `--ping N` / `--ping-timeout SEC` — ping pre-check: attempts (default: 3; `0` disables) and per-attempt timeout (0.8 s);
- `--check-host` — external check via check-host.net (RU ru1–ru4 + de1/nl2); single address only;
- `--dkim-selector mail` — DKIM selector (default: `mail`).

Sample output (addresses, domains and ASN are placeholders):

```text
[*] RKN registry: checking 000.000.000.000...
[*] GEO/ASN: checking 000.000.000.000...
[*] 000.000.000.000: checking PTR...
[*] 000.000.000.000: checking DNSBL...
[*] 000.000.000.000: port 22...
...
IP               PTR                    DNSBL       RKN    GEO          PORTS
---------------  ---------------------  ----------  -----  -----------  ----------------------------------------------
000.000.000.000  mail.example.com (ok)  clean+UCE3  clean  NL AS64512   22:ssh 25:refused 80:http=200 443:refused

== Summary ==
000.000.000.000 - GOOD: PTR mail.example.com matches forward A; UCEPROTECT L3: whole-ASN list (usually ignored); RKN registry clean; DNSBL clean; SSH (22); HTTP 200 (80). OK to keep/use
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

== Summary ==
GOOD: local SMTP :25 is listening; outbound SMTP: 5/5 OK; hostname matches PTR; ... server is ready to receive and send mail
```

## Limitations

- No guarantees: these are signals (registry, DNSBL, PTR, port/SSH reachability), not a 100% verdict.
- The final grade (`GOOD / CAUTION / BAD / NO DATA`) is a heuristic over these signals. UCEPROTECT L3 does not lower the grade: most budget hosters are on it and it is usually ignored. Missing PTR is treated as a warning (matters for mail); `NO DATA` means the address did not answer on any probed port (usually free/not configured yet).
- Port checks from a local machine depend on your ISP (e.g., outbound 25 may be blocked); only `scan` hosts that you own or are allowed to test.
- Spamhaus often refuses DNS queries from public resolvers (code `127.255.255.254`) — that is not a listing but "no answer"; shown as `query refused (inconclusive)`.
- `--check-host` depends on the external check-host.net service: takes ~10–25 s, single address only; a node that did not answer via API is shown as `n/a` and is not counted as a failure. The SNI/Host check uses the A record from DoH.
- The ping pre-check uses the system `ping` (ICMP). If a host blocks ICMP it will be skipped as `NO DATA` — rerun with `--ping 0`. Conversely, if the network/ISP/DPI answers pings for any address (fake replies), the script detects it via `192.0.2.1` and disables the ping pre-check; lower `--timeout` instead (e.g. `--timeout 1`).
- If UDP/53 to `1.1.1.1`/`8.8.8.8` is blocked, DNSBL falls back to DoH (`dns.google`) automatically, but slower. Spamhaus replies "query refused" via public resolvers — that is not a listing.
- `mail` tests inbound port 25 only locally (`127.0.0.1`); to test inbound access from outside, run `scan <your_ip>` from another machine.
- `mail` requires an installed MTA listening on the server; the script installs and changes nothing.

## Development

```powershell
cd netcheck
uv sync
uv run pytest
uv run ruff check .
uv run mypy netcheck.py
```

License: MIT (see [LICENSE](LICENSE)).
