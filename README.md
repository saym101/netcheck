# netcheck

**Язык:** Русский | [English](README.en.md)

Один скрипт на Python (только стандартная библиотека, без зависимостей) для быстрой проверки IP-адресов, диапазонов и почтового сервера. Работает в PowerShell на Windows, в bash на Linux и в любом месте, где есть Python 3.10+.

> **Важно:** все IP-адреса, домены и ASN в примерах — **заглушки, вымышленные значения**: IP показаны как `000.000.000.000`, домены — `example.com`, ASN — `AS64512`. Подставлять свои значения нужно только в режиме с аргументами командной строки; в интерактивном режиме скрипт сам спросит адрес и домен. Скрипт ничего не знает о ваших серверах заранее.

## 🚀 Быстрый старт: как скачать и запустить

> Скрипт ничего не устанавливает и не меняет в системе. Права root/sudo **не нужны** — достаточно Python 3.10+.

### Вариант 1. Скачать один файл (этого достаточно для работы)

**Linux / сервер (bash):**

```bash
wget -O netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
python3 netcheck.py            # откроется меню — выбери, что проверять
```

или через curl:

```bash
curl -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
chmod +x netcheck.py
./netcheck.py                  # то же самое, через shebang
```

**Windows (PowerShell):**

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py -OutFile netcheck.py
python netcheck.py             # откроется меню — выбери, что проверять
```

или через curl.exe:

```powershell
curl.exe -fsSL -o netcheck.py https://raw.githubusercontent.com/saym101/netcheck/main/netcheck.py
python netcheck.py             # откроется меню — выбери, что проверять
```

### Вариант 2. Скачать проект целиком (README, тесты, uv.lock)

```bash
git clone https://github.com/saym101/netcheck.git
cd netcheck
python3 netcheck.py            # в Windows: python netcheck.py
```

Или архивом: <https://github.com/saym101/netcheck/archive/refs/heads/main.zip> (Windows: распаковать и запускать `python netcheck.py` из папки).

Это самый простой способ: **ничего подставлять в команду не нужно** — скрипт откроет меню и сам спросит, что проверять и какие адреса/домены использовать. Если нужен запуск одной командой с аргументами (для скриптов/автоматизации) — см. раздел «Запуск» ниже: там вместо `000.000.000.000` и `example.com` подставляй свои данные.

## Что проверяет

### `scan` — проверка адреса/диапазона с текущей машины

- **PTR** (обратная DNS-запись) + проверка, что имя спереди резолвится обратно в этот IP;
- **DNSBL**: Spamhaus, SpamCop, Barracuda, SORBS, SPFBL, DroneBL, UCEPROTECT и др.; UCEPROTECT L3 показывается отдельно (это листинг всей ASN хостера, его обычно игнорируют);
- **РКН**: проверка IP/подсети через публичный API `cheburcheck.ru` (одна на подсеть `/24` на группу адресов);
- **GEO/ASN**: страна и ASN через `ipinfo.io` (один запрос на `/24`);
- **порты** (по умолчанию `25,80,443`):
  - `25` — реальный SMTP-диалог: баннер `220`, `EHLO`, `QUIT`;
  - `80` — TCP-соединение, отправка `GET /` и проверка, вернулся ли HTTP-ответ;
  - `443` — TCP-соединение + TLS-рукопожатие;
  - `tcp-only` / `reset` означают, что TCP-соединение установилось, но данные не прошли (похоже на DPI/фильтрацию).
- **`--domain`** — дополнительно: MX, A для MX-хостов, SPF (и вхождение проверяемых IP в явный `ip4:`), DMARC, DKIM по селектору, PTR для адресов MX.

### `mail` — запускать на самом почтовом сервере

- публичный IP (автоопределение через `api.ipify.org` или `--ip`);
- PTR и совпадение с локальным hostname;
- РКН и DNSBL;
- слушает ли локально порт 25 (и какой баннер);
- исходящая доставка: TCP/SMTP до `gmail-smtp-in.l.google.com:25`, `mx.yandex.net:25`, `mxs.mail.ru:25`, `smtp.gmail.com:587`, `smtp.yandex.ru:465`;
- `--domain` — те же проверки DNS домена (MX/SPF/DMARC/DKIM/PTR).

## Требования

- Python 3.10+ (Windows/Linux);
- доступ в интернет по HTTPS (`dns.google`, `cheburcheck.ru`, `ipinfo.io`, `api.ipify.org`); DNSBL-запросы идут через системный резолвер.

## Запуск

### 1. Интерактивно — без аргументов (ничего подставлять не нужно)

```powershell
python netcheck.py        # Windows (PowerShell); на Linux: python3 netcheck.py или ./netcheck.py
```

Скрипт покажет меню:

```text
Что проверяем?
  1 - Проверить IP / диапазон / подсеть
  2 - Проверить почтовый сервер (запускать на сервере)
  3 - Проверить DNS домена (MX, SPF, DMARC, DKIM, PTR)
  L - Switch language (English)
  0 - Выход
```

Выбери пункт и введи свои значения по подсказкам: адрес/диапазон/подсеть, домен для DNS-проверки (Enter — пропустить), порты (Enter — `25,80,443`). После проверки скрипт вернётся в меню.

### 2. Язык вывода: `--ru` / `--en`

```powershell
python netcheck.py --ru   # меню и вывод по-русски
python netcheck.py --en   # меню и вывод по-английски
```

По умолчанию язык берётся из локали системы. Флаги работают и до, и после команды (`python netcheck.py scan 000.000.000.000 --en`). В интерактивном меню язык переключается пунктом `L`.

### 3. CLI с аргументами (для автоматизации; подставь свои значения)

**Windows (PowerShell):**

```powershell
cd netcheck   # папка, куда скачан/скопирован проект (может быть любая своя)

# одиночный IP + проверка DNS домена (вместо нулей и example.com — свои данные!)
python netcheck.py scan 000.000.000.000 --domain example.com

# подсеть /24
python netcheck.py scan 000.000.000.0/24 --ports 25,80,443

# диапазон последним октетом и список
python netcheck.py scan 000.000.000.10-20,000.000.000.25

# запускать на почтовом сервере
python netcheck.py mail --domain example.com
```

**Linux-сервер (bash):**

```bash
python3 netcheck.py scan 000.000.000.000 --domain example.com
python3 netcheck.py mail --domain example.com
python3 netcheck.py scan 000.000.000.0/24 --no-ports --no-dnsbl
```

### Полезные опции

- `--ru` / `--en` — язык вывода (русский / английский; по умолчанию — по локали системы);
- `--ports 25,80,443` / `--no-ports` — какие порты проверять или пропустить проверку портов;
- `--no-dnsbl`, `--no-rkn`, `--no-geo` — пропустить отдельные проверки;
- `--workers N` — параллельность для диапазонов (по умолчанию 32);
- `--timeout SEC` — таймаут сети (по умолчанию 3 с для `scan`, 5 с для `mail`);
- `--dkim-selector mail` — селектор DKIM (по умолчанию `mail`).

Пример вывода (адреса и домены — заглушки):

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

## Ограничения

- Гарантии нет: это набор сигналов (реестр, DNSBL, PTR, доступность портов), а не 100% вердикт.
- Проверка портов с локальной машины зависит от твоего провайдера (например, исходящий 25 могут резать), а `scan` по чужим адресам — только для своих/разрешённых хостов.
- Spamhaus часто отказывает в DNS-запросах через публичные резолверы (код `127.255.255.254`) — это не листинг, а «нет ответа»; в выводе помечается как `query refused (inconclusive)`.
- UDP/53 для DNSBL может блокироваться — тогда часть списков просто не проверится (будет `clean`, но без записи о листинге).
- `mail` проверяет входящий 25 только локально (`127.0.0.1`); чтобы проверить вход снаружи, запусти `scan <свой_ip>` с другой машины.
- Для `mail` на сервере нужен установленный и слушающий MTA; скрипт ничего не устанавливает и не меняет.

## Разработка

```powershell
cd netcheck
uv sync
uv run pytest
uv run ruff check .
uv run mypy netcheck.py
```

Лицензия: MIT (см. [LICENSE](LICENSE)).
