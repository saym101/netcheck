#!/usr/bin/env python3
"""netcheck - diagnostics for IPs/subnets and a mail server (stdlib only).

Commands:
  scan  - check IP(s), range or CIDR from the current machine
          (PTR, DNSBL, RKN registry, geo/ASN, TCP/HTTP/TLS/SMTP probing)
  mail  - run ON the mail server: local listener, hostname vs PTR,
          outbound SMTP connectivity, DNSBL/RKN, domain DNS checks

Run without arguments for interactive mode (menu + prompts).
Output language: --ru / --en (default: system locale).

All IPs/domains in the examples and docstrings are fictional documentation
values (203.0.113.0/24, 198.51.100.0/24, example.com); pass your own targets.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import ipaddress
import json
import math
import os
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

VERSION = "0.5.1"
UA = f"netcheck/{VERSION}"

DEFAULT_DKIM_SELECTOR = "mail"
DEFAULT_PORTS = "22,25,80,443"

DOH_ENDPOINTS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
CHEBUR_URL = "https://cheburcheck.ru/api/v1/check"
IPINFO_URL = "https://ipinfo.io/{ip}/json"
IPIFY_URL = "https://api.ipify.org?format=json"

UCE_L3 = "dnsbl-3.uceprotect.net"
DNSBL_ZONES = (
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "all.s5h.net",
    "dnsbl.dronebl.org",
    "spam.dnsbl.sorbs.net",
    "psbl.surriel.com",
    "hostkarma.junkemailfilter.com",
    "dnsbl.spfbl.net",
    "spamsources.fabel.dk",
    "rbl.interserver.net",
    "ubl.unsubscore.com",
    "dnsbl-1.uceprotect.net",
    "dnsbl-2.uceprotect.net",
    UCE_L3,
)
DNSBL_REFUSED = {"127.255.255.252", "127.255.255.253", "127.255.255.254", "127.255.255.255"}
DNS_RESOLVERS = ("1.1.1.1", "8.8.8.8")
ZONE_SHORT = {
    "zen.spamhaus.org": "spamhaus",
    "bl.spamcop.net": "spamcop",
    "b.barracudacentral.org": "barracuda",
    "all.s5h.net": "s5h",
    "dnsbl.dronebl.org": "dronebl",
    "spam.dnsbl.sorbs.net": "sorbs",
    "psbl.surriel.com": "psbl",
    "hostkarma.junkemailfilter.com": "hostkarma",
    "dnsbl.spfbl.net": "spfbl",
    "spamsources.fabel.dk": "fabel",
    "rbl.interserver.net": "interserver",
    "ubl.unsubscore.com": "unsubscore",
    "dnsbl-1.uceprotect.net": "uce-l1",
    "dnsbl-2.uceprotect.net": "uce-l2",
    UCE_L3: "uce-l3",
}
OUTBOUND_TARGETS = (
    ("gmail-smtp-in.l.google.com", 25),
    ("mx.yandex.net", 25),
    ("mxs.mail.ru", 25),
    ("smtp.gmail.com", 587),
    ("smtp.yandex.ru", 465),
)

_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$")
_HTTP_RE = re.compile(rb"HTTP/\d(?:\.\d)?\s+(\d{3})")

# --------------------------------------------------------------------------- i18n

_LANG = "en"

STRINGS: dict[str, dict[str, str]] = {
    "ru": {
        "app_desc": (
            "Проверка IP-адресов, диапазонов и почтового сервера "
            "(только стандартная библиотека Python)"
        ),
        "app_epilog": (
            "Без аргументов запускается интерактивный режим (меню и подсказки).\n"
            "Язык вывода: --ru / --en (по умолчанию — по локали системы)."
        ),
        "cmd_scan_help": "проверить IP, диапазон или подсеть с этой машины",
        "cmd_mail_help": "запускать на почтовом сервере: порт 25, PTR/hostname, исходящий SMTP, DNS",
        "arg_targets": "IP, диапазон a.b.c.d-e, CIDR (не больше /22) или список через запятую",
        "arg_ports": "какие TCP-порты проверять (по умолчанию: 22,25,80,443)",
        "arg_no_ports": "не проверять порты",
        "arg_no_dnsbl": "не проверять DNSBL",
        "arg_no_rkn": "не проверять реестр РКН (cheburcheck.ru)",
        "arg_no_geo": "не запрашивать GEO/ASN (ipinfo.io)",
        "arg_domain": "дополнительно проверить MX/SPF/DMARC/DKIM/PTR для домена",
        "arg_dkim_selector": "селектор DKIM (по умолчанию: mail)",
        "arg_timeout_scan": "таймаут сети, сек (по умолчанию: 3)",
        "arg_timeout_mail": "таймаут сети, сек (по умолчанию: 5)",
        "arg_workers": "число параллельных проверок для диапазона (по умолчанию: 64)",
        "arg_ping": "сколько ping-попыток перед проверкой; 0 — выключить ping-предпроверку (по умолчанию: 3)",
        "arg_ping_timeout": "таймаут одной ping-попытки, сек (по умолчанию: 0.8)",
        "arg_check_host": (
            "дополнительно проверить с внешних узлов check-host.net "
            "(ru1-ru4, de1, nl2); только для одного адреса"
        ),
        "arg_ip": "публичный IP сервера (по умолчанию определяется автоматически)",
        "arg_no_outbound": "не проверять исходящий SMTP",
        "arg_ru": "вывод на русском (--ru)",
        "arg_en": "вывод на английском (--en)",
        "err_invalid_ip": "некорректный IPv4-адрес: {value}",
        "err_invalid_subnet": "некорректная подсеть: {value}",
        "err_subnet_too_large": "слишком большая подсеть (максимум /22): {value}",
        "err_invalid_range": "некорректный диапазон: {value}",
        "err_invalid_port": "некорректный порт: {value}",
        "err_no_targets": "не указано ни одного адреса",
        "err_workers": "ошибка: --workers должно быть >= 1",
        "err_ip_unknown": "ошибка: не удалось определить публичный IP, укажи --ip <IP>",
        "err_prefix": "Ошибка: ",
        "prog_scan_start": "Проверка адресов: {count}",
        "prog_ping": "Ping-проверка (до {count} попыток)...",
        "prog_rkn": "Реестр РКН: проверяю {target}...",
        "prog_geo": "GEO/ASN: проверяю {ip}...",
        "prog_ip": "{ip}: проверяю PTR, DNSBL, порты {ports}...",
        "prog_progress": "Проверено {done}/{total} (последний: {ip})...",
        "prog_done": "Готово, формирую итог...",
        "prog_dom_mx": "Домен {domain}: проверяю MX...",
        "prog_dom_spf": "Домен {domain}: проверяю SPF...",
        "prog_dom_dmarc": "Домен {domain}: проверяю DMARC...",
        "prog_dom_dkim": "Домен {domain}: проверяю DKIM ({selector})...",
        "prog_dom_ptr": "Домен {domain}: проверяю PTR для MX...",
        "prog_dom_dns": "Домен {domain}: сравниваю DNS (локальный и DoH)...",
        "prog_dom_sni": "Домен {domain}: проверяю SNI/Host на {ip}...",
        "warn_icmp_spoofed": (
            "ICMP отвечает на несуществующий адрес (ping подменяется) — "
            "ping-предпроверка отключена"
        ),
        "dns_cmp_doh": "DNS DoH (dns.google): {ips}",
        "dns_cmp_sys": "DNS системный резолвер: {ips}",
        "dns_cmp_sys_timeout": "DNS системный резолвер: нет ответа (таймаут)",
        "dns_cmp_match": "  DNS: ответы совпадают",
        "dns_cmp_mismatch": "  DNS: ответы НЕ совпадают — возможна подмена/блокировка DNS",
        "dns_cmp_local_empty": (
            "  DNS: локальный резолвер не вернул адрес, DoH вернул — возможна DNS-блокировка"
        ),
        "sni_title": "SNI/Host-проверка {domain} через {ip}:",
        "sni_http80": "  HTTP :80 с Host: {host} -> {result}",
        "sni_tls443": "  TLS :443 с SNI {domain} -> {result}",
        "sni_https": "  HTTPS :443 с SNI {domain} -> {result}",
        "sni_tls443_nosni": "  TLS :443 без SNI -> {result}",
        "sni_block_suspect": "  Похоже на блокировку по SNI: без SNI работает, с SNI — нет",
        "sni_no_a": "SNI/Host-проверка: нет A-записи у домена — пропущено",
        "ch_header": "== Внешняя проверка (check-host.net): {ip} ==",
        "ch_col_http": "HTTP :80",
        "ch_col_tcp": "TCP :{port}",
        "ch_error": "check-host недоступен или не принял запрос ({err})",
        "ch_only_single": (
            "внешняя проверка check-host.net возможна только для одного адреса — пропущена"
        ),
        "ch_wait": "Ожидаю ответы внешних узлов (ru1-ru4, de1, nl2), до ~25 с...",
        "why_ext_ru_blocked": (
            "внешние узлы: из РФ (ru1-ru4) не отвечает, снаружи отвечает — "
            "похоже на блокировку на РФ-пути"
        ),
        "fact_ext_all_ok": "внешние узлы (ru1-ru4, de1, nl2): сервер доступен со всех",
        "fact_ext_ok_count": (
            "внешние узлы: сервер доступен с {ok}/{answered} (часть узлов API не ответила)"
        ),
        "why_ext_partial": "внешние узлы: доступен с {ok}/{total} (не отвечают: {fails})",
        "mx_null": "null MX (.) — домен не принимает почту",
        "prog_pubip": "Определяю публичный IP...",
        "prog_mail_ptr": "Проверяю PTR и hostname...",
        "prog_mail_local25": "Проверяю локальный порт 25...",
        "prog_mail_outbound": "Проверяю исходящий SMTP ({host}:{port})...",
        "summary_header": "== Итог ==",
        "grade_good": "ХОРОШО",
        "grade_warn": "С ОГОВОРКАМИ",
        "grade_bad": "ПЛОХО",
        "grade_nodata": "НЕТ ДАННЫХ",
        "advice_good": "можно оставлять/использовать",
        "advice_warn": "оставить можно, но учти замечания",
        "advice_bad": "лучше взять другой адрес",
        "advice_nodata": (
            "адрес не ответил — похоже, свободен или сервисы не запущены; "
            "проверь после настройки"
        ),
        "fact_rkn_clean": "реестр РКН чист",
        "fact_dnsbl_clean": "DNSBL чист",
        "fact_ptr_ok": "PTR {ptr} совпадает с A",
        "why_rkn_blocked": "реестр РКН: заблокирован",
        "why_rkn_unknown": "реестр РКН: проверить не удалось",
        "why_dnsbl_listed": "DNSBL: {zones}",
        "why_uce3": "UCEPROTECT L3: листинг всей ASN (обычно не влияет)",
        "why_ptr_missing": "PTR отсутствует (для почтового сервера нужен)",
        "why_ptr_mismatch": "PTR не совпадает с A-записью",
        "why_data_drop": "данные не проходят: {ports} (похоже на DPI/фильтрацию)",
        "why_port_soft": "порт {port}: TCP открыт, но сервис не ответил как ожидалось ({detail})",
        "why_unknown_services": "открытые порты без распознанных сервисов: {ports}",
        "why_no_service": "нет доступных сервисов (порты закрыты)",
        "why_port_not_checked": "порты не проверялись",
        "why_ping_no_reply": (
            "не ответил на ping ({count} попыток) — проверка пропущена "
            "(если ICMP закрыт, используй --ping 0)"
        ),
        "ports_skipped_ping": "пропущен (нет ping)",
        "sum_total": "Итого: хороших {good}, с оговорками {warn}, плохих {bad}, без данных {nodata}",
        "sum_pick": (
            "Рекомендация: для работы брать адреса со статусом «ХОРОШО» или «С ОГОВОРКАМИ» "
            "(без плохих признаков)."
        ),
        "mail_fact_local25": "локальный SMTP :25 слушает",
        "mail_why_local25": "локальный SMTP :25 не слушает",
        "mail_fact_hostname_ok": "hostname совпадает с PTR",
        "mail_why_hostname": "hostname не совпадает с PTR",
        "mail_fact_outbound_ok": "исходящий SMTP: {ok}/{total} OK",
        "mail_why_outbound_fail": "исходящий SMTP: {ok}/{total} OK (не прошли: {fails})",
        "mail_advice_good": "сервер готов принимать и отправлять почту",
        "mail_advice_warn": "почта должна работать, но проверь замечания",
        "mail_advice_bad": "есть проблемы — почта может не работать",
        "hdr_ip": "IP",
        "hdr_ptr": "PTR",
        "hdr_dnsbl": "DNSBL",
        "hdr_rkn": "РКН",
        "hdr_geo": "GEO",
        "hdr_ports": "ПОРТЫ",
        "dnsbl_clean": "чисто",
        "dnsbl_listed": "ЕСТЬ: {zones}",
        "dnsbl_uce3": "UCE-L3 (листинг всей ASN, обычно игнорируется)",
        "dnsbl_spamhaus_refused": "spamhaus: запрос отклонён (неопределённо)",
        "rkn_clean": "чисто",
        "rkn_blocked": "БЛОК",
        "rkn_unknown": "?",
        "notes_header": "Примечания:",
        "note_dnsbl_listed": "{ip}: в DNSBL: {zones}",
        "note_uce3": "UCE3 = UCEPROTECT Level 3: листинг всей ASN хостера, почтовики обычно игнорируют",
        "note_spamhaus": (
            "Запрос к Spamhaus отклонён (резолвер не допущен) — это не листинг, а неопределённость"
        ),
        "domain_header": "== Проверка домена: {domain} (селектор DKIM: {selector}) ==",
        "mx_none": "MX: НЕТ/ОШИБКА{err}",
        "no_a_record": "НЕТ A-ЗАПИСИ",
        "no_a": "нет A",
        "missing": "ОТСУТСТВУЕТ",
        "spf_include": "  явный ip4:{ip} в SPF: {yesno}",
        "yes": "ДА",
        "no": "НЕТ",
        "dkim_present": "DKIM {name}: есть: {shown}",
        "dkim_missing": "DKIM {name}: ОТСУТСТВУЕТ",
        "ptr_matches": "PTR {ip} -> {ptr} (совпадает с MX-хостом {host}: {yesno})",
        "ptr_none_mx": "PTR {ip} -> нет (MX-хост {host})",
        "mail_header": "== Проверка почтового сервера: {ip} ==",
        "lbl_ptr": "PTR (rDNS)     : {value}",
        "ptr_none": "нет",
        "ptr_fwd_yes": "спереди резолвится в IP: да",
        "ptr_fwd_mismatch": "спереди НЕ совпадает: {addrs}",
        "lbl_host": "Имя хоста      : {host} | совпадает с PTR: {yesno}",
        "lbl_rkn": "Реестр РКН     : {value}",
        "lbl_dnsbl": "DNSBL          : {value}",
        "rkn_blocked_subnets": "ЗАБЛОКИРОВАН (подсети: {subnets})",
        "rkn_error": "? ({err})",
        "skipped": "пропущено",
        "lbl_inbound": "Вход :25       : {value}",
        "inbound_listening": "СЛУШАЕТ локально - {banner}",
        "inbound_not_listening": "НЕ слушает локально ({state})",
        "no_banner": "(нет баннера)",
        "lbl_outbound": "Исходящий SMTP :",
        "st_ok": "OK",
        "st_open": "открыт",
        "st_open_no_banner": "открыт (нет баннера)",
        "st_ok_tcp": "OK (tcp)",
        "st_timeout": "таймаут",
        "st_refused": "отказ",
        "st_error": "ошибка",
        "menu_title": "netcheck — интерактивный режим",
        "menu_header": "Что проверяем?",
        "menu_scan": "Проверить IP / диапазон / подсеть (ping, SSH, порты, DNSBL, РКН)",
        "menu_mail": "Проверить почтовый сервер (запускать на сервере)",
        "menu_domain": "Проверить DNS домена (MX, SPF, DMARC, DKIM, PTR)",
        "menu_lang_switch": "Switch language (English)",
        "menu_exit": "Выход",
        "prompt_choice": "Выбор: ",
        "prompt_invalid": "Нет такого пункта, попробуй ещё раз.",
        "prompt_targets": (
            "IP, диапазон или подсеть (например, 000.000.000.000 или 000.000.000.0/24), Enter — назад: "
        ),
        "prompt_domain_mail": "Домен для MX/SPF/DKIM/PTR (Enter — пропустить): ",
        "prompt_domain_req": "Домен (например, example.com): ",
        "prompt_ports": (
            "Порты через запятую (Enter — 22,25,80,443; свежий сервер/только SSH — введи 22 или "
            "22,22057; 0 — не проверять порты): "
        ),
        "prompt_ping": "Ping-попыток перед проверкой (Enter — 3, 0 — выключить): ",
        "prompt_checkhost": (
            "Проверить с внешних узлов check-host.net (РФ ru1-ru4 + de/nl)? (y — да, Enter — нет): "
        ),
        "prompt_ip": "IP сервера (Enter — определить автоматически): ",
        "prompt_selector": "Селектор DKIM (Enter — mail): ",
        "prompt_domain_invalid": "Домен выглядит некорректно (нужно что-то вроде example.com).",
    },
    "en": {
        "app_desc": "IP/subnet and mail-server diagnostics (Python stdlib only)",
        "app_epilog": (
            "Run without arguments for interactive mode (menu + prompts).\n"
            "Output language: --ru / --en (default: system locale)."
        ),
        "cmd_scan_help": "check IP(s), range or CIDR from this machine",
        "cmd_mail_help": "run ON the mail server: port 25 listener, PTR/hostname, outbound SMTP, DNS",
        "arg_targets": "IP, range a.b.c.d-e, CIDR (max /22) or comma-separated list",
        "arg_ports": "TCP ports to probe (default: 22,25,80,443)",
        "arg_no_ports": "skip TCP probing",
        "arg_no_dnsbl": "skip DNSBL checks",
        "arg_no_rkn": "skip RKN registry check (cheburcheck.ru)",
        "arg_no_geo": "skip ipinfo.io geo/ASN lookup",
        "arg_domain": "also check MX/SPF/DMARC/DKIM/PTR for this domain",
        "arg_dkim_selector": "DKIM selector (default: mail)",
        "arg_timeout_scan": "network timeout, seconds (default: 3)",
        "arg_timeout_mail": "network timeout, seconds (default: 5)",
        "arg_workers": "parallel workers for a range (default: 64)",
        "arg_ping": "ping attempts before checking; 0 disables the ping pre-check (default: 3)",
        "arg_ping_timeout": "timeout of one ping attempt, seconds (default: 0.8)",
        "arg_check_host": (
            "also check from external check-host.net nodes "
            "(ru1-ru4, de1, nl2); single address only"
        ),
        "arg_ip": "server public IP (default: auto-detect)",
        "arg_no_outbound": "skip outbound SMTP tests",
        "arg_ru": "Russian output (--ru)",
        "arg_en": "English output (--en)",
        "err_invalid_ip": "invalid IPv4 address: {value}",
        "err_invalid_subnet": "invalid subnet: {value}",
        "err_subnet_too_large": "subnet too large (max /22): {value}",
        "err_invalid_range": "invalid range: {value}",
        "err_invalid_port": "invalid port: {value}",
        "err_no_targets": "no targets",
        "err_workers": "error: --workers must be >= 1",
        "err_ip_unknown": "error: could not determine public IP, pass --ip <IP>",
        "err_prefix": "Error: ",
        "prog_scan_start": "Checking addresses: {count}",
        "prog_ping": "Ping pre-check (up to {count} attempts)...",
        "prog_rkn": "RKN registry: checking {target}...",
        "prog_geo": "GEO/ASN: checking {ip}...",
        "prog_ip": "{ip}: checking PTR, DNSBL, ports {ports}...",
        "prog_progress": "Checked {done}/{total} (last: {ip})...",
        "prog_done": "Done, building summary...",
        "prog_dom_mx": "Domain {domain}: checking MX...",
        "prog_dom_spf": "Domain {domain}: checking SPF...",
        "prog_dom_dmarc": "Domain {domain}: checking DMARC...",
        "prog_dom_dkim": "Domain {domain}: checking DKIM ({selector})...",
        "prog_dom_ptr": "Domain {domain}: checking PTR for MX...",
        "prog_dom_dns": "Domain {domain}: comparing DNS (local vs DoH)...",
        "prog_dom_sni": "Domain {domain}: checking SNI/Host on {ip}...",
        "warn_icmp_spoofed": (
            "ICMP replies for a non-existent address (ping is spoofed) - "
            "ping pre-check disabled"
        ),
        "dns_cmp_doh": "DNS DoH (dns.google): {ips}",
        "dns_cmp_sys": "DNS system resolver: {ips}",
        "dns_cmp_sys_timeout": "DNS system resolver: no answer (timeout)",
        "dns_cmp_match": "  DNS: answers match",
        "dns_cmp_mismatch": "  DNS: answers DIFFER - possible DNS spoofing/blocking",
        "dns_cmp_local_empty": (
            "  DNS: local resolver returned no address, DoH did - possible DNS blocking"
        ),
        "sni_title": "SNI/Host check for {domain} via {ip}:",
        "sni_http80": "  HTTP :80 with Host: {host} -> {result}",
        "sni_tls443": "  TLS :443 with SNI {domain} -> {result}",
        "sni_https": "  HTTPS :443 with SNI {domain} -> {result}",
        "sni_tls443_nosni": "  TLS :443 without SNI -> {result}",
        "sni_block_suspect": "  Looks like SNI blocking: works without SNI, fails with SNI",
        "sni_no_a": "SNI/Host check: no A record for the domain - skipped",
        "ch_header": "== External check (check-host.net): {ip} ==",
        "ch_col_http": "HTTP :80",
        "ch_col_tcp": "TCP :{port}",
        "ch_error": "check-host unavailable or rejected the request ({err})",
        "ch_only_single": "external check-host.net check is available for a single address only - skipped",
        "ch_wait": "Waiting for external nodes (ru1-ru4, de1, nl2), up to ~25 s...",
        "why_ext_ru_blocked": (
            "external nodes: RU (ru1-ru4) fail, foreign OK - "
            "looks like blocking on the RU path"
        ),
        "fact_ext_all_ok": "external nodes (ru1-ru4, de1, nl2): host reachable from all",
        "fact_ext_ok_count": (
            "external nodes: host reachable from {ok}/{answered} (some API nodes did not answer)"
        ),
        "why_ext_partial": "external nodes: reachable from {ok}/{total} (failing: {fails})",
        "mx_null": "null MX (.) - domain does not accept mail",
        "prog_pubip": "Detecting public IP...",
        "prog_mail_ptr": "Checking PTR and hostname...",
        "prog_mail_local25": "Checking local port 25...",
        "prog_mail_outbound": "Checking outbound SMTP ({host}:{port})...",
        "summary_header": "== Summary ==",
        "grade_good": "GOOD",
        "grade_warn": "CAUTION",
        "grade_bad": "BAD",
        "grade_nodata": "NO DATA",
        "advice_good": "OK to keep/use",
        "advice_warn": "usable, but review the warnings",
        "advice_bad": "better pick another address",
        "advice_nodata": (
            "no response - likely free or services not running; re-check after setup"
        ),
        "fact_rkn_clean": "RKN registry clean",
        "fact_dnsbl_clean": "DNSBL clean",
        "fact_ptr_ok": "PTR {ptr} matches forward A",
        "why_rkn_blocked": "RKN registry: blocked",
        "why_rkn_unknown": "RKN registry: check failed",
        "why_dnsbl_listed": "DNSBL listed: {zones}",
        "why_uce3": "UCEPROTECT L3: whole-ASN list (usually ignored)",
        "why_ptr_missing": "PTR missing (needed for a mail server)",
        "why_ptr_mismatch": "PTR does not match forward A",
        "why_data_drop": "data does not pass: {ports} (possible DPI/filtering)",
        "why_port_soft": "port {port}: TCP open but the service did not answer as expected ({detail})",
        "why_unknown_services": "open ports without recognized services: {ports}",
        "why_no_service": "no responding services (ports closed)",
        "why_port_not_checked": "ports were not probed",
        "why_ping_no_reply": (
            "no reply to ping ({count} attempts) - checks skipped "
            "(if ICMP is blocked, use --ping 0)"
        ),
        "ports_skipped_ping": "skipped (no ping)",
        "sum_total": "Total: good {good}, caution {warn}, bad {bad}, no data {nodata}",
        "sum_pick": (
            "Recommendation: pick addresses graded GOOD or CAUTION "
            "(no blocking signals)."
        ),
        "mail_fact_local25": "local SMTP :25 is listening",
        "mail_why_local25": "local SMTP :25 is not listening",
        "mail_fact_hostname_ok": "hostname matches PTR",
        "mail_why_hostname": "hostname does not match PTR",
        "mail_fact_outbound_ok": "outbound SMTP: {ok}/{total} OK",
        "mail_why_outbound_fail": "outbound SMTP: {ok}/{total} OK (failed: {fails})",
        "mail_advice_good": "server is ready to receive and send mail",
        "mail_advice_warn": "mail should work, but review the warnings",
        "mail_advice_bad": "problems found - mail may not work",
        "hdr_ip": "IP",
        "hdr_ptr": "PTR",
        "hdr_dnsbl": "DNSBL",
        "hdr_rkn": "RKN",
        "hdr_geo": "GEO",
        "hdr_ports": "PORTS",
        "dnsbl_clean": "clean",
        "dnsbl_listed": "LISTED: {zones}",
        "dnsbl_uce3": "UCE-L3 (whole-ASN, usually ignored)",
        "dnsbl_spamhaus_refused": "spamhaus: query refused (inconclusive)",
        "rkn_clean": "clean",
        "rkn_blocked": "BLOCKED",
        "rkn_unknown": "?",
        "notes_header": "Notes:",
        "note_dnsbl_listed": "{ip}: DNSBL listed in {zones}",
        "note_uce3": (
            "UCE3 = UCEPROTECT Level 3: lists the whole hosting ASN, "
            "normally ignored by mail servers"
        ),
        "note_spamhaus": (
            "Spamhaus DNSBL query was refused (resolver not allowed) - "
            "inconclusive, not a listing"
        ),
        "domain_header": "== Domain check: {domain} (DKIM selector: {selector}) ==",
        "mx_none": "MX: NONE/ERROR{err}",
        "no_a_record": "NO A RECORD",
        "no_a": "no A",
        "missing": "MISSING",
        "spf_include": "  explicit ip4:{ip} in SPF: {yesno}",
        "yes": "YES",
        "no": "NO",
        "dkim_present": "DKIM {name}: present: {shown}",
        "dkim_missing": "DKIM {name}: MISSING",
        "ptr_matches": "PTR {ip} -> {ptr} (matches MX host {host}: {yesno})",
        "ptr_none_mx": "PTR {ip} -> none (MX host {host})",
        "mail_header": "== Mail server check: {ip} ==",
        "lbl_ptr": "PTR (rDNS)     : {value}",
        "ptr_none": "none",
        "ptr_fwd_yes": "forward resolves to IP: yes",
        "ptr_fwd_mismatch": "forward MISMATCH: {addrs}",
        "lbl_host": "Local hostname : {host} | matches PTR: {yesno}",
        "lbl_rkn": "RKN registry   : {value}",
        "lbl_dnsbl": "DNSBL          : {value}",
        "rkn_blocked_subnets": "BLOCKED (subnets: {subnets})",
        "rkn_error": "? ({err})",
        "skipped": "skipped",
        "lbl_inbound": "Inbound :25    : {value}",
        "inbound_listening": "LISTENING locally - {banner}",
        "inbound_not_listening": "NOT listening locally ({state})",
        "no_banner": "(no banner)",
        "lbl_outbound": "Outbound SMTP  :",
        "st_ok": "OK",
        "st_open": "open",
        "st_open_no_banner": "open (no banner)",
        "st_ok_tcp": "OK (tcp)",
        "st_timeout": "timeout",
        "st_refused": "refused",
        "st_error": "error",
        "menu_title": "netcheck — interactive mode",
        "menu_header": "What do you want to check?",
        "menu_scan": "Check an IP / range / subnet (ping, SSH, ports, DNSBL, RKN)",
        "menu_mail": "Check the mail server (run on the server)",
        "menu_domain": "Check domain DNS (MX, SPF, DMARC, DKIM, PTR)",
        "menu_lang_switch": "Сменить язык (Русский)",
        "menu_exit": "Exit",
        "prompt_choice": "Choice: ",
        "prompt_invalid": "Invalid choice, try again.",
        "prompt_targets": (
            "IP, range or subnet (e.g. 000.000.000.000 or 000.000.000.0/24), Enter - back: "
        ),
        "prompt_domain_mail": "Domain for MX/SPF/DKIM/PTR (Enter - skip): ",
        "prompt_domain_req": "Domain (e.g. example.com): ",
        "prompt_ports": (
            "Ports, comma-separated (Enter - 22,25,80,443; fresh server/SSH only - enter 22 or "
            "22,22057; 0 - skip port checks): "
        ),
        "prompt_ping": "Ping attempts before checking (Enter - 3, 0 - disable): ",
        "prompt_checkhost": (
            "Check from external check-host.net nodes (RU ru1-ru4 + de/nl)? (y - yes, Enter - no): "
        ),
        "prompt_ip": "Server IP (Enter - auto-detect): ",
        "prompt_selector": "DKIM selector (Enter - mail): ",
        "prompt_domain_invalid": "Domain looks invalid (expected something like example.com).",
    },
}


def set_lang(lang: str) -> None:
    global _LANG
    _LANG = lang if lang in STRINGS else "en"


def get_lang() -> str:
    return _LANG


def detect_lang(argv: list[str]) -> str:
    """Pick output language: last --ru/--en in argv, else system locale."""
    chosen: str | None = None
    for arg in argv:
        if arg == "--ru":
            chosen = "ru"
        elif arg == "--en":
            chosen = "en"
    if chosen:
        return chosen
    env = " ".join(
        os.environ.get(k, "") for k in ("LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG")
    ).lower()
    if re.search(r"(^|[:_\-. ])ru([:_\-. ]|$)", env):
        return "ru"
    if sys.platform == "win32":
        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            try:
                if int(windll.kernel32.GetUserDefaultUILanguage()) == 0x0419:
                    return "ru"
            except Exception:  # noqa: BLE001
                pass
    return "en"


def t(key: str, **kwargs: object) -> str:
    table = STRINGS.get(_LANG, STRINGS["en"])
    template = table.get(key) or STRINGS["en"].get(key) or key
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return template
    return template


# --------------------------------------------------------------------------- targets

def _valid_ipv4(text: str) -> str:
    m = _IPV4_RE.match(text)
    if not m or any(int(g) > 255 for g in m.groups()):
        raise ValueError(t("err_invalid_ip", value=text))
    return text


def expand_target(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if "/" in text:
        try:
            net = ipaddress.IPv4Network(text, strict=False)
        except ValueError as exc:
            raise ValueError(t("err_invalid_subnet", value=text)) from exc
        if net.num_addresses > 1024:
            raise ValueError(t("err_subnet_too_large", value=text))
        return [str(ip) for ip in net.hosts()]
    m = _RANGE_RE.match(text)
    if m:
        prefix, start, end = m.group(1), int(m.group(2)), int(m.group(3))
        if start > end or end > 255:
            raise ValueError(t("err_invalid_range", value=text))
        return [_valid_ipv4(f"{prefix}{n}") for n in range(start, end + 1)]
    return [_valid_ipv4(text)]


def parse_targets(items: list[str]) -> list[str]:
    """Expand 'IP', 'a.b.c.d-e', 'a.b.c.0/24', comma-separated lists; keep order, drop dups."""
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        for part in item.split(","):
            for ip in expand_target(part):
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
    return out


def parse_ports(text: str) -> list[int]:
    ports: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError as exc:
            raise ValueError(t("err_invalid_port", value=part)) from exc
        if not 1 <= port <= 65535:
            raise ValueError(t("err_invalid_port", value=part))
        if port not in ports:
            ports.append(port)
    return ports


def _looks_like_domain(text: str) -> bool:
    return bool(_DOMAIN_RE.match(text.strip().rstrip(".")))


def _subnet_key(ip: str) -> str:
    return ".".join(ip.split(".")[:3])


# --------------------------------------------------------------------------- DNS over HTTPS

@dataclass
class DnsAnswer:
    status: int = -1
    records: list[str] = field(default_factory=list)
    error: str | None = None


_RR_TYPE = {"A": 1, "PTR": 12, "MX": 15, "TXT": 16}


def doh_query(name: str, rtype: str, timeout: float = 5.0) -> DnsAnswer:
    """Resolve name/rtype via DoH JSON (Google, fallback Cloudflare)."""
    wanted = _RR_TYPE.get(rtype.upper(), 1)
    params = urllib.parse.urlencode({"name": name, "type": rtype.upper()})
    last_err = "unknown error"
    for base in DOH_ENDPOINTS:
        req = urllib.request.Request(
            f"{base}?{params}",
            headers={"Accept": "application/dns-json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001 - try next resolver
            last_err = f"{type(exc).__name__}"
            continue
        records = [
            str(a.get("data", ""))
            for a in (data.get("Answer") or [])
            if int(a.get("type", 0)) == wanted
        ]
        return DnsAnswer(status=int(data.get("Status", -1)), records=records)
    return DnsAnswer(error=last_err)


def clean_txt(data: str) -> str:
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    text = "".join(parts) if parts else data.strip('"')
    return text.replace('\\"', '"')


def txt_lookup(name: str, timeout: float = 5.0) -> list[str]:
    return [clean_txt(r) for r in doh_query(name, "TXT", timeout).records]


def a_lookup(host: str, timeout: float = 5.0) -> list[str]:
    return [r for r in doh_query(host, "A", timeout).records if _IPV4_RE.match(r)]


def ptr_lookup(ip: str, timeout: float = 5.0) -> str | None:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    records = doh_query(rev, "PTR", timeout).records
    return records[0].rstrip(".").strip() if records else None


# --------------------------------------------------------------------------- DNSBL / RKN / geo

def classify_dnsbl_answer(answer: str) -> str:
    """Return 'listed', 'refused' or 'other' for a DNSBL A answer."""
    if answer in DNSBL_REFUSED:
        return "refused"
    if answer.startswith("127."):
        return "listed"
    return "other"


def _dns_encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _dns_build_a_query(name: str, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + _dns_encode_name(name) + struct.pack(">HH", 1, 1)


def _dns_skip_name(data: bytes, pos: int) -> int:
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += length + 1
    return pos


def _dns_parse_a(data: bytes) -> tuple[int, list[str]] | None:
    """Parse a DNS response; return (rcode, IPv4 answers) or None if malformed."""
    if len(data) < 12:
        return None
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    pos = 12
    for _ in range(qdcount):
        pos = _dns_skip_name(data, pos) + 4
    ips: list[str] = []
    for _ in range(ancount):
        pos = _dns_skip_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos : pos + 10])
        pos += 10
        rdata = data[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
    return flags & 0xF, ips


def _udp_dns_batch(
    rev: str, zones: tuple[str, ...], resolver: str, timeout: float
) -> dict[str, list[str]]:
    """Send A queries for rev.<zone> for all zones at once; return zone -> A answers."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    answers: dict[str, list[str]] = {}
    try:
        ids: dict[int, str] = {}
        base = int.from_bytes(os.urandom(2), "big")
        for i, zone in enumerate(zones):
            qid = (base + i) & 0xFFFF
            ids[qid] = zone
            try:
                sock.sendto(_dns_build_a_query(f"{rev}.{zone}", qid), (resolver, 53))
            except OSError:
                continue
        deadline = time.monotonic() + timeout
        while ids and time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            ready, _, _ = select.select([sock], [], [], max(0.0, min(remaining, 0.05)))
            if not ready:
                continue
            try:
                data, _addr = sock.recvfrom(1024)
            except OSError:
                continue
            if len(data) < 12:
                continue
            qid = struct.unpack(">H", data[:2])[0]
            zone_name = ids.get(qid)
            if zone_name is None:
                continue
            del ids[qid]
            parsed = _dns_parse_a(data)
            if parsed is not None:
                answers[zone_name] = parsed[1]
    finally:
        sock.close()
    return answers


def _dnsbl_from_answers(
    zones: tuple[str, ...], answers: dict[str, list[str]]
) -> tuple[list[str], list[str]]:
    listed: list[str] = []
    refused: list[str] = []
    for zone in zones:
        for answer in answers.get(zone, []):
            kind = classify_dnsbl_answer(answer)
            if kind == "listed" and zone not in listed:
                listed.append(zone)
            elif kind == "refused" and zone not in refused:
                refused.append(zone)
    return listed, refused


def _dnsbl_doh_fallback(
    rev: str, zones: tuple[str, ...], timeout: float
) -> tuple[list[str], list[str]]:
    def ask(zone: str) -> tuple[str, list[str]]:
        return zone, doh_query(f"{rev}.{zone}", "A", timeout).records

    answers: dict[str, list[str]] = {}
    workers = min(8, len(zones))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for zone, records in pool.map(ask, zones):
            answers[zone] = records
    return _dnsbl_from_answers(zones, answers)


def dnsbl_lookup(
    ip: str, zones: tuple[str, ...] = DNSBL_ZONES, timeout: float = 2.0
) -> tuple[list[str], list[str]]:
    """Query DNSBL zones via fast concurrent UDP DNS (fallback: DoH). Returns (listed, refused)."""
    rev = ".".join(reversed(ip.split(".")))
    for resolver in DNS_RESOLVERS:
        answers = _udp_dns_batch(rev, zones, resolver, timeout)
        if answers:
            return _dnsbl_from_answers(zones, answers)
    return _dnsbl_doh_fallback(rev, zones, max(timeout, 3.0))


def short_zone(zone: str) -> str:
    return ZONE_SHORT.get(zone, zone)


def format_dnsbl(listed: list[str], refused: list[str]) -> tuple[str, list[str]]:
    """Return (human text, real listing zones excluding UCEPROTECT L3)."""
    bad = [z for z in listed if z != UCE_L3]
    parts: list[str] = []
    if bad:
        parts.append(t("dnsbl_listed", zones=",".join(short_zone(z) for z in bad)))
    else:
        parts.append(t("dnsbl_clean"))
    if UCE_L3 in listed:
        parts.append(t("dnsbl_uce3"))
    if "zen.spamhaus.org" in refused:
        parts.append(t("dnsbl_spamhaus_refused"))
    return "; ".join(parts), bad


def rkn_check(target: str, timeout: float = 15.0) -> dict[str, Any]:
    """Check IP/CIDR against RKN lists via cheburcheck.ru (free public API)."""
    url = CHEBUR_URL + "?" + urllib.parse.urlencode({"target": target})
    last_error = None
    for attempt in range(3):
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return {
                "blocked": bool(data.get("blocked")),
                "subnets": list(data.get("blocked_subnets") or []),
                "rkn": data.get("rkn_domain"),
                "error": None,
            }
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            if exc.code == 429 and attempt < 2:
                time.sleep(3.0 * (attempt + 1))
                continue
            break
        except Exception as exc:  # noqa: BLE001
            last_error = type(exc).__name__
            break
    return {"blocked": False, "subnets": [], "rkn": None, "error": last_error}


def geo_lookup(ip: str, timeout: float = 8.0) -> str:
    """Return short 'CC ASxxxxx' from ipinfo.io."""
    req = urllib.request.Request(
        IPINFO_URL.format(ip=ip), headers={"Accept": "application/json", "User-Agent": UA}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return "?"
    country = str(data.get("country") or "-")
    org = str(data.get("org") or "")
    m = re.match(r"(AS\d+)", org)
    asn = m.group(1) if m else ""
    return f"{country} {asn}".strip()


def discover_public_ip(timeout: float = 8.0) -> str | None:
    req = urllib.request.Request(IPIFY_URL, headers={"Accept": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        ip = str(data.get("ip") or "").strip()
        return _valid_ipv4(ip) if ip else None
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- port probes

def _connect(host: str, port: int, timeout: float) -> tuple[socket.socket | None, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return sock, "open"
    except (socket.timeout, TimeoutError):
        sock.close()
        return None, "timeout"
    except ConnectionRefusedError:
        sock.close()
        return None, "refused"
    except OSError:
        sock.close()
        return None, "error"


def _recv_some(sock: socket.socket, timeout: float, bufsize: int = 1024) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(bufsize)
    except OSError:
        return b""


def _send_quiet(sock: socket.socket, data: bytes) -> bool:
    try:
        sock.sendall(data)
        return True
    except OSError:
        return False


def _http_status_from_response(data: bytes) -> int | None:
    m = _HTTP_RE.match(data)
    return int(m.group(1)) if m else None


def probe_port(ip: str, port: int, timeout: float = 3.0, service: str | None = None) -> str:
    """Probe a TCP port. Returns 'refused'/'timeout'/'error' or 'open:<detail>'.

    Details: ssh, smtp, http=NNN, tls, tcp-only (handshake ok, client data got no
    response - possible DPI), reset, no-smtp-banner, ...
    """
    svc = service or {22: "ssh", 25: "smtp", 80: "http", 443: "tls"}.get(port, "tcp")
    sock, state = _connect(ip, port, timeout)
    if sock is None:
        return state
    try:
        if svc == "ssh":
            banner = _recv_some(sock, timeout)
            if banner.startswith(b"SSH-"):
                return "open:ssh"
            if banner:
                return "open:no-ssh-banner"
            return "open:no-data"
        if svc == "smtp":
            banner = _recv_some(sock, timeout)
            if not banner:
                return "open:no-data"
            if not banner.startswith(b"220"):
                return "open:no-smtp-banner"
            _send_quiet(sock, b"EHLO netcheck.local\r\n")
            _recv_some(sock, timeout)
            _send_quiet(sock, b"QUIT\r\n")
            return "open:smtp"
        if svc == "http":
            req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: {UA}\r\n\r\n".encode()
            if not _send_quiet(sock, req):
                return "open:send-error"
            try:
                data = sock.recv(1024)
            except (socket.timeout, TimeoutError):
                return "open:tcp-only"
            except ConnectionResetError:
                return "open:reset"
            except OSError:
                return "open:recv-error"
            if not data:
                return "open:closed"
            code = _http_status_from_response(data)
            return f"open:http={code}" if code else "open:data"
        if svc == "tls":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                tls = ctx.wrap_socket(sock, server_hostname=None)
            except (socket.timeout, TimeoutError):
                return "open:tcp-only(tls)"
            except ssl.SSLError:
                return "open:tls-error"
            except ConnectionResetError:
                return "open:reset(tls)"
            except OSError:
                return "open:tls-error"
            try:
                tls.close()
            except OSError:
                pass
            return "open:tls"
        if svc == "tcp":
            sock.settimeout(min(timeout, 1.0))
            try:
                peek = sock.recv(256)
            except OSError:
                peek = b""
            if peek.startswith(b"SSH-"):
                return "open:ssh"
            if peek.startswith(b"220"):
                return "open:smtp"
            return "open"
        return "open"
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- ping / progress / verdicts

def _ping_has_reply(output: str) -> bool:
    return "ttl=" in output.lower()


def ping_host(ip: str, attempts: int = 3, timeout: float = 0.8) -> bool | None:
    """ICMP ping via the system ping command.

    Returns True if any reply arrived, False if none of the attempts got a
    reply, None if ping is unavailable (then the caller should not skip).
    """
    if attempts <= 0:
        return True
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), ip]
    else:
        cmd = [
            "ping",
            "-4",
            "-n",
            "-c",
            "1",
            "-W",
            str(max(1, int(math.ceil(timeout)))),
            ip,
        ]
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    for _ in range(attempts):
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 2.0, **kwargs)
        except FileNotFoundError:
            return None
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return None
        if _ping_has_reply(proc.stdout.decode("ascii", "replace")):
            return True
        err = proc.stderr.decode("ascii", "replace").lower()
        if "permission" in err or "not permitted" in err:
            return None
    return False


def icmp_is_spoofed(timeout: float = 0.5) -> bool:
    """True if ping to TEST-NET-1 (192.0.2.1) gets a reply - ICMP is intercepted."""
    return ping_host("192.0.2.1", attempts=1, timeout=timeout) is True


class Reporter:
    """Thread-safe progress printer: '[*] ...' and '[!] ...' messages."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def say(self, key: str, **kwargs: object) -> None:
        with self._lock:
            print("[*] " + t(key, **kwargs), flush=True)

    def warn(self, key: str, **kwargs: object) -> None:
        with self._lock:
            print("[!] " + t(key, **kwargs), flush=True)


def port_state(value: str) -> tuple[str, str]:
    state, _, detail = value.partition(":")
    return state, detail


def is_good_service(value: str) -> bool:
    state, detail = port_state(value)
    if state != "open":
        return False
    return detail in ("ssh", "smtp", "tls", "data") or detail.startswith("http=")


def is_web_data_drop(port: int, value: str) -> bool:
    """Client-first data vanished on a web port (80/443) - DPI/filtering suspect."""
    state, detail = port_state(value)
    if state != "open" or port not in (80, 443):
        return False
    return detail.startswith("tcp-only") or detail.startswith("reset")


def service_label(port: int, value: str) -> str:
    _state, detail = port_state(value)
    if detail == "ssh":
        return f"SSH ({port})"
    if detail == "smtp":
        return f"SMTP ({port})"
    if detail == "tls":
        return f"TLS ({port})"
    if detail.startswith("http="):
        return f"HTTP {detail[5:]} ({port})"
    if detail == "data":
        return f"TCP ({port})"
    return str(port)


def evaluate_ip(row: dict[str, Any]) -> dict[str, Any]:
    """Build a short verdict for one scan row: grade + facts + warnings + bad reasons."""
    if row.get("skipped_ping"):
        good_ping = [t("fact_rkn_clean")] if row.get("rkn_code") == "clean" else []
        warn_ping = [t("why_ping_no_reply", count=str(row.get("ping_attempts", 0)))]
        return {"grade": "nodata", "good": good_ping, "warn": warn_ping, "bad": [], "info": []}
    good: list[str] = []
    warn: list[str] = []
    bad: list[str] = []
    info: list[str] = []
    if row["rkn_code"] == "blocked":
        bad.append(t("why_rkn_blocked"))
    elif row["rkn_code"] == "unknown":
        warn.append(t("why_rkn_unknown"))
    else:
        good.append(t("fact_rkn_clean"))

    if row["bl_bad"]:
        bad.append(t("why_dnsbl_listed", zones=", ".join(short_zone(z) for z in row["bl_bad"])))
    else:
        good.append(t("fact_dnsbl_clean"))
    if row["uce3"]:
        info.append(t("why_uce3"))

    if not row["ptr"]:
        info.append(t("why_ptr_missing"))
    elif row["fwd_ok"] is False:
        warn.append(t("why_ptr_mismatch"))
    else:
        good.append(t("fact_ptr_ok", ptr=row["ptr"]))

    ports: dict[int, str] = row["ports"]
    ok_ports: list[int] = []
    other_open: list[int] = []
    drops: list[str] = []
    refused = 0
    timeouts = 0
    soft_fail = False
    for port, value in ports.items():
        state, detail = port_state(value)
        if is_good_service(value):
            ok_ports.append(port)
            good.append(service_label(port, value))
        elif state == "open":
            if is_web_data_drop(port, value):
                drops.append(f"{port} ({detail})")
            elif detail == "":
                other_open.append(port)
            elif detail == "data":
                other_open.append(port)
            else:
                warn.append(t("why_port_soft", port=str(port), detail=detail))
        elif state == "refused":
            refused += 1
        elif state == "timeout":
            timeouts += 1
        else:
            soft_fail = True
    if drops:
        bad.append(t("why_data_drop", ports=", ".join(drops)))
    if other_open:
        warn.append(t("why_unknown_services", ports=", ".join(str(p) for p in other_open)))
    if ports and not ok_ports and not drops and not other_open and (refused or soft_fail):
        warn.append(t("why_no_service"))
    if not ports:
        warn.append(t("why_port_not_checked"))

    if bad:
        grade = "bad"
    elif ports and timeouts == len(ports):
        grade = "nodata"
    elif warn:
        grade = "warn"
    else:
        grade = "good"
    return {"grade": grade, "good": good, "warn": warn, "bad": bad, "info": info}


def format_verdict(evaluation: dict[str, Any]) -> str:
    grade = evaluation["grade"]
    parts = (
        list(evaluation["bad"])
        + list(evaluation["warn"])
        + list(evaluation["info"])
        + list(evaluation["good"])
    )
    detail = "; ".join(parts)
    label = t("grade_" + grade)
    advice = t("advice_" + grade)
    if detail:
        return f"{label}: {detail}. {advice}"
    return f"{label}: {advice}"


# --------------------------------------------------------------------------- domain checks / access

def _system_a(host: str, timeout: float = 3.0) -> list[str] | None:
    """Resolve A via the system resolver with a hard wait limit (daemon thread).

    Returns list of IPv4 addresses, [] if the resolver answered "no address",
    or None if the resolver did not answer within timeout.
    """
    result: list[str] = []

    def run() -> None:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET)
            result.extend(sorted({str(item[4][0]) for item in infos}))
        except OSError:
            pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return None
    return result


def _http_host_probe(ip: str, port: int, host: str, timeout: float) -> str:
    """HTTP request to ip:port with a custom Host header (checks Host-based filtering)."""
    sock, state = _connect(ip, port, timeout)
    if sock is None:
        return state
    try:
        req = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {UA}\r\n\r\n".encode()
        if not _send_quiet(sock, req):
            return "send-error"
        try:
            data = sock.recv(1024)
        except (socket.timeout, TimeoutError):
            return "tcp-only"
        except ConnectionResetError:
            return "reset"
        except OSError:
            return "recv-error"
        if not data:
            return "closed"
        code = _http_status_from_response(data)
        return f"http={code}" if code else "data"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _tls_sni_probe(
    ip: str, port: int, sni: str | None, timeout: float, send_http: bool = False
) -> str:
    """TLS handshake to ip:port with (or without) SNI; optionally send HTTP GET."""
    sock, state = _connect(ip, port, timeout)
    if sock is None:
        return state
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        tls = ctx.wrap_socket(sock, server_hostname=sni or None)
    except (socket.timeout, TimeoutError):
        return "tcp-only(tls)"
    except ssl.SSLError:
        return "tls-error"
    except ConnectionResetError:
        return "reset(tls)"
    except OSError:
        return "tls-error"
    try:
        if not send_http:
            return "tls"
        req = f"GET / HTTP/1.0\r\nHost: {sni or ip}\r\nUser-Agent: {UA}\r\n\r\n".encode()
        try:
            tls.sendall(req)
            data = tls.recv(1024)
        except (socket.timeout, TimeoutError):
            return "tls-no-http"
        except OSError:
            return "tls-recv-error"
        code = _http_status_from_response(data)
        return f"tls+http={code}" if code else ("tls+data" if data else "tls+closed")
    finally:
        try:
            tls.close()
        except OSError:
            pass


def print_domain_checks(
    domain: str,
    selector: str,
    target_ips: list[str],
    timeout: float = 5.0,
    reporter: Reporter | None = None,
) -> None:
    print(t("domain_header", domain=domain, selector=selector))
    if reporter:
        reporter.say("prog_dom_mx", domain=domain)
    mx_ans = doh_query(domain, "MX", timeout)
    mxs: list[tuple[int, str]] = []
    for rec in mx_ans.records:
        parts = rec.split()
        if len(parts) == 2 and parts[0].isdigit():
            host = "" if parts[1] == "." else parts[1].rstrip(".").lower()
            mxs.append((int(parts[0]), host))
    mxs.sort()
    mx_ips: list[tuple[str, str]] = []
    if mxs:
        print("MX: " + ", ".join(f"{prio} {host or '.'}" for prio, host in mxs))
        for _prio, host in mxs:
            if not host:
                print("  " + t("mx_null"))
                continue
            ips = a_lookup(host, timeout)
            print(f"  {host} -> {', '.join(ips) if ips else t('no_a_record')}")
            for ip in ips:
                mx_ips.append((host, ip))
    else:
        err = f" ({mx_ans.error})" if mx_ans.error else ""
        print(t("mx_none", err=err))

    if reporter:
        reporter.say("prog_dom_spf", domain=domain)
    spf = next((r for r in txt_lookup(domain, timeout) if r.lower().startswith("v=spf1")), None)
    print(f"SPF: {spf if spf else t('missing')}")
    if spf:
        for ip in target_ips[:4]:
            inc = t("yes") if f"ip4:{ip}" in spf else t("no")
            print(t("spf_include", ip=ip, yesno=inc))

    if reporter:
        reporter.say("prog_dom_dmarc", domain=domain)
    dmarc = next(
        (r for r in txt_lookup("_dmarc." + domain, timeout) if r.lower().startswith("v=dmarc1")),
        None,
    )
    print(f"DMARC: {dmarc if dmarc else t('missing')}")

    if reporter:
        reporter.say("prog_dom_dkim", domain=domain, selector=selector)
    dkim_name = f"{selector}._domainkey.{domain}"
    dkim = next((r for r in txt_lookup(dkim_name, timeout) if "dkim1" in r.lower()), None)
    if dkim:
        shown = dkim if len(dkim) <= 70 else f"{dkim[:70]}... ({len(dkim)} chars)"
        print(t("dkim_present", name=dkim_name, shown=shown))
    else:
        print(t("dkim_missing", name=dkim_name))

    if reporter and mx_ips:
        reporter.say("prog_dom_ptr", domain=domain)
    for host, ip in mx_ips:
        ptr = ptr_lookup(ip, timeout)
        if ptr:
            yesno = t("yes") if ptr.lower() == host else t("no")
            print(t("ptr_matches", ip=ip, ptr=ptr, host=host, yesno=yesno))
        else:
            print(t("ptr_none_mx", ip=ip, host=host))

    if reporter:
        reporter.say("prog_dom_dns", domain=domain)
    doh_ips = a_lookup(domain, timeout)
    sys_ips = _system_a(domain, min(timeout, 3.0))
    print(t("dns_cmp_doh", ips=", ".join(doh_ips) or "-"))
    if sys_ips is None:
        print(t("dns_cmp_sys_timeout"))
    else:
        print(t("dns_cmp_sys", ips=", ".join(sys_ips) or "-"))
        if doh_ips and set(doh_ips) == set(sys_ips):
            print(t("dns_cmp_match"))
        elif doh_ips and not sys_ips:
            print(t("dns_cmp_local_empty"))
        elif doh_ips and set(doh_ips) != set(sys_ips):
            print(t("dns_cmp_mismatch"))

    if not doh_ips:
        print(t("sni_no_a"))
    else:
        target = doh_ips[0]
        if reporter:
            reporter.say("prog_dom_sni", domain=domain, ip=target)
        print(t("sni_title", domain=domain, ip=target))
        http_res = _http_host_probe(target, 80, domain, timeout)
        print(t("sni_http80", host=domain, result=http_res))
        tls_sni = _tls_sni_probe(target, 443, domain, timeout)
        print(t("sni_tls443", domain=domain, result=tls_sni))
        if tls_sni == "tls":
            web = _tls_sni_probe(target, 443, domain, timeout, send_http=True)
            print(t("sni_https", domain=domain, result=web))
        tls_nosni = _tls_sni_probe(target, 443, None, timeout)
        print(t("sni_tls443_nosni", result=tls_nosni))
        if tls_nosni == "tls" and tls_sni != "tls":
            print(t("sni_block_suspect"))


# --------------------------------------------------------------------------- external check-host.net

CHECKHOST_URL = "https://check-host.net"
CHECKHOST_NODES = (
    "ru1.node.check-host.net",
    "ru2.node.check-host.net",
    "ru3.node.check-host.net",
    "ru4.node.check-host.net",
    "de1.node.check-host.net",
    "nl2.node.check-host.net",
)


def _ch_request(kind: str, host: str, timeout: float = 8.0) -> str | None:
    params = [("host", host)] + [("node", node) for node in CHECKHOST_NODES]
    url = f"{CHECKHOST_URL}/check-{kind}?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        rid = str(data.get("request_id") or "")
        return rid or None
    except Exception:  # noqa: BLE001
        return None


def _ch_result(request_id: str, timeout: float = 8.0) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{CHECKHOST_URL}/check-result/{request_id}",
        headers={"Accept": "application/json", "User-Agent": UA},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return dict(json.loads(resp.read().decode("utf-8", "replace")))
    except Exception:  # noqa: BLE001
        return {}


def _ch_format_http(value: Any) -> str:
    if not value:
        return "n/a"
    try:
        item = value[0]
        code = item[3] if len(item) > 3 else ""
        if item[0]:
            return f"OK {code} ({item[1]:.2f}s)"
        if code not in ("", None, 0, "0"):
            return f"HTTP {code} ({item[1]:.2f}s)"
        text = str(item[2])
        if "refused" in text.lower():
            return "CLOSED (refused)"
        return f"FAIL: {text}"
    except Exception:  # noqa: BLE001
        return str(value)[:40]


def _ch_format_tcp(value: Any) -> str:
    if not value:
        return "n/a"
    try:
        item = value[0]
        if "time" in item:
            return f"OPEN ({item['time']:.2f}s)"
        if "error" in item:
            text = str(item["error"])
            if "refused" in text.lower():
                return "CLOSED (refused)"
            return f"FAIL: {text}"
        return str(item)[:40]
    except Exception:  # noqa: BLE001
        return str(value)[:40]


def _ch_status(kind: str, value: Any) -> str:
    """Classify a check-host node answer: ok / refused / timeout / fail / unknown."""
    if not value:
        return "unknown"
    try:
        item = value[0]
    except Exception:  # noqa: BLE001
        return "unknown"
    if kind == "http":
        try:
            if item[0]:
                return "ok"
            code = item[3] if len(item) > 3 else None
            if code not in (None, "", 0, "0"):
                return "ok"  # any HTTP status code = host and app responded
            text = str(item[2]).lower()
        except Exception:  # noqa: BLE001
            return "unknown"
    else:
        try:
            if "time" in item:
                return "ok"
            text = str(item.get("error", "")).lower()
        except Exception:  # noqa: BLE001
            return "unknown"
    if "refused" in text:
        return "refused"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    return "fail"


def _ch_ok(kind: str, value: Any) -> bool:
    return _ch_status(kind, value) == "ok"


def checkhost_check(
    ip: str, ports: list[int], timeout: float = 8.0, max_wait: float = 30.0
) -> dict[str, Any]:
    """Ask check-host.net nodes (RU + DE/NL) to test HTTP :80 and one TCP port."""
    ids: dict[str, str] = {}
    tcp_port: int | None = None
    if 80 in ports or not ports:
        rid = _ch_request("http", f"http://{ip}/", timeout)
        if rid:
            ids["http"] = rid
    non80 = [p for p in ports if p != 80]
    if non80:
        tcp_port = non80[0]
        rid = _ch_request("tcp", f"{ip}:{tcp_port}", timeout)
        if rid:
            ids[f"tcp:{tcp_port}"] = rid
    if not ids:
        return {"error": "request failed"}
    results: dict[str, dict[str, Any]] = {}
    pending = set(ids)
    deadline = time.monotonic() + max_wait
    while pending and time.monotonic() < deadline:
        time.sleep(1.0)
        for key in list(pending):
            res = _ch_result(ids[key], timeout)
            if res and all(res.get(n) is not None for n in CHECKHOST_NODES):
                results[key] = res
                pending.discard(key)
    for key in list(pending):
        res = _ch_result(ids[key], timeout)
        if res:
            results[key] = res
    out: dict[str, Any] = {
        "http": results.get("http"),
        "tcp_port": tcp_port,
        "tcp": results.get(f"tcp:{tcp_port}") if tcp_port is not None else None,
        "error": None,
    }
    return out


def print_checkhost(ip: str, ext: dict[str, Any]) -> None:
    print()
    print(t("ch_header", ip=ip))
    if ext.get("error"):
        print(t("ch_error", err=ext["error"]))
        return
    headers = ["Node"]
    http_res: dict[str, Any] = ext.get("http") or {}
    tcp_res: dict[str, Any] = ext.get("tcp") or {}
    tcp_port = ext.get("tcp_port")
    if ext.get("http") is not None:
        headers.append(t("ch_col_http"))
    if tcp_port is not None and ext.get("tcp") is not None:
        headers.append(t("ch_col_tcp", port=str(tcp_port)))
    rows: list[list[str]] = []
    for node in CHECKHOST_NODES:
        short = node.split(".")[0]
        row = [short]
        if ext.get("http") is not None:
            row.append(_ch_format_http(http_res.get(node)))
        if tcp_port is not None and ext.get("tcp") is not None:
            row.append(_ch_format_tcp(tcp_res.get(node)))
        rows.append(row)
    print_table(tuple(headers), rows)


def evaluate_external(ext: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Return (bad, warn, good) verdict parts from external check-host results."""
    kind = ""
    data: dict[str, Any] = {}
    if ext.get("http"):
        kind, data = "http", ext["http"]
    elif ext.get("tcp"):
        kind, data = "tcp", ext["tcp"]
    if not kind:
        return [], [], []
    statuses = {n: _ch_status(kind, data.get(n)) for n in CHECKHOST_NODES}
    answered = [n for n, s in statuses.items() if s != "unknown"]
    reachable = [n for n, s in statuses.items() if s in ("ok", "refused")]
    if not answered:
        return [], [], []
    ru_nodes = [n for n in CHECKHOST_NODES if n.startswith("ru")]
    other_nodes = [n for n in CHECKHOST_NODES if not n.startswith("ru")]
    ru_answered = [n for n in ru_nodes if n in answered]
    other_answered = [n for n in other_nodes if n in answered]
    ru_reach = [n for n in ru_nodes if n in reachable]
    other_reach = [n for n in other_nodes if n in reachable]
    if ru_answered and other_answered and not ru_reach and other_reach:
        return [t("why_ext_ru_blocked")], [], []
    if len(reachable) == len(answered):
        if len(answered) == len(CHECKHOST_NODES):
            return [], [], [t("fact_ext_all_ok")]
        return [], [], [
            t("fact_ext_ok_count", ok=str(len(reachable)), answered=str(len(answered)))
        ]
    fails = [n.split(".")[0] for n in answered if n not in reachable]
    return [], [
        t(
            "why_ext_partial",
            ok=str(len(reachable)),
            total=str(len(answered)),
            fails=", ".join(fails),
        )
    ], []


# --------------------------------------------------------------------------- scan

def check_single(ip: str, ports: list[int], timeout: float, dnsbl: bool = True) -> dict[str, Any]:
    """Run PTR, DNSBL and all port probes for one IP concurrently."""
    out: dict[str, Any] = {}

    def do_ptr() -> None:
        ptr = ptr_lookup(ip, timeout)
        fwd_ok: bool | None = None
        if ptr:
            fwd_ok = ip in a_lookup(ptr, timeout)
        out["ptr"] = ptr
        out["fwd_ok"] = fwd_ok

    def do_dnsbl() -> None:
        listed, refused = dnsbl_lookup(ip, timeout=min(timeout, 2.0))
        out["listed"] = listed
        out["refused"] = refused

    def do_port(port: int) -> None:
        out[f"port:{port}"] = probe_port(ip, port, timeout)

    threads = [threading.Thread(target=do_ptr, daemon=True)]
    if dnsbl:
        threads.append(threading.Thread(target=do_dnsbl, daemon=True))
    for port in ports:
        threads.append(threading.Thread(target=do_port, args=(port,), daemon=True))
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    listed = out.get("listed", [])
    refused = out.get("refused", [])
    return {
        "ip": ip,
        "ptr": out.get("ptr"),
        "fwd_ok": out.get("fwd_ok"),
        "bl_bad": [z for z in listed if z != UCE_L3],
        "uce3": UCE_L3 in listed,
        "refused": refused,
        "ports": {p: out.get(f"port:{p}", "error") for p in ports},
    }


def _trunc(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "~"


def print_table(headers: tuple[str, ...], rows: list[list[str]]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip())
    print("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())


def cmd_scan(args: argparse.Namespace) -> int:
    rep = Reporter()
    try:
        targets = parse_targets(args.targets)
        ports = [] if args.no_ports else parse_ports(args.ports)
    except ValueError as exc:
        print(f"{t('err_prefix')}{exc}", file=sys.stderr)
        return 2
    if not targets:
        print(t("err_no_targets"), file=sys.stderr)
        return 2

    rep.say("prog_scan_start", count=str(len(targets)))
    groups: dict[str, list[str]] = {}
    for ip in targets:
        groups.setdefault(_subnet_key(ip), []).append(ip)

    rkn_map: dict[str, str] = {}
    if not args.no_rkn:
        for idx, (key, ips) in enumerate(groups.items()):
            query = f"{key}.0/24" if len(ips) > 1 else ips[0]
            rep.say("prog_rkn", target=query)
            info = rkn_check(query)
            code = "unknown" if info["error"] else ("blocked" if info["blocked"] else "clean")
            for ip in ips:
                rkn_map[ip] = code
            if idx < len(groups) - 1:
                time.sleep(0.9)

    geo_map: dict[str, str] = {}
    if not args.no_geo:
        for key, ips in groups.items():
            rep.say("prog_geo", ip=ips[0])
            geo_map[key] = geo_lookup(ips[0], args.timeout)

    single = len(targets) == 1
    ports_text = ",".join(str(p) for p in ports) if ports else "-"
    ping_attempts = max(0, int(args.ping)) if (ports and not args.no_ports) else 0
    ping_timeout = max(0.1, float(args.ping_timeout))
    if ping_attempts and icmp_is_spoofed(0.5):
        rep.warn("warn_icmp_spoofed")
        ping_attempts = 0
    if ping_attempts and not single:
        rep.say("prog_ping", count=str(ping_attempts))
    progress_lock = threading.Lock()
    done_count = 0
    progress_step = max(1, len(targets) // 20)

    def work(ip: str) -> dict[str, Any]:
        nonlocal done_count
        res: dict[str, Any] | None = None
        if ping_attempts:
            alive = ping_host(ip, attempts=ping_attempts, timeout=ping_timeout)
            if alive is False:
                res = {
                    "ip": ip,
                    "ptr": None,
                    "fwd_ok": None,
                    "bl_bad": [],
                    "uce3": False,
                    "refused": [],
                    "ports": {},
                    "skipped_ping": True,
                    "ping_attempts": ping_attempts,
                }
        if res is None:
            res = check_single(ip, ports, args.timeout, dnsbl=not args.no_dnsbl)
        res["rkn_code"] = rkn_map.get(ip, "unknown")
        res["geo"] = geo_map.get(_subnet_key(ip), "-")
        if single and not res.get("skipped_ping"):
            rep.say("prog_ip", ip=ip, ports=ports_text)
        if not single:
            with progress_lock:
                done_count += 1
                if done_count % progress_step == 0 or done_count == len(targets):
                    rep.say(
                        "prog_progress", done=str(done_count), total=str(len(targets)), ip=ip
                    )
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(work, targets))

    table_rows: list[list[str]] = []
    notes: list[str] = []
    for r in rows:
        skipped = bool(r.get("skipped_ping"))
        if skipped:
            ptr = "-"
            bl = t("skipped")
            ports_cell = t("ports_skipped_ping")
        else:
            ptr = r["ptr"] or "-"
            if r["ptr"]:
                ptr += " (ok)" if r["fwd_ok"] else " (fwd!)"
            bad = r["bl_bad"]
            bl = (
                t("dnsbl_listed", zones=",".join(short_zone(z) for z in bad))
                if bad
                else t("dnsbl_clean")
            )
            if r["uce3"]:
                bl += "+UCE3"
            ports_cell = " ".join(
                f"{p}:{v.removeprefix('open:')}" for p, v in r["ports"].items()
            ) or "-"
        table_rows.append(
            [
                r["ip"],
                _trunc(ptr, 36),
                _trunc(bl, 34),
                t("rkn_" + r["rkn_code"]),
                r["geo"],
                ports_cell,
            ]
        )
        if not skipped and r["bl_bad"]:
            notes.append(
                t("note_dnsbl_listed", ip=r["ip"], zones=", ".join(r["bl_bad"]))
            )

    print_table(
        (t("hdr_ip"), t("hdr_ptr"), t("hdr_dnsbl"), t("hdr_rkn"), t("hdr_geo"), t("hdr_ports")),
        table_rows,
    )
    if any(r["uce3"] for r in rows):
        notes.append(t("note_uce3"))
    if any("zen.spamhaus.org" in r["refused"] for r in rows):
        notes.append(t("note_spamhaus"))
    if notes:
        print()
        print(t("notes_header"))
        for note in notes:
            print("  - " + note)
    evaluations = [(r["ip"], evaluate_ip(r)) for r in rows]
    if getattr(args, "check_host", False):
        if len(targets) == 1:
            rep.say("ch_wait")
            ext = checkhost_check(targets[0], ports, args.timeout)
            print_checkhost(targets[0], ext)
            if not ext.get("error"):
                ext_bad, ext_warn, ext_good = evaluate_external(ext)
                ev = evaluations[0][1]
                ev["bad"] += ext_bad
                ev["warn"] += ext_warn
                ev["good"] += ext_good
                if ext_bad:
                    ev["grade"] = "bad"
                elif ext_warn and ev["grade"] == "good":
                    ev["grade"] = "warn"
        else:
            rep.warn("ch_only_single")
    if args.domain:
        print()
        print_domain_checks(args.domain, args.dkim_selector, targets[:4], args.timeout, reporter=rep)
    rep.say("prog_done")
    print()
    print(t("summary_header"))
    counts = {"good": 0, "warn": 0, "bad": 0, "nodata": 0}
    for ip, ev in evaluations:
        counts[ev["grade"]] += 1
        print(f"{ip} - {format_verdict(ev)}")
    if len(rows) > 1:
        print(
            t(
                "sum_total",
                good=counts["good"],
                warn=counts["warn"],
                bad=counts["bad"],
                nodata=counts["nodata"],
            )
        )
        print(t("sum_pick"))
    return 0


# --------------------------------------------------------------------------- mail mode

def check_outbound_smtp(
    timeout: float = 5.0, reporter: Reporter | None = None
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for host, port in OUTBOUND_TARGETS:
        if reporter:
            reporter.say("prog_mail_outbound", host=host, port=str(port))
        t0 = time.monotonic()
        sock, state = _connect(host, port, timeout)
        ms = int((time.monotonic() - t0) * 1000)
        if sock is None:
            results.append({"host": host, "port": port, "status": state, "ms": ms, "detail": ""})
            continue
        detail = ""
        if port in (25, 587):
            banner = _recv_some(sock, timeout)
            if banner:
                detail = banner.decode("ascii", "replace").splitlines()[0][:60]
                status = "ok" if banner.startswith(b"220") else "open"
            else:
                status = "open_no_banner"
        else:
            status = "ok_tcp"
        try:
            sock.close()
        except OSError:
            pass
        results.append({"host": host, "port": port, "status": status, "ms": ms, "detail": detail})
    return results


def cmd_mail(args: argparse.Namespace) -> int:
    rep = Reporter()
    if args.ip:
        raw_ip: str | None = args.ip
    else:
        rep.say("prog_pubip")
        raw_ip = discover_public_ip(args.timeout)
    if not raw_ip:
        print(t("err_ip_unknown"), file=sys.stderr)
        return 2
    try:
        ip = _valid_ipv4(raw_ip.strip())
    except ValueError as exc:
        print(f"{t('err_prefix')}{exc}", file=sys.stderr)
        return 2

    rep.say("prog_mail_ptr")
    ptr = ptr_lookup(ip, args.timeout)
    fwd_ok = False
    if ptr:
        fwd = a_lookup(ptr, args.timeout)
        fwd_ok = ip in fwd
        if fwd_ok:
            fwd_text = t("ptr_fwd_yes")
        else:
            fwd_text = t("ptr_fwd_mismatch", addrs=",".join(fwd) or t("no_a"))
        ptr_display = f"{ptr} ({fwd_text})"
    else:
        ptr_display = t("ptr_none")
    hostname = socket.getfqdn()
    host_match = ptr is not None and hostname.rstrip(".").lower() == ptr.lower()

    print(t("mail_header", ip=ip))
    print(t("lbl_ptr", value=ptr_display))
    print(t("lbl_host", host=hostname, yesno=t("yes") if host_match else t("no")))
    print(f"GEO            : {geo_lookup(ip, args.timeout)}")

    rkn_code = "unknown"
    if args.no_rkn:
        print(t("lbl_rkn", value=t("skipped")))
    else:
        rep.say("prog_rkn", target=ip)
        info = rkn_check(ip)
        if info["error"]:
            rkn_text = t("rkn_error", err=info["error"])
        elif info["blocked"]:
            rkn_text = t("rkn_blocked_subnets", subnets=", ".join(info["subnets"]) or "n/a")
            rkn_code = "blocked"
        else:
            rkn_text = t("rkn_clean")
            rkn_code = "clean"
        print(t("lbl_rkn", value=rkn_text))

    bl_bad: list[str] = []
    uce3 = False
    if args.no_dnsbl:
        print(t("lbl_dnsbl", value=t("skipped")))
    else:
        rep.say("prog_dnsbl", ip=ip)
        listed, refused = dnsbl_lookup(ip)
        dnsbl_text, bl_bad = format_dnsbl(listed, refused)
        uce3 = UCE_L3 in listed
        print(t("lbl_dnsbl", value=dnsbl_text))

    rep.say("prog_mail_local25")
    sock, state = _connect("127.0.0.1", 25, args.timeout)
    local25 = sock is not None
    if sock is not None:
        banner = _recv_some(sock, args.timeout)
        try:
            sock.close()
        except OSError:
            pass
        first = (
            banner.decode("ascii", "replace").splitlines()[0][:70] if banner else t("no_banner")
        )
        print(t("lbl_inbound", value=t("inbound_listening", banner=first)))
    else:
        print(t("lbl_inbound", value=t("inbound_not_listening", state=state)))

    outbound: list[dict[str, Any]] = []
    if args.no_outbound:
        print(t("lbl_outbound") + " " + t("skipped"))
    else:
        print(t("lbl_outbound"))
        outbound = check_outbound_smtp(args.timeout, reporter=rep)
        for row in outbound:
            dest = f"{row['host']}:{row['port']}"
            detail = f" - {row['detail']}" if row["detail"] else ""
            status = t("st_" + str(row["status"]))
            print(f"  {dest:36s} {status}{detail} ({row['ms']} ms)")

    if args.domain:
        print()
        print_domain_checks(args.domain, args.dkim_selector, [ip], args.timeout, reporter=rep)

    good: list[str] = []
    warn: list[str] = []
    bad: list[str] = []
    notes_info: list[str] = []
    if local25:
        good.append(t("mail_fact_local25"))
    else:
        bad.append(t("mail_why_local25"))
    if not args.no_outbound and outbound:
        ok = [r for r in outbound if str(r["status"]) in ("ok", "ok_tcp")]
        fails = [
            f"{r['host']}:{r['port']}"
            for r in outbound
            if str(r["status"]) not in ("ok", "ok_tcp")
        ]
        if fails:
            warn.append(
                t(
                    "mail_why_outbound_fail",
                    ok=str(len(ok)),
                    total=str(len(outbound)),
                    fails=", ".join(fails),
                )
            )
        else:
            good.append(t("mail_fact_outbound_ok", ok=str(len(ok)), total=str(len(outbound))))
    if host_match:
        good.append(t("mail_fact_hostname_ok"))
    else:
        warn.append(t("mail_why_hostname"))
    if ptr and fwd_ok:
        good.append(t("fact_ptr_ok", ptr=ptr))
    elif ptr:
        warn.append(t("why_ptr_mismatch"))
    else:
        warn.append(t("why_ptr_missing"))
    if not args.no_rkn:
        if rkn_code == "blocked":
            bad.append(t("why_rkn_blocked"))
        elif rkn_code == "unknown":
            warn.append(t("why_rkn_unknown"))
        else:
            good.append(t("fact_rkn_clean"))
    if not args.no_dnsbl:
        if bl_bad:
            bad.append(t("why_dnsbl_listed", zones=", ".join(short_zone(z) for z in bl_bad)))
        else:
            good.append(t("fact_dnsbl_clean"))
        if uce3:
            notes_info.append(t("why_uce3"))

    if bad:
        grade = "bad"
    elif warn:
        grade = "warn"
    else:
        grade = "good"
    print()
    print(t("summary_header"))
    print(f"{t('grade_' + grade)}: " + "; ".join(bad + warn + notes_info + good))
    print(t("mail_advice_" + grade))
    return 0


# --------------------------------------------------------------------------- interactive mode

def _ask(key: str) -> str | None:
    try:
        return input(t(key)).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _interactive_scan() -> None:
    raw = _ask("prompt_targets")
    if not raw:
        return
    try:
        targets = parse_targets([raw])
    except ValueError as exc:
        print(f"{t('err_prefix')}{exc}")
        return
    port_text = _ask("prompt_ports")
    no_ports = False
    ports: list[int]
    try:
        if port_text == "0":
            ports = []
            no_ports = True
        else:
            ports = parse_ports(port_text) if port_text else parse_ports(DEFAULT_PORTS)
    except ValueError as exc:
        print(f"{t('err_prefix')}{exc}")
        return
    ping_attempts = 0
    if ports:
        ping_text = _ask("prompt_ping")
        if ping_text:
            if not ping_text.isdigit():
                print(t("prompt_invalid"))
                return
            ping_attempts = min(int(ping_text), 20)
        else:
            ping_attempts = 3
    check_host = False
    if len(targets) == 1:
        ext_text = _ask("prompt_checkhost")
        if ext_text and ext_text.strip().lower() in ("y", "yes", "д", "да", "1"):
            check_host = True
    ns = argparse.Namespace(
        targets=targets,
        ports=",".join(str(p) for p in ports),
        no_ports=no_ports,
        no_dnsbl=False,
        no_rkn=False,
        no_geo=False,
        domain=None,
        dkim_selector=DEFAULT_DKIM_SELECTOR,
        timeout=3.0,
        ping=ping_attempts,
        ping_timeout=0.8,
        workers=64,
        check_host=check_host,
    )
    cmd_scan(ns)
    print()


def _interactive_mail() -> None:
    domain = _ask("prompt_domain_mail") or None
    if domain and not _looks_like_domain(domain):
        print(t("prompt_domain_invalid"))
        domain = None
    ip = _ask("prompt_ip") or None
    if ip:
        try:
            ip = _valid_ipv4(ip)
        except ValueError as exc:
            print(f"{t('err_prefix')}{exc}")
            return
    ns = argparse.Namespace(
        ip=ip,
        domain=domain,
        dkim_selector=DEFAULT_DKIM_SELECTOR,
        no_dnsbl=False,
        no_rkn=False,
        no_outbound=False,
        timeout=5.0,
    )
    cmd_mail(ns)
    print()


def _interactive_domain() -> None:
    domain = _ask("prompt_domain_req")
    if not domain:
        return
    if not _looks_like_domain(domain):
        print(t("prompt_domain_invalid"))
        return
    selector = _ask("prompt_selector") or DEFAULT_DKIM_SELECTOR
    print()
    print_domain_checks(domain, selector, [], 5.0, reporter=Reporter())
    print()


def interactive() -> int:
    """Menu-driven mode: ask what to check and prompt for the user's own values."""
    print(t("menu_title"))
    while True:
        print()
        print(t("menu_header"))
        print("  1 - " + t("menu_scan"))
        print("  2 - " + t("menu_mail"))
        print("  3 - " + t("menu_domain"))
        print("  L - " + t("menu_lang_switch"))
        print("  0 - " + t("menu_exit"))
        raw = _ask("prompt_choice")
        if raw is None:
            return 0
        choice = raw.lower()
        if choice in ("0", "q", "quit", "exit"):
            return 0
        if choice == "l":
            set_lang("en" if get_lang() == "ru" else "ru")
            continue
        if choice == "1":
            _interactive_scan()
        elif choice == "2":
            _interactive_mail()
        elif choice == "3":
            _interactive_domain()
        else:
            print(t("prompt_invalid"))


# --------------------------------------------------------------------------- CLI

def _add_lang_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ru", action="store_true", help=t("arg_ru"))
    parser.add_argument("--en", action="store_true", help=t("arg_en"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netcheck",
        description=t("app_desc"),
        epilog=t("app_epilog"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    _add_lang_flags(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help=t("cmd_scan_help"), description=t("cmd_scan_help"))
    _add_lang_flags(sc)
    sc.add_argument("targets", nargs="+", help=t("arg_targets"))
    sc.add_argument("--ports", default=DEFAULT_PORTS, help=t("arg_ports"))
    sc.add_argument("--no-ports", action="store_true", help=t("arg_no_ports"))
    sc.add_argument("--no-dnsbl", action="store_true", help=t("arg_no_dnsbl"))
    sc.add_argument("--no-rkn", action="store_true", help=t("arg_no_rkn"))
    sc.add_argument("--no-geo", action="store_true", help=t("arg_no_geo"))
    sc.add_argument("--domain", help=t("arg_domain"))
    sc.add_argument(
        "--dkim-selector", default=DEFAULT_DKIM_SELECTOR, help=t("arg_dkim_selector")
    )
    sc.add_argument("--timeout", type=float, default=3.0, help=t("arg_timeout_scan"))
    sc.add_argument("--ping", type=int, default=3, help=t("arg_ping"))
    sc.add_argument("--ping-timeout", type=float, default=0.8, help=t("arg_ping_timeout"))
    sc.add_argument("--check-host", action="store_true", help=t("arg_check_host"))
    sc.add_argument("--workers", type=int, default=64, help=t("arg_workers"))
    sc.set_defaults(func=cmd_scan)

    ml = sub.add_parser("mail", help=t("cmd_mail_help"), description=t("cmd_mail_help"))
    _add_lang_flags(ml)
    ml.add_argument("--ip", help=t("arg_ip"))
    ml.add_argument("--domain", help=t("arg_domain"))
    ml.add_argument(
        "--dkim-selector", default=DEFAULT_DKIM_SELECTOR, help=t("arg_dkim_selector")
    )
    ml.add_argument("--no-dnsbl", action="store_true", help=t("arg_no_dnsbl"))
    ml.add_argument("--no-rkn", action="store_true", help=t("arg_no_rkn"))
    ml.add_argument("--no-outbound", action="store_true", help=t("arg_no_outbound"))
    ml.add_argument("--timeout", type=float, default=5.0, help=t("arg_timeout_mail"))
    ml.set_defaults(func=cmd_mail)
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    set_lang(detect_lang(raw_argv))
    rest = [a for a in raw_argv if a not in ("--ru", "--en")]
    if not rest:
        return interactive()
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if hasattr(args, "workers") and args.workers < 1:
        print(t("err_workers"), file=sys.stderr)
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
