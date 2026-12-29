import socket
import struct
import threading
import time
from collections.abc import Iterator

import pytest

import netcheck as nc


@pytest.fixture(autouse=True)
def _default_lang() -> Iterator[None]:
    nc.set_lang("en")
    yield
    nc.set_lang("en")


def test_parse_single_ip() -> None:
    assert nc.parse_targets(["000.000.000.000"]) == ["000.000.000.000"]


def test_parse_mixed_range_cidr_dups() -> None:
    ips = nc.parse_targets(["192.0.2.10-12,192.0.2.0/30", "192.0.2.11"])
    assert ips == [
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.12",
        "192.0.2.1",
        "192.0.2.2",
    ]


def test_parse_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        nc.parse_targets(["999.1.1.1"])
    with pytest.raises(ValueError):
        nc.parse_targets(["10.0.0.0/8"])
    with pytest.raises(ValueError):
        nc.parse_targets(["192.0.2.10-5"])


def test_parse_ports() -> None:
    assert nc.parse_ports("25, 80,443,80") == [25, 80, 443]
    with pytest.raises(ValueError):
        nc.parse_ports("25,70000")


def test_clean_txt() -> None:
    assert nc.clean_txt('"v=spf1 ip4:1.2.3.4 -all"') == "v=spf1 ip4:1.2.3.4 -all"
    assert nc.clean_txt('"part1" "part2"') == "part1part2"


def test_classify_dnsbl_answer() -> None:
    assert nc.classify_dnsbl_answer("127.0.0.2") == "listed"
    assert nc.classify_dnsbl_answer("127.255.255.254") == "refused"
    assert nc.classify_dnsbl_answer("10.0.0.1") == "other"


def test_format_dnsbl_uce_is_not_counted() -> None:
    text, bad = nc.format_dnsbl(["dnsbl-3.uceprotect.net"], [])
    assert bad == []
    assert "UCE-L3" in text
    text, bad = nc.format_dnsbl(["bl.spamcop.net", "zen.spamhaus.org"], ["zen.spamhaus.org"])
    assert bad == ["bl.spamcop.net", "zen.spamhaus.org"]
    assert "LISTED: spamcop,spamhaus" in text
    assert "refused" in text


def test_http_status_from_response() -> None:
    assert nc._http_status_from_response(b"HTTP/1.1 200 OK\r\n") == 200
    assert nc._http_status_from_response(b"garbage") is None


def test_probe_port_http_local() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        conn.recv(1024)
        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\nhi")
        conn.close()
        srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert nc.probe_port("127.0.0.1", port, 2.0, service="http") == "open:http=200"
    thread.join(3)


def test_probe_port_smtp_local() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        conn.sendall(b"220 test ESMTP\r\n")
        conn.recv(1024)
        conn.sendall(b"250 OK\r\n")
        conn.recv(1024)
        conn.sendall(b"221 Bye\r\n")
        conn.close()
        srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert nc.probe_port("127.0.0.1", port, 2.0, service="smtp") == "open:smtp"
    thread.join(3)


def test_probe_port_closed_is_refused() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    # Windows may silently drop instead of RST on a closed port, so both are valid.
    assert nc.probe_port("127.0.0.1", port, 0.5) in ("refused", "timeout")


def test_i18n_dicts_have_same_keys() -> None:
    assert set(nc.STRINGS["ru"]) == set(nc.STRINGS["en"])
    assert all(nc.STRINGS["ru"][k] and nc.STRINGS["en"][k] for k in nc.STRINGS["en"])


def test_t_switches_language() -> None:
    nc.set_lang("ru")
    assert nc.t("yes") == "ДА"
    nc.set_lang("en")
    assert nc.t("yes") == "YES"
    assert nc.t("spf_include", ip="203.0.113.10", yesno="NO") == "  explicit ip4:203.0.113.10 in SPF: NO"


def test_detect_lang_flags() -> None:
    assert nc.detect_lang(["scan", "203.0.113.10", "--ru"]) == "ru"
    assert nc.detect_lang(["--en", "scan", "203.0.113.10"]) == "en"
    assert nc.detect_lang(["--ru", "--en"]) == "en"


def test_parser_accepts_lang_flags_after_subcommand() -> None:
    parser = nc.build_parser()
    args = parser.parse_args(["scan", "203.0.113.10", "--en", "--no-ports"])
    assert args.targets == ["203.0.113.10"]
    assert args.no_ports is True
    args = parser.parse_args(["mail", "--ru", "--no-outbound"])
    assert args.no_outbound is True


def test_interactive_scan_ru(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    nc.set_lang("ru")
    calls: list[object] = []

    def fake_scan(ns: object) -> int:
        calls.append(ns)
        return 0

    monkeypatch.setattr(nc, "cmd_scan", fake_scan)
    answers = iter(["1", "203.0.113.10", "", "", "", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert nc.interactive() == 0
    assert len(calls) == 1
    ns = calls[0]
    assert getattr(ns, "targets") == ["203.0.113.10"]
    assert getattr(ns, "domain") is None
    assert getattr(ns, "ports") == "22,25,80,443"
    assert getattr(ns, "ping") == 3
    assert getattr(ns, "check_host") is False
    assert "Проверить IP" in capsys.readouterr().out


def test_interactive_scan_skip_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def fake_scan(ns: object) -> int:
        calls.append(ns)
        return 0

    monkeypatch.setattr(nc, "cmd_scan", fake_scan)
    # menu 1 -> target -> ports "0" (skip) -> check-host "" (no) -> menu exit 0
    answers = iter(["1", "203.0.113.10", "0", "", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert nc.interactive() == 0
    ns = calls[0]
    assert getattr(ns, "no_ports") is True
    assert getattr(ns, "ports") == ""
    assert getattr(ns, "ping") == 0


def test_interactive_lang_switch(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    nc.set_lang("en")
    answers = iter(["l", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert nc.interactive() == 0
    out = capsys.readouterr().out
    assert "What do you want to check?" in out
    assert "Что проверяем?" in out


def test_main_no_args_goes_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[bool] = []

    def fake_interactive() -> int:
        called.append(True)
        return 0

    monkeypatch.setattr(nc, "interactive", fake_interactive)
    assert nc.main([]) == 0
    assert called == [True]


def test_default_ports_include_ssh() -> None:
    assert nc.DEFAULT_PORTS == "22,25,80,443"


def test_probe_port_ssh_local() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
        time.sleep(0.2)
        conn.close()
        srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert nc.probe_port("127.0.0.1", port, 2.0, service="ssh") == "open:ssh"
    thread.join(3)


def test_probe_port_generic_detects_ssh_banner() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
        time.sleep(0.2)
        conn.close()
        srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    # Any non-standard port (e.g. 22057) with an SSH banner is detected as ssh.
    assert nc.probe_port("127.0.0.1", port, 2.0) == "open:ssh"
    thread.join(3)


def _row(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "rkn_code": "clean",
        "bl_bad": [],
        "uce3": False,
        "ptr": "mail.example.com",
        "fwd_ok": True,
        "ports": {22: "open:ssh", 80: "open:http=200"},
    }
    base.update(kw)
    return base


def test_evaluate_ip_good() -> None:
    ev = nc.evaluate_ip(_row())
    assert ev["grade"] == "good"
    verdict = nc.format_verdict(ev)
    assert verdict.startswith("GOOD")
    assert "SSH (22)" in verdict
    assert "HTTP 200 (80)" in verdict


def test_evaluate_ip_bad_signals() -> None:
    assert nc.evaluate_ip(_row(rkn_code="blocked"))["grade"] == "bad"
    assert nc.evaluate_ip(_row(bl_bad=["bl.spamcop.net"]))["grade"] == "bad"
    assert nc.evaluate_ip(_row(ports={80: "open:tcp-only"}))["grade"] == "bad"
    assert nc.evaluate_ip(_row(ports={443: "open:reset"}))["grade"] == "bad"
    # empty banner on 22/25 is a warning, not a DPI verdict
    ev = nc.evaluate_ip(_row(ports={22: "open:ssh", 25: "open:no-data", 80: "open:http=200"}))
    assert ev["grade"] == "warn"
    assert any("25" in w for w in ev["warn"])


def test_evaluate_ip_info_warn_and_nodata() -> None:
    ev = nc.evaluate_ip(_row(uce3=True))
    assert ev["grade"] == "good"
    assert any("UCEPROTECT" in i for i in ev["info"])
    assert any("UCEPROTECT" in i for i in [nc.format_verdict(ev)])
    ev = nc.evaluate_ip(_row(ptr=None, fwd_ok=None))
    assert ev["grade"] == "good"
    assert any("PTR" in i for i in ev["info"])
    ev = nc.evaluate_ip(_row(ptr="mail.example.com", fwd_ok=False))
    assert ev["grade"] == "warn"
    ev = nc.evaluate_ip(_row(ports={80: "timeout", 443: "timeout"}, ptr=None, fwd_ok=None))
    assert ev["grade"] == "nodata"


def test_dns_parse_a() -> None:
    packet = (
        struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + b"\x01a\x07example\x00"
        + struct.pack(">HH", 1, 1)
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 1, 1, 300, 4)
        + bytes([127, 0, 0, 2])
    )
    assert nc._dns_parse_a(packet) == (0, ["127.0.0.2"])
    # NXDOMAIN with no answers
    nx = struct.pack(">HHHHHH", 0x1234, 0x8183, 1, 0, 0, 0) + b"\x00" + struct.pack(">HH", 1, 1)
    assert nc._dns_parse_a(nx) == (3, [])
    assert nc._dns_parse_a(b"short") is None


def test_dnsbl_from_answers() -> None:
    zones = ("zen.spamhaus.org", "dnsbl-3.uceprotect.net", "bl.spamcop.net")
    answers = {
        "zen.spamhaus.org": ["127.255.255.254"],
        "dnsbl-3.uceprotect.net": ["127.0.0.2"],
        "bl.spamcop.net": [],
    }
    listed, refused = nc._dnsbl_from_answers(zones, answers)
    assert listed == ["dnsbl-3.uceprotect.net"]
    assert refused == ["zen.spamhaus.org"]


def test_ping_has_reply() -> None:
    assert nc._ping_has_reply("Reply from 1.2.3.4: bytes=32 time=5ms TTL=57")
    assert nc._ping_has_reply("64 bytes from 1.2.3.4: icmp_seq=1 ttl=64 time=0.1 ms")
    assert not nc._ping_has_reply("Request timed out.")


def test_ping_localhost() -> None:
    assert nc.ping_host("127.0.0.1", attempts=1, timeout=1.0) is True


def test_evaluate_ip_skipped_ping() -> None:
    row = _row(skipped_ping=True, ping_attempts=3, ports={}, ptr=None, fwd_ok=None, bl_bad=[])
    ev = nc.evaluate_ip(row)
    assert ev["grade"] == "nodata"
    assert any("ping" in w.lower() for w in ev["warn"])


def test_ch_format_and_ok() -> None:
    http_ok = [[1, 0.08, "OK", "200", "203.0.113.10"]]
    http_fail = [[0, 3.0, "Connection timed out", None, None]]
    tcp_ok = [{"address": "203.0.113.10", "time": 0.07}]
    tcp_fail = [{"error": "Connection timed out"}]
    assert nc._ch_format_http(http_ok).startswith("OK 200")
    assert "FAIL" in nc._ch_format_http(http_fail)
    assert nc._ch_format_tcp(tcp_ok).startswith("OPEN")
    assert "FAIL" in nc._ch_format_tcp(tcp_fail)
    assert nc._ch_ok("http", http_ok) and not nc._ch_ok("http", http_fail)
    assert nc._ch_ok("tcp", tcp_ok) and not nc._ch_ok("tcp", tcp_fail)


def test_ch_status_refused_and_timeout() -> None:
    assert nc._ch_status("tcp", [{"error": "Connection refused"}]) == "refused"
    assert nc._ch_status("tcp", [{"error": "Connection timed out"}]) == "timeout"
    assert nc._ch_status("tcp", None) == "unknown"
    # HTTP 404 is a real response (reachable), not a failure
    http_404 = [[0, 0.12, "Not Found", 404, "203.0.113.10"]]
    assert nc._ch_status("http", http_404) == "ok"
    assert nc._ch_format_http(http_404).startswith("HTTP 404")
    assert nc._ch_ok("http", http_404)


def test_evaluate_external_missing_node_and_refused() -> None:
    ok_val = [[1, 0.1, "OK", "200", "203.0.113.10"]]
    data = {n: ok_val for n in nc.CHECKHOST_NODES if n != "ru1.node.check-host.net"}
    ext = {"http": data, "tcp": None, "tcp_port": None, "error": None}
    bad, warn, good = nc.evaluate_external(ext)
    assert not bad and not warn and good
    refused = [{"error": "Connection refused"}]
    tcp_data = {n: refused for n in nc.CHECKHOST_NODES}
    ext = {"http": None, "tcp": tcp_data, "tcp_port": 22, "error": None}
    bad, warn, good = nc.evaluate_external(ext)
    assert not bad and not warn and good


def test_evaluate_external_ru_blocked_and_all_ok() -> None:
    ru = [n for n in nc.CHECKHOST_NODES if n.startswith("ru")]
    other = [n for n in nc.CHECKHOST_NODES if not n.startswith("ru")]
    ok_val = [[1, 0.1, "OK", "200", "203.0.113.10"]]
    fail_val = [[0, 3.0, "Connection timed out", None, None]]
    ru_fail = {n: fail_val for n in ru}
    other_ok = {n: ok_val for n in other}
    ext = {"http": {**ru_fail, **other_ok}, "tcp": None, "tcp_port": None, "error": None}
    bad, _warn, good = nc.evaluate_external(ext)
    assert bad and not good
    all_ok = {n: ok_val for n in nc.CHECKHOST_NODES}
    ext = {"http": all_ok, "tcp": None, "tcp_port": None, "error": None}
    bad, warn, good = nc.evaluate_external(ext)
    assert not bad and not warn and good
