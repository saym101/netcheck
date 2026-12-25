import socket
import threading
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
    answers = iter(["1", "203.0.113.10", "example.com", "", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert nc.interactive() == 0
    assert len(calls) == 1
    ns = calls[0]
    assert getattr(ns, "targets") == ["203.0.113.10"]
    assert getattr(ns, "domain") == "example.com"
    assert getattr(ns, "ports") == "25,80,443"
    assert "Проверить IP" in capsys.readouterr().out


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
