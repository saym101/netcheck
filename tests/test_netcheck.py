import socket
import threading

import pytest

import netcheck as nc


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
