"""A POST to loopback or a fleet host is not "outside the fleet" (G5).

Owner 2026-11-23: two approval cards were raised for local traffic --
``mcp__aitheros__http_post`` with an argument the classifier did not read, and a
curl whose URL lived in a shell variable (``base=http://127.0.0.1:8182/mcp``).
``net.send`` maps to rule G5 / B2 in the engine, so both surfaced as "wants to
send outside the fleet to 127.0.0.1". These pin the classifier that decides.
"""

from __future__ import annotations

from awgov.parse import _classify_mcp, _host_local, parse


def _clauses(command: str) -> list[str]:
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": "/srv/example-repo",
        "session_id": "9953db45-0000-0000-0000-000000000000",
    }
    return [step.cls for step in parse(payload).steps]


def test_loopback_private_and_fleet_hosts_are_local() -> None:
    for host in ("127.0.0.1", "127.5.6.7", "localhost", "::1", "[::1]",
                 "10.2.3.4", "192.168.1.9", "172.20.0.4", "169.254.1.2",
                 "100.101.102.103", "aither-secrets", "genesis",
                 "app.aitherium.com", "aither.os", "moe.internal"):
        assert _host_local(host), host


def test_public_hosts_are_not_local() -> None:
    for host in ("example.com", "8.8.8.8", "api.openai.com", "github.com", ""):
        assert not _host_local(host), host


def test_a_curl_url_in_a_shell_variable_is_local() -> None:
    command = (
        "t=$(cat /home/alice/.aither/session-bearer)\n"
        "base=http://127.0.0.1:8182/mcp\n"
        "curl.exe -s -X POST \"$base\" -H \"Authorization: Bearer $t\" "
        "-H \"Content-Type: application/json\" --data '{\"jsonrpc\":\"2.0\"}'\n"
    )
    classes = _clauses(command)
    assert "net.send" not in classes, classes
    assert "http.local" in classes, classes


def test_curl_url_equals_form_and_fleet_ip_are_local() -> None:
    assert "net.send" not in _clauses("curl -X POST --url=http://127.0.0.1:8114/q -d '{}'")
    assert "net.send" not in _clauses("curl -X POST http://10.0.0.5:9000/hook -d '{}'")


def test_a_real_external_post_is_still_net_send() -> None:
    assert "net.send" in _clauses("curl -X POST https://example.com/ingest -d '{}'")


def test_mcp_http_post_reads_nested_urls_and_treats_no_url_as_local() -> None:
    assert _classify_mcp("aitheros", "http_post", {})[0] == "http.local"
    assert _classify_mcp("aitheros", "http_post",
                         {"url": "http://127.0.0.1:8182/mcp"})[0] == "http.local"
    assert _classify_mcp("aitheros", "http_post",
                         {"arguments": {"url": "https://example.com/x"}})[0] == "net.send"
    assert _classify_mcp("aitheros", "http_get", {"url": "https://example.com"})[0] == "read"
