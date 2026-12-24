import ipaddress
import json
from types import SimpleNamespace

import pytest

from qsuite import network_guard as ng
from qsuite.config import Settings
from qsuite.packages import SecurityConfig


@pytest.fixture
def feeds(monkeypatch):
    monkeypatch.setattr(ng, "SOURCES", {k: (v[0], 1) for k, v in ng.SOURCES.items()})
    return {"updated": 100, "feeds": {"vpn4": ["8.8.8.0/24"], "vpn6": ["2001:4860::/32"],
                                      "proxies": ["9.9.9.9/32"], "tor": ["11.1.1.1/32"]}}


def test_defaults_off_and_exceptions_are_narrow():
    assert Settings().security.vpn_protection_enabled is False
    assert SecurityConfig(trusted_cidrs=[], trusted_countries=[], trusted_continents=[], risk_weights={}).vpn_protection_enabled is False
    for value in ["true", 1]:
        with pytest.raises(ValueError):
            Settings(security={"vpn_protection_enabled": value})
    for value in ["0.0.0.0/0", "8.8.0.0/16", "::/0", "2001:4860::/32", "$(id)"]:
        with pytest.raises(ValueError):
            Settings(security={"vpn_allow_cidrs": [value]})


@pytest.mark.parametrize("value", ["0.0.0.0/0", "10.0.0.0/8", "127.0.0.1", "::1", "192.168.1.1", "8.8.8.0/7", "$(id)"])
def test_feed_cannot_include_private_or_broad_networks(value):
    with pytest.raises(ValueError):
        ng.network(value)


def test_rule_order_drops_all_inbound_protocols_without_bypassing_other_bans():
    for v6 in [False, True]:
        text = ng.rule_block(v6)
        assert text.index("ctdir REPLY") < text.index("-j DROP")
        assert "--match-set qng_allow" in text and "-j RETURN" in text
        assert "ACCEPT" not in text and "--dport" not in text


def test_set_update_failure_swaps_back_already_changed_sets(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[1:3] == ["swap", "qng_deny6"]:
            raise ValueError("fixture swap failure")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(ng, "run", run)
    with pytest.raises(ValueError):
        ng.apply_sets({"qng_deny4": [ipaddress.ip_network("8.8.8.8")], "qng_deny6": []})
    assert sum(a[1:3] == ["swap", "qng_deny4"] for a in calls) == 2
    assert any(a[1:3] == ["destroy", "qng_deny4_next"] for a in calls)


@pytest.fixture
def firewall_files(tmp_path, monkeypatch):
    monkeypatch.setattr(ng, "UFW", tmp_path)
    monkeypatch.setattr(ng, "ENTRY", str(tmp_path / "network-guard"))
    monkeypatch.setattr(ng, "check_root_file", lambda p: None)
    read_text = ng.Path.read_text
    monkeypatch.setattr(ng.Path, "read_text", lambda path, *a, **kw: "fixture-boot"
                        if str(path) == "/proc/sys/kernel/random/boot_id" else read_text(path, *a, **kw))
    originals = {"before.rules": "*filter\n:ufw-before-input - [0:0]\n# End required lines\n-A ufw-before-input -s 8.8.4.4 -j DROP\nCOMMIT\n",
                 "before6.rules": "*filter\n:ufw6-before-input - [0:0]\n# End required lines\nCOMMIT\n",
                 "before.init": '#!/bin/sh\ncase "$1" in\nstart) ;;\nesac\n'}
    for name, text in originals.items():
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o640)
    monkeypatch.setattr(ng, "observed", lambda: ng.BEGIN in (tmp_path / "before.rules").read_text())
    return tmp_path, originals


@pytest.fixture
def firewall_kernel(firewall_files, monkeypatch):
    root, _ = firewall_files
    calls = []
    rules = {"iptables": [], "ip6tables": []}
    monkeypatch.setattr(ng.shutil, "which", lambda p: "/usr/sbin/" + p)

    def run(argv, **kwargs):
        calls.append(argv)
        program, action, *args = argv
        program = program.rsplit("/", 1)[-1]
        if program == "ufw" and action == "reload":
            for name, tool, prefix in (("before.rules", "iptables", "ufw"), ("before6.rules", "ip6tables", "ufw6")):
                chain = prefix + "-qnetguard"
                if ng.BEGIN in (root / name).read_text():
                    rules[tool] = ["-N " + chain, f"-A {prefix}-before-input -j {chain}"]
        if program in rules:
            family = rules[program]
            if action == "-S":
                return SimpleNamespace(returncode=0, stdout="\n".join(family))
            if action == "-D":
                family.remove("-A " + " ".join(args))
            if action == "-X":
                family.remove("-N " + args[0])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(ng, "run", run)
    return calls, rules, run


def test_firewall_enable_disable_preserves_other_rules_and_is_idempotent(firewall_files, firewall_kernel):
    root, originals = firewall_files
    calls, _, _ = firewall_kernel
    ng.firewall(True)
    assert "-s 8.8.4.4 -j DROP" in (root / "before.rules").read_text()
    first = len(calls)
    ng.firewall(True)
    assert len(calls) == first
    ng.firewall(False)
    assert all((root / name).read_text() == text for name, text in originals.items())
    assert ["/usr/sbin/iptables", "-X", "ufw-qnetguard"] in calls
    assert ["/usr/sbin/ip6tables", "-X", "ufw6-qnetguard"] in calls


def test_firewall_native_validation_failure_restores_files(firewall_files, monkeypatch):
    root, originals = firewall_files

    def fail(argv, **kw):
        if "--test" in argv:
            raise ValueError("fixture syntax failure")

    monkeypatch.setattr(ng, "run", fail)
    with pytest.raises(ValueError):
        ng.firewall(True)
    assert all((root / name).read_text() == text for name, text in originals.items())


def test_disabled_reconcile_finishes_interrupted_cleanup(firewall_files, firewall_kernel, monkeypatch):
    root, originals = firewall_files
    calls, rules, kernel_run = firewall_kernel
    settings = Settings()
    monkeypatch.setattr(ng, "ROOT", root / "state")
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ng, "load", lambda **kw: settings)
    ipv6 = True
    monkeypatch.setattr(ng.shutil, "which", lambda p: "/usr/sbin/" + p if ipv6 or p != "ip6tables" else None)
    ng.ROOT.mkdir()
    managed = (ng.BEGIN + "managed content\n" + ng.END).replace("\n", "\r\n")
    # Keep a CRLF line outside the managed block in each file.
    originals = {name: "# untouched\r\n" + text for name, text in originals.items()}
    for completed in range(1, 4):
        for index, (name, text) in enumerate(originals.items()):
            (root / name).write_bytes((text + (managed if index >= completed else "")).encode())
        ipv6 = completed != 3
        if not ipv6:
            (root / "before6.rules").unlink()
        unrelated = "-A ufw-before-input -s 8.8.4.4/32 -j DROP"
        rules["iptables"] = [unrelated]
        if not ipv6:
            rules["iptables"] += ["-N ufw-qnetguard", "-A ufw-before-input -j ufw-qnetguard"]
        rules["ip6tables"] = ["-N ufw6-qnetguard"] if ipv6 else []
        ng.save_status(settings)
        before = ng.status(settings)
        result = ng.execute("reconcile")
        assert all((root / name).read_bytes() == text.encode() for name, text in originals.items()
                   if ipv6 or name != "before6.rules")
        assert (root / "before6.rules").exists() == ipv6
        assert rules == {"iptables": [unrelated], "ip6tables": []}
        assert before["active"] is False and before["partial"] is True
        assert result["active"] is False and result["partial"] is False
        assert ng.status(settings)["partial"] is False

    assert ["/usr/sbin/ufw", "reload"] not in calls
    originals.pop("before6.rules")
    calls.clear()
    files = {name: (root / name).stat().st_ino for name in originals}
    ng.execute("reconcile")
    assert all(action == "-S" for program, action, *_ in calls if program != "/usr/bin/systemctl")
    assert {name: (root / name).stat().st_ino for name in originals} == files
    assert all((root / name).read_bytes() == text.encode() for name, text in originals.items())
    state = ng.ROOT / "status.json"
    legacy = json.loads(state.read_text())
    del legacy["partial"]
    state.write_text(json.dumps(legacy))
    assert ng.status(settings)["partial"] is None

    def fail_delete(argv, **kwargs):
        if argv[1] == "-X":
            return SimpleNamespace(returncode=1)
        return kernel_run(argv, **kwargs)

    rules["iptables"].append("-N ufw-qnetguard")
    monkeypatch.setattr(ng, "run", fail_delete)
    with pytest.raises(ng.GuardError, match="cleanup incomplete"):
        ng.execute("reconcile")
    assert ng.status(settings)["partial"] is True
    monkeypatch.setattr(ng, "run", kernel_run)
    assert ng.execute("reconcile")["partial"] is False


def test_disable_cleans_other_files_and_ipv4_despite_errors(firewall_files, firewall_kernel, monkeypatch):
    root, originals = firewall_files
    _, rules, kernel_run = firewall_kernel
    ng.firewall(True)
    path = root / "before.rules"
    ambiguous = path.read_bytes() + ng.BEGIN.encode()
    path.write_bytes(ambiguous)
    unrelated = "-A ufw-before-input -s 8.8.4.4/32 -j DROP"
    rules["iptables"].append(unrelated)
    ipv6_rules = rules["ip6tables"].copy()

    def run(argv, **kwargs):
        if argv == ["/usr/sbin/ip6tables", "-S"]:
            return SimpleNamespace(returncode=1, stderr="unexpected inspection error")
        return kernel_run(argv, **kwargs)

    monkeypatch.setattr(ng, "run", run)
    with pytest.raises(ng.GuardError) as error:
        ng.firewall(False)
    assert path.read_bytes() == ambiguous
    for name in ("before6.rules", "before.init"):
        assert (root / name).read_text() == originals[name]
    assert rules == {"iptables": [unrelated], "ip6tables": ipv6_rules}
    assert "before.rules: ambiguous managed UFW block" in str(error.value)
    assert "cannot inspect UFW VPN policy in ip6tables" in str(error.value)


def test_failed_download_keeps_cached_lists_and_kernel_sets(tmp_path, monkeypatch, feeds):
    monkeypatch.setattr(ng, "ROOT", tmp_path)
    monkeypatch.setattr(ng, "check_root_file", lambda p: None)
    monkeypatch.setattr(ng, "load", lambda **kw: Settings(security={"vpn_protection_enabled": True}))
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ng.shutil, "which", lambda p: "/usr/sbin/" + p)
    monkeypatch.setattr(ng, "run", lambda *a, **k: SimpleNamespace(stdout="Status: active", returncode=0))
    monkeypatch.setattr(ng, "download", lambda previous: (_ for _ in ()).throw(ValueError("feed unavailable")))
    monkeypatch.setattr(ng, "apply_sets", lambda values: pytest.fail("sets must not change"))
    path = tmp_path / "cache.json"
    path.write_text(json.dumps(feeds))
    before = path.read_bytes()
    with pytest.raises(ValueError, match="feed unavailable"):
        ng.execute("refresh")
    assert path.read_bytes() == before


def test_ssh_management_peer_cannot_be_silently_blocked(monkeypatch, feeds):
    accepted, started = True, 999
    processes = "123 1 4 sshd: owner [priv]\n"
    address, local_port, peer_port = "8.8.8.8", 2200, 54321
    journal_port = peer_port
    calls = []
    monkeypatch.setattr(ng.time, "time", lambda: 1000)
    monkeypatch.setattr(ng.shutil, "which", lambda p, **kw: None)

    def run(argv, **kwargs):
        calls.append(argv)
        program = argv[0].rsplit("/", 1)[-1]
        if program == "systemctl":
            return SimpleNamespace(stdout="LoadState=not-found\n", returncode=1)
        if program == "ss" and "-Hlntp" in argv:
            return SimpleNamespace(stdout="LISTEN 0 128 *:2200 *:*\n", returncode=0)
        if program == "ss":
            stdout = f"0 0 [::]:{local_port} [{address}]:{peer_port}\n"
            if len(argv) > 4 and f":{local_port}" not in argv[-1].split():
                stdout = ""
            return SimpleNamespace(stdout=stdout, returncode=0)
        if program == "ps":
            return SimpleNamespace(stdout=processes, stderr="", returncode=0 if processes else 1)
        assert program == "journalctl"
        entry = {"MESSAGE": f"Accepted publickey for owner from {address} port {journal_port} ssh2",
                 "_UID": "0", "_COMM": "sshd-session", "_PID": "123",
                 "__REALTIME_TIMESTAMP": str(started * 1_000_000)}
        return SimpleNamespace(stdout=json.dumps(entry) if accepted else "", stderr="", returncode=0 if accepted else 1)

    monkeypatch.setattr(ng, "run", run)
    for address in ("8.8.8.8", "2001:4860::1", "::ffff:8.8.8.8"):
        with pytest.raises(ng.GuardError, match="SSH peer"):
            ng.check_management(ng.sets(feeds, []))
        ip = ipaddress.ip_address(address)
        ng.check_management(ng.sets(feeds, [str(ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip)]))

    assert [argv for argv in calls if argv[0] not in {"/usr/bin/ps", "/usr/bin/journalctl"}] == [
        ["/usr/bin/ss", "-Hnt", "state", "established"]
    ] * 6
    journal_port += 1
    ng.check_management(ng.sets(feeds, []))
    journal_port = peer_port

    accepted = False
    ng.check_management(ng.sets(feeds, []))
    processes += "124 123 1 sshd: owner@pts/0\n"
    with pytest.raises(ng.GuardError, match="cannot verify SSH sessions"):
        ng.check_management(ng.sets(feeds, []))
    processes = processes.splitlines()[0] + "\n"
    accepted, started = True, 990  # Record from a previous use of this PID.
    ng.check_management(ng.sets(feeds, []))
    local_port, peer_port = 40000, 443
    processes = ""
    ng.check_management(ng.sets(feeds, []))


def test_ssh_session_titles_without_journal_records(monkeypatch, feeds):
    def run(argv, **kwargs):
        if argv[0] == "/usr/bin/ss":
            return SimpleNamespace(stdout="0 0 192.0.2.1:22 8.8.8.8:54321\n")
        if argv[0] == "/usr/bin/ps":
            return SimpleNamespace(stdout=processes, returncode=0)
        assert argv[0] == "/usr/bin/journalctl"
        return SimpleNamespace(stdout="", stderr="", returncode=1)

    monkeypatch.setattr(ng, "run", run)
    values = ng.sets(feeds, [])
    for title in ("sshd: owner", "sshd-session: owner@pts/0,pts/1"):
        processes = f"123 1 4 sshd: owner [priv]\n124 123 1 {title}\n"
        with pytest.raises(ng.GuardError, match="cannot verify SSH sessions"):
            ng.check_management(values)
    for title in ("sshd: owner [preauth]", "sshd-session: unknown [net]", "sshd: /usr/sbin/sshd -D [listener]"):
        processes = f"124 1 1 {title}\n"
        ng.check_management(values)


def test_offline_restore_lost_cache_keeps_ufw_bootable(monkeypatch):
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ng, "load", lambda **kw: Settings(security={"vpn_protection_enabled": True}))
    monkeypatch.setattr(ng, "run", lambda *a, **k: SimpleNamespace(returncode=1))
    monkeypatch.setattr(ng, "cache", lambda: (_ for _ in ()).throw(ValueError("lost cache")))
    applied = []
    monkeypatch.setattr(ng, "apply_sets", applied.append)
    ng.restore()
    assert len(applied) == 1 and len(applied[0]) == 4 and not any(applied[0].values())


def test_corrupt_cache_recovers_only_after_validated_download(tmp_path, monkeypatch, feeds):
    monkeypatch.setattr(ng, "ROOT", tmp_path)
    monkeypatch.setattr(ng, "check_root_file", lambda p: None)
    monkeypatch.setattr(ng, "load", lambda **kw: Settings(security={"vpn_protection_enabled": True}))
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ng.shutil, "which", lambda p: "/usr/sbin/" + p)
    monkeypatch.setattr(ng, "run", lambda *a, **k: SimpleNamespace(stdout="Status: active", returncode=0))
    monkeypatch.setattr(ng, "check_management", lambda values: None)
    monkeypatch.setattr(ng, "observed", lambda: True)
    monkeypatch.setattr(ng, "save_status", lambda settings, value: value)
    monkeypatch.setattr(ng, "download", lambda previous: feeds if previous is None else pytest.fail("corrupt cache trusted"))
    applied = []
    monkeypatch.setattr(ng, "apply_sets", applied.append)
    path = tmp_path / "cache.json"
    path.write_text("not-json")
    assert ng.execute("refresh") == feeds
    assert applied and json.loads(path.read_text()) == feeds


def test_download_uses_actual_proxy_exit_addresses_and_fixed_sources(monkeypatch, feeds):
    bodies = {"vpn4": b"8.8.8.0/24\n", "vpn6": b"2001:4860::/32\n",
              "proxies": b'[{"host":"8.8.4.4","exit_ip":"9.9.9.9"}]',
              "tor": b'{"relays":[{"exit_addresses":["11.1.1.1"]}]}'}

    class Response:
        def __init__(self, url):
            self.url = url

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def geturl(self):
            return self.url

        def read(self, limit):
            assert limit <= 6_000_001
            return next(bodies[name] for name, (url, _) in ng.SOURCES.items() if url == self.url)

    monkeypatch.setattr(ng.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=lambda req, timeout: Response(req.full_url)))
    result = ng.download()
    assert result["feeds"]["proxies"] == ["9.9.9.9/32"]
    assert result["feeds"]["vpn6"] == ["2001:4860::/32"]
    assert len(result["sha256"]) == 4
    before = feeds | {"feeds": feeds["feeds"] | {"vpn4": ["8.8.8.0/24"] * 4}}
    with pytest.raises(ValueError, match="abrupt VPN"):
        ng.download(before)


def test_redirects_cannot_contact_another_origin_or_plain_http():
    request = ng.urllib.request.Request(ng.SOURCES["vpn4"][0])
    for target in ["http://raw.githubusercontent.com/list", "https://evil.invalid/", "https://127.0.0.1/"]:
        with pytest.raises(ValueError, match="different origin"):
            ng.SameOriginRedirect().redirect_request(request, None, 302, "redirect", {}, target)


def test_package_removal_cleans_owned_objects_even_with_ipv4_marker_missing(firewall_files, firewall_kernel, tmp_path, monkeypatch):
    root, originals = firewall_files
    state = root / "state"
    monkeypatch.setattr(ng, "ROOT", state)
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ng, "load", lambda **kw: (_ for _ in ()).throw(ValueError("invalid config.toml")))
    calls, _, _ = firewall_kernel
    monkeypatch.setattr(ng, "download", lambda *a: pytest.fail("removal must be offline"))
    ng.firewall(True)
    (root / "before.rules").write_text(originals["before.rules"])
    result = ng.execute("remove")
    assert result["active"] is False and "removed" in result["phase"]
    assert all((root / name).read_bytes() == text.encode() for name, text in originals.items())
    assert ng.status(Settings(security={"vpn_protection_enabled": True}))["active"] is False
    assert ["/usr/sbin/ufw", "reload"] in calls
    for program, chain in (("iptables", "ufw-qnetguard"), ("ip6tables", "ufw6-qnetguard")):
        assert ["/usr/sbin/" + program, "-X", chain] in calls
    assert {a[2] for a in calls if a[1] == "destroy"} == {
        n + suffix for n in ("qng_deny4", "qng_deny6", "qng_allow4", "qng_allow6") for suffix in ("", "_next")}
    assert not any("reset" in a or "disable" in a for a in calls)
    ng.execute("remove")
    monkeypatch.setattr(ng, "firewall", lambda enabled: (_ for _ in ()).throw(ng.GuardError("cleanup failed")))
    with pytest.raises(ng.GuardError, match="cleanup failed"):
        ng.execute("remove")
    from tests.test_packaging import module
    from pathlib import Path

    package = module("remove_lifecycle", "package.py")
    monkeypatch.setattr(package, "STATE", state)
    monkeypatch.setattr(package, "Path", lambda path: state if path == "/run/systemd/system" else root if path == "/etc/ufw" else Path(path))
    monkeypatch.setattr(package, "trusted_runtime_path", lambda path: None)
    lifecycle_calls = []
    def package_run(argv, **kwargs):
        lifecycle_calls.append(argv)
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(package.subprocess, "run", package_run)
    monkeypatch.setattr(package.sys, "argv", ["package.py", "stop", "remove"])
    (root / "before.init").write_text(originals["before.init"] + ng.BEGIN + ng.END)
    package.main()
    cleanup = ["/opt/qsuite/current/venv/bin/python", "-m", "qsuite.network_guard", "remove"]
    assert cleanup in lifecycle_calls
    assert lifecycle_calls.index(cleanup) > next(i for i, a in enumerate(lifecycle_calls) if "disable" in a)
    assert lifecycle_calls.index(cleanup) > next(i for i, a in enumerate(lifecycle_calls) if "qsuite-network-guard-refresh.service" in a)
    monkeypatch.setattr(package, "remove_network_guard", lambda: (_ for _ in ()).throw(ValueError("refuse removal")))
    with pytest.raises(ValueError, match="refuse removal"):
        package.main()


def test_failed_set_destruction_records_removed_firewall(firewall_files, firewall_kernel, monkeypatch):
    root, originals = firewall_files
    monkeypatch.setattr(ng, "ROOT", root / "state")
    monkeypatch.setattr(ng.os, "geteuid", lambda: 0)
    _, _, kernel_run = firewall_kernel
    monkeypatch.setattr(ng, "load", lambda **kw: pytest.fail("remove must not load config"))
    ng.firewall(True)
    ng.ROOT.mkdir()
    ng.save_status(Settings(security={"vpn_protection_enabled": True}))

    def run(argv, **kwargs):
        if argv[1] == "destroy":
            return SimpleNamespace(returncode=1)
        return kernel_run(argv, **kwargs)

    monkeypatch.setattr(ng, "run", run)
    with pytest.raises(ng.GuardError, match="ipset removal failed"):
        ng.execute("remove")
    saved = json.loads((ng.ROOT / "status.json").read_text())
    assert saved["active"] is False
    assert "ipset removal failed" in saved["phase"]
    assert all((root / name).read_text() == text for name, text in originals.items())
