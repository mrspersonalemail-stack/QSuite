#!/usr/bin/env python3
"""Qualify upgrades using synthetic state in ONE fresh disposable container/VM.

Exit 0 = pass, 1 = fail, 77 = unsupported. Reports contain no fixture secrets.
Never repair the old maintainer scripts: their actual dpkg failure paths matter.
"""

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

CASES = ("upgrade", "failed-unpack", "failed-configure", "reinstall", "tampered", "vpn", "remove", "purge")
UNITS = ("qsuite-helper.service", "qsuite-agent.service", "qsecurity.service", "qsuite-watchdog.timer")
TIMER = "qsuite-network-guard-refresh.timer"
STATE = Path("/var/lib/qsuite-watchdog")
BASELINE = STATE / "baseline.json"
CONFIG = Path("/etc/qsuite/config.toml")
KEY = Path("/etc/qsuite/secrets/auth-key")
PYTHON = "/opt/qsuite/current/venv/bin/python"
OLD_HASHES = {
    12: "660485308ad733445c4ac98d67e9efcccb0691164cbc43b9a99414ad8e4ee97b",
    14: "a472b325330426d9630d715e957b2b4d2e28cd1278322d31162708c6995aff1c",
}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def run(*argv, required=True, secret=False):
    secret = secret or Path(argv[0]).name == "systemd-creds"
    try:
        result = subprocess.run(argv, text=True, stdout=subprocess.PIPE,  # noqa: S603 -- fixed fixture argv
                                stderr=subprocess.PIPE if secret else subprocess.STDOUT,
                                timeout=300, check=False)
    except subprocess.TimeoutExpired as exc:
        output = exc.output or b""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        if not required:
            result = subprocess.CompletedProcess(argv, 124, stdout=output + "\ncommand timed out", stderr="")
        else:
            tail = "" if secret else ": " + output[-2000:].strip()
            raise RuntimeError(f"fixture command timed out: {Path(argv[0]).name}{tail}") from None
    if required and result.returncode:
        tail = "" if secret else ": " + result.stdout[-2000:].strip()
        raise RuntimeError(f"fixture command failed: {Path(argv[0]).name} (exit {result.returncode}){tail}")
    if result.returncode and not secret:
        print(f"fixture command {Path(argv[0]).name} exited {result.returncode}: "
              + result.stdout[-2000:].strip())
    return result


def mismatches(output):
    return [line for line in output.splitlines() if re.search(
        r"(baseline|integrity|tamper).*(mismatch|differ|changed|tamper)|"
        r"(mismatch|tamper).*baseline", line, re.I)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows(path, query):
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        return db.execute(query).fetchall()


def private_state():
    # Exclude mutable login/replay counters; preserve password/TOTP ciphertext exactly.
    return {
        "config": digest(CONFIG), "auth_key": digest(KEY),
        "private_files": {str(p): digest(p) for p in (
            Path("/etc/qsuite/tls/key.pem"), Path("/etc/qsuite/tls/cert.pem"),
            Path("/etc/qsuite/secrets/bootstrap-releaseowner.cred"),
            Path("/etc/qsuite/secrets/bootstrap-totpuser.cred"))},
        "accounts": rows(Path("/var/lib/qsuite/qsuite.db"),
                         "SELECT id,username,password,role,enabled,totp,totp_pending,created "
                         "FROM users ORDER BY id"),
        "recovery": rows(Path("/var/lib/qsuite/qsuite.db"),
                         "SELECT user_id,code_hash,used FROM recovery ORDER BY code_hash"),
        "security_baseline": rows(Path("/var/lib/qsecurity/qsecurity.db"),
                                  "SELECT * FROM baseline ORDER BY path"),
    }


class API:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        context = ssl.create_default_context(cafile="/etc/qsuite/tls/cert.pem")
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, path, body=None, csrf=False):
        headers = {"Origin": "https://localhost:9080", "Accept": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = next(c.value for c in self.jar if c.name == "__Host-qsuite-csrf")
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request("https://localhost:9080" + path, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=10) as response:  # noqa: S310 -- fixed loopback TLS
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as response:
            return response.code, {}

    def ready(self, version):
        for _attempt in range(60):
            try:
                status, body = self.request("/api/v1/health")
                if status == 200 and body["version"] == version:
                    return
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(1)
        raise RuntimeError("HTTPS service did not become ready at expected version")

    def login(self, username, password, otp=None):
        return self.request("/api/v1/auth/login", {"username": username, "password": password, "otp": otp})[0]


def otp(secret):
    counter = int(time.time()) // 30
    raw = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 15
    return f"{(int.from_bytes(mac[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06d}"


def seed(old):
    run("dpkg", "--install", str(old))
    require(run("qsuite", "version").stdout.strip() == "1.1.0", "old version not installed")
    tls = Path("/etc/qsuite/tls")
    tls.mkdir(mode=0o755)
    run("openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "2", "-nodes",
        "-keyout", str(tls / "key.pem"), "-out", str(tls / "cert.pem"), "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost", secret=True)
    (tls / "key.pem").chmod(0o600)
    CONFIG.write_text('tls_cert = "/etc/qsuite/tls/cert.pem"\ntls_key = "/etc/qsuite/tls/key.pem"\n'
                      + CONFIG.read_text().replace('origin = "https://localhost:9443"',
                                                   'origin = "https://localhost:9080"'))
    dropin = Path("/etc/systemd/system/qsuite-agent.service.d")
    dropin.mkdir(mode=0o755)
    (dropin / "qualification-tls.conf").write_text("[Service]\nLoadCredential=tls-key:/etc/qsuite/tls/key.pem\n")
    passwords = {}
    for username, role in (("releaseowner", "owner"), ("totpuser", "viewer")):
        run("qsuite", "user", "add", "--username", username, "--role", role, "--random", secret=True)
        passwords[username] = run("systemd-creds", "decrypt", "--name=qsuite-bootstrap",
                                  f"/etc/qsuite/secrets/bootstrap-{username}.cred", "-").stdout.strip()
    # The 1.1.0 postinst creates this through its own watchdog entrypoint.
    require(BASELINE.is_file(), "1.1.0 did not create its watchdog baseline")
    expected = json.loads(run(PYTHON, "-c", "import json; from qsuite.watchdog import fingerprints; "
                              "print(json.dumps(fingerprints()))").stdout)
    require(json.loads(BASELINE.read_text()) == expected, "old code baseline mismatch before seeding")
    run("systemctl", "daemon-reload")
    run("qsecurity", "baseline", "update")
    run("systemctl", "enable", "--now", *UNITS)
    api = API()
    api.ready("1.1.0")
    require(api.login("releaseowner", passwords["releaseowner"]) == 200, "seed Owner login failed")
    api = API()
    require(api.login("totpuser", passwords["totpuser"]) == 200, "seed TOTP account login failed")
    status, enrollment = api.request("/api/v1/auth/totp/enroll", {}, csrf=True)
    require(status == 200, "real TOTP enrollment failed")
    secret = urllib.parse.parse_qs(urllib.parse.urlsplit(enrollment["uri"]).query)["secret"][0]
    require(api.request("/api/v1/auth/totp/confirm", {"otp": otp(secret)}, csrf=True)[0] == 200,
            "TOTP confirmation failed")
    return passwords, secret


# Execute with the installed venv, reusing the native qualifier's offline feed/policy approach.
NETWORK = '''
import ipaddress, json, sys, time
from pathlib import Path
from qsuite import network_guard as guard
from qsuite.config import load
from qsuite.package_config import current, operation, atomic
if sys.argv[1] == "seed":
    guard.ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    feeds = {
        "vpn4": [str(ipaddress.ip_network(str(ipaddress.ip_address("8.0.0.0") + i))) for i in range(1000)],
        "vpn6": [str(ipaddress.ip_network(str(ipaddress.ip_address("2001:4860:ffff::") + i))) for i in range(50)],
        "proxies": [f"9.0.0.{i}/32" for i in range(1, 11)],
        "tor": [f"11.0.0.{i}/32" for i in range(1, 101)],
    }
    atomic(guard.ROOT / "cache.json", json.dumps({"updated": time.time(), "feeds": feeds, "sha256": {}}), 0o600)
    dropin = Path("/etc/systemd/system/qsuite-network-guard-refresh.timer.d")
    dropin.mkdir(mode=0o755, exist_ok=True)
    atomic(dropin / "qualification.conf", "[Timer]\\nOnBootSec=\\nOnBootSec=1h\\nRandomizedDelaySec=0\\n")
    guard.run(["/usr/bin/systemctl", "daemon-reload"])
    values = current(load(privileged=True), "qsecurity") | {"vpn_protection_enabled": True, "vpn_allow_cidrs": []}
    request = {"package": "qsecurity", "values": values}
    preview = operation(Path("/etc/qsuite/config.toml"), request)
    operation(Path("/etc/qsuite/config.toml"), request | {"expected": preview["expected"]}, apply=True)
assert guard.observed(), "VPN IPv4/IPv6 input jumps absent"
for name, address in (("qng_deny4", "8.0.0.2"), ("qng_deny6", "2001:4860:ffff::2")):
    guard.run(["/usr/sbin/ipset", "test", name, address])
for name in ("before.rules", "before6.rules", "before.init"):
    assert guard.BEGIN in (guard.UFW / name).read_text(), "VPN persistent rule/hook absent"
'''


def network_probe():
    # Only failures of these independent kernel/tool prerequisites are unsupported.
    commands = [("ipset", "create", "qsu_probe", "hash:net"),
                ("ipset", "destroy", "qsu_probe"), ("iptables", "-L"), ("ip6tables", "-L"),
                ("ufw", "allow", "22222/tcp"), ("ufw", "--force", "enable"),
                ("ip", "netns", "add", "qsu-test"),
                ("ip", "link", "add", "qsu-host", "type", "veth", "peer", "name", "qsu-peer"),
                ("ip", "link", "set", "qsu-peer", "netns", "qsu-test"),
                ("ip", "link", "set", "qsu-host", "up"),
                ("ip", "address", "add", "8.0.0.1/30", "dev", "qsu-host"),
                ("ip", "-6", "address", "add", "2001:4860:ffff::1/126", "dev", "qsu-host", "nodad")]
    commands += [("nsenter", "--net=/run/netns/qsu-test", *args) for args in (
        ("ip", "link", "set", "lo", "up"), ("ip", "link", "set", "qsu-peer", "up"),
        ("ip", "address", "add", "8.0.0.2/30", "dev", "qsu-peer"),
        ("ip", "-6", "address", "add", "2001:4860:ffff::2/126", "dev", "qsu-peer", "nodad"))]
    for command in commands:
        result = run(*command, required=False)
        if result.returncode:
            return f"kernel/network prerequisite {command[0]} failed: {result.stdout[-700:].strip()}"
    time.sleep(2)
    if not ping(False) or not ping(True):
        return "synthetic IPv4/IPv6 veth baseline unreachable before VPN activation"
    return None


def ping(v6):
    return run("nsenter", "--net=/run/netns/qsu-test", "ping", "-6" if v6 else "-4", "-n", "-c", "1",
               "-W", "2", "2001:4860:ffff::1" if v6 else "8.0.0.1", required=False).returncode == 0


class Qualification:
    def __init__(self, report):
        self.report = report
        self.evidence = {"status": "fail", "checks": [], "dpkg": []}

    def check(self, value, message, detail=""):
        item = {"check": message, "status": "pass" if value else "fail"}
        if not value and detail:
            item["detail"] = detail[-2000:].strip()
        self.evidence["checks"].append(item)

    def dpkg(self, label, *args):
        result = run("dpkg", "--debug=2", *args, required=False)
        log = self.report.with_name(self.report.stem + "-" + label + ".log")
        log.write_text(result.stdout)
        self.evidence["dpkg"].append({"phase": label, "exit": result.returncode, "log": log.name,
                                      "output_tail": result.stdout[-2000:] if result.returncode else "",
                                      "script_order": [line for line in result.stdout.splitlines()
                                                       if "fork/exec" in line]})
        return result

    def states(self, saved, baseline, *, running=True, pending=False, code_update=False, vpn=False, removed=False):
        self.check(private_state() == saved, "config/auth-key sha256, account/TOTP/recovery rows and security baseline preserved")
        for unit in (*UNITS, TIMER):
            result = run("systemctl", "show", unit, "--property=ActiveState,UnitFileState", required=False)
            fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
            wanted = running and (unit != TIMER or vpn)
            self.check((fields.get("ActiveState") == "active") == wanted, unit + " active state")
            # Missing units after removal are acceptable; dangling enabled links are not.
            enabled = fields.get("UnitFileState")
            expected_enabled = unit != TIMER or vpn
            self.check(enabled in {"disabled", "not-found", ""} if removed
                       else (enabled == "enabled") == expected_enabled, unit + " enabled state")
        current = json.loads(BASELINE.read_text())
        if not removed:
            expected = json.loads(run(PYTHON, "-c", "import json; from qsuite.watchdog import fingerprints; "
                                      "print(json.dumps(fingerprints()))").stdout)
            self.check(current == expected, "watchdog baseline matches installed modules")
        if not code_update:
            self.check(current == baseline, "watchdog baseline preserved")
        resume, maintenance = STATE / "package-services.json", STATE / "maintenance.json"
        self.check(resume.exists() == pending and maintenance.exists() == pending, "resume/maintenance file lifecycle")
        if pending and resume.exists() and maintenance.exists():
            self.check(set(json.loads(resume.read_text())) == set((*UNITS, *((TIMER,) if vpn else ()))),
                       "old prerm saved all active units")
            self.check(time.time() < json.loads(maintenance.read_text())["until"] <= time.time() + 600,
                       "old prerm maintenance deadline")

    def network(self):
        result = run(PYTHON, "-c", NETWORK, "check", required=False)
        self.check(result.returncode == 0, "VPN sets, jumps and persistent hooks present", result.stdout)
        reachable = [ping(False), ping(True)]
        self.check(not any(reachable), "VPN blocks synthetic IPv4 and IPv6 packets")
        for binary, chain in (("iptables", "ufw-qnetguard"), ("ip6tables", "ufw6-qnetguard")):
            result = run(binary, "-nvxL", chain, required=False)
            drops = [line.split() for line in result.stdout.splitlines()
                     if "qsecurity-vpn-proxy" in line]
            self.check(result.returncode == 0 and bool(drops) and drops[0][0].isdigit()
                       and int(drops[0][0]) > 0, binary + " DROP counter", result.stdout)
        result = run("ufw", "status", required=False)
        self.check(result.returncode == 0 and "22222/tcp" in result.stdout,
                   "unrelated UFW rule preserved", result.stdout)

    def login(self, passwords, secret, version):
        api = API()
        api.ready(version)
        self.check(api.login("releaseowner", passwords["releaseowner"]) == 200, "Owner login after lifecycle")
        api = API()
        self.check(api.login("totpuser", passwords["totpuser"]) == 401, "TOTP account rejects password alone")
        # Enrollment consumed its counter. Wait for a new one without altering clocks/DB.
        last = rows(Path("/var/lib/qsuite/qsuite.db"), "SELECT totp_last FROM users WHERE username='totpuser'")[0][0]
        while int(time.time()) // 30 <= last:
            time.sleep(1)
        self.check(api.login("totpuser", passwords["totpuser"], otp(secret)) == 200, "TOTP login after lifecycle")


def qualify(args, test):
    require(os.geteuid() == 0 and os.environ.get("QSUITE_DISPOSABLE_QUALIFICATION") == "yes",
            "explicit disposable root qualification required")
    marker = Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()
    marker = marker or os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    require(marker and Path("/run/systemd/system").is_dir(), "container/hosted-VM marker and systemd required")
    require(not any(Path(p).exists() for p in ("/etc/qsuite", "/opt/qsuite", "/usr/lib/qsuite",
                                              "/var/lib/qsuite", "/var/lib/qsecurity", str(STATE),
                                              "/usr/bin/qsuite", "/etc/systemd/system/qsuite-agent.service")),
            "refusing existing QSuite installation/state")
    installed = run("dpkg-query", "-W", "-f=${db:Status-Status}", "qsuite", required=False)
    require(installed.returncode != 0 or installed.stdout.strip() == "not-installed", "QSuite dpkg state exists")
    require(sys.version_info.minor in OLD_HASHES, "Python 3.12 or 3.14 required")
    old, new = args.old.resolve(strict=True), args.new.resolve(strict=True)
    require(digest(old) == OLD_HASHES[sys.version_info.minor], "old package checksum mismatch")
    for package, version in ((old, "1.1.0"), (new, "1.2.0")):
        require(run("dpkg-deb", "-f", str(package), "Architecture").stdout.strip() == "amd64",
                "package architecture mismatch")
        require(run("dpkg-deb", "-f", str(package), "Package").stdout.strip() == "qsuite"
                and run("dpkg-deb", "-f", str(package), "Version").stdout.strip() == version,
                "package identity/version mismatch")
    require(run("dpkg", "--print-architecture").stdout.strip() == "amd64", "pinned old artifact requires amd64")
    os.umask(0o022)
    if args.case in {"vpn", "remove", "purge"}:
        reason = network_probe()
        if reason:
            test.evidence.update(status="unsupported", reason=reason)
            return 77
    passwords, secret = seed(old)
    vpn = args.case in {"vpn", "remove", "purge"}
    if vpn:
        run(PYTHON, "-c", NETWORK, "seed")
        test.network()
    # Snapshot after all intentional configuration edits, before the lifecycle.
    saved, baseline = private_state(), json.loads(BASELINE.read_text())
    require(len(saved["accounts"]) == 2 and saved["accounts"][1][5] and saved["recovery"]
            and saved["security_baseline"], "synthetic account/TOTP/baseline seeding incomplete")
    test.states(saved, baseline, vpn=vpn)
    old_payload = {p: digest(Path(p)) for p in ("/usr/lib/qsuite/VERSION", "/usr/lib/qsuite/wheels.json")}
    if args.case == "tampered":
        module = run(PYTHON, "-c", "from pathlib import Path; import qsuite.watchdog as w; "
                     "print(Path(w.__file__).parent / 'security.py')").stdout.strip()
        test.check(digest(Path(module)) == baseline["security.py"]["sha256"],
                   "old security.py matches old baseline before tampering")
        with Path(module).open("a") as handle:
            handle.write("\n# disposable qualification tamper fixture\n")
        test.check(digest(Path(module)) != baseline["security.py"]["sha256"],
                   "old security.py differs from old baseline before upgrade")
    if args.case == "failed-unpack":
        with tempfile.TemporaryDirectory(prefix="qsuite-conflict-") as temp:
            root = Path(temp) / "root"
            (root / "DEBIAN").mkdir(parents=True)
            (root / "DEBIAN/control").write_text("Package: qsuite-upgrade-conflict\nVersion: 1\nArchitecture: all\n"
                                                "Maintainer: Qualification <fixture@localhost>\nDescription: overwrite fixture\n")
            wheel = root / "usr/lib/qsuite/wheelhouse/qsuite-1.2.0-py3-none-any.whl"
            wheel.parent.mkdir(parents=True)
            wheel.write_text("disposable conflict fixture\n")
            dummy = Path(temp) / "conflict.deb"
            run("dpkg-deb", "--build", str(root), str(dummy))
            run("dpkg", "--install", str(dummy))
            try:
                result = test.dpkg("failed-unpack", "--unpack", str(new))
            finally:
                run("dpkg", "--remove", "qsuite-upgrade-conflict")
        test.check(result.returncode != 0 and "trying to overwrite" in result.stdout,
                   "real file-overwrite unpack failure")
        order = test.evidence["dpkg"][-1]["script_order"]
        scripts = "\n".join(order)
        test.check(bool(re.search(r"prerm.* upgrade .*postrm.* abort-upgrade .*postinst.* abort-upgrade ",
                                  scripts, flags=re.S)), "old prerm / new postrm abort-upgrade / old postinst order")
        test.check(all(digest(Path(p)) == value for p, value in old_payload.items()), "old payload intact")
        version, updated = "1.1.0", False
    elif args.case == "failed-configure":
        blocked = Path("/opt/qsuite/1.2.0")
        blocked.mkdir(mode=0o775)
        blocked.chmod(0o775)
        result = test.dpkg("failed-configure", "--install", str(new))
        test.check(result.returncode != 0 and "untrusted runtime path" in result.stdout, "postinst trust failure")
        test.states(saved, baseline, running=False, pending=True)
        test.check(run("dpkg-query", "-W", "-f=${db:Status-Status}", "qsuite").stdout.strip() == "half-configured",
                   "dpkg left candidate half-configured")
        blocked.rmdir()  # Must still be empty: postinst refused it before provisioning.
        result = test.dpkg("configure-recovery", "--configure", "qsuite")
        test.check(result.returncode == 0, "dpkg configure recovery")
        version, updated = "1.2.0", True
    else:
        result = test.dpkg("upgrade", "--install", str(new))
        test.check(result.returncode == 0, "candidate upgrade succeeded")
        if args.case == "tampered":
            test.check(any(re.search(r"\bsecurity\.py\b", line) for line in mismatches(result.stdout)),
                       "install output reports old baseline mismatch naming security.py")
        else:
            test.check(not mismatches(result.stdout), "normal upgrade reports no baseline mismatch")
        version, updated = "1.2.0", True
    test.check(run("qsuite", "version").stdout.strip() == version, "CLI version")
    test.check(run("dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", "qsuite").stdout.strip()
               == version + " installed", "dpkg version/configured state")
    test.states(saved, baseline, code_update=updated, vpn=vpn)
    if updated:
        # Approval is valid only for the modules supplied by the verified package wheel.
        manifest = json.loads(Path("/usr/lib/qsuite/wheels.json").read_text())
        wheel = Path("/usr/lib/qsuite/wheelhouse/qsuite-1.2.0-py3-none-any.whl")
        test.check(digest(wheel) == manifest[wheel.name], "candidate wheel matches package manifest")
        current = json.loads(BASELINE.read_text())
        with zipfile.ZipFile(wheel) as archive:
            test.check(all(value["sha256"] == hashlib.sha256(archive.read("qsuite/" + name)).hexdigest()
                           for name, value in current.items()),
                       "approved installed module fingerprints match verified candidate wheel")
    test.login(passwords, secret, version)
    if vpn:
        test.network()
    if args.case == "reinstall":
        candidate_baseline = json.loads(BASELINE.read_text())
        result = test.dpkg("reinstall", "--install", str(new))
        test.check(result.returncode == 0, "same-version reinstall succeeded")
        test.check(not mismatches(result.stdout), "same-version reinstall reports no baseline mismatch")
        test.states(saved, candidate_baseline)
        test.login(passwords, secret, "1.2.0")
    if args.case in {"remove", "purge"}:
        candidate_baseline = json.loads(BASELINE.read_text())
        result = test.dpkg(args.case, "--" + args.case, "qsuite")
        test.check(result.returncode == 0, args.case + " succeeded")
        test.states(saved, candidate_baseline, running=False, removed=True)
        for path in ("before.rules", "before6.rules", "before.init"):
            test.check("# BEGIN QSUITE VPN PROTECTION" not in (Path("/etc/ufw") / path).read_text(),
                       path + " QSuite rule/boot hook removed")
        for binary in ("iptables-save", "ip6tables-save", "ipset"):
            output = run(binary, *(("list", "-name") if binary == "ipset" else ())).stdout
            test.check(not any(token in output for token in ("qng_", "qnetguard", "qsecurity-vpn-proxy")),
                       binary + " QSuite firewall objects removed")
        test.check("22222/tcp" in run("ufw", "status").stdout, "unrelated UFW rule survives removal")
        test.check(ping(False) and ping(True), "removal restores synthetic packet reachability")
    failed = any(check["status"] == "fail" for check in test.evidence["checks"])
    test.evidence["status"] = "fail" if failed else "pass"
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--old", type=Path, required=True)
    parser.add_argument("--new", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    test = Qualification(args.report)
    test.evidence["case"] = args.case
    try:
        code = qualify(args, test)
    except Exception as exc:
        # Do not dump command arguments, auth responses, DB rows or fixture secrets.
        test.evidence.update(status="fail", reason=str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        code = 1
    failed = [item["check"] for item in test.evidence["checks"] if item["status"] == "fail"]
    test.evidence["failed_checks"] = failed
    if failed and test.evidence["status"] == "pass":
        test.evidence["status"], code = "fail", 1
    if test.evidence["status"] == "fail":
        test.evidence.setdefault("reason", "qualification checks failed" if failed else "qualification failed")
    args.report.write_text(json.dumps(test.evidence, indent=2) + "\n")
    print(f"{args.case}: {test.evidence['status']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
