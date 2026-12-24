#!/usr/bin/env python3
"""Data-preserving Debian package lifecycle. Runs under dpkg's root context."""

import ast
import hashlib
import errno
import json
import io
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import time
import zipfile

UNITS = ["qsuite-agent.service", "qsuite-helper.service", "qsecurity.service", "qsuite-watchdog.timer", "qsuite-network-guard-refresh.timer"]
STATE = Path("/var/lib/qsuite-watchdog")


def no_default_acl(path):
    try:
        os.getxattr(path, "system.posix_acl_default")
    except OSError as exc:
        if exc.errno in {errno.ENODATA, errno.ENOTSUP}:
            return
        raise
    raise ValueError("existing runtime has an inheritable ACL; local review required")


def runtime_directory(path):
    trusted_runtime_path(path)
    if path.exists():
        if not path.is_dir():
            raise ValueError("runtime directory is not a directory")
        no_default_acl(path)
        return
    # Default ACLs override umask. Start root-private so inherited named ACLs
    # cannot create a writable window, then remove inheritance on OUR new dir.
    path.mkdir(mode=0o700)
    for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.removexattr(path, attribute)
        except OSError as exc:
            if exc.errno not in {errno.ENODATA, errno.ENOTSUP}:
                raise
    path.chmod(0o755)
    trusted_runtime_path(path)


def trusted_runtime_path(path):
    """Verify existing code and ancestors before executing any venv entrypoint.

    Do not chmod an untrusted existing runtime into an approved one. Root-owned
    venv interpreter/lib symlinks are allowed only with fully trusted targets.
    """
    for part in [path, *path.parents]:
        if part.is_symlink():
            if part.lstat().st_uid != 0:
                raise ValueError("runtime symlink must be root-owned")
            resolved = part.resolve(strict=True)
            candidates = [resolved, *resolved.parents]
        elif part.exists():
            candidates = [part]
        else:
            continue
        for candidate in candidates:
            info = candidate.stat()
            if (info.st_uid != 0 or info.st_mode & 0o022
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                raise ValueError(f"untrusted runtime path: {candidate}; require root ownership and no group/world write")


def active_units():
    return [unit for unit in UNITS if subprocess.run(  # noqa: S603 -- fixed allowlist
        ["/usr/bin/systemctl", "is-active", "--quiet", unit], check=False
    ).returncode == 0]


def resume_units(state=STATE):
    resume = state / "package-services.json"
    enabled = state / "package-enabled.json"
    if not resume.exists() and not enabled.exists():
        return
    saved = {}
    for path in (resume, enabled):
        units = json.loads(path.read_text()) if path.exists() else []
        if not isinstance(units, list) or any(not isinstance(unit, str) or unit not in UNITS for unit in units):
            raise ValueError("invalid service resume state")
        saved[path] = units
    failed = False
    for operation, units in (("enable", saved[enabled]), ("start", saved[resume])):
        for unit in units:
            try:
                subprocess.run(["/usr/bin/systemctl", operation, unit], check=True, timeout=60)  # noqa: S603
                if operation == "start":
                    subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", unit], check=True, timeout=60)  # noqa: S603
            except (OSError, subprocess.SubprocessError):
                print(f"QSuite: failed to {operation} {unit}; recovery state retained", file=sys.stderr)
                failed = True
    if failed:
        raise ValueError("service recovery incomplete")
    resume.unlink(missing_ok=True)
    enabled.unlink(missing_ok=True)
    (state / "maintenance.json").unlink(missing_ok=True)


def network_guard_markers():
    for name in ("before.rules", "before6.rules", "before.init"):
        try:
            if "# BEGIN QSUITE VPN PROTECTION" in (Path("/etc/ufw") / name).read_text():
                return True
        except FileNotFoundError:
            pass
    return False


def remove_network_guard():
    try:
        if not network_guard_markers():
            return
        runtime = Path("/opt/qsuite/current/venv")
        trusted_runtime_path(runtime / "bin/python")
        subprocess.run(  # noqa: S603 -- local package entrypoint, no download
            [str(runtime / "bin/python"), "-m", "qsuite.network_guard", "remove"], check=True,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        print("QSuite VPN rules or boot hook may remain in /etc/ufw; repair the QSuite runtime, run qsuite-network-guard remove as root, then retry package removal", file=sys.stderr)
        raise


def module_root(runtime):
    roots = list((runtime / "venv/lib").glob("python*/site-packages/qsuite"))
    if len(roots) != 1:
        raise ValueError("cannot locate installed QSuite modules")
    return roots[0]


def report_old_code(current, state):
    if not current.exists():
        return
    findings, status = [], None
    try:
        path = state / "baseline.json"
        if path.stat().st_size > 65536:
            raise ValueError("oversized baseline")
        expected = json.loads(path.read_text())
        if not isinstance(expected, dict) or not expected:
            raise ValueError("invalid baseline")
        for name, value in expected.items():
            if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.py", name)
                    or not isinstance(value, dict) or set(value) != {"sha256", "uid", "mode"}
                    or not isinstance(value["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])
                    or type(value["uid"]) is not int or type(value["mode"]) is not int):
                raise ValueError("invalid baseline")
    except FileNotFoundError:
        status = "missing"
    except (OSError, ValueError, TypeError, RecursionError):
        status = "unreadable"
    if status is None:
        try:
            root = module_root(current)
        except ValueError:
            root = None
        for name, value in expected.items():
            try:
                path = root / name
                info = path.stat()
                actual = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                          "uid": info.st_uid, "mode": info.st_mode & 0o777}
            except (OSError, TypeError):
                actual = None
            if actual != value:
                findings.append(name)
    report = state / "package-integrity.json"
    if findings or status:
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            previous = json.loads(report.read_text())
        except (OSError, ValueError):
            previous = {}
        old = previous.get("modules", []) if isinstance(previous, dict) else []
        old = [name for name in old if isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.py", name)] if isinstance(old, list) else []
        data = {"modules": sorted(set(old + findings)), "baseline_status": status, "pending": True}
        temporary = report.with_suffix(".new")
        with temporary.open("w") as handle:
            temporary.chmod(0o600)
            json.dump(data, handle)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(report)
    messages = [f"QSuite baseline mismatch: {name}" for name in findings]
    if status:
        messages.append(f"QSuite old baseline {status}")
    for message in messages:
        print(message, flush=True)
    if messages:
        try:
            subprocess.run(["/usr/bin/systemd-cat", "-t", "qsuite-package"],
                           input="\n".join(messages), text=True, timeout=5, check=False)  # noqa: S603
        except (OSError, subprocess.SubprocessError):
            print("QSuite: journal delivery unavailable; durable integrity report retained", file=sys.stderr)


def verified_baseline(wheel, runtime):
    root = module_root(runtime)
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        tree = ast.parse(archive.read("qsuite/watchdog.py"))
        modules = next(ast.literal_eval(node.value) for node in tree.body
                       if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "MODULES" for t in node.targets))
        result = {}
        for name in modules:
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.py", name):
                raise ValueError("invalid wheel module name")
            digest = hashlib.sha256(archive.read("qsuite/" + name)).hexdigest()
            path = root / name
            info = path.stat()
            if (hashlib.sha256(path.read_bytes()).hexdigest() != digest
                    or info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError(f"installed code differs from verified wheel: {name}")
            result[name] = {"sha256": digest, "uid": 0, "mode": info.st_mode & 0o777}
    return result


def write_baseline(state, baseline):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = state / "baseline.new"
    with temporary.open("w") as handle:
        temporary.chmod(0o600)
        json.dump(baseline, handle)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(state / "baseline.json")


def main():
    action = sys.argv[1]
    if action == "install" and len(sys.argv) > 2 and sys.argv[2] in {"abort-upgrade", "abort-remove", "abort-deconfigure"}:
        try:
            if sys.argv[2] in {"abort-remove", "abort-deconfigure"}:
                print("QSuite: VPN protection may have been removed; explicitly reconcile protection before relying on it", file=sys.stderr)
            resume_units(STATE)
        except (OSError, ValueError, subprocess.SubprocessError):
            print("QSuite: abort recovery incomplete; inspect package resume state", file=sys.stderr)
        return
    if action == "preserve":
        # Explicitly preserve accounts, configuration, databases, quarantine and backups, even on purge.
        return
    if action == "stop":
        if Path("/run/systemd/system").exists():
            operation = "disable" if len(sys.argv) > 2 and sys.argv[2] == "remove" else "stop"
            STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
            resume = STATE / "package-services.json"
            if operation == "stop":
                if not resume.exists():
                    resume.write_text(json.dumps(active_units()))
                    resume.chmod(0o600)
                marker = STATE / "maintenance.json"
                marker.write_text(
                    json.dumps({"until": int(time.time()) + 600, "reason": "verified package lifecycle"})
                )
                marker.chmod(0o600)
            else:
                if not resume.exists():
                    resume.write_text(json.dumps(active_units()))
                    resume.chmod(0o600)
                enabled = STATE / "package-enabled.json"
                if not enabled.exists():
                    enabled.write_text(json.dumps([unit for unit in UNITS if subprocess.run(  # noqa: S603 -- fixed unit allowlist
                        ["/usr/bin/systemctl", "is-enabled", "--quiet", unit], check=False
                    ).returncode == 0]))
                    enabled.chmod(0o600)
            argv = ["/usr/bin/systemctl", operation]
            if operation == "disable":
                argv.append("--now")
            subprocess.run([*argv, *UNITS], check=False)  # noqa: S603
            if operation == "disable":
                subprocess.run(["/usr/bin/systemctl", "stop", "qsuite-network-guard-refresh.service",
                                "qsuite-network-guard.service"], check=False)  # noqa: S603
                remove_network_guard()
        elif len(sys.argv) > 2 and sys.argv[2] == "remove" and network_guard_markers():
            print("QSuite VPN rules or boot hook remain in /etc/ufw; start systemd and run qsuite-network-guard remove as root before relying on removal", file=sys.stderr)
        return
    if action != "install":
        raise ValueError("invalid package lifecycle action")
    if len(sys.argv) > 2 and sys.argv[2] != "configure":
        return
    if platform.freedesktop_os_release().get("ID") not in {"debian", "ubuntu"}:
        raise ValueError("installation requires Debian or Ubuntu")
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("installation requires a running systemd service manager")
    # Package managers/callers can supply umask 000. All privileged runtime
    # directories and pip-created files must still be non-writable to others.
    os.umask(0o022)
    base = Path("/usr/lib/qsuite")
    version = (base / "VERSION").read_text().strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid package version")
    manifest = json.loads((base / "wheels.json").read_text())
    actual = {p.name for p in (base / "wheelhouse").iterdir() if p.is_file() and not p.is_symlink()}
    if not manifest or set(manifest) != actual or len(list((base / "wheelhouse").iterdir())) != len(actual):
        raise ValueError("wheel manifest must cover every payload file")
    if [name for name in manifest if name.startswith("qsuite-")] != [f"qsuite-{version}-py3-none-any.whl"]:
        raise ValueError("package version and wheel differ")
    for name, expected in manifest.items():
        if Path(name).name != name or not name.endswith(".whl"):
            raise ValueError("invalid wheel manifest")
        content = (base / "wheelhouse" / name).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected:
            raise ValueError("wheel hash mismatch")
        if name.startswith("qsuite-"):
            verified_wheel = content
    report_old_code(Path("/opt/qsuite/current"), STATE)
    destination = Path("/opt/qsuite") / version
    trusted_runtime_path(destination)
    runtime_directory(destination.parent)
    runtime_directory(destination)
    existing_venv = destination / "venv"
    if existing_venv.exists():
        for item in [existing_venv, *existing_venv.rglob("*")]:
            trusted_runtime_path(item)
            if item.is_dir():
                no_default_acl(item)
    venv = destination / "venv"
    if not (venv / "bin/python").exists():
        subprocess.run(["/usr/bin/python3", "-m", "venv", str(venv)], check=True)  # noqa: S603
    subprocess.run(  # noqa: S603 -- offline verified package installation
        [
            str(venv / "bin/python"),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(base / "wheelhouse"),
            f"qsuite=={version}",
        ],
        check=True,
    )  # noqa: S603
    wheel = next((base / "wheelhouse").glob("qsuite-*.whl"))
    subprocess.run(  # noqa: S603 -- verified offline installation argv
        [
            str(venv / "bin/python"),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--force-reinstall",
            str(wheel),
        ],
        check=True,
    )  # noqa: S603
    baseline = verified_baseline(verified_wheel, destination)
    current = destination.parent / "current"
    pending = destination.parent / "current.new"
    pending.unlink(missing_ok=True)
    pending.symlink_to(destination)
    pending.replace(current)
    write_baseline(STATE, baseline)
    if Path("/run/systemd/system").exists():
        subprocess.run([str(venv / "bin/qsuite"), "install"], check=True)  # noqa: S603
        resume_units(STATE)
        (STATE / "maintenance.json").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
