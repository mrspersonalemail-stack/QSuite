#!/usr/bin/env bash
# Build from tracked source only; every case gets an empty systemd container.
set -euo pipefail
umask 077

if [[ $# -lt 2 || ! $1 =~ ^(12|14)$ ]]; then
    echo "Usage: $0 {12|14} OLD_DEB_DIRECTORY [CASE ...]" >&2
    exit 2
fi
minor=$1
old_dir=$(realpath -- "$2")
shift 2
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# Override when running these scripts before copying them into the source checkout.
source_dir=$(git -C "${QSUITE_SOURCE:-$script_dir/..}" rev-parse --show-toplevel)
[[ -f $source_dir/scripts/build-deb.py ]] || { echo "Set QSUITE_SOURCE to the source checkout." >&2; exit 2; }
cases=(upgrade failed-unpack failed-configure reinstall tampered vpn remove purge)
if (( $# )); then cases=("$@"); fi
for case_name in "${cases[@]}"; do
    case "$case_name" in
        upgrade|failed-unpack|failed-configure|reinstall|tampered|vpn|remove|purge) ;;
        *) echo "Unknown case: $case_name" >&2; exit 2 ;;
    esac
done
if [[ $minor == 12 ]]; then
    base=ubuntu:24.04
    expected=660485308ad733445c4ac98d67e9efcccb0691164cbc43b9a99414ad8e4ee97b
else
    base=ubuntu:26.04
    expected=a472b325330426d9630d715e957b2b4d2e28cd1278322d31162708c6995aff1c
fi
old="$old_dir/qsuite_1.1.0_py3${minor}_amd64.deb"
[[ -f $old ]] || { echo "Missing old artifact: $old" >&2; exit 2; }
if ! printf '%s  %s\n' "$expected" "$old" | sha256sum --check --status; then
    echo "Old artifact checksum mismatch" >&2
    exit 2
fi
command -v podman >/dev/null || { echo "Install rootless podman before running this driver." >&2; exit 2; }
[[ $(podman info --format '{{.Host.Security.Rootless}}') == true ]] || {
    echo "Refusing non-rootless podman." >&2; exit 2;
}
[[ $(uname -m) == x86_64 ]] || { echo "Pinned old packages require amd64." >&2; exit 2; }

# All host writes stay beneath the invocation directory. Keep evidence for review.
work=$(mktemp -d "$PWD/upgrade-py3${minor}.XXXXXXXX")
image="localhost/qsuite-upgrade-py3${minor}:qualification"
containers=()
cleanup() {
    local container
    for container in "${containers[@]}"; do
        podman rm --force "$container" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'Evidence: %s\n' "$work"
git -C "$source_dir" ls-files --cached -z > "$work/tracked"
# Export on the host: the networked builder never sees the checkout.
python3 -I - "$source_dir" "$work/source" "$work/tracked" <<'COPY'
import os
from pathlib import Path
import shutil
import stat
import sys

source, target = Path(sys.argv[1]), Path(sys.argv[2])
target.mkdir()
for raw in Path(sys.argv[3]).read_bytes().split(b'\0'):
    if not raw:
        continue
    relative = Path(os.fsdecode(raw))
    if relative.is_absolute() or '..' in relative.parts:
        raise SystemExit('Unsafe tracked path')
    if any(part == '.env' or part.startswith('.env.') or part in {'.aws', '.codex', '.agents', '.local', 'dist'}
           for part in relative.parts):
        raise SystemExit('Refusing private/configuration paths in source manifest')
    if relative.suffix.lower() in {'.db', '.sqlite', '.sqlite3', '.key', '.pem'}:
        raise SystemExit('Refusing database/key inputs in source manifest')
    src, dst = source / relative, target / relative
    # Reject symlinks, including ancestors: never follow a tracked path out of source.
    if any(p.is_symlink() for p in (src, *src.parents)) or not src.is_file():
        raise SystemExit('Tracked build inputs must be regular files')
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    dst.chmod(0o755 if src.stat().st_mode & stat.S_IXUSR else 0o644)
COPY
mkdir "$work/artifacts" "$work/context"
cp -- "$script_dir/upgrade.Containerfile" "$work/context/Containerfile"
podman build --build-arg "BASE_IMAGE=$base" --tag "$image" "$work/context"

build_name="qsuite-build-${minor}-$$"
# Record IDs only after creation; cleanup must never remove a pre-existing name.
if ! podman create --interactive --name "$build_name" --entrypoint /bin/bash \
    --volume "$work/source:/source:ro" --volume "$work/artifacts:/artifacts:rw" \
    --env "MINOR=$minor" "$image" -se > "$work/build.cid"; then
    exit 1
fi
build_id=$(cat "$work/build.cid")
containers+=("$build_id")
podman start --attach --interactive "$build_id" <<'BUILD'
set -euo pipefail
umask 022
cp -a /source /build
python3 - <<'STAMP'
import ast
from pathlib import Path

target = Path('/build')
module = target / 'backend/qsuite/__init__.py'
text = module.read_text()
tree = ast.parse(text)
assignments = [node for node in tree.body if isinstance(node, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == '__version__' for t in node.targets)]
if len(assignments) != 1:
    raise SystemExit('Expected one canonical version literal')
node = assignments[0]
version = ast.literal_eval(node.value)
if version not in {'1.1.0', '1.2.0'}:
    raise SystemExit('Unexpected source version; refusing stamp')
if version != '1.2.0':
    lines = text.splitlines(keepends=True)
    lines[node.lineno - 1:node.end_lineno] = ['__version__ = "1.2.0"\n']
    module.write_text(''.join(lines))
STAMP
cd /build
[[ $(python3 -c 'import sys; print(sys.version_info.minor)') == "$MINOR" ]]
python3 -m venv /builder
/builder/bin/pip install build 'setuptools>=75' wheel
/builder/bin/python -m build --wheel --no-isolation
mkdir dist/wheelhouse
/builder/bin/pip download --require-hashes --only-binary=:all: -r requirements.lock -d dist/wheelhouse
cp dist/qsuite-1.2.0-py3-none-any.whl dist/wheelhouse/
/builder/bin/python scripts/build-deb.py --wheelhouse dist/wheelhouse --output /artifacts \
    --architecture amd64 --python-minor "$MINOR"
BUILD

new="$work/artifacts/qsuite_1.2.0_py3${minor}_amd64.deb"
[[ -f $new ]] || { echo "Candidate build missing" >&2; exit 1; }
results=()
failed=0
index=0
for case_name in "${cases[@]}"; do
    index=$((index + 1))
    name="qsuite-upgrade-${minor}-$$-$index"
    report_dir="$work/$index-$case_name"
    mkdir "$report_dir"
    caps=(--cap-add=SYS_ADMIN --cap-add=NET_RAW) # systemd's service mount namespaces, inside the user namespace
    case "$case_name" in vpn|remove|purge) caps+=(--cap-add=NET_ADMIN) ;; esac
    status=fail
    reason='container startup or qualification failed; inspect driver.log'
    container_id=
    if podman create --name "$name" --systemd=always --cgroupns=private --network=none \
        "${caps[@]}" --env QSUITE_DISPOSABLE_QUALIFICATION=yes \
        --volume "$old:/input/old.deb:ro" --volume "$new:/input/new.deb:ro" \
        --volume "$script_dir/qualify-upgrade.py:/qualify-upgrade.py:ro" \
        --volume "$report_dir:/reports:rw" "$image" > "$report_dir/container.cid" 2> "$report_dir/driver.log"; then
        container_id=$(cat "$report_dir/container.cid")
        containers+=("$container_id")
        ready=false
        if podman start "$container_id" >> "$report_dir/driver.log" 2>&1; then
            boot_state=$(timeout -k 5s 90s bash -c '
                while :; do
                    state=$(podman exec "$1" systemctl is-system-running --wait) || true
                    if [[ -n $state ]]; then printf "%s\n" "$state"; break; fi
                    sleep 1
                done
            ' _ "$container_id" 2>> "$report_dir/driver.log") || true
            printf 'Boot state: %s\n' "$boot_state" >> "$report_dir/driver.log"
            if [[ $boot_state == running || $boot_state == degraded ]]; then
                # Credential mounts must propagate from the manager to services.
                if podman exec "$container_id" mount --make-rshared / >> "$report_dir/driver.log" 2>&1; then
                    ready=true
                fi
            fi
        fi
        if [[ $ready != true ]]; then
            status=unsupported
            reason='boot or shared-mount setup failed; inspect driver.log and cgroup delegation'
        fi
        if [[ $ready == true ]]; then
            rc=0
            timeout -k 10s 1200s podman exec "$container_id" python3 /qualify-upgrade.py \
                --case "$case_name" --old /input/old.deb --new /input/new.deb \
                --report /reports/report.json >> "$report_dir/driver.log" 2>&1 || rc=$?
            # Require both a valid report and the corresponding process exit status.
            if [[ -f $report_dir/report.json ]]; then
                summary=$(python3 -I - "$report_dir/report.json" "$rc" <<'RESULT'
import json
from pathlib import Path
import sys
try:
    report = json.loads(Path(sys.argv[1]).read_text())
    status = report.get('status')
    valid = (status, int(sys.argv[2])) in {('pass', 0), ('unsupported', 77), ('fail', 1)}
    failed = [item['check'] + (': ' + item['detail'] if item.get('detail') else '')
              for item in report.get('checks', []) if item['status'] == 'fail']
    reason = [report.get('reason') or '', *failed]
    if not valid:
        reason.insert(0, 'report status/process exit mismatch')
    if failed and status == 'pass':
        valid = False
    print(status if valid else 'fail')
    print('; '.join(' '.join(str(item).split()) for item in reason if item))
except (OSError, ValueError, TypeError, KeyError, AttributeError):
    print('fail')
    print('invalid qualification report')
RESULT
)
                status=${summary%%$'\n'*}
                reason=${summary#*$'\n'}
            fi
        fi
    fi
    if [[ -n $container_id ]]; then
        if [[ $status != pass ]]; then
            timeout -k 5s 20s podman exec "$container_id" systemctl --failed --no-pager \
                >> "$report_dir/driver.log" 2>&1 || true
            timeout -k 5s 20s podman exec "$container_id" journalctl --no-pager -n 100 \
                -u 'qsuite-*' -u qsecurity.service >> "$report_dir/driver.log" 2>&1 || true
        fi
        podman rm --force "$container_id" >> "$report_dir/driver.log" 2>&1 || true
    fi
    results+=("$(printf '%-18s %-12s %s' "$case_name" "$status" "$reason")")
    [[ $status == pass ]] || failed=1 # Unsupported is never a successful qualification.
done
printf '\n%-18s %-12s %s\n' CASE STATUS REASON
printf '%s\n' "${results[@]}"
printf '\nReports and dpkg traces: %s\n' "$work"
exit "$failed"
