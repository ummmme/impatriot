#!/usr/bin/env bash
# Offline, non-privileged tests for xray/vless_grpc.sh.
set -uo pipefail

if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    printf 'Run this test as a non-root user.\n' >&2
    exit 2
fi

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/xray-install-test.XXXXXX") || exit 1
trap 'rm -rf "$TMP_DIR"' EXIT
MOCK_BIN="$TMP_DIR/bin"
WORK_DIR="$TMP_DIR/work"
mkdir -p "$MOCK_BIN" "$WORK_DIR"
export MOCK_BIN WORK_DIR

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}
pass() { printf 'ok - %s\n' "$*"; }
contains() { [[ $1 == *"$2"* ]]; }
not_contains() { [[ $1 != *"$2"* ]]; }

# These mocks keep the tests offline and prevent access to real services.
cat > "$MOCK_BIN/nginx" <<'MOCK'
#!/usr/bin/env bash
if [[ ${1:-} == -v ]]; then
    printf 'nginx version: nginx/%s\n' "${MOCK_NGINX_VERSION:-1.25.1}" >&2
    exit 0
fi
if [[ ${1:-} == -t ]]; then
    exit "${MOCK_NGINX_TEST_STATUS:-0}"
fi
exit 0
MOCK
cat > "$MOCK_BIN/dpkg" <<'MOCK'
#!/usr/bin/env bash
# Only the HTTP/2 boundary versions exercised by this test are needed.
[[ ${1:-} == --compare-versions && $# -eq 4 ]] || exit 2
case "$2:$3:$4" in
    1.25.0:ge:1.25.1) exit 1 ;;
    1.25.0:lt:1.25.1) exit 0 ;;
    1.25.1:ge:1.25.1) exit 0 ;;
    1.25.1:lt:1.25.1) exit 1 ;;
    *) exit 2 ;;
esac
MOCK
cat > "$MOCK_BIN/systemctl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$MOCK_SYSTEMCTL_LOG"
if [[ ${1:-} == is-active ]]; then
    [[ ${MOCK_SYSTEMCTL_ACTIVE:-0} == 1 ]]
    exit
fi
if [[ ${MOCK_SYSTEMCTL_FAIL:-} == "${1:-}:${2:-}" ]]; then
    if [[ ${MOCK_SYSTEMCTL_FAIL_ONCE:-0} != 1 || ! -e ${MOCK_SYSTEMCTL_FAIL_MARKER:-} ]]; then
        [[ ${MOCK_SYSTEMCTL_FAIL_ONCE:-0} != 1 ]] || : > "$MOCK_SYSTEMCTL_FAIL_MARKER"
        exit 1
    fi
fi
exit 0
MOCK
cat > "$MOCK_BIN/chown" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
cat > "$MOCK_BIN/curl" <<'MOCK'
#!/usr/bin/env bash
printf 'blocked by offline test mock\n' >&2
exit 90
MOCK
cat > "$MOCK_BIN/wget" <<'MOCK'
#!/usr/bin/env bash
printf 'blocked by offline test mock\n' >&2
exit 90
MOCK
cat > "$MOCK_BIN/apt" <<'MOCK'
#!/usr/bin/env bash
exit 90
MOCK
chmod +x "$MOCK_BIN"/*

# The source contract is exercised by sourcing in a subprocess first, where
# the entry point is blocked, so an accidental unguarded main call cannot install.
export PATH="$MOCK_BIN:$PATH"
export V1_SCRIPT="$ROOT_DIR/xray/vless_grpc.sh"
export MAIN_SENTINEL="$TMP_DIR/main-called"
PATH="$MOCK_BIN:$PATH" bash -c '
    shopt -s extdebug
    trap '\''if [[ $BASH_COMMAND =~ ^main([[:space:]]|$) ]]; then : > "$MAIN_SENTINEL"; return 1; fi'\'' DEBUG
    source "$V1_SCRIPT"
' 2>/dev/null || :
[[ ! -e "$MAIN_SENTINEL" ]] || fail 'sourcing the V1 script invoked main'

# Source the installer in this non-root process. Network and service commands are mocked.
source "$V1_SCRIPT" || fail 'V1 script could not be sourced'
WORK_DIR="$TMP_DIR/work"
XRAY_BIN="$TMP_DIR/mock-xray"
export WORK_DIR XRAY_BIN

cat > "$XRAY_BIN" <<'MOCK'
#!/usr/bin/env bash
[[ $# -eq 4 && $1 == run && $2 == -test && $3 == -config && -s $4 ]] || exit 2
exit "${MOCK_XRAY_TEST_STATUS:-0}"
MOCK
chmod +x "$XRAY_BIN"

command -v python3 >/dev/null || fail 'python3 is required for JSON assertions'

SERVER=$(render_server '11111111-2222-4333-8444-555555555555' 'grpc-service') || fail 'render_server failed'
printf '%s' "$SERVER" | python3 -c '
import json,sys
c=json.load(sys.stdin)
i=c["inbounds"][0]
assert i["listen"] == "127.0.0.1", i
assert i["settings"]["clients"][0]["id"] == "11111111-2222-4333-8444-555555555555"
assert i["streamSettings"]["network"] == "grpc"
assert i["streamSettings"]["grpcSettings"]["serviceName"] == "grpc-service"
' || fail 'server JSON or loopback binding is incorrect'
pass 'server JSON and loopback binding'

CLIENT=$(render_client 'example.test' '11111111-2222-4333-8444-555555555555' 'grpc-service') || fail 'render_client failed'
printf '%s' "$CLIENT" | python3 -c '
import json,sys
c=json.load(sys.stdin)
assert c["inbounds"][0]["listen"] == "127.0.0.1"
o=next(x for x in c["outbounds"] if x.get("protocol") == "vless")
v=o["settings"]["vnext"][0]
assert v["address"] == "example.test"
assert v["users"][0]["id"] == "11111111-2222-4333-8444-555555555555"
assert o["streamSettings"]["network"] == "grpc"
assert o["streamSettings"]["grpcSettings"]["serviceName"] == "grpc-service"
' || fail 'client JSON is incorrect'
pass 'client JSON generation'

HTTP_CONF=$(render_nginx 'example.test') || fail 'HTTP render_nginx failed'
contains "$HTTP_CONF" 'listen 80' || fail 'HTTP config does not listen on port 80'
contains "$HTTP_CONF" 'server_name example.test' || fail 'HTTP config lacks server_name'
not_contains "$HTTP_CONF" 'ssl_certificate' || fail 'HTTP validation config unexpectedly enables TLS'
pass 'HTTP validation Nginx configuration'

MOCK_NGINX_VERSION=1.25.0
export MOCK_NGINX_VERSION
NGINX_OLD=$(render_nginx 'example.test' 'grpc-service') || fail 'old-version HTTPS render_nginx failed'
contains "$NGINX_OLD" 'listen 443 ssl http2' || fail 'Nginx <1.25.1 must use listen ... http2 syntax'
not_contains "$NGINX_OLD" 'http2 on;' || fail 'old Nginx syntax must not use http2 on'
MOCK_NGINX_VERSION=1.25.1
export MOCK_NGINX_VERSION
NGINX_NEW=$(render_nginx 'example.test' 'grpc-service') || fail 'new-version HTTPS render_nginx failed'
contains "$NGINX_NEW" 'http2 on;' || fail 'Nginx >=1.25.1 must use http2 on syntax'
not_contains "$NGINX_NEW" 'listen 443 ssl http2' || fail 'new Nginx syntax must not use deprecated listen http2'
for directive in 'client_body_timeout 1h;' 'grpc_read_timeout 1h;' 'grpc_send_timeout 1h;' 'grpc_pass grpc://127.0.0.1:44222;' 'grpc_set_header X-Real-IP $remote_addr;'; do
    contains "$NGINX_NEW" "$directive" || fail "HTTPS gRPC config missing: $directive"
done
contains "$NGINX_NEW" 'location /grpc-service' || fail 'gRPC service path was not rendered'
pass 'Nginx HTTP/2 version boundary and gRPC proxy directives'

# Mock command outcomes and capture service actions for transactional apply tests.
MOCK_SYSTEMCTL_LOG="$TMP_DIR/systemctl.log"
MOCK_SYSTEMCTL_FAIL_MARKER="$TMP_DIR/systemctl-fail-once"
export MOCK_SYSTEMCTL_LOG MOCK_SYSTEMCTL_FAIL_MARKER
reset_service_mock() {
    : > "$MOCK_SYSTEMCTL_LOG"
    rm -f "$MOCK_SYSTEMCTL_FAIL_MARKER"
    unset MOCK_SYSTEMCTL_FAIL MOCK_SYSTEMCTL_FAIL_ONCE MOCK_SYSTEMCTL_ACTIVE MOCK_NGINX_TEST_STATUS MOCK_XRAY_TEST_STATUS
}
write_file() { printf '%s' "$2" > "$1"; }
assert_file_equals() {
    [[ -f $1 ]] || fail "expected file to exist: $1"
    [[ $(<"$1") == "$2" ]] || fail "unexpected contents in $1"
}
assert_absent() { [[ ! -e $1 ]] || fail "expected file to be absent: $1"; }

# Nginx validation failure preserves existing files and leaves absent targets absent.
reset_service_mock
NGINX_TARGET="$WORK_DIR/nginx.conf"
NGINX_CANDIDATE="$WORK_DIR/nginx.candidate"
write_file "$NGINX_TARGET" 'old nginx config'
write_file "$NGINX_CANDIDATE" 'new nginx config'
MOCK_NGINX_TEST_STATUS=1
export MOCK_NGINX_TEST_STATUS
if apply_nginx "$NGINX_CANDIDATE" "$NGINX_TARGET"; then fail 'apply_nginx accepted invalid config'; fi
assert_file_equals "$NGINX_TARGET" 'old nginx config'
rm -f "$NGINX_TARGET"
if apply_nginx "$NGINX_CANDIDATE" "$NGINX_TARGET"; then fail 'apply_nginx accepted invalid config without old file'; fi
assert_absent "$NGINX_TARGET"
pass 'Nginx validation failure preserves existing and absent targets'

# Successful validation followed by failed reload restores prior config.
reset_service_mock
write_file "$NGINX_TARGET" 'old nginx config'
write_file "$NGINX_CANDIDATE" 'new nginx config'
MOCK_SYSTEMCTL_FAIL='reload:nginx'
MOCK_SYSTEMCTL_FAIL_ONCE=1
MOCK_SYSTEMCTL_ACTIVE=1
export MOCK_SYSTEMCTL_FAIL MOCK_SYSTEMCTL_FAIL_ONCE MOCK_SYSTEMCTL_ACTIVE
if apply_nginx "$NGINX_CANDIDATE" "$NGINX_TARGET"; then fail 'apply_nginx accepted failed reload'; fi
assert_file_equals "$NGINX_TARGET" 'old nginx config'
[[ $(grep -cx 'reload nginx' "$MOCK_SYSTEMCTL_LOG") == 2 ]] || fail 'expected reload of both candidate and restored Nginx configurations'
rm -f "$NGINX_TARGET"
MOCK_SYSTEMCTL_FAIL='start:nginx'
MOCK_SYSTEMCTL_FAIL_ONCE=0
MOCK_SYSTEMCTL_ACTIVE=0
export MOCK_SYSTEMCTL_FAIL MOCK_SYSTEMCTL_FAIL_ONCE MOCK_SYSTEMCTL_ACTIVE
if apply_nginx "$NGINX_CANDIDATE" "$NGINX_TARGET"; then fail 'apply_nginx accepted failed start without old file'; fi
assert_absent "$NGINX_TARGET"
pass 'Nginx reload/start failure restores previous file'

# Xray candidate validation failure must not replace the active config.
reset_service_mock
XRAY_TARGET="$WORK_DIR/xray.json"
XRAY_CANDIDATE="$WORK_DIR/xray.candidate.json"
write_file "$XRAY_TARGET" 'old xray config'
write_file "$XRAY_CANDIDATE" '{"inbounds":[]}'
MOCK_XRAY_TEST_STATUS=1
export MOCK_XRAY_TEST_STATUS
if apply_xray "$XRAY_CANDIDATE" "$XRAY_TARGET"; then fail 'apply_xray accepted invalid config'; fi
assert_file_equals "$XRAY_TARGET" 'old xray config'
rm -f "$XRAY_TARGET"
if apply_xray "$XRAY_CANDIDATE" "$XRAY_TARGET"; then fail 'apply_xray accepted invalid config without old file'; fi
assert_absent "$XRAY_TARGET"
pass 'Xray validation failure preserves existing and absent targets'

# A failed Xray restart restores the old config (and removes a newly-created target).
reset_service_mock
write_file "$XRAY_TARGET" 'old xray config'
write_file "$XRAY_CANDIDATE" '{"inbounds":[]}'
MOCK_SYSTEMCTL_FAIL='restart:xray'
MOCK_SYSTEMCTL_FAIL_ONCE=1
MOCK_SYSTEMCTL_ACTIVE=1
export MOCK_SYSTEMCTL_FAIL MOCK_SYSTEMCTL_FAIL_ONCE MOCK_SYSTEMCTL_ACTIVE
if apply_xray "$XRAY_CANDIDATE" "$XRAY_TARGET"; then fail 'apply_xray accepted failed restart'; fi
assert_file_equals "$XRAY_TARGET" 'old xray config'
[[ $(grep -cx 'restart xray' "$MOCK_SYSTEMCTL_LOG") == 2 ]] || fail 'expected restart with both candidate and restored Xray configurations'
rm -f "$XRAY_TARGET"
MOCK_SYSTEMCTL_FAIL='start:xray'
MOCK_SYSTEMCTL_FAIL_ONCE=0
MOCK_SYSTEMCTL_ACTIVE=0
export MOCK_SYSTEMCTL_FAIL MOCK_SYSTEMCTL_FAIL_ONCE MOCK_SYSTEMCTL_ACTIVE
if apply_xray "$XRAY_CANDIDATE" "$XRAY_TARGET"; then fail 'apply_xray accepted failed start without old file'; fi
assert_absent "$XRAY_TARGET"
pass 'Xray restart/start failure restores previous file'

reset_service_mock
export MOCK_SYSTEMCTL_ACTIVE=1
apply_nginx "$NGINX_CANDIDATE" "$NGINX_TARGET" || fail 'valid Nginx config was not applied'
apply_xray "$XRAY_CANDIDATE" "$XRAY_TARGET" || fail 'valid Xray config was not applied'
cmp -s "$NGINX_CANDIDATE" "$NGINX_TARGET" || fail 'installed Nginx configuration differs'
cmp -s "$XRAY_CANDIDATE" "$XRAY_TARGET" || fail 'installed Xray configuration differs'
pass 'valid configurations installed'

CLIENT_DIR="$TMP_DIR/clients"
LOG_FILE="$TMP_DIR/deploy.log"
id='11111111-2222-4333-8444-555555555555'
link="vless://$id@example.test:443?encryption=none&security=tls&type=grpc&serviceName=grpc-service&sni=example.test"
qrencode() { cat > "$TMP_DIR/qr-payload"; }
printf '%s\n' "$CLIENT" > "$WORK_DIR/client.json"
export_client example.test "$id" grpc-service > "$TMP_DIR/output"
grep -Fxq "$link" "$TMP_DIR/output" || fail 'wrong import link'
assert_file_equals "$TMP_DIR/qr-payload" "$link"
cmp -s "$WORK_DIR/client.json" "$CLIENT_DIR/example.test.json" || fail 'invalid exported JSON'
python3 -I -c 'import os,sys; from stat import S_IMODE; assert [S_IMODE(os.stat(p).st_mode) for p in sys.argv[1:]] == [0o700,0o600]' "$CLIENT_DIR" "$CLIENT_DIR/example.test.json" || fail 'unsafe client file permissions'
if grep -Fq "$id" "$LOG_FILE"; then fail 'credentials in deployment log'; fi
pass 'client JSON permissions, import link and QR payload'

# Force a preflight conflict using only a sandbox configuration directory or a mocked socket.
XRAY_CONF_DIR="$WORK_DIR/existing-xray"; mkdir "$XRAY_CONF_DIR"
if (check_fresh_install example.test) 2>/dev/null; then fail 'existing Xray directory accepted'; fi
ss() { if [[ $* == *44222* ]]; then printf 'LISTEN 0 1 127.0.0.1:44222\n'; fi; }
if (check_ports) 2>/dev/null; then fail 'occupied Xray port accepted'; fi
pass 'existing deployment and occupied backend port protection'

WEB_ROOT="$TMP_DIR/www"; mkdir -p "$WEB_ROOT/example.test"
printf 'test site\n' > "$WEB_ROOT/example.test/index.html"
ss() { printf 'LISTEN 0 4096 %s:44222 *:*\n' "${MOCK_BIND:-127.0.0.1}"; }
curl() {
    [[ " $* " == *' --resolve example.test:443:127.0.0.1 '* && " $* " == *' --http2 '* && " $* " == *' --tlsv1.3 '* ]] || return 7
    cp "$WEB_ROOT/example.test/index.html" "$WORK_DIR/served.html"
    printf %s "${MOCK_HTTP_VERSION:-2}"
}
verify_local example.test || fail 'healthy local endpoint rejected'
if (MOCK_HTTP_VERSION=1.1 verify_local example.test) 2>/dev/null; then fail 'HTTP/1.1 fallback accepted'; fi
if (MOCK_BIND=0.0.0.0 verify_local example.test) 2>/dev/null; then fail 'public Xray backend accepted'; fi
pass 'local endpoint checks: loopback, TLS hostname, HTTP/2 and site content'

mock_timezone=Etc/UTC
timezone_writes=0
timedatectl() {
    case "$*" in
        'show --property=Timezone --value') printf '%s\n' "$mock_timezone" ;;
        'set-timezone Asia/Shanghai') mock_timezone=$2; timezone_writes=$((timezone_writes + 1)) ;;
        *) return 1 ;;
    esac
}
configure_timezone
configure_timezone
[[ $mock_timezone == Asia/Shanghai && $timezone_writes == 1 ]] || fail 'timezone was not set exactly once'
timedatectl() { if [[ $1 == show ]]; then printf 'Etc/UTC\n'; else return 1; fi; }
if (configure_timezone) 2>/dev/null; then fail 'timezone update failure ignored'; fi
pass 'Shanghai timezone: change, skip existing setting, report failure'

printf 'All xray-install tests passed.\n'
