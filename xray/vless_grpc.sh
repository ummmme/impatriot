#!/usr/bin/env bash
set -euo pipefail

NGINX_CONF_DIR=/etc/nginx
XRAY_CONF_DIR=/usr/local/etc/xray
XRAY_BIN=/usr/local/bin/xray
WEB_ROOT=/var/www
SSL_DIR=/etc/nginx/ssl
CLIENT_DIR=/root/xray-clients
WORK_DIR=''
LOG_FILE=''

usage() {
    printf '用法：sudo bash %s [域名 证书联系邮箱]\n' "$0"
    printf '首次部署 Nginx + Xray (VLESS/gRPC/TLS)，支持 Debian 12+ 和 Ubuntu 22.04+。\n'
}

log() {
    printf '%s\n' "$*" >&2
    if [[ -n $LOG_FILE ]]; then printf '%s %s\n' "$(date '+%F %T%z')" "$*" >> "$LOG_FILE"; fi
}
die() { log "错误：$*"; exit 1; }
exists() { [[ -e $1 || -L $1 ]]; }

finish() {
    local rc=$?
    if (( rc == 0 )); then
        rm -rf -- "$WORK_DIR"
    else
        log "部署未完成（退出码 $rc）。诊断和配置备份保留在 $WORK_DIR（仅 root 可读）。"
    fi
}

check_host() {
    [[ $(uname -s) == Linux && $EUID == 0 && -d /run/systemd/system ]] || die '请在使用 systemd 的 Linux VPS 上以 root 身份运行。'
    # shellcheck disable=SC1091
    . /etc/os-release
    case "$ID" in
        debian) dpkg --compare-versions "$VERSION_ID" ge 12 || die '需要 Debian 12+。' ;;
        ubuntu) dpkg --compare-versions "$VERSION_ID" ge 22.04 || die '需要 Ubuntu 22.04+。' ;;
        *) die '仅支持 Debian 12+ 或 Ubuntu 22.04+。' ;;
    esac
}

validate_inputs() {
    local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    (( ${#1} <= 253 )) && [[ $1 =~ ^${label}(\.${label})+$ && ! $1 =~ ^[0-9.]+$ ]] || die '请输入有效的 DNS 域名，不带协议或路径。'
    [[ $2 != -* && $2 =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || die '证书联系邮箱无效。'
}

check_fresh_install() {
    local domain=$1 path binary unit
    for path in /usr/local/nginx /etc/xray "$XRAY_CONF_DIR" "$XRAY_BIN" \
        "/etc/systemd/system/xray.service.d" "$NGINX_CONF_DIR/conf.d/$domain.conf" \
        "$WEB_ROOT/$domain" "$SSL_DIR/$domain.key" "$SSL_DIR/$domain.fullchain.cer" \
        "$CLIENT_DIR/$domain.json" "/root/.acme.sh/$domain" "/root/.acme.sh/${domain}_ecc"; do
        exists "$path" && die "发现已有部署或同名文件：$path。请保留原配置并单独迁移。"
    done
    unit=$(systemctl show -p LoadState --value xray.service) || [[ $unit == not-found ]] || die '无法查询 xray.service。'
    [[ $unit == not-found ]] && ! command -v xray >/dev/null || die '检测到已有 Xray，不改动配置或客户端凭据。'
    if binary=$(command -v nginx); then
        [[ $(readlink -f "$binary") == /usr/sbin/nginx ]] && dpkg-query -S /usr/sbin/nginx >/dev/null 2>&1 || die '检测到非发行版 Nginx，请先单独迁移。'
    fi
    if exists /etc/systemd/system/nginx.service; then die '发现自定义 nginx.service，请先核对迁移方案。'; fi
}

check_ports() {
    local port listeners row pid pids exe
    for port in 80 443 44222; do
        listeners=$(ss -H -ltnp "sport = :$port") || die "无法查询端口 $port。"
        [[ -n $listeners ]] || continue
        [[ $port != 44222 ]] || die 'Xray 后端端口 44222 已有监听。'
        while IFS= read -r row; do
            pids=$(grep -oE 'pid=[0-9]+' <<< "$row") || die "无法识别端口 $port 的占用者。"
            for pid in $pids; do
                exe=$(readlink "/proc/${pid#pid=}/exe") || die "无法识别端口 $port 的占用者。"
                [[ $exe == /usr/sbin/nginx ]] || die "端口 $port 正由 $exe 使用。"
                dpkg-query -S "$exe" >/dev/null 2>&1 || die "端口 $port 不属于发行版 Nginx。"
            done
        done <<< "$listeners"
    done
}

can_bind_ipv6() {
    perl -MSocket=AF_INET6,SOCK_STREAM,sockaddr_in6,inet_pton -e '
        socket(my $s, AF_INET6, SOCK_STREAM, 0) or exit 1;
        bind($s, sockaddr_in6(0, inet_pton(AF_INET6, "::"))) or exit 1;
    '
}

report_ipv6_listeners() {
    can_bind_ipv6 && return 0
    local file matches
    for file in "$NGINX_CONF_DIR/nginx.conf" "$NGINX_CONF_DIR"/conf.d/*.conf "$NGINX_CONF_DIR"/sites-enabled/*; do
        [[ -f $file ]] || continue
        if matches=$(grep -nE '^[[:space:]]*listen[[:space:]]+\[' "$file"); then
            log "本机无法绑定 IPv6，请核对 $file 中的监听配置：$matches"
        fi
    done
}

render_nginx() {
    local domain=$1 service=${2:-} version suffix=' http2' http2='' idle='' v6_http='' v6_https=''
    if can_bind_ipv6; then v6_http='listen [::]:80;'; fi
    cat <<EOF
server {
    listen 80;
    $v6_http
    server_name $domain;
    root $WEB_ROOT/$domain;
    location ^~ /.well-known/acme-challenge/ { try_files \$uri =404; }
EOF
    if [[ -z $service ]]; then
        printf '    location / { try_files $uri $uri/ =404; }\n}\n'
        return
    fi
    version=$(nginx -v 2>&1)
    [[ $version =~ nginx/([0-9]+\.[0-9]+\.[0-9]+) ]] || die "无法识别 Nginx 版本：$version"
    version=${BASH_REMATCH[1]}
    if dpkg --compare-versions "$version" ge 1.25.1; then suffix=''; http2='http2 on;'; fi
    if dpkg --compare-versions "$version" lt 1.19.7; then idle='http2_idle_timeout 300s;'; fi
    if [[ -n $v6_http ]]; then v6_https="listen [::]:443 ssl$suffix;"; fi
    cat <<EOF
    location / { return 301 https://$domain\$request_uri; }
}
server {
    listen 443 ssl$suffix;
    $v6_https
    $http2
    keepalive_timeout 300s;
    $idle
    server_name $domain;
    root $WEB_ROOT/$domain;
    ssl_certificate $SSL_DIR/$domain.fullchain.cer;
    ssl_certificate_key $SSL_DIR/$domain.key;
    ssl_protocols TLSv1.3;
    location / { try_files \$uri \$uri/ =404; }
    location /$service/ {
        if (\$content_type !~ "^application/grpc") { return 404; }
        client_max_body_size 0;
        client_body_timeout 1h;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
        grpc_set_header X-Real-IP \$remote_addr;
        grpc_pass grpc://127.0.0.1:44222;
    }
}
EOF
}

render_server() {
    cat <<EOF
{
  "log": {"loglevel": "warning", "access": "none"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": 44222, "protocol": "vless",
    "settings": {"clients": [{"id": "$1"}], "decryption": "none"},
    "streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "$2"}}
  }],
  "outbounds": [{"tag":"direct","protocol":"freedom"}, {"tag":"blocked","protocol":"blackhole"}],
  "routing": {"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"blocked"}]}
}
EOF
}

render_client() {
    cat <<EOF
{
  "inbounds": [{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext":[{"address":"$1","port":443,"users":[{"id":"$2","encryption":"none"}]}]},
    "streamSettings": {"network":"grpc","security":"tls","tlsSettings":{"serverName":"$1","fingerprint":"chrome"},"grpcSettings":{"serviceName":"$3"}}
  }, {"tag":"direct","protocol":"freedom"}, {"tag":"blocked","protocol":"blackhole"}],
  "routing": {"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"direct"}]}
}
EOF
}

nginx_config_ok() {
    local result
    if ! result=$(nginx -t 2>&1) || [[ $result == *'conflicting server name'* ]]; then
        log "$result"; report_ipv6_listeners; return 1
    fi
}

restore_config() {
    local backup=$1 target=$2
    if [[ -f $backup ]]; then cp -p -- "$backup" "$target"; else rm -f -- "$target"; fi
}

activate_config() {
    local service=$1 candidate=$2 target=$3 mode=$4 action=$5 backup staged active=false
    [[ ! -L $target && ( ! -e $target || -f $target ) ]] || { log "拒绝替换 $target"; return 1; }
    backup=$(mktemp -d "$WORK_DIR/$service.XXXXXXXX") || return 1
    if [[ -f $target ]]; then cp -p -- "$target" "$backup/previous" || return 1; fi
    staged=$(mktemp "${target%/*}/.impatriot.XXXXXXXX") || return 1
    install -m "$mode" "$candidate" "$staged" || return 1
    if [[ $service == xray ]]; then chown xray:xray "$staged" || return 1; fi
    if systemctl is-active --quiet "$service"; then active=true; else action=start; fi
    mv -f -- "$staged" "$target" || return 1
    if [[ $service == nginx ]] && ! nginx_config_ok; then
        restore_config "$backup/previous" "$target" || log "配置恢复失败，备份在 $backup"
        return 1
    fi
    if systemctl "$action" "$service" && systemctl is-active --quiet "$service"; then return 0; fi
    if [[ $service == nginx ]]; then report_ipv6_listeners; fi
    restore_config "$backup/previous" "$target" || { log "配置恢复失败，备份在 $backup"; return 1; }
    if $active; then
        if systemctl is-active --quiet "$service"; then systemctl "$action" "$service" || log "请检查 $service 的运行状态。"
        else systemctl start "$service" || log "请检查 $service 的运行状态。"; fi
    else
        systemctl stop "$service" || log "请检查 $service 的运行状态。"
    fi
    return 1
}

apply_nginx() { activate_config nginx "$1" "$2" 644 reload; }
apply_xray() {
    "$XRAY_BIN" run -test -config "$1" || return 1
    activate_config xray "$1" "$2" 640 restart
}

install_cert() {
    local domain=$1 email=$2 acme=/root/.acme.sh/acme.sh
    if [[ ! -x $acme ]]; then
        curl -fsSL https://raw.githubusercontent.com/acmesh-official/acme.sh/master/acme.sh -o "$WORK_DIR/install-acme.sh"
        HOME=/root sh "$WORK_DIR/install-acme.sh" --install-online --accountemail "$email"
    fi
    "$acme" --issue --server letsencrypt -d "$domain" --webroot "$WEB_ROOT/$domain" --accountemail "$email"
    mkdir -p "$SSL_DIR"
    install -m 600 /dev/null "$SSL_DIR/$domain.key"
    "$acme" --install-cert -d "$domain" --key-file "$SSL_DIR/$domain.key" \
        --fullchain-file "$SSL_DIR/$domain.fullchain.cer" --reloadcmd '/usr/sbin/nginx -t && systemctl reload nginx'
}

configure_timezone() {
    local target=Asia/Shanghai current
    current=$(timedatectl show --property=Timezone --value) || die '无法读取系统时区。'
    if [[ $current != "$target" ]]; then
        timedatectl set-timezone "$target" || die "无法设置系统时区为 ${target}。"
        log "系统时区已从 $current 改为 ${target}。"
    fi
}

enable_bbr() {
    local file=/etc/sysctl.d/99-bbr.conf cc=net.ipv4.tcp_congestion_control q=net.core.default_qdisc old_cc old_q
    if ! old_cc=$(sysctl -n "$cc") || ! old_q=$(sysctl -n "$q"); then log '无法读取内核参数，跳过 BBR。'; return 0; fi
    if [[ $old_cc == bbr && $old_q == fq ]] || exists "$file"; then log '保留已有 BBR 设置。'; return 0; fi
    if ! sysctl -w "$cc=bbr" >/dev/null; then log '内核未启用 BBR，保留原算法。'; return 0; fi
    if ! sysctl -w "$q=fq" >/dev/null; then
        sysctl -w "$cc=$old_cc" >/dev/null || log "请检查 $cc。"
        log '未能启用 fq，跳过 BBR 持久化。'; return 0
    fi
    (set -C; printf '%s = bbr\n%s = fq\n' "$cc" "$q" > "$file") || log 'BBR + fq 已生效，但持久化失败。'
}

wait_xray_listener() {
    local attempt listeners
    for ((attempt=0; attempt<=10; attempt++)); do
        systemctl is-active --quiet xray || die 'Xray 服务已退出，请检查 journalctl -u xray。'
        listeners=$(ss -H -ltn 'sport = :44222') || die '无法查询 TCP 44222 监听状态。'
        if [[ -n $listeners ]]; then
            [[ $(awk '{print $4}' <<< "$listeners") == 127.0.0.1:44222 ]] || die 'Xray 未按预期仅监听 127.0.0.1:44222。'
            return 0
        fi
        if (( attempt < 10 )); then sleep 1; fi
    done
    die '等待 10 秒后 Xray 仍未监听 127.0.0.1:44222，请检查 journalctl -u xray。'
}

verify_local() {
    local domain=$1 http_version
    systemctl is-active --quiet nginx || die 'Nginx 服务未运行。'
    wait_xray_listener
    http_version=$(curl -fsS --max-time 10 --retry 3 --retry-delay 1 --retry-all-errors --noproxy '*' --tlsv1.3 --http2 --resolve "$domain:443:127.0.0.1" \
        "https://$domain/" -o "$WORK_DIR/served.html" -w '%{http_version}')
    [[ $http_version == 2 ]] || die 'HTTPS 未协商到 gRPC 所需的 HTTP/2。'
    cmp -s "$WEB_ROOT/$domain/index.html" "$WORK_DIR/served.html" || die '该域名实际返回的首页与部署文件不符。'
}

export_client() {
    local domain=$1 uuid=$2 service=$3 link
    install -d -m 700 "$CLIENT_DIR"
    install -m 600 "$WORK_DIR/client.json" "$CLIENT_DIR/$domain.json"
    log "客户端配置：$CLIENT_DIR/$domain.json"
    link="vless://$uuid@$domain:443?encryption=none&security=tls&type=grpc&serviceName=$service&sni=$domain"
    printf 'Shadowrocket 导入链接：\n%s\n' "$link"
    printf %s "$link" | qrencode -t UTF8 -m 2 -o -
}

main() {
    if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; return; fi
    (( $# == 0 || $# == 2 )) || { usage >&2; exit 2; }
    check_host
    local domain email uuid service site
    if (( $# == 2 )); then domain=$1; email=$2; else
        read -rp '请输入已解析到此 VPS 的域名：' domain
        read -rp '请输入证书联系邮箱：' email
    fi
    domain=${domain,,}
    validate_inputs "$domain" "$email"
    exec 9>/run/impatriot-xray.lock
    flock -n 9 || die '已有部署进程在运行。'
    check_fresh_install "$domain"
    WORK_DIR=$(mktemp -d /root/.impatriot-xray.XXXXXXXX)
    LOG_FILE=/var/log/xray_deploy.log
    trap finish EXIT
    log '检查监听端口，安装发行版依赖。'
    apt-get update
    if ! command -v ss >/dev/null; then apt-get install -y --no-install-recommends iproute2; fi
    check_ports
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-upgrade --no-install-recommends nginx ca-certificates curl openssl unzip cron logrotate qrencode dnsutils procps tzdata; then
        report_ipv6_listeners
        die 'apt 安装依赖失败，请核对上方软件包及监听配置诊断。'
    fi
    configure_timezone
    systemctl enable --now cron
    systemctl enable nginx
    local addresses
    addresses=$(dig +short "$domain" A; dig +short "$domain" AAAA)
    [[ -n $addresses ]] || die "未查到域名 $domain 的 DNS 记录。"
    uuid=$(< /proc/sys/kernel/random/uuid)
    service=$(openssl rand -hex 8)
    site="$NGINX_CONF_DIR/conf.d/$domain.conf"

    log '配置域名的 HTTP 站点并申请证书。'
    install -d -m 755 "$WEB_ROOT/$domain" "$WEB_ROOT/$domain/.well-known/acme-challenge"
    if ! curl -fsSL 'https://raw.githubusercontent.com/ummmme/impatriot/master/404/0.html' -o "$WORK_DIR/index.html"; then
        printf '<h1>404 Not Found</h1>\n' > "$WORK_DIR/index.html"
    fi
    sed "s/domainName/$domain/g" "$WORK_DIR/index.html" > "$WEB_ROOT/$domain/index.html"
    chmod 644 "$WEB_ROOT/$domain/index.html"
    render_nginx "$domain" > "$WORK_DIR/http.conf"
    apply_nginx "$WORK_DIR/http.conf" "$site"
    install_cert "$domain" "$email"

    log '安装官方 Xray 稳定版，校验服务端和客户端配置。'
    curl -fsSL https://raw.githubusercontent.com/XTLS/Xray-install/main/install-release.sh -o "$WORK_DIR/install-xray.sh"
    bash "$WORK_DIR/install-xray.sh" install --manually-restart-later
    chown -R xray:xray "$XRAY_CONF_DIR" /var/log/xray
    render_server "$uuid" "$service" > "$WORK_DIR/server.json"
    render_client "$domain" "$uuid" "$service" > "$WORK_DIR/client.json"
    "$XRAY_BIN" run -test -config "$WORK_DIR/client.json"
    enable_bbr
    apply_xray "$WORK_DIR/server.json" "$XRAY_CONF_DIR/config.json"
    systemctl enable xray
    render_nginx "$domain" "$service" > "$WORK_DIR/https.conf"
    apply_nginx "$WORK_DIR/https.conf" "$site"
    verify_local "$domain"

    log '本机已验证服务、监听和 HTTPS 证书/首页。'
    export_client "$domain" "$uuid" "$service"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
