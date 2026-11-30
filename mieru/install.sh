#!/usr/bin/env bash
set -euo pipefail

readonly MITA_VERSION=3.40.0
readonly CLIENT_INFO=/root/mieru-shadowrocket.txt

usage() {
    printf '用法：sudo bash %s [服务器公网 IP 或域名 [TCP 端口]]\n' "$0"
    printf '首次安装 Mieru 服务端，默认端口 20888；内核支持时启用系统级 TCP BBR + fq。无参数时交互输入地址。\n'
}

fail() { printf '错误：%s\n' "$*" >&2; exit 1; }

check_host() {
    [[ $(uname -s) == Linux && -r /etc/os-release ]] || fail '需要 Debian 12+ 或 Ubuntu 22.04+。'
    [[ $EUID == 0 ]] || fail '请使用 sudo 或 root 执行。'
    . /etc/os-release
    case "$ID" in
        debian) dpkg --compare-versions "$VERSION_ID" ge 12 || fail '需要 Debian 12+。' ;;
        ubuntu) dpkg --compare-versions "$VERSION_ID" ge 22.04 || fail '需要 Ubuntu 22.04+。' ;;
        *) fail '需要 Debian 12+ 或 Ubuntu 22.04+。' ;;
    esac
    [[ -d /run/systemd/system ]] || fail '需要使用 systemd 启动的服务器。'
}

check_fresh_install() {
    local path unit_state
    for path in /etc/mita /var/lib/mita /run/mita "$CLIENT_INFO"; do
        [[ ! -e $path && ! -L $path ]] || fail "已有 ${path}，停止安装以保留现有配置。"
    done
    if command -v mita >/dev/null || dpkg-query -W mita >/dev/null 2>&1 || id mita >/dev/null 2>&1 || getent group mita >/dev/null; then
        fail '检测到已有 mita 程序、软件包或服务账号，仅支持首次安装。'
    fi
    unit_state=$(systemctl show mita.service -p LoadState --value) || [[ $unit_state == not-found ]] || fail '无法查询 systemd 单元。'
    [[ $unit_state == not-found ]] || fail "已有 mita.service（$unit_state），停止安装。"
}

package_sha256() {
    case "$1" in
        amd64) printf '%s\n' 4de66f6e8617a92fe5a873bb29ef792cb43a0bc729ecec179b955d135645dabb ;;
        arm64) printf '%s\n' 07838f0e89049343eb9ab8f30d882be0ba240c696342036b52f140d3c5fa059e ;;
        *) fail "不支持的架构：$1（支持 amd64、arm64）。" ;;
    esac
}

ensure_tools() {
    local packages=()
    command -v curl >/dev/null || packages+=(curl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
    command -v ss >/dev/null || packages+=(iproute2)
    command -v sysctl >/dev/null || packages+=(procps)
    if (( ${#packages[@]} )); then
        apt-get update
        apt-get install -y --no-install-recommends "${packages[@]}"
    fi
}

enable_bbr() {
    local conf=$1 cc=net.ipv4.tcp_congestion_control qdisc=net.core.default_qdisc old_cc old_qdisc
    if ! old_cc=$(sysctl -n "$cc") || ! old_qdisc=$(sysctl -n "$qdisc"); then
        printf '无法读取 TCP 内核参数，跳过 BBR。\n' >&2
        return 0
    fi
    if [[ $old_cc == bbr && $old_qdisc == fq ]]; then
        printf '系统已启用 BBR + fq，保留现有设置。\n'
        return 0
    fi
    if [[ -e $conf || -L $conf ]]; then
        printf '已有 %s，当前参数为 %s / %s；保留已有配置，跳过 BBR 设置。\n' "$conf" "$old_cc" "$old_qdisc" >&2
        return 0
    fi
    if ! sysctl -w "$cc=bbr" >/dev/null; then
        printf '内核不支持或不允许启用 BBR，继续安装 Mieru。\n' >&2
        return 0
    fi
    if ! sysctl -w "$qdisc=fq" >/dev/null; then
        sysctl -w "$cc=$old_cc" >/dev/null || printf '恢复拥塞控制算法失败，请检查 %s。\n' "$cc" >&2
        printf '无法启用 fq，未写入 BBR 配置。\n' >&2
        return 0
    fi
    if (set -o noclobber; printf '%s = bbr\n%s = fq\n' "$cc" "$qdisc" > "$conf"); then
        printf '已启用系统级 TCP BBR + fq，配置已保存至 %s。\n' "$conf"
    else
        printf 'BBR + fq 已在本次运行生效，但未能保存至 %s。\n' "$conf" >&2
    fi
}

validate_endpoint() {
    [[ $1 =~ ^[a-zA-Z0-9:][a-zA-Z0-9.:-]*$ ]] || fail '请填写 IP 地址或域名，不含协议、路径或方括号。'
    [[ $2 =~ ^[1-9][0-9]{0,4}$ ]] && (( $2 >= 1025 && $2 <= 65535 )) || fail '端口必须是 1025–65535 的十进制整数。'
}

write_config() {
    printf '{"portBindings":[{"port":%s,"protocol":"TCP"}],"users":[{"name":"mieru","password":"%s"}]}\n' "$1" "$2"
}

wait_for_status() {
    local expected=$1 status i
    for ((i=0; i<15; i++)); do
        if status=$(mita status 2>&1) && [[ $status == *\""$expected"\"* ]]; then return 0; fi
        sleep 1
    done
    fail "mita 未进入 $expected 状态。请检查：sudo journalctl -u mita -n 50"
}

main() {
    if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; return; fi
    (( $# <= 2 )) || { usage >&2; exit 2; }
    check_host
    check_fresh_install
    local host=${1:-} port=${2-20888} arch digest package listeners password
    arch=$(dpkg --print-architecture)
    digest=$(package_sha256 "$arch")
    if [[ -z $host ]]; then
        read -rp '请输入客户端连接的公网 IP 或域名：' host || fail '请通过第一个参数提供服务器地址。'
    fi
    validate_endpoint "$host" "$port"
    ensure_tools
    listeners=$(ss -H -ltn "sport = :$port")
    [[ -z $listeners ]] || fail "TCP 端口 $port 已被占用，请通过第二个参数指定其他端口。"

    workdir=$(mktemp -d)
    trap 'rm -rf -- "$workdir"' EXIT
    package="mita_${MITA_VERSION}_${arch}.deb"
    printf '下载并校验官方软件包 %s ...\n' "$package"
    curl -q -fSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 300 \
        "https://github.com/enfein/mieru/releases/download/v${MITA_VERSION}/${package}" -o "$workdir/$package"
    printf '%s  %s\n' "$digest" "$workdir/$package" | sha256sum --check --status || fail '软件包 SHA-256 不匹配，已取消安装。'

    password=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    [[ $password =~ ^[0-9a-f]{48}$ ]] || fail '未能生成随机密码。'
    write_config "$port" "$password" > "$workdir/server.json"
    (
        umask 077
        set -o noclobber
        printf '类型：Mieru\n地址：%s\n端口：%s\n传输：TCP\n用户名：mieru\n密码：%s\n' "$host" "$port" "$password" > "$CLIENT_INFO"
    )
    printf '客户端参数已保存至 %s（仅 root 可读）。\n' "$CLIENT_INFO"
    dpkg -i "$workdir/$package"
    systemctl enable --now mita.service
    wait_for_status IDLE
    mita apply config "$workdir/server.json"
    enable_bbr /etc/sysctl.d/99-bbr.conf
    mita start
    wait_for_status RUNNING
    listeners=$(ss -H -ltn "sport = :$port")
    [[ -n $listeners ]] || fail "mita 已启动，但没有监听 TCP 端口 ${port}。"
    printf 'Mieru 已启动。请在安全组和防火墙放行 TCP %s，并保持服务器与客户端时间同步。\n' "$port"
    printf 'Shadowrocket 选择 Mieru；查看连接参数：sudo cat %s\n' "$CLIENT_INFO"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
