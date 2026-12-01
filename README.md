# impatriot
科学上网，从我做起

## Catalog
### 404
静态HTML，共3个模板

### v2ray
V2Ray一键安装脚本

### xray
xray一键安装脚本

### speedtest
部分VPS测速脚本

## Preparations & Requirements
```bash
apt update && apt install -y curl ca-certificates
```

## Quick Start（Recommended）
Nginx + VLESS + gRPC + TLS 1.3 首次安装：在 Debian 12+ 或 Ubuntu 22.04+ 的 systemd 主机上以 root 执行。请先将域名解析到 VPS，并在防火墙和云安全组放行 TCP 80（证书签发与续期）、443（客户端连接）。
```bash
bash <(curl -f -L -sS https://raw.githubusercontent.com/ummmme/impatriot/master/xray/vless_grpc.sh)
```

安装器使用 apt 管理的 Nginx，仅新增本域名的站点；检测到旧版源码 Nginx 或已有 Xray 时会停止。首次部署将系统时区设为 `Asia/Shanghai`（北京时间），并尝试启用 TCP BBR + fq。安装成功后终端显示 VLESS 链接和二维码，客户端 JSON 存放在 `/root/xray-clients/<域名>.json`（含凭据，仅 root 可读）。Xray 错误日志可用 `journalctl -u xray` 查看。

## Quick Start（Legacy）
```bash
# Nginx + Vmess + WebSocket + TLS1.3，仅支持Debian10、Ubuntu20.04以下
bash <(curl -f -L -sS https://raw.githubusercontent.com/ummmme/impatriot/master/v2ray/ws_tls/install.sh)

# Nginx + Vmess + WebSocket + TLS1.3，系统要求：Debian12、Ubuntu22.04及以上
bash <(curl -f -L -sS https://raw.githubusercontent.com/ummmme/impatriot/master/v2ray/ws_tls/new.sh)
```

## Note
- 仅支持Debian类系统，含Ubuntu及其衍生版
- 鉴于 Vmess + Websocket + tls 方案的 TLS In TLS 特征明显，默认建议使用 vless + grpc 方案。

## License
MIT License
