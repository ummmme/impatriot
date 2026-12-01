# impatriot

科学上网，从我做起。

在 Debian / Ubuntu VPS 上部署 Mieru 或 Xray，并生成客户端连接所需的配置。

## 选择安装方案

| 方案 | 适用场景 | 需要放行的入站端口 |
| --- | --- | --- |
| [Mieru](mieru/install.sh) | 使用 Shadowrocket，想直接通过 VPS 公网 IP 连接，无需域名、Nginx 或证书 | `20888/TCP`（默认，可改） |
| [Xray：VLESS + gRPC + TLS](xray/vless_grpc.sh) | 已有域名，需要 Nginx 同时提供 HTTPS 静态站点和代理服务 | `80/TCP`（证书签发与续期）、`443/TCP`（HTTPS 与客户端连接） |

两份脚本均用于**首次安装**。在使用 systemd 的 Debian 12+ 或 Ubuntu 22.04+ VPS 上，以 root 身份执行所选方案的命令，并在云安全组和主机防火墙放行对应端口。Mieru 安装包支持 `amd64` 和 `arm64`。

如果系统还没有 `curl` 或 CA 证书，先运行：

```bash
apt-get update && apt-get install -y curl ca-certificates
```

下面的下载命令使用 `master` 分支。测试其他分支时，请从该分支的仓库根目录直接运行本地脚本。

## Mieru：用 Shadowrocket 连接

```bash
installer=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/ummmme/impatriot/master/mieru/install.sh -o "$installer" && bash "$installer"
```

按提示输入客户端将要连接的公网 IP 或域名，默认使用 `20888/TCP`。如需自选端口，可在仓库根目录运行 `bash mieru/install.sh 203.0.113.10 32001`，将示例地址和端口替换成实际值（端口范围 `1025–65535`）。脚本校验官方 `mita` 软件包，生成随机密码，并设置开机自启。

在 Shadowrocket 中新增 **Mieru** 节点，传输选择 **TCP**。地址、端口、用户名和密码保存在仅 root 可读的文件中：

```bash
cat /root/mieru-shadowrocket.txt
```

连接失败时，先用 `mita status` 确认代理状态为 `RUNNING`，再核对端口放行规则和两端的系统时间。

## Xray：用域名提供 HTTPS 和 gRPC

先将域名解析到 VPS，并准备证书联系邮箱。安装器使用 apt 管理 Nginx，保留其他站点；检测到旧版源码 Nginx 或已有 Xray 时会停止，以保留现有配置和客户端凭据。

```bash
installer=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/ummmme/impatriot/master/xray/vless_grpc.sh -o "$installer" && bash "$installer"
```

按提示输入域名和邮箱。首次部署会将系统时区设为 `Asia/Shanghai`，并尝试启用 TCP BBR + fq。安装成功后，可在 Shadowrocket 中扫描终端二维码或导入 VLESS 链接；完整的客户端 JSON 保存在 `/root/xray-clients/<域名>.json`，仅 root 可读。

**排错：**

- **证书签发或续期失败：** 检查域名的 A / AAAA 记录是否指向可达的 VPS 地址，以及 `80/TCP` 是否允许公网访问。
- **Nginx 报 IPv6 监听错误：** 安装器只在主机能绑定 IPv6 时为本站点生成 `[::]` 监听。若已有站点仍配置了 IPv6，按报错中的文件和行号检查，再用 `nginx -t` 验证。
- **Xray 后端未就绪：** 安装器最多等待 10 秒。用 `ss -ltn 'sport = :44222'` 检查监听地址，应为 `127.0.0.1:44222`；这个后端端口无需对公网放行。启动错误可通过 `journalctl -u xray -n 50 --no-pager` 查看。

注意：本仓库提供的是 gRPC 安装脚本。[Xray 官方 gRPC 文档](https://xtls.github.io/config/transports/grpc.html)已推荐改用 XHTTP。

## 旧版脚本与辅助工具

- [V2Ray](v2ray/)：保留 VMess + WebSocket + TLS 旧方案。[`install.sh`](v2ray/ws_tls/install.sh) 面向旧系统，[`new.sh`](v2ray/ws_tls/new.sh) 面向 Debian 12+ / Ubuntu 22.04+；另有 [WARP 分流版本](v2ray/ws_tls_warp/)。
- [404](404/)：安装脚本使用的三个静态首页模板。
- [speedtest](speedtest/)：DigitalOcean、Vultr 和 Linode 的独立测速脚本。

## License

[MIT License](LICENSE)
