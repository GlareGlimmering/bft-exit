# BFT Exit

![BFT Exit](docs/bft.svg)

BFT Exit 是 Better Fingerprint Transmission 的 Linux 落地端面板，用于管理受控网络实验的末端节点。可在受控观测点把多段传输与直连基线进行对照。

## 已实现

- 普通入站支持多条 VLESS + TLS 记录，可分别查看、编辑、启停和删除。新增时生成 UUID，可使用共享证书或为该条入站单独上传证书。
- WireGuard 入站可管理多个 Peer，按公钥认证，并为各 Peer 配置中转来源和实验设备源地址。当前 Peer 共用一个 UDP 监听端口。
- 接入宿主机 nftables 后，面板按指定的中转来源管理 TCP 和 UDP 放行，并自动恢复 WireGuard 转发和 NAT 规则。
- 管理页面监听本机回环地址，可通过 SSH 端口转发访问。配置公网 IPv4 后，登录页头可复制完整地址。

## 安装

建议使用独立 Ubuntu 实验机。需要 Go 1.23 或更新版本用于构建，运行主机需要 systemd、WireGuard 内核支持、`wireguard-tools`、`iproute2` 和 `nftables`。使用普通入站还需预装在系统 PATH 中的 Xray。

在仓库根目录构建。若在另一台机器构建，请确保目标架构与落地机一致，再把二进制和两个 unit 文件复制过去。

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o bft-exit .
```

在落地机安装并启动面板：

```sh
sudo apt-get install -y wireguard-tools iproute2 nftables
sudo install -m 0755 bft-exit /usr/local/bin/bft-exit
sudo install -m 0644 deploy/bft-exit.service /etc/systemd/system/bft-exit.service
sudo install -m 0644 deploy/bft-exit-vless.service /etc/systemd/system/bft-exit-vless.service
sudo /usr/local/bin/bft-exit init
sudo systemctl daemon-reload
sudo systemctl enable --now bft-exit
```

在落地机用 `sudo cat /var/lib/bft-exit/admin.key` 读取管理密钥。在本地运行 `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`，用浏览器打开 `http://127.0.0.1:8000` 并登录。也可用受 Cloudflare Access 保护的 Cloudflare Tunnel 管理域名访问该回环地址，保留原请求 Host。

启用实验入站前先完成[宿主机防火墙接入](#宿主机防火墙接入)。云安全组如有使用，需单独放行实际使用的协议和端口。

## 使用

**普通入站。** 打开「证书管理」上传共享 PEM 证书链和私钥，也可以在新增入站时上传专用证书。点击「新增入站」，填写名称、监听 IPv4、TCP 端口和中转来源 IPv4，选择证书来源后保存。中转端需要填写匹配的地址、端口、UUID 和 TLS 域名，并信任签发证书的 CA。使用 VLESS TCP（RAW）+ TLS，Flow 留空。

**WireGuard 入站。** 先在宿主机启用 IPv4 转发并持久化 `net.ipv4.ip_forward=1`。在面板设置出口网卡和 UDP 端口，添加 Peer，填写中转来源 IPv4、设备公钥及需要转发的设备源 IPv4 `/32`。面板分配 Peer 的隧道地址，并在出口网卡和 Peer 配置齐备时自动启动。将落地公钥同步到本地端，并让中转的 UDP 目标指向同一落地端口。核对最近握手，再从测试设备发起新连接。

如需在页头显示公网 IPv4，在 `/etc/default/bft-exit` 设置 `BFT_EXIT_PUBLIC_IPV4` 后重启面板。云主机如通过 NAT 提供公网访问，请填写云平台分配的公网地址。

## 宿主机防火墙接入

当前安装方式需要一次性接入宿主机 nftables。以已有的 `table inet filter` 为例，在表内增加两个普通链：

```nft
chain bft_exit_input {
    comment "BFT Exit integration";
}
chain bft_exit_forward {
    comment "BFT Exit integration";
}
```

在 `input` 和 `forward` 基础链分别加入 `jump bft_exit_input` 和 `jump bft_exit_forward`。把输入跳转放在回环放行和无效连接丢弃规则之后，并放在可能覆盖托管端口的宽泛放行规则之前。保留宿主机原有 SSH 放行和其他服务策略。重载前用 `sudo nft -c -f /etc/nftables.conf` 校验，重载后从中转机确认实际可达。

面板负责专用链中的规则和 `inet bft_exit` 表。更改 WireGuard 入口或 Peer 时可能短暂中断连接。备份 `/var/lib/bft-exit` 时应把它作为含管理密钥和私钥的私有数据保存。

## 开发路线

- 普通线路增加中转到落地的 HY2（QUIC/UDP）选项，使用私有 CA 和每台中转独立的随机凭据。待现有线路完成端到端验收后再开发。
- WireGuard Peer 独立 UDP 端口留待讨论，涉及独立接口、中转目标、回程路由和 NAT。
- 未来安装器初始化时统一切换到 nftables。届时 README 与安装器须显著警告原防火墙策略将被替换，安装器使用红色警告。优先检测现用 SSH 监听端口，结果不明确时要求手动输入，无法确认则停止安装。应用前校验规则，保留 SSH 访问，并确保 nftables 运行和开机启用。

## 使用范围

本项目仅供学习和授权的网络实验。使用时请遵守所在地适用的法律法规，并仅在有权管理或已获授权的设备和网络上开展测试。
