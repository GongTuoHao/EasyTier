# DTLS 中转和 UDP 打洞直连

在客户端和中转节点上都启用 `dtls` 功能。该功能默认关闭，单独指定监听端口号也不会自动开启 DTLS。

```sh
cargo build --locked -p easytier --bin easytier-core --features dtls --release
```

## 配置

在现有中转节点的 TOML 顶层加入监听地址。如已有 `listeners`，将地址追加到原列表中。

```toml
listeners = ["dtls://0.0.0.0:11020"]
```

在客户端 TOML 中追加对端，替换示例域名。

```toml
[[peer]]
uri = "dtls://relay.example.org:11020"
```

两端使用相同的网络名称和非空网络密码。中转节点需同时放行同一端口的 TCP 和 UDP，并确保两种流量到达同一实例。客户端的两种流量需使用同一个出口 IP。仅转发 UDP 或将 TCP、UDP 分配到不同后端会导致握手失败。

该传输沿用原 DTLS 分支的控制握手。TCP 用于认证和协商，UDP 用于探测和 DTLS 数据。它只能连接支持该握手的 EasyTier 节点。中转路由仍由 EasyTier 的路由和中转策略决定。

## UDP 打洞直连

开启原有 UDP 打洞功能后，编译了 `dtls` 且配置非空网络密码的节点会在打洞 RPC 响应中声明 DTLS v1 能力。双方支持时，发起方在 UDP 会话 SYN 的 8 字节随机值后追加 `ETD1`。双方在同一 UDP 会话上使用网络密钥和该随机值派生的 PSK 进行 DTLS 握手，无需打洞双方另建 TCP 连接。原有中转监听仍需 TCP 和 UDP。

旧节点忽略新增的 protobuf 字段。任一端不支持时继续使用原生 UDP。选择 DTLS 后握手失败或超过 6 秒将结束本次尝试，已有可用中转路由继续承载流量，后续由原有打洞调度重试。未配置可用中转时无法保证连通。该功能不强制其他直连协议使用 DTLS，也不要求所有流量都经过中转。

## 验证

Windows x64 下，如果测试程序因缺少 `Packet.dll` 而无法启动，在仓库根目录的 PowerShell 会话中先执行以下命令。

```powershell
$env:Path = "$PWD\easytier\third_party\x86_64;$env:Path"
```


```sh
cargo test --locked -p easytier --lib --features dtls dtls
cargo test --locked -p easytier-core --lib connectivity::hole_punch::udp
```

每个 DTLS 应用数据报最多承载 1400 字节，包含 EasyTier 对等节点报头和已添加的封装。若日志提示超过限制，请降低虚拟网卡 MTU，并按实际封装开销验证大包传输。
