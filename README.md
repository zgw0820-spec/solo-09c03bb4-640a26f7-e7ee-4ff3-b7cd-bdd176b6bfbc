# EVPN Type-2 / VXLAN 迁移与 ECN 演练

虚拟机换宿主机后，用本演练确认两件事：

1. **排队的试帧在放行时会按当时的有效归属送到新位置**，迟到的旧通告/旧撤回不会把流量引回旧位置；
2. **虚拟机经 VXLAN 仍能收到显式拥塞通知（ECN, RFC 3168）**：IPv4 试帧可选择内层 ECN，
   外层 ECN 默认复制内层、也可强制发外层 CE 模拟 underlay 拥塞，收端按外层 IPv4 头里的
   实际 ECN 执行解封装规则。

每个应用实例模拟一个 VTEP：

- **控制面**：REST 接口代替 BGP EVPN Type-2（MAC/IP）通告与撤回，携带 MAC 移动序号
  （mobility sequence，RFC 7432 语义）。仅演练**单归接入**：每个 (VNI, MAC) 只有一条最优路由。
- **数据面**：真实 VXLAN UDP 监听（默认 4789），试帧先排队、放行时按当时有效归属
  封装成真实 VXLAN 报文发往对端；无有效归属则丢弃并记录原因。
- **页面**：显示本机 MAC 路由表、试帧队列（含每帧内层/外层 ECN 选择）、本 VTEP 实收帧
  （实收外层 ECN、解封装后内层 ECN 或丢弃原因）以及控制面决策 / 发送 / CE 改写 / 丢弃事件日志。

## ECN 封装 / 解封装规则

试帧分两种：

- **文本帧（text）**：原始 UTF-8 载荷（原演练行为），外层 ECN 为 Not-ECT；
- **IPv4 帧（ipv4）**：真实内层 IPv4/UDP 报文（默认内层 10.10.0.10→10.10.0.20，
  UDP 49152→8080），内层 ECN 四选一：Not-ECT / ECT(1) / ECT(0) / CE。

发送侧（沿现有 EVPN 路由单播，不改变路由决策）：

| 外层 ECN 选择 | 线上外层 IPv4 ECN |
| --- | --- |
| 复制内层（默认） | 等于内层 ECN 两比特 |
| 强制 CE（模拟拥塞） | 恒为 CE，与内层无关 |

交错放行的所有帧共用本 VTEP 的同一个 UDP 源端口（VXLAN 4789；本机演练为各自绑定端口），
但每帧各自携带自己的外层标记。

接收侧**以外层 IPv4 头里的实际 ECN 为准**（通过 `IP_RECVTOS` 辅助数据从 `recvmsg` 读取，
不是发送方自报）：

| 实收外层 ECN | 内层 ECN | 解封装动作 |
| --- | --- | --- |
| CE | Not-ECT | **丢弃**，记录原因（非 ECT 报文无法承载拥塞标记） |
| CE | ECT(0) / ECT(1) / CE | 内层改写为 CE，并重算 IPv4 头校验和 |
| 非 CE（Not-ECT/ECT0/ECT1） | 任意 | 保留内层原值，校验和不变 |

## 外层发送通道（两种模式，启动时自动选择）

- **raw 模式（Docker Compose 默认）**：compose 授予 `CAP_NET_RAW`，用 `IPPROTO_RAW`
  套接字手工构造完整外层 IPv4/UDP 头（逐帧 TOS、IP 标识、IPv4 头校验和、源端口 4789）。
- **tos 模式（无 raw 权限时自动降级，如本机自测）**：在绑定的 VXLAN UDP 套接字上
  逐帧 `setsockopt(IP_TOS)` 后 `sendto`，由内核生成外层 IP 头；单线程事件循环保证
  交错帧仍各带各的 ECN。

接收侧两种模式完全一致。页面 `/api/state` 的 `self.overlay_mode` 显示当前模式。
可用环境变量 `VXLAN_RAW=0` 强制走 tos 模式。

> uvicorn 必须使用 `--loop asyncio`（Dockerfile 与自测均已固定）：uvloop 的 datagram
> transport 不暴露 `recvmsg` 辅助数据，拿不到外层 TOS。

## 序号规则（状态机）

| 事件 | 结果 |
| --- | --- |
| 通告 seq > 当前 | 接受：迁移到新 VTEP（或撤回后恢复转发） |
| 通告 seq == 当前且同 VTEP（生效中） | 接受：刷新，无变化 |
| 通告 seq ≤ 当前（含撤回墓碑） | 拒绝：迟到旧通告，不改路 |
| 撤回 指向当前 VTEP 且 seq ≥ 当前 | 接受：路由撤回，转发暂停，留下墓碑序号 |
| 撤回 指向旧 VTEP 或 seq < 当前 | 拒绝：迟到旧撤回，不改路 |
| 撤回后收到通告 seq > 墓碑 | 接受：恢复转发 |

## 快速开始（Docker Compose）

```bash
docker compose up --build
```

启动三个 VTEP，打开演练页：

- vtep-a: <http://localhost:8001>
- vtep-b: <http://localhost:8002>
- vtep-c: <http://localhost:8003>

通告中的 VTEP 地址直接填服务名（`vtep-a` / `vtep-b` / `vtep-c`），容器间通过
docker 网络互发 VXLAN UDP/4789（不映射到宿主机）。容器带 `CAP_NET_RAW`，外层走 raw 模式。

### ECN 演练脚本（在 vtep-a 页面操作）

1. 通告 `MAC 00:11:22:33:44:55 → vtep-b, seq=1`。
2. 试帧类型选 **IPv4**，内层 ECN=ECT(0)，外层“复制内层” → 排队、放行 →
   vtep-b 实收：外层 ECT(0)，内层保留 ECT(0)。
3. 内层 ECT(0) 不变，外层改“强制 CE” → vtep-b 实收：外层 CE，内层 ECT(0)→CE，
   校验和正确。
4. 内层选 Not-ECT + 外层强制 CE → vtep-b 实收表显示该帧被丢弃及原因。
5. 把上述不同标记的帧交错排队后一次“放行全部”：逐行核对每帧实收外层 ECN，
   且来源 UDP 端口相同（共用 VTEP 源端口）。
6. 切回“文本”试帧，收发与原演练一致（外层 Not-ECT）。

### 迁移演练脚本（原有）

1. 通告 `MAC 00:11:22:33:44:55 → vtep-b, seq=1`；排队试帧并放行 → vtep-b 页面实收。
2. 通告同 MAC `→ vtep-c, seq=2`（换址，更大序号）→ 放行 → vtep-c 页面实收。
3. 再提交旧通告 `→ vtep-b, seq=1`（迟到）→ 被拒；放行仍发往 vtep-c。
4. 撤回 `vtep-b, seq=1`（迟到的旧撤回）→ 被拒，路由不变。
5. 撤回当前通告 `vtep-c, seq=2` → 放行 → 帧被丢弃，页面显示原因。
6. 提交 `seq≤2` 的通告 → 被拒；提交 `seq=3` → 恢复转发。

## 本地自测（无 Docker）

```bash
python3 -m venv /tmp/venv
/tmp/venv/bin/pip install -r app/requirements.txt
/tmp/venv/bin/python tests/selftest.py
```

自测脚本在本机拉起两个实例（不同 HTTP/VXLAN 端口），自动跑完迁移场景与 ECN 场景并断言
（34 项检查），包括：四帧不同 ECN 标记交错发送、逐帧实收外层 ECN、共享 UDP 源端口、
外层 CE 的内层 CE 改写与校验和、Not-ECT 丢弃原因、文本帧兼容，以及 raw 外层头构造器的
离线校验。本机无 `CAP_NET_RAW` 时发送自动降级为 tos 模式，ECN 语义同样在线路上验证。
本机演练时 VTEP 地址可带 `:port` 后缀（如 `127.0.0.1:14790`），缺省为标准 4789。

## API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 演练页面 |
| GET | `/api/state` | 本机身份（含 overlay 模式）、路由表、队列、事件、实收帧 |
| POST | `/api/evpn/advertise` | `{vni, mac, vtep, seq}` 提交 Type-2 通告 |
| POST | `/api/evpn/withdraw` | `{vni, mac, vtep, seq}` 撤回指定通告 |
| POST | `/api/queue` | 试帧排队，参数见下 |
| POST | `/api/release` | 放行全部排队帧（按当时有效归属发送或丢弃），返回每帧外层 ECN |
| POST | `/api/queue/clear` | 清空队列（不发送） |
| GET | `/api/health` | 健康检查 |

`POST /api/queue` 参数：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `vni` / `dst_mac` / `src_mac` / `payload` | — | 与原演练相同 |
| `frame_type` | `text` | `text`（原始载荷）或 `ipv4`（内层 IPv4/UDP） |
| `inner_ecn` | `2` (ECT(0)) | 内层 ECN：0=Not-ECT, 1=ECT(1), 2=ECT(0), 3=CE |
| `outer_ecn_mode` | `copy` | `copy`（外层复制内层）或 `force-ce`（外层强制 CE） |
| `inner_src_ip` / `inner_dst_ip` | 10.10.0.10 / 10.10.0.20 | 内层 IPv4 地址（仅 ipv4） |
| `inner_src_port` / `inner_dst_port` | 49152 / 8080 | 内层 UDP 端口（仅 ipv4） |

实收帧记录字段：`outer_ecn`（线上实际外层 ECN）、`inner_ecn`（收方解析的内层原值）、
`inner_ecn_final`（解封装规则处理后）、`checksum_ok`（内层 IPv4 头校验和）、
`action`（`deliver`/`drop`）与 `reason`。

## 已知限制 / 待做

- 控制面是 REST 模拟，不接真实 BGP；多实例间不会自动同步路由表（每个 VTEP 页面
  各自维护本机视角，演练时需在相应实例上注入通告）。
- 仅单归接入；未实现 ESI / 多归（all-active）与别名转发。
- 状态全在内存，重启即清空；无持久化。
- 未实现 ARP 代答、未知单播泛洪、BUM 复制列表；试帧只按 (VNI, MAC) 单播转发。
- 内层固定为 IPv4/UDP（无选项、不分片）；未实现 IPv6 内层或 ECN 计数/统计聚合。
- 外层 DSCP 固定为 0，只演练 ECN 两比特；外层 UDP 校验和为 0（IPv4 允许）。
- VXLAN 无校验和/加密，仅适用于隔离演练网络。
- raw 模式需要 `CAP_NET_RAW`；受限环境自动降级 tos 模式（功能等价，外层头由内核生成）。
