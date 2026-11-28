# EVPN Type-2 / VXLAN 迁移演练

虚拟机换宿主机后，用本演练确认：**排队的试帧在放行时会按当时的有效归属送到新位置**，
迟到的旧通告/旧撤回不会把流量引回旧位置。

每个应用实例模拟一个 VTEP：

- **控制面**：REST 接口代替 BGP EVPN Type-2（MAC/IP）通告与撤回，携带 MAC 移动序号
  （mobility sequence，RFC 7432 语义）。仅演练**单归接入**：每个 (VNI, MAC) 只有一条最优路由。
- **数据面**：真实 VXLAN UDP 监听（默认 4789），试帧先排队、放行时按当时有效归属
  封装成真实 VXLAN 报文发往对端；无有效归属则丢弃并记录原因。
- **页面**：显示本机 MAC 路由表、试帧队列、本 VTEP 实收帧（解封装结果）以及
  控制面决策 / 发送 / 丢弃原因的事件日志。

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
docker 网络互发 VXLAN UDP/4789（不映射到宿主机）。

### 演练脚本（在 vtep-a 页面操作）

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

自测脚本在本机拉起两个实例（不同 HTTP/VXLAN 端口），自动跑完上面全部场景并断言
（16 项检查）。本机演练时 VTEP 地址可带 `:port` 后缀（如 `127.0.0.1:14790`），
缺省为标准 4789。

## API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 演练页面 |
| GET | `/api/state` | 本机身份、路由表、队列、事件、实收帧 |
| POST | `/api/evpn/advertise` | `{vni, mac, vtep, seq}` 提交 Type-2 通告 |
| POST | `/api/evpn/withdraw` | `{vni, mac, vtep, seq}` 撤回指定通告 |
| POST | `/api/queue` | `{vni, dst_mac, src_mac?, payload}` 试帧排队 |
| POST | `/api/release` | 放行全部排队帧（按当时有效归属发送或丢弃） |
| POST | `/api/queue/clear` | 清空队列（不发送） |
| GET | `/api/health` | 健康检查 |

## 已知限制 / 待做

- 控制面是 REST 模拟，不接真实 BGP；多实例间不会自动同步路由表（每个 VTEP 页面
  各自维护本机视角，演练时需在相应实例上注入通告）。
- 仅单归接入；未实现 ESI / 多归（all-active）与别名转发。
- 状态全在内存，重启即清空；无持久化。
- 未实现 ARP 代答、未知单播泛洪、BUM 复制列表；试帧只按 (VNI, MAC) 单播转发。
- VXLAN 无校验和/加密，仅适用于隔离演练网络。
