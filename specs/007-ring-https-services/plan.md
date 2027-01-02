# v1.0 · 007 实施计划及宪章门禁

## 阶段与契约

0. 核实基线、身份及端口前提，记录未知项。仅做离线开发和授权的隔离测试。
1. 配置提交、限制和批准独立保存。控制 API 保持 /v2/ring，新增 config/plan、config/apply、services/{plan,enable,resume,pause,disable,status,list}、operations/{status,cancel} 和 inbound/plan。读操作无启动、拨号或取证副作用。按请求 ID 去重，扩权计划绑定修订、代次、期限、身份、目标、来源及两种同意。
2. 统一有限租约发布。先撤销再准备、提交、回读。进程内严格递增心跳与 128 位随机量绑定，失联 13 秒封闭，另留 2 秒退出。IPC v2 与历史 v1 严格隔离。
3. 同身份取证和续期单独调度。先验证 Peer，再核对 SNI、Host、目标及接收进程，按流跟踪拨号、HTTP、升级和取消。
4. 配套离线升级、回退、四目标打包、原生和隔离测试。交叉编译及仿真单列。
5. 仅经另行确认真实域名及单一来源后方可试点。本次不执行。

## Constitution Check 与复杂度

| 门禁 | 设计依据与验证 | 通过标准 |
|---|---|---|
| I、III，双模块与存储 | [范围](spec.md)，GOWORK=off，RING_GOMODCACHE 指向隔离缓存，执行 scripts/offline-gate.sh | Go 1.27.4，根模块零 Tailscale，插件独立校验，双模块 vet、race 与四目标构建通过 |
| I、II，IPC 与回滚 | [阶段 1–4](#阶段与契约)，scripts/package-release.sh，scripts/check-test-evidence.py --mode tier2 及 --mode tier2-ring | 认证 UDS、先撤销、无越权恢复，核心无额外重载，八归档及摘要验证 |
| III、IV，隔离与诊断 | [验收](evidence.md)，BASELINE_HOOPA 指向可信基线执行 scripts/bench-footprint.sh | 不泄露密钥或应用内容，跨期与失联测试通过，体积及资源实测 |
| 平台和证据 | scripts/check-test-evidence.py --mode tier3-linux 或 --mode tier3-darwin，按脚本指定 OS 和证据输入 | 逐架构核实隔离与套接字。无真实执行的环境不得提升支持等级 |

额外成本包括独立插件的 ACME 构建、受限 UDS 协议迁移、私有批准文件与证书缓存。保留现有 Sys 适配范围及 Relay UDP 保护。Darwin 无可靠睡眠证据时须手动恢复。未扩展前端、订阅、路由、主机托管及公网出口，原回归门禁继续适用。
