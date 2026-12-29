# Linux SSH 发行说明 · 尚未发布

[English](RELEASE-NOTES.md) · 简体中文 · [迁移](LINUX-SSH.zh-CN.md) · [恢复](RECOVERY.zh-CN.md)

本轮改动属于 v0.3 路线图。CLI 短版本仍为 `0.2.2`，请用 `hoopa version --verbose` 比较构建。配置、编译器与需认证的控制 API 继续使用 v1 标识。

## 运维侧变更

- 在 Linux amd64 和 arm64 上分别检查 CLI 和守护进程可用的二进制。可选在工作区中安装经过校验的官方 Mihomo 或同版本 Tailscale 双程序。支持离线包与离线选版。现有显式路径优先。
- 用 `hoopa setup --interactive --dry-run` 预览首次使用流程。下载、Shell 集成和 systemd 用户单元分别选择。用 `config set` 修改支持的标量设置。安装单元不会启动或启用服务，也不会修改 linger。
- 发布后按路由检查就绪条件。监听已可用时，用户态出站仍可能等待登录。混合池可能只有部分成员可用。`tailscale login`、`status`、`logout` 和 `logs` 与对应的 Gate 命令等效。
- 用 `rollback list` 和 `rollback diff previous` 比较已验证的运行版本。通过 `rollback previous` 或 `rollback --to ID` 恢复保留的版本。下次发布仍会读取磁盘声明。
- 核对 Serve 映射并重试逾期撤销。在 status 和 doctor 中查看投递健康，用 `notify replay --dry-run` 预览仍可补发的事件。区分实时计量库与只读副本损坏，在守护进程停止后用 `telemetry restore --dry-run` 预览恢复。

## 升级与兼容性

1. 保留旧二进制、私有配置、状态和可用的 SSH 会话。停机前检查已开放的 Gate，准备独立的撤销措施。异常停机期间后台 Serve 映射的有效时间可能超过 TTL。
2. 在目标工作区中比较 `deps check --json` 的结果。托管选版在下次启动生效，现有进程可能仍运行旧版。使用 `apply --dry-run` 审阅所有待发布变更。
3. 现有脚本的默认发布语义保持不变。启用 `--require-ready` 后，发布已提交时也可能输出 `ok=true` 并返回 6。重试前先查状态。本机就绪无法证明真实目标可达。原有 doctor 诊断发现和执行错误沿用各自退出码。
4. 只能撤销到本版本已保留的历史成功发布。裸命令 `rollback` 继续修复最近可用版本。使用 `config set core.startup restore` 主动启用冷启动恢复。主动停核后不会自动启动。
5. 退回旧版守护进程前，用新版 CLI 执行 `hoopa config set core.startup manual`，移除可选字段。为旧版提供显式工具路径或 PATH。旧版写入状态时可能丢弃历史索引。请保留备份，并使用单独的试用工作区验证降级。

## 发行前仍需验收

按[验收清单](LINUX-SSH.zh-CN.md)在获准的主机上验证 arm64 原生运行、真实用户管理器与 SSH 退出保活、重启、接近生产的订阅、客户端流量、第二台设备上的 Tailnet 策略与到期撤销，以及测试收件人的消息投递。离线夹具、交叉编译及隔离回环环境中的官方二进制测试均无法证明这些结果。本说明不代表已推送标签或发布版本。
