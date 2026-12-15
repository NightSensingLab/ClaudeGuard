# ClaudeGuard（Claude 网络卫士）

专为 macOS 设计的原生 **Claude 网络环境实时监测与自动断网保护（Kill Switch）** 应用，深度适配 **Claude Desktop** 与 **Clash 系列（Clash Party / Mihomo Party / Clash Verge Rev / ClashX / Mihomo）**，防代理掉线、防节点漂移至高危地区、防直连与 IPv6/DNS 泄露引发 Anthropic 风控封号。

## 核心能力

### 1. 全维度实时监测（所有风控项均可在界面自由勾选）
- **事件驱动系统代理监听 (`SCDynamicStore`)**：系统代理被关闭的瞬间零延迟触发硬熔断，不等定时轮询。
- **TUN 虚拟网卡与路由监测**：实时检测 `utun*` 接口、分流路由（`0/1`、`128.0/1`）与 Clash Fake-IP 路由（`198.18.0.0/15`）。
- **Clash / Mihomo 深度联动**：自动发现 Clash Party / Verge 的 **Unix Domain Socket**（如 `/tmp/mihomo-party-*.sock`）及 HTTP 控制端口，实时透视运行模式（检测切至 `DIRECT`）、Claude 活跃连接代理链及节点名称。
- **`claude.ai` 专属路由出口探测**：直接通过代理探测 `claude.ai/cdn-cgi/trace`，精准识别 Anthropic/Cloudflare 看到的真实出口 IP、国家地区、CF 节点、延迟及 TLS 状态（避免 Rule 模式下通用探针与 Claude 实际分流不一致）。
- **地域白名单与高危封号黑名单**：内置 CN / HK / MO / RU / IR 等高危黑名单与 Anthropic 官方支持白名单，支持可视化国家多选。
- **出口 IP 锁定与跨区跳变拦截**：支持一键锁定当前安全出口 IP，或开启跨区跳变立即熔断。
- **直连泄露 / IPv6 泄露 / DNS 污染 / API 403 风控检测**。
- **Mac 休眠唤醒瞬态保护窗**：合盖唤醒瞬间自动锁定 Claude 数秒，待代理恢复安全后再放行，杜绝唤醒 1~3 秒裸奔。
- **熔断后定时自动复检自愈**：触发自动熔断后停止高频轮询，按设定周期（默认 5 分钟，可调 1~30 分钟）执行两阶段零泄露复检——先验证代理在线，再在保持 Claude 进程冻结（零发包）前提下实测真实 `claude.ai` 路由，恢复安全即自动解除熔断并通知；回到正常态后自动销毁复检任务。
- **高延迟 SSH / 中转隧道友好**：默认区分「真实泄露/断联（0 延迟硬熔断）」与「代理在线但偶发远程超时（仅黄灯提示不打断工作）」，支持在风控策略中自由切换，审计日志自动持久化至本地 `audit.jsonl`。

### 2. 精准双保险断网保护（不影响其他软件正常上网）
1. **Claude Desktop 进程瞬时保护**：默认发送 `SIGSTOP` 瞬时冻结 `/Applications/Claude.app/` 及其全部 Helper/网络子进程（连经由高危代理节点的流量也一并截断，安全恢复后一键解冻且对话不丢失），也支持切换为「强制关闭并拦截误启动」或「仅网络层阻断」。
2. **macOS 内核 `pf` 防火墙 + 连接掐断 (`pfctl -k`)**：通过独立锚点 `com.claudeguard` 精准阻断 Anthropic 官方专属网段（`160.79.104.0/23`、`2607:6bc0::/48`）及动态解析 IP，同时强制掐断现存 TCP/UDP 长连接，对其他网站零误伤。
3. **`/etc/hosts` 域名黑洞兜底 + DNS 缓存刷新**：解除保护时自动干净还原。
4. **Clash API 活跃连接断链**：自动调用 `DELETE /connections/{id}` 掐断 Clash 内现存的 Claude 长连接。

## 快速使用

### 直接运行已打包应用
双击打开根目录下的 **`ClaudeGuard.app`**（也可拖入 `/Applications` 应用程序文件夹）。

### 重新编译与打包
```bash
bash Scripts/build_app.sh
```

### 运行核心单元测试与实机诊断
```bash
swift run ClaudeGuardTestsRunner
```

### 一次性开启 `pf` 防火墙免密保护
打开 **ClaudeGuard → 侧边栏「系统与防火墙」→ 点击「一键安装 pf 防火墙守护组件」**。
- 仅在安装时通过 macOS 系统管理员弹窗（Touch ID/密码）授权一次。
- 安装内容为 root 只读最小权限脚本 `/usr/local/libexec/claudeguard-pf-helper` 与独立锚点 `/etc/pf.anchors/com.claudeguard`。
- 如需卸载，在同页面点击 **「彻底卸载并恢复系统配置」** 即可一键清理全部规则与文件。
