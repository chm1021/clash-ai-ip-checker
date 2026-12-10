# Clash Verge AI 节点 IP 纯净度检测看板

一个零依赖的本地 Node.js 网页工具，自动连接本机正在运行的 Clash Verge（Mihomo 内核），实时检测 **`Ai+`、`Google`、`手动选择`** 等分流分组的实际出口 IP、多源纯净度以及 ChatGPT / Claude / Gemini / Antigravity 实战连通与风控状态。

## 快速使用

1. 确保本地 **Clash Verge** 已启动并处于运行状态。
2. 双击目录里的 **`打开网页检测面板.bat`**（或在终端运行 `node server.mjs --open`）。
3. 浏览器会自动打开 `http://127.0.0.1:18797`，点击 **「一键检测当前分组」** 即可。

## 主要功能

- **分组节点一键优选排序**：选择任意分组（支持关键词筛选，如 `日本` / `美国` / `家宽`），像 Clash 测速一样逐个实时检测出口 IP，默认调用单 IP 完整评分（`ipok.io` 最多 10 源 + `IPPure` + 30 分钟本地缓存），测一个就实时插入并按综合 AI 风险分从低到高排序，同时支持点击「选用」一键将最优节点切入目标分组（也保留快速估算模式可选）。
- **网站分流查询**：输入任意网址、域名或 IP（如 `gemini.google.com`、`ipok.io`、`bilibili.com`），按 Clash Verge 实时规则与全部规则集从上到下精确匹配，展示命中的第几条规则、具体子规则、目标分组、实际出口链路以及被覆盖的后续规则，并支持一键试测该出口节点的 IP 纯净度。
- **自动识别分流链路**：通过 Clash Verge 本地命名管道接口自动读取当前模式、`Ai+` / `Google` / `手动选择` / 兜底组实际选中的节点，相同节点自动去重。
- **零打扰获取各组真实出口 IP**：
  - 与兜底组相同的节点直接零切换探测；
  - 不同节点或「单节点试测」时，仅临时切换兜底组约 0.5–1.5 秒并立刻在 `finally` 中自动恢复，绝不改动你的 `Ai+` / `Google` / `手动选择` 配置。
- **多源纯净度 & 防限流**：
  - 结合 `IPPure`（`my.ippure.com/v1/info`）、`ipok.io` API、`ip-api.com` 交叉校验；
  - 相同 IP 默认本地缓存 **30 分钟**（保存在 `cache/ip-cache.json`），避免重复消耗 `ipok.io` 每日配额；
  - 即使关闭 `ipok.io` 或遇到限流，也能自动无缝降级继续输出风险评估。
- **AI 实战探测**：
  - `Ai+` 组：ChatGPT 入口（Cloudflare 地区码与真实出口 IP）、OpenAI API 放行状态（401 vs 403）、Claude 入口与风控状态；
  - `Google` 组：Gemini、Google AI Studio、Antigravity 可达性、Google `/sorry` 验证码信誉与“送中”检测；
  - 自动检查 IPv4 / IPv6 一致性与潜在泄漏。
