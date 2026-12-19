# arena-ai-bridge

<p align="center">
  <a href="https://x.com/yedabinbinah"><img src="https://img.shields.io/badge/Follow-%40yedabinbinah-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @yedabinbinah on X"></a>
  <a href="https://github.com/DaBinBinah"><img src="https://img.shields.io/badge/GitHub-DaBinBinah-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub DaBinBinah"></a>
</p>
<p align="center">👋 作者 <b>DaBin</b>，欢迎在 X（推特）关注我，第一时间获取插件更新，也欢迎交流和反馈！</p>

[Magpie](https://github.com/yetone/magpie) / OpenCode 原生 Provider 插件，通过内置后台 Headless Chromium 传输层直连 [arena.ai](https://arena.ai) Evaluation API，零运行时外部依赖，支持 macOS / Windows / Linux（Node.js & Bun）。

> 非官方桥接插件，调用 `arena.ai` 网页端接口，使用您自己的 Arena 账号，账号风险自负。

## 核心特性

- **零依赖原生 Magpie Provider**：安装后直接在 Magpie 的 Provider 列表中登录即用，无需 Python、Playwright 或浏览器扩展。
- **内置后台 Chromium 传输层**：自动发现本机 Chrome / Edge / Brave，独立持久化 Profile + 随机 CDP 端口，不抢窗口焦点；同一标签页同时完成同源流式 `fetch()`（过 Cloudflare TLS 指纹）与页面内 `grecaptcha.enterprise.execute()`（签发高分 reCAPTCHA v3 Token）。
- **三种登录方式**：
  1. **浏览器一键登录（推荐）**：拉起独立窗口支持 Google / GitHub / 邮箱登录，自动捕获并合并 `arena-auth-prod-v1.0/.1` 分片 Cookie。
  2. **邮箱 + 密码直登**：调用 `POST /nextjs-api/sign-in/email`，支持 `auth.refresh` 与 401 自动续期。
  3. **手动粘贴 Cookie / Token**：支持整段 `Cookie` 头、`.0/.1` 分片、Cookie-Editor JSON 自动合并，自动拦截残缺单片。
- **全量实时模型目录**：动态拉取 `https://arena.ai/nextjs-api/model-catalog`（text / code / image / search / video / document 分区）。
- **Battle-Free UUIDv7**：移植 Arena 的 `seedrandom` (ARC4) 寻址算法，默认寻找连续 80 轮不触发 `direct-battle` 盲测的会话 ID。
- **完整流式协议解析**：支持 `ag:`（思考）、`a0:`（正文）、`a2:/ak:`（图片/视频）、`ac:`（引用来源）、`a3:`（首事件错误直接映射 HTTP 401/429/503，方便 Magpie 路由回落）。
- **流式工具调用桥接（`tool_bridge`）**：内置 `<client_tool_call>` 跨分片安全切分器，支持 OpenAI 与 Anthropic 双协议。

## 安装（Magpie）

```bash
magpie plugin add arena-ai-bridge
```

安装后在 Magpie 的 **Providers → Arena Bridge** 中选择任意一种方式登录即可。

## 独立 CLI 用法

```bash
# 环境与模型目录诊断
npx arena-bridge-doctor

# 浏览器一键登录（供独立网关使用）
npx arena-bridge-api --browser-login

# 启动本地 OpenAI / Anthropic 兼容网关（默认 127.0.0.1:28191）
npx arena-bridge-api
```

## 测试

```bash
npm test
```

## Author

Made with ❤️ by **DaBin**. Questions, bug reports and ideas are all welcome — say hi anytime, or [open an issue](https://github.com/DaBinBinah/arena-ai-bridge/issues).

- GitHub: [@DaBinBinah](https://github.com/DaBinBinah)
- X (Twitter): [@yedabinbinah](https://x.com/yedabinbinah)

作者 **DaBin**，欢迎在 GitHub 或 X（推特）上找我反馈问题、交流想法，我会持续更新。也可以直接[提 issue](https://github.com/DaBinBinah/arena-ai-bridge/issues)。

## License

MIT
