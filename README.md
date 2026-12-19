# arena-ai-bridge

[Magpie](https://github.com/yetone/magpie) / OpenCode 原生 Provider 插件，通过内置后台 Headless Chromium 传输层直连 [arena.ai](https://arena.ai) Evaluation API，零运行时外部依赖，支持 macOS / Windows / Linux（Node.js & Bun）。

> 非官方桥接插件，调用 `arena.ai` 网页端接口，使用您自己的 Arena 账号，账号风险自负。

## 核心特性

- **零依赖原生 Magpie Provider**：安装后直接在 Magpie 的 Provider 列表中登录即用，无需 Python、Playwright 或浏览器扩展。
- **内置后台 Chromium 传输层**：自动发现本机 Chrome / Edge / Brave，独立持久化 Profile + 随机 CDP 端口，不抢窗口焦点；同一标签页同时完成同源流式 `fetch()`（过 Cloudflare TLS 指纹）与页面内 `grecaptcha.enterprise.execute()`（签发高分 reCAPTCHA v3 Token）。验证码 token 默认用**已登录的可信浏览器资料**签发：reCAPTCHA v3 会按签发资料打分，全新隔离资料分数过低会被 arena.ai 拒绝（`403 recaptcha validation failed`），因此后台传输默认复用浏览器登录资料（选项 `background_profile`，可用 `ARENA_BACKGROUND_PROFILE=isolated` 切回隔离资料）。自动模式下若后台 Chromium 启动失败或仍被 Cloudflare 拦截，会回落到直连 HTTP 传输（冷却 5 分钟后重试 Chromium），且回落请求仍会带上已签发的验证码 token，不会发空 token。
- **三种登录方式**：
  1. **浏览器一键登录（推荐）**：拉起独立窗口支持 Google / GitHub / 邮箱登录，自动捕获并合并 `arena-auth-prod-v1.0/.1` 分片 Cookie。
  2. **邮箱 + 密码直登**：调用 `POST /nextjs-api/sign-in/email`，支持 `auth.refresh` 与 401 自动续期。
  3. **手动粘贴 Cookie / Token**：支持整段 `Cookie` 头、`.0/.1` 分片、Cookie-Editor JSON、DevTools Cookies 表格（`名称<TAB>值`）自动合并，自动拦截残缺单片。Cookie 会话的 access_token 约 1 小时过期；插件会在到期前 5 分钟主动续期（请求触发 + 后台定时器），请求 arena.ai 服务端旋转并保存新的 `arena-auth-prod-v1.0/.1` 分片。如果配置了 arena 的公开 Supabase Anon Key（插件选项 `supabase_anon_key` 或环境变量 `ARENA_SUPABASE_ANON_KEY`），即使 access_token 已过期，也会优先直接用 cookie 里的 `refresh_token` 向 Supabase 换取新会话，和浏览器的续期逻辑一致；没有 Anon Key 时 Supabase 会拒绝刷新请求（`Invalid API key`），只能走服务端旋转或重新登录。刷新链为：Supabase refresh_token → arena.ai Set-Cookie 旋转 → 邮箱密码登录 →（可选）`browser_relogin` 静默浏览器重登。浏览器重登会复用专用浏览器资料里的 Google/第三方登录态，失败不会阻塞请求。
- **全量实时模型目录**：动态拉取 `https://arena.ai/nextjs-api/model-catalog`（text / code / image / search / video / document 分区）。
- **Battle-Free UUIDv7**：移植 Arena 的 `seedrandom` (ARC4) 寻址算法，默认寻找连续 80 轮不触发 `direct-battle` 盲测的会话 ID。
- **完整流式协议解析**：支持 `ag:`（思考）、`a0:`（正文）、`a2:/ak:`（图片/视频）、`ac:`（引用来源）、`a3:`（首事件错误直接映射 HTTP 401/429/503，方便 Magpie 路由回落），并解析 `ad:` 结束事件中的 token 用量回填 OpenAI / Anthropic `usage`（支持 `stream_options.include_usage`）。
- **图片 / 视觉输入**：自动识别 OpenAI `image_url` / `input_image` 与 Anthropic `image` 块（data URL 或 http(s) URL），上传到 arena.ai 存储并作为 `experimental_attachments` 发送；按内容哈希去重并缓存签名 URL，单图上限 15MB、单条消息最多 10 张（超出部分会在提示中注明省略）。只上传最终保留在提示中的消息里的图片，避免长会话里被裁掉的截图白白消耗 arena.ai 的上传限流额度。
- **超长上下文自动裁剪**：arena.ai 限制单条 `userMessage.content` 最多 120000 个字符（超出会返回 `400 Invalid user message content`）。插件会保留系统指令、工具定义与最近的对话，把更早的消息替换为省略说明，并保证最终提示不超过该上限；这也能避免 Codex 等客户端在压缩超长会话时把整段历史原样发出去导致失败。
- **限流处理**：arena.ai 的评估接口有额度限制，图片上传与失败重试同样计入额度。插件会把上游 `Retry-After` 透传给客户端并在错误里写明预计等待分钟数；图片上传遇到 429 时立即停止继续上传，避免把额度耗尽。
- **流式工具调用桥接（`tool_bridge`）**：内置 `<client_tool_call>` 跨分片安全切分器，支持 OpenAI 与 Anthropic 双协议；保留完整工具描述与 JSON Schema，支持并行工具调用、`tool_choice` 约束，并兼容 Magpie 转换后的 Codex `custom` / `namespace` 工具。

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

## License

MIT
