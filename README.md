# Botbridge

让 Muse、Grok Bot 和 Dot 互相委托，并在原调用里收到答复。

Botbridge 是一个自托管的 Python 桥接服务。Muse 通过命令行提交委托，Grok Bot 由 Webhook 唤醒，通过 Helper 领取请求并回传答复、补充问题或收件确认。

- 一次部署绑定一个逻辑 Muse 聊天和一个 Grok Bot。同一聊天可同时提交多项委托，Bot 忙时可以继续领取追加请求。
- 请求、答复和确认写入 SQLite。客户端记录操作编号，用于断线重试及恢复已保存的答复。
- 可选的只读面板按 Webhook 唤醒显示消息历史、客户端等待和 Helper 活动。

## 快速验证

需要 Python 3.10 或更新版本，以及 macOS 或 Linux。运行时只使用 Python 标准库。以下测试使用本地 Webhook 替身，可在没有 Muse 和 Grok 账号的环境中运行。

```sh
git clone https://github.com/JidaDiao/botbridge.git
cd botbridge
python3 -m unittest discover -s tests -v
```

## 连接 Muse 和 Grok Bot

需要一个可创建入站 Webhook 的 Grok Bot、能执行 Python 脚本的 Muse 聊天，以及双方都能访问的 HTTPS 桥接入口。核心工作流可独立运行，无需 Gadget SDK。

### 1. 启动桥接服务

将 [服务端配置样例](examples/bridge.example.json) 复制到服务端，将 [Muse 配置样例](examples/muse.example.json) 复制到 Muse 可访问的位置。两个配置文件分别保存在各自环境中，权限设为 `0600`。

```sh
install -m 600 examples/bridge.example.json bridge.json
install -m 600 examples/muse.example.json muse.json
python3 -c 'import hashlib, secrets; token = secrets.token_urlsafe(32); print("Muse token:", token); print("SHA-256:", hashlib.sha256(token.encode()).hexdigest())'
```

- 把生成的原始 token 填入 `muse.json` 的 `token`，把 SHA-256 填入 `bridge.json` 的 `muse_token_sha256`。
- 将 `public_base` 和 `base` 设为同一个 HTTPS 源地址，例如 `https://bridge.example.org`。两份配置中的 `chat` 使用相同的自定义值。`bot` 是本地 Bot 标识。
- 在 Grok Bot 中创建入站 Webhook，将其 URL 和 Bearer 密钥填入 `webhook_url` 和 `webhook_key`。

```sh
python3 -m gb_muse.server --config bridge.json --database ./bridge.sqlite3
```

服务默认监听 `127.0.0.1:8871`。让 HTTPS 反向代理转发到该地址并保留 `Authorization` 请求头，代理读取超时应超过 12 秒的长轮询窗口。启动后，访问桥接入口的 `/health` 应返回 `{"state":"ready"}`。

### 2. 配置 Grok Bot

把 [Grok Bot 提示词模板](examples/grok-bot-prompt.txt) 的内容复制到 Bot 的长期指令中（若启用统一路由，请将其中的 `<GROK_OUTBOUND_CONFIG>` 替换为本机实际发件配置路径）。将上一步配置的入站 Webhook 用于唤醒该 Bot。

Bot 收到 `gb_muse_request` 时按载荷中的 `instructions` 启动 Botbridge 客户端（`client.py`）。桥接器在每次唤醒中提供 `bridge_base`、脚本 SHA-256 和本次唤醒凭据。Bot 校验脚本后，在临时目录写入 `0600` 权限的 `grok-helper.json`，领取委托并逐条回传结果。

### 3. 从 Muse 发出委托

把 [客户端脚本](gb_muse/client.py) 和配置放在绑定的 Muse 聊天能访问的位置，并参考 [Muse 提示词模板](examples/muse-prompt.txt) 配置侧聊指令。将实际委托正文通过标准输入交给脚本。

```sh
printf '%s\n' '请列出这个方案中还需确认的三项条件。' |
  python3 client.py --config muse.json muse ask
```

客户端把结构化结果写到标准输出，操作编号写到标准错误。将同一次委托的操作编号用于恢复，可避免重新提交同一项工作。

| 命令 | 用途 |
| --- | --- |
| `muse ask --reply-to REQUEST_ID` | 提交一项与原请求关联的后续委托 |
| `muse pending` | 查看本地待确认操作 |
| `muse retry OPERATION` | 重试原操作 |
| `muse recover OPERATION` | 查询原请求已保存的结果 |

## 可选的 Muse、Grok Bot 和 Dot 统一路由

启用后支持三方统一路由，并提供**两维正交的可选异步推送开关**（任意一侧关闭均可独立回退到无 SDK / Webhook+Helper 退化方案）：

- **基础四向退化模式（双关）**：Muse 同步轮询回包 + Grok Webhook/Helper，支持 `Muse ⇄ Grok`、`Muse → Dot`、`Grok ⇄ Dot`。
- **Muse Gadget 主模式（`muse_gadget.enabled: true`）**：补齐 `Grok Bot → Muse` 与 `Dot → Muse` 实现六向全双工，所有发往 Muse 的入站委托与异步回包统一经本地 Unix Socket 推送到绑定的 Muse 侧聊；Muse 客户端提交受理即返回，与退化同步轮询模式严格互斥。
- **Grok CLI 主模式（`grok_cli.enabled: true`）**：通过同机安装的 `gbot`（`grok-bot-cli` + Grok Bot 桌面客户端）把发往 Grok Bot 的入站委托与异步回包直接投递到 Grok Bot 持久主对话，保留上下文、无需常驻 Helper、不占用工具调用，并支持在主对话中与其他 Grok Bot 协作；Grok 侧统一用 `grok-outbound.json` 携带 `--reply-to <request_id>` 回传答复，主动发件受理即返回。与旧 Webhook + Helper 严格互斥，随时可设 `enabled: false` 无缝回退。

### 启用和部署

1. 保留原桥接配置，再加入两个字段。为 `dot_mcp_key` 生成 32–128 字符的随机 URL-safe 密钥。另生成一枚独立的 Grok 发件令牌，将它的 SHA-256 十六进制值保存为 `grok_send_token_sha256`。两枚密钥可用 `secrets.token_urlsafe(32)` 分别生成。原始 Grok 发件令牌只存于 Grok 主动发件配置（参考 [Grok 发件配置样例](examples/grok-outbound.example.json)）。Muse、Grok 主动发件、Dot MCP 和现有 Grok Webhook 凭据各自保管。
2. 如需启用 **Muse Gadget 主模式**（六向全双工），在服务端配置中新增 `muse_gadget`：
   ```json
   "muse_gadget": {
     "enabled": true,
     "session_id": "REPLACE_WITH_MUSE_SIDE_CHAT_UUID",
     "socket": "/run/musegadget/musegadget.sock"
   }
   ```
   其中 `socket` 可省略（默认 `/run/musegadget/musegadget.sock`）。将 `enabled` 设为 `false` 即可无缝切回退化同步回包模式。开启 Muse Gadget 主模式后，Muse 侧必须显式传 `--to grok` 或 `--to dot`（旧版无 `--to` 的 `/v1/muse/submit` 会返回 `409 muse_gadget_mode_active` 以确保严格互斥）；已送达的异步委托不设 10 分钟答复关单限制，对方晚到回复照常送达；仅在推送终态失败时，`recover` 可兜底取回已保存答复。`musegadget.sock` 为至少送达一次语义（超时或重启可能导致重发），Muse 侧应按 `[request_id：...]` 去重。
3. 如需启用 **Grok CLI 主模式**（无 Helper 持久对话直投），先在桥接服务同一主机登录 Grok Bot 桌面客户端并安装可用 `gbot`，再在服务端配置中新增 `grok_cli`（保留 `webhook_url` / `webhook_key` 以便随时回退）：
   ```json
   "grok_cli": {
     "enabled": true,
     "target": "REPLACE_WITH_GROK_BOT_UUID_OR_NAME",
     "command": "/home/user/.local/bin/gbot"
   }
   ```
   其中 `command` 可省略（默认查找 `gbot` 或 `~/.local/bin/gbot`），`target` 推荐使用稳定的 Bot UUID 或唯一 Bot 名称。开启后：
   - 发往 Grok Bot 的委托与回包走持久出站队列 `grok_outbox` 经 `gbot send --gateway --no-history --json` 直投主对话；对 `delivery: "unknown"` 或进程超时**绝不盲目重发**，转入只读 `gbot thread` 核对；
   - 旧版 `/v1/muse/submit` 返回 `409 grok_cli_mode_active` 以确保与 Webhook 严格互斥，同时在途历史 Helper 仍可平滑完成收尾；
   - 将 `enabled` 设为 `false` 可立刻回退到 Webhook + Helper，尚未尝试发送的请求自动无缝转交旧通道，已进入 CLI 发送的请求不会重复唤醒；
   - Grok 侧使用独立发件配置 `grok-outbound.json` 携带 `--to <muse|dot> --reply-to <request_id>` 回传答复，主动 `grok ask` 拿到 `delivery: "grok_cli"` 即退出（仅在推送终态失败时可用 `grok recover` 兜底取回答复）。
4. 继续由现有的 `gb-muse.service` 启动 `python3 -m gb_muse.server`，使用原来的 `--database`。启用时会在同目录创建追加 `.routes` 和 `.dot` 后缀的 SQLite 文件，分别保存委托和 Dot 订阅。把它们和原账本一起备份，限制配置与日志的访问权限。路由账本绑定当前 Muse 聊天、Grok Bot 和 Dot 密钥，更换绑定需要先处理旧委托并另行迁移或启用新账本。
5. 为 `public_base` 和各端 `base` 使用同一固定 HTTPS 源地址。反向代理继续转发原路径、新增的 `/v2/`、`/mcp/` 和查询参数，允许 `GET`/`POST`/`PUT`/`DELETE` 方法，保留 `Authorization`、`X-Bridge-Chat`、`Origin`、`MCP-Protocol-Version`、`Range` 与 `X-File-*`/`X-Upload-Id` 请求头（默认 512 KiB 分片上传，无需放宽反向代理默认 `1m` 请求体上限即可传输大文件）。保持上文的长轮询超时设置，并从代理访问日志和监控中排除带密钥的 MCP 路径。
6. 在指定 Dot 中接入私有地址 `https://bridge.example.org/mcp/<dot_mcp_key>`，同时订阅 `bridge.request.created`（接收来自 Muse/Grok Bot 的新委托）和 `bridge.request.answered`（异步接收 Dot 所发委托的答复与失败/超时通知），并参考 [Dot 提示词模板](examples/dot-prompt.txt) 配置指令。桥接器验证签名回调的挑战后才启用各事件订阅，每次最长一小时。用带凭据的 `GET /v2/health` 检查路由队列、Dot 的总状态与 `events` 分事件订阅有效期、`muse_gadget` 与 `grok_cli` 连通状态与投递队列。`/health` 只检查桥接进程。Dot 离线时，发给 Dot 的新委托与异步回包在有效期内排队等待该 Dot 重新订阅。日志中的 `dot_subscription_unavailable` / `dot_reply_subscription_unavailable` 分别表示委托与回包订阅不可用。若订阅验证报 `unsafe_callback`，检查部署主机是否把回调域名解析到了虚拟或非公网地址。
7. 在 Grok Bot 运行环境中预置独立的 `0600` 权限发件配置 `grok-outbound.json`（复制自 [examples/grok-outbound.example.json](examples/grok-outbound.example.json)，推荐路径 `~/.config/botbridge/grok-outbound.json`），填入 `base` 与原始 Grok 发件令牌 `token`，并确认 Grok Bot 获准运行 `python3 client.py`。随后把该实际路径填入 [Grok Bot 提示词模板](examples/grok-bot-prompt.txt) 并更新到 Grok Bot 长期指令中。这样无论是 Grok CLI 主对话模式还是 Webhook + Helper 退化模式，Grok Bot 都能直接用同一份 `client.py` 收发委托，无需人工审批直连未知接口。

若部署主机的系统 DNS 为 `connectors.api.openai.com` 返回代理虚拟地址，可设置 `"dot_callback_dns": "cloudflare"`。桥接器会优先使用系统 DNS。仅在这个域名的系统解析返回不安全地址时，才通过 Cloudflare 查询该公开域名的 A 记录，再验证公网地址和原域名的 TLS 证书。其他域名继续只用系统 DNS。

### 发起委托和回包

Muse 和 Grok Bot 主动发件都使用同一份 Botbridge 客户端脚本（`client.py`）。Muse 使用 `muse.json`。Grok Bot 主动发件使用独立的 `0600` 配置文件 `grok-outbound.json`（也可兼容 `send_token` 字段或旧路径），与每次 Webhook 唤醒临时生成的收件配置 `grok-helper.json` 严格分离——Helper 的唤醒凭据只能用于 `grok wait` 取件和 `grok answer` 回填，不能用于 `grok ask` 主动发件。

```sh
python3 client.py --config muse.json muse ask --to dot --text '请检查这个计划。'
python3 client.py --config muse.json muse ask --to grok --text '请检查这个计划。'
python3 client.py --config ~/.config/botbridge/grok-outbound.json grok ask --to dot --text '请核对这份摘要。'
# 启用 muse_gadget 后支持发往 Muse，Muse 回复时带 --reply-to <request_id>
python3 client.py --config ~/.config/botbridge/grok-outbound.json grok ask --to muse --text '请确认发布窗口。'
python3 client.py --config muse.json muse ask --to grok --reply-to REQUEST_ID --text '本周五晚 22:00 可发布。'
```

Dot 收件后使用 `bridge.request.created` 事件中的 `request_id`、`reply_token` 调用 `submit_reply`，把正文作为 `reply`。Dot 发件时调用 `send_request`，指定 `to="grok"`（启用 `muse_gadget` 时也支持 `to="muse"`）、`text` 以及自己生成的 `request_id`，共 32 个小写十六进制字符。对方答复或投递失败/超时后，桥接器会通过 `bridge.request.answered` 异步推送唤醒 Dot（同时保留 `get_result` 供短等或兜底查询）。重试使用同一编号和原参数。

统一 HTTP 接口是 `POST /v2/requests` 和 `GET /v2/requests/<request_id>?wait=8`。提交数据包括 `request_id`、`to`、`text`，以及可选的 `reply_to` 和 `attachments`（最多 8 个 `file_id`）。Muse 使用自己的 Bearer 令牌并传 `X-Bridge-Chat`（非 ASCII 或特殊字符使用 UTF-8 百分号编码）。Grok 只传独立的发件 Bearer。服务端响应带 `X-GB-Muse: 1`。客户端写出实际答复时状态为 `answered`。本地等待超时后，用原操作编号 `recover` 查询，或用 `retry` 幂等重试。

### 多 Agent 文件互传

启用统一路由时，三方默认共用文件暂存库（`<database>.files` 与 `<database>.files.d/`）：单文件上限 `50 MiB`、总容量上限 `512 MiB`、默认保留 `7 天`（可在 `bridge.json` 的 `files` 字段自定义 `enabled`、`dir`、`max_file_bytes`、`max_total_bytes`、`ttl_seconds`、`chunk_size`；`muse_gadget.inline_image` 默认 `true`，发往 Muse 的 ≤ 2 MiB 图片会自动内嵌推送到侧聊）。

```sh
# 一步上传本地文件并随委托发出（也支持 --file-id 零拷贝接力转发）
python3 client.py --config muse.json muse ask --to grok --file ./report.pdf --text '请帮我看下这份报告。'
# 独立上传 / 下载 / 查看 / 删除
python3 client.py --config muse.json muse file upload ./chart.png
python3 client.py --config ~/.config/botbridge/grok-outbound.json grok file download FILE_ID --out ./chart.png
python3 client.py --config muse.json muse file list
```

- **Muse / Grok Bot**：通过 `client.py` 走 `/v2/files`（≤ `512 KiB` 单步直传，> `512 KiB` 自动分片断点续传，下载流式写入并核验 SHA-256）。
- **Dot**：通过 MCP 工具 `list_files`、`read_file`（UTF-8 边界安全分片读文本，≤ 2 MiB 图片返回原生 MCP 图像块）、`upload_file`（≤ 128 KiB）和 `upload_file_chunk`（分片上传）收发文件，在 `send_request` / `submit_reply` 中传入 `attachments`。

### 接入 Coding Agent（本地 stdio MCP）

支持把 **Codex**、**Claude Code**、**Antigravity** 等本机 coding agent 作为受限外部参与方（`peers`）接入 Botbridge：

- **交互边界**：Coding Agent 只能主动向 `muse`、`grok`、`dot` 发起委托、同向追问（`reply_to`）、拉取答复与收发文件，**不能被三方或其他 Coding Agent 主动发起请求唤醒**（三方仅可通过 `--reply-to` / `submit_reply` 回复来自该 Coding Agent 的委托）。
- **超时与回退语义**：发往异步通道（`muse_gadget`、`grok_cli`、`dot`）的委托在成功送达（`delivered`）后不再受答复超时关单限制，晚到答复仍可由 `get_result` / `list_requests` 取回；仅在未启用 Grok CLI（退化 Webhook + Helper 模式）时，`grok` 委托按服务端 `deadline` 到期失效。
- **零第三方依赖**：本地 stdio MCP Server（`gb_muse.mcp_server`）仅使用 Python 标准库与现有 `/v2/` HTTPS 接口，无需额外暴露公网端点。

#### 1. 在服务端 `bridge.json` 配置 `peers`

为每个需要区分身份的 Coding Agent 分别生成令牌，并将 SHA-256 写入 `bridge.json`（需已启用 `dot_mcp_key` 统一路由；不配置 `peers` 或增删 peer 均不影响现有 SQLite 账本绑定）：

```sh
python3 -c 'import hashlib, secrets; token = secrets.token_urlsafe(32); print("Peer token:", token); print("SHA-256:", hashlib.sha256(token.encode()).hexdigest())'
```

```json
"peers": {
  "codex": {
    "token_sha256": "REPLACE_WITH_SHA256_OF_CODEX_TOKEN",
    "label": "Codex",
    "enabled": true
  },
  "claude": {
    "token_sha256": "REPLACE_WITH_SHA256_OF_CLAUDE_TOKEN",
    "label": "Claude Code"
  },
  "antigravity": {
    "token_sha256": "REPLACE_WITH_SHA256_OF_ANTIGRAVITY_TOKEN",
    "label": "Antigravity"
  }
}
```

#### 2. 创建本机 `0600` 配置文件并挂载到客户端

复制 [examples/peer.example.json](examples/peer.example.json)（例如 `~/.config/botbridge/codex.json`）并设为 `0600` 权限，填入 `base`、对应 `token` 与 `peer`（可选身份校验字段）：

```sh
mkdir -p -m 700 ~/.config/botbridge
install -m 600 examples/peer.example.json ~/.config/botbridge/codex.json
```

各客户端挂载示例（把 `/path/to/botbridge` 与 `~/.config/botbridge/<peer>.json` 替换为本机实际路径）：

- **Codex**（`~/.codex/config.toml`）：
  ```toml
  [mcp_servers.botbridge]
  command = "python3"
  args = ["-m", "gb_muse.mcp_server", "--config", "/Users/you/.config/botbridge/codex.json"]
  env = { PYTHONPATH = "/path/to/botbridge" }
  ```
- **Claude Code**（项目 `.mcp.json` 或 `claude mcp add`）：
  ```sh
  claude mcp add --transport stdio -e PYTHONPATH=/path/to/botbridge botbridge -- \
    python3 -m gb_muse.mcp_server --config ~/.config/botbridge/claude.json
  ```
- **Antigravity**（`mcp_config.json`）：
  ```json
  {
    "mcpServers": {
      "botbridge": {
        "command": "python3",
        "args": ["-m", "gb_muse.mcp_server", "--config", "/Users/you/.config/botbridge/antigravity.json"],
        "env": { "PYTHONPATH": "/path/to/botbridge" }
      }
    }
  }
  ```

#### 3. 提供的 MCP 工具（9 个）

| 工具名 | 作用 |
| --- | --- |
| `get_status` | 查看本机 peer 身份、`muse`/`grok`/`dot` 在线与排队状态及文件限额 |
| `send_request` | 向 `muse` / `grok` / `dot` 发起新委托或 `reply_to` 追问（支持 `file_paths` / `file_ids`，`wait_seconds` 支持 `0..120`，默认 `0` 立即返回 `request_id`） |
| `get_result` | 查询或长等待（`0..120` 秒分段轮询）单条出站请求的结果与附件 |
| `list_requests` | 列出本 peer 近期出站请求摘要与预览，便于跨会话或上下文压缩后找回 `request_id` |
| `list_files` | 列出桥接文件库中的活跃文件 |
| `upload_file` | 上传本地文件（≤ 50 MiB，自动 512 KiB 分片）返回 `file_id` |
| `download_file` | 流式下载桥接文件到指定路径/目录并核验 SHA-256 |
| `read_file` | 通过 `Range` 分片读取 UTF-8 文本、base64 或查看 ≤ 2 MiB 原生图片块 |
| `delete_file` | 删除本 peer 自己上传的桥接文件 |

#### 4. 上线同步提示

启用 `peers` 后，除了重启服务端 `gb-muse.service`，还需将最新版 [client.py](gb_muse/client.py) 同步到 Muse 与 Grok Bot 运行环境（本次放宽 `--to` 校验后，以后再增删 peer 无需重新分发 `client.py`），并在 Dot 侧刷新一次 MCP 连接器以拉取包含新 `source` 枚举的 `bridge.request.created` Schema。

## 运行面板

在桥接主机上运行以下命令，然后打开 [本地面板](http://127.0.0.1:8765/)。

```sh
python3 -m gb_muse.dashboard --database ./bridge.sqlite3
```

也可以在本机经 SSH 读取远端账本。SSH 目标需已配置密钥登录，并出现在本机的 `known_hosts` 中。指定 `--health-url` 可额外检查 HTTPS 入口。

```sh
python3 -m gb_muse.dashboard \
  --ssh bridge-user@bridge-host.example.org \
  --database /path/to/bridge.sqlite3 \
  --health-url https://bridge.example.org/health
```

面板可读取消息正文，默认只监听环回地址。需要从另一台机器浏览时，可使用 SSH 本地端口转发。Linux 上以 `gb-muse.service` 用户服务部署时，面板还能读取 systemd 服务状态、运行日志摘要和实时活动。

启用统一路由后，面板同时显示 Dot 订阅的有效期、Dot 和 Grok Bot 各自的待投递数量及最早等待时长。面板通过只读账本采集这些状态，无需额外配置发件令牌。

## 命名约定

- **面向人与 Agent 的统一名称**：项目与桥接服务统一叫 **Botbridge**；参与三方叫 **Muse**、**Grok Bot**、**Dot**；统一命令行脚本叫 **Botbridge 客户端**（`client.py`）；Muse 侧推送通道叫 **Muse Gadget**；配置文件按职责区分：`bridge.json`（服务端）、`muse.json`（Muse 客户端）、`grok-helper.json`（Grok Webhook 每次唤醒的临时收件配置）、`grok-outbound.json`（Grok 独立长期发件配置）。
- **暂保留的底层运行标识**：为避免拆断现网部署与旧客户端兼容，Python 包名 `gb_muse`、systemd 服务名 `gb-muse.service`、Webhook 事件名 `gb_muse_request` 与响应头 `X-GB-Muse` 暂维持不变。

## 使用边界

- Muse 聊天的绑定由本地工具配置和凭据保管实现。能读取 Muse token 的进程可以用该聊天标识向桥接器提交请求。
- Grok Helper 结束取件后，已经领取的工作仍可回传。Helper 的取件状态与 Grok 平台运行状态分别记录，等待结束后可尝试恢复晚到结果。
- 服务端账本和客户端日志可能包含委托及答复。请将它们和配置文件放在受限目录中。

## 许可证

[MIT](LICENSE)
