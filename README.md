# Grok–Muse Bridge

Grok–Muse Bridge 是一个自托管的 Python 桥接服务。Muse 可以通过命令行把一项委托交给 Grok Bot，在原工具调用中等待答复。Grok Bot 由 Webhook 唤醒，通过 Helper 领取请求并回传答复、补充问题或收件确认。

- 一次部署绑定一个逻辑 Muse 聊天和一个 Grok Bot。同一聊天可同时提交多项委托，Bot 忙时可以继续领取追加请求。
- 请求、答复和确认写入 SQLite。客户端记录操作编号，用于断线重试及恢复已保存的答复。
- 可选的只读面板按 Webhook 唤醒显示消息历史、客户端等待和 Helper 活动。

## 快速验证

需要 Python 3.10 或更新版本，以及 macOS 或 Linux。运行时只使用 Python 标准库。以下测试使用本地 Webhook 替身，可在没有 Muse 和 Grok 账号的环境中运行。

```sh
git clone https://github.com/JidaDiao/grok-muse-bridge.git
cd grok-muse-bridge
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

把 [Grok Bot 提示词模板](examples/grok-bot-prompt.txt) 的全文复制到 Bot 的长期指令中。将上一步配置的入站 Webhook 用于唤醒该 Bot。

Bot 收到 `gb_muse_request` 时按载荷中的 `instructions` 启动 Helper。桥接器在每次唤醒中提供 `bridge_base`、脚本 SHA-256 和本次唤醒凭据。Bot 校验脚本后，通过 Helper 领取委托并逐条回传结果。

### 3. 从 Muse 发出委托

把 [客户端脚本](gb_muse/client.py) 和配置放在绑定的 Muse 聊天能访问的位置。将实际委托正文通过标准输入交给脚本。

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

## 使用边界

- Muse 聊天的绑定由本地工具配置和凭据保管实现。能读取 Muse token 的进程可以用该聊天标识向桥接器提交请求。
- Grok Helper 结束取件后，已经领取的工作仍可回传。Helper 的取件状态与 Grok 平台运行状态分别记录，等待结束后可尝试恢复晚到结果。
- 服务端账本和客户端日志可能包含委托及答复。请将它们和配置文件放在受限目录中。

## 许可证

[MIT](LICENSE)
