# COLWebsocket

**CCH Open LightGroup Websocket** — LightGroup 的实时通讯网关：PHP 把事件交给它，它通过加密的 WebSocket 推给在线客户端；多个节点之间用 WSS 互联成集群。

Apache-2.0 开源。Node.js 20+，唯一的运行时依赖是 [`ws`](https://www.npmjs.com/package/ws)。

## 它做什么

- **PHP → WS 的内部通信**：`POST /api/v1/publish` 用 HMAC-SHA256 签名请求，把 `channel` / `event` / `data` 投递给订阅了该频道的连接；也可以整段用 AES-256-GCM 加密（`sealed`）。
- **客户端长连接**：`GET /ws?ticket=...`，票据是站点后端用共享密钥签出的短期凭证；连上以后只能订阅票据里许可的频道（支持结尾 `*` 前缀）。
- **WSS 集群**：`COL_PEERS` 里填其它节点的 `wss://.../cluster` 地址；节点之间双向 HMAC 认证、每一帧 AES-256-GCM 加密、按事件 id 去重并防止环路。
- **挂域名**：直接带证书跑 TLS，或放在 nginx / Caddy 后面由反代终结 TLS（见 `examples/nginx.conf`）；`COL_PUBLIC_URL` 决定对外返回的 wss 地址。
- **基本 API**：`/healthz`、`/api/v1/info`、`/api/v1/publish`、`/api/v1/ticket`、`/api/v1/cluster`。
- **数据安全**：一把 `COL_APP_SECRET` 用 HKDF-SHA256 派生出 API 签名、载荷加密、票据签名三把互不相通的子密钥；集群密钥另派两把。服务不落盘、不记消息正文和票据。

## 快速开始

```bash
npm install
node bin/colws.js keygen       # 生成 COL_APP_SECRET 与 COL_CLUSTER_SECRET
cp .env.example .env           # 把密钥填进去
npm start                      # 或 node bin/colws.js start
curl http://127.0.0.1:8787/healthz
```

启动后会把配置（不含密钥）作为一行 JSON 打到 stdout；日志同样为 JSON 行，不包含密钥、票据与消息正文。

### Docker

镜像发布在 Docker Hub：[`xclcyyswys/colwebsocket`](https://hub.docker.com/r/xclcyyswys/colwebsocket)，标签 `1.0.0`、`latest`；同时在 GHCR 发布：`ghcr.io/serveryyswys/colwebsocket:1.0.0`（`latest` 同）。

```bash
docker pull xclcyyswys/colwebsocket:1.0.0
docker run -d --name colws --env-file .env -p 127.0.0.1:8787:8787 --restart unless-stopped xclcyyswys/colwebsocket:1.0.0
```

或者 `docker compose up -d`（`docker-compose.yml` 默认只绑定 `127.0.0.1:8787`，由同机反代对外）；也可以 `docker build -t xclcyyswys/colwebsocket:1.0.0 .` 本地构建。镜像里不带 `.env`，所有配置都从环境变量读。

## 配置（环境变量）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `COL_APP_SECRET` | 必填 | 站点与 WS 共享的密钥，≥16 字符；用 `colws keygen` 生成。LightGroup 后台「通讯设置 → 共享密钥」填同一串 |
| `COL_CLUSTER_SECRET` | 同 `COL_APP_SECRET` | 集群节点间共享的密钥，生产建议单独一组 |
| `COL_PORT` / `COL_HOST` | `8787` / `0.0.0.0` | 监听地址 |
| `COL_PUBLIC_URL` | 空 | 对外地址，如 `wss://ws.example.com`；会拼成 `.../ws` 返回给客户端 |
| `COL_ALLOWED_HOSTS` | 空（不校验） | 允许的 Host，逗号分隔；挂域名后建议填上 |
| `COL_ALLOWED_ORIGINS` | 空（不校验） | 允许连接 `/ws` 的浏览器 Origin，逗号分隔 |
| `COL_TRUST_PROXY` | `0` | 设为 `1` 时信任反代传来的 `X-Forwarded-For` / `X-Forwarded-Proto` |
| `COL_PEERS` | 空 | 集群其它节点的地址，逗号分隔，如 `wss://node2.example.com,wss://node3.example.com`（自动补 `/cluster`） |
| `COL_CLUSTER_ID` | `lightgroup` | 集群标识，不同集群不握手 |
| `COL_NODE_ID` | 随机 `node-xxxxxx` | 节点标识，集群里必须唯一且重启后保持稳定，建议显式设置 |
| `COL_TLS_CERT` / `COL_TLS_KEY` | 空 | 直接终结 TLS 时的证书/私钥路径（都填或都不填）；反代终结时留空 |
| `COL_MAX_PAYLOAD` | `65536` | 单条事件 `data` 的字节上限（1024–1048576） |
| `COL_TICKET_TTL` | `120` | 票据默认有效期（秒，10–3600） |
| `COL_CLOCK_SKEW` | `300` | 允许的请求时间偏差（秒） |
| `COL_RATE_LIMIT` | `300` | 每个 IP 每分钟的 API 请求数上限，`0` 关闭 |
| `COL_HEARTBEAT_MS` | `30000` | 心跳与集群探活间隔（毫秒） |
| `COL_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` / `silent` |

## 挂域名

推荐 nginx 终结 TLS，再反代到本机 `127.0.0.1:8787`：

```nginx
# 完整示例见 examples/nginx.conf
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_buffering off;
}
```

此时服务端设：

```env
COL_PUBLIC_URL=wss://ws.example.com
COL_ALLOWED_HOSTS=ws.example.com
COL_ALLOWED_ORIGINS=https://support.example.com
COL_TRUST_PROXY=1
```

`/ws`（客户端）、`/cluster`（集群）、`/api/...`（站点后端）都走同一个域名与端口。也可以设 `COL_TLS_CERT` / `COL_TLS_KEY` 让 COLWebsocket 自己终结 TLS，此时不需要反代。

## LightGroup 对接

LightGroup 后台 **设置 → 通讯设置**（安装向导的「通讯」一步同样会问）有三项：

- **通讯模式**：`长轮询`（默认，不依赖本服务）或 `长连接`；
- **WS 地址**：如 `wss://ws.example.com`；
- **共享密钥**：即本服务的 `COL_APP_SECRET`。

LightGroup 用 PHP 的 `hash_hkdf('sha256', $secret, 32, $info, 'colws/v1')` 从共享密钥派生同样的子密钥，自己签发 `/api/v1/publish` 请求签名与 `/ws` 票据。PHP 侧的封装在 LightGroup 的 `src/Comm/Comm.php`，算法见 [`docs/PROTOCOL.md`](docs/PROTOCOL.md)。

## 测试

```bash
npm test
```

覆盖：密钥派生与加解密、请求签名与重放、票据、发布/订阅/退订、越权订阅、HTTP 与 WS 鉴权失败、限流、Host 白名单、三节点集群转发与去重、错误集群密钥被拒、明文帧被断开。

## 目录

```
bin/colws.js        命令行入口（start / keygen / version / help）
src/config.js       环境变量 → 配置
src/crypto.js       HKDF、AES-256-GCM 信封、请求签名、票据
src/hub.js          内存订阅表
src/gateway.js      /ws 网关（票据、订阅、心跳、限流）
src/cluster.js      /cluster 节点互联（握手、加密帧、转发去重）
src/app.js          HTTP API 与服务器组装
src/cli.js          命令行实现
test/               node:test 测试
docs/PROTOCOL.md    协议：签名、加密、票据、帧格式
examples/nginx.conf 反代示例
```

## 许可

Apache License 2.0，见 [LICENSE](LICENSE)。
