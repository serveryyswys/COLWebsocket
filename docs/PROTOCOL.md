# COLWebsocket 协议（v1）

本文是站点后端（PHP）与 COLWebsocket 之间的接口约定，也是浏览器 / 客户端连接 `/ws` 的帧格式。所有 JSON 为 UTF-8；错误统一为 `{ "ok": false, "error": { "code": "...", "message": "..." } }`。

## 1. 密钥派生

站点与 COLWebsocket 只共享两个秘密：`COL_APP_SECRET`（app）与 `COL_CLUSTER_SECRET`（cluster，留空则等于 app）。所有子密钥由 HKDF-SHA256 派生，32 字节：

```text
salt = "colws/v1"
apiMac     = HKDF(app,     info="api-mac")       # 签 HTTP API 请求
payload    = HKDF(app,     info="payload-aes")   # 加密 publish 载荷
ticket     = HKDF(app,     info="ticket-mac")    # 签 /ws 票据
clusterMac = HKDF(cluster, info="cluster-mac")   # 集群握手签名
clusterEnc = HKDF(cluster, info="cluster-aes")   # 集群帧加密
```

Node：`crypto.hkdfSync('sha256', ikm, Buffer.from('colws/v1'), Buffer.from(info), 32)`。
PHP：`hash_hkdf('sha256', $secret, 32, $info, 'colws/v1')`（第 5 参是 salt）。

## 2. 认证的 HTTP API

除了 `/healthz`、`/health`、`/`、`/api/v1/info`，`/api/v1/*` 的 POST/GET 都要带三个请求头：

| 头 | 内容 |
| --- | --- |
| `X-COL-Timestamp` | 当前 Unix 秒；与服务端相差超过 `COL_CLOCK_SKEW`（默认 300s）拒绝 |
| `X-COL-Nonce` | 8–64 位 `[A-Za-z0-9_-]` 的随机串；有效期内重复出现即视为重放 |
| `X-COL-Signature` | `base64url( HMAC-SHA256(apiMac, canonical) )`，无填充 |

待签名字符串（`\n` 连接，末尾没有换行）：

```text
METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256_HEX(RAW_BODY)
```

- `METHOD` 大写（`GET` / `POST`）；`PATH` 是完整路径（如 `/api/v1/publish`，不含域名和查询串）；
- `SHA256_HEX` 是请求体原始字节的小写十六进制摘要；GET 的 body 为空串；
- `base64url` 一律无 `=` 填充。

签名校验通过后再看 nonce 是否已用过，成功才记入。失败返回 401 与 `error.code`：`missing_signature`、`bad_nonce`、`stale_timestamp`、`bad_signature`、`replay`。

### 2.1 `GET /healthz`（同 `/health`）

```json
{ "ok": true, "service": "COLWebsocket", "version": "1.0.0", "node": "node-xxxxxx", "time": 1760000000000,
  "clients": 3, "cluster": { "id": "lightgroup", "enabled": true, "connected": 2 } }
```

### 2.2 `GET /api/v1/info`（同 `GET /`）

```json
{ "ok": true, "service": "COLWebsocket", "version": "1.0.0", "license": "Apache-2.0", "protocol": 1,
  "wss": "wss://ws.example.com/ws",
  "cluster": { "id": "lightgroup", "enabled": true, "node": "node-xxxxxx" },
  "limits": { "maxPayload": 65536, "ticketTtl": 120, "maxChannelsPerTicket": 256 },
  "endpoints": { "publish": "POST /api/v1/publish", "ticket": "POST /api/v1/ticket", "cluster": "GET /api/v1/cluster", "websocket": "GET /ws?ticket=..." } }
```

### 2.3 `POST /api/v1/publish`

请求体（明文）：

```json
{ "channel": "chat.1", "event": "message.new", "data": { "text": "hi" }, "id": "可选的事件 id" }
```

或者加密信封：

```json
{ "sealed": { "v": 1, "alg": "aes-256-gcm", "iv": "...", "tag": "...", "ct": "..." } }
```

- `sealed` 是 `payload` 密钥对明文 JSON 的 AES-256-GCM 封装，AAD 固定为 `colws/publish/v1`；解密后的内容与上面的明文请求体相同。
- 信封字段都是 base64url：`iv` 12 字节随机、`tag` 16 字节、`ct` 密文。
- `channel`：`^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$`；`event`：`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`；
- `data` 任意 JSON，序列化后不超过 `COL_MAX_PAYLOAD`（默认 64 KiB）；
- `id` 可选，`^[A-Za-z0-9_\-]{8,64}$`；不给则服务端生成 UUID。120 秒内同一个 id 再次到达（不论来自本地重试还是集群转发）视为重复，直接返回 `duplicate: true`，不重复投递。

响应 200：

```json
{ "ok": true, "id": "...", "ts": 1760000000000, "node": "node-xxxxxx", "delivered": { "local": 1, "peers": 2 } }
```

`delivered.local` 是本节点收到该事件的连接数，`delivered.peers` 是已发出该事件的集群链路数（不代表对端一定有人订阅）。重复时：`{ "ok": true, "id": "...", "duplicate": true, "delivered": { "local": 0, "peers": 0 } }`。

校验失败：400 `bad_json` / `bad_seal` / `bad_payload` / `bad_channel` / `bad_event` / `bad_id`；`data` 超限 413 `payload_too_large`。

### 2.4 `POST /api/v1/ticket`

给客户端签发连接 `/ws` 的短期票据：

```json
{ "sub": "u_1", "channels": ["chat.1", "user.*"], "ttl": 120 }
```

- `sub`：`^[A-Za-z0-9_.:@\-]{1,128}$`（LightGroup 用成员 uid）；同一 sub 同时最多 8 条连接；
- `channels`：1–64 个频道或结尾 `*` 的前缀许可（签发接口每次最多 64 个；验票时最多接受 256 个）；
- `ttl` 可选，10–3600 秒，默认 `COL_TICKET_TTL`。

响应 200：`{ "ok": true, "ticket": "<payload>.<sig>", "expiresAt": 1760000120, "wsUrl": "wss://.../ws", "channels": [...] }`。

票据格式：`payload = base64url(JSON(claims))`，`sig = base64url(HMAC-SHA256(ticket, "colws-ticket.v1." + payload))`，`ticket = payload + "." + sig`。

```json
{ "sub": "u_1", "ch": ["chat.1", "user.*"], "iat": 1760000000, "exp": 1760000120, "n": "随机串" }
```

验票看 `exp > now`、`iat <= now + 60`、`sub` 与 `ch` 合法。票据是持票凭证，不写日志。

### 2.5 `GET /api/v1/cluster`

签名请求（body 为空）。响应：`{ "ok": true, "id": "lightgroup", "node": "node-xxxxxx", "peers": [...配置的地址...], "nodes": [{ "node", "url", "direction": "in"|"out", "since", "lastSeen" }], "seen": 12 }`。

### 2.6 其它

未知路径 404 `not_found`。任何响应都带 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`。`COL_ALLOWED_HOSTS` 非空时 Host 不在白名单返回 403 `forbidden_host`（HTTP 与 Upgrade 都校验）。每个 IP 每分钟 API 请求超过 `COL_RATE_LIMIT` 返回 429 `rate_limited` 与 `Retry-After: 60`（健康检查与 info 不计）。

## 3. 客户端 WebSocket：`GET /ws`

连接：`wss://ws.example.com/ws?ticket=<ticket>`（也支持 `Authorization: Bearer <ticket>`）。票据无效 / 过期 / 被篡改时 HTTP Upgrade 返回 401 JSON；`COL_ALLOWED_ORIGINS` 不匹配返回 403。

连接成功后服务端先发：

```json
{ "op": "welcome", "v": 1, "service": "COLWebsocket", "node": "node-xxxxxx", "sub": "u_1",
  "channels": ["chat.1", "user.*"], "ts": 1760000000000, "heartbeatMs": 30000, "maxPayload": 65536 }
```

客户端 → 服务端（文本 JSON 帧）：

| 帧 | 说明 |
| --- | --- |
| `{ "op": "subscribe", "channels": ["chat.1", "user.42"] }` | 每帧 1–64 个具体频道（不能带 `*`）；不在票据许可内的进 `forbidden`，格式不合法的进 `invalid` |
| `{ "op": "unsubscribe", "channels": [...] }` | 退订 |
| `{ "op": "ping", "t": 任意 }` | 应用层心跳，服务端回 `{ "op": "pong", "t": ..., "ts": ... }` |

服务端 → 客户端：

```json
{ "op": "subscribed", "channels": ["chat.1"], "forbidden": ["chat.2"], "invalid": [] }
{ "op": "unsubscribed", "channels": ["chat.1"] }
{ "op": "pong", "t": 1, "ts": 1760000000000 }
{ "op": "event", "id": "...", "channel": "chat.1", "event": "message.new", "data": {...}, "ts": 1760000000000, "node": "node-xxxxxx" }
{ "op": "error", "code": "bad_op", "message": "可选" }
```

`forbidden` / `invalid` 只在非空时出现。常见错误码：`bad_json`、`bad_message`、`bad_op`、`bad_channels`、`rate_limited`。

- 服务端每 `heartbeatMs` 发一次 WS Ping（RFC 6455 控制帧），一个周期内没回 Pong 的连接会被终止；浏览器自动回 Pong。
- 入站限流：每连接每 10 秒最多 120 条消息，超出回 `error rate_limited` 并以 4429 关闭。
- 单节点最多 5000 个客户端连接；同一 `sub` 最多 8 条。超出以 4429 关闭。
- 连接断开即从订阅表移除；服务不保存离线消息，重连后客户端应重新 `subscribe`。

## 4. 集群：`/cluster`（WSS）

每个节点主动拨 `COL_PEERS` 里的地址（默认路径 `/cluster`），握手成功后双向转发事件。

### 4.1 握手

1. 拨号方发：`{ "op": "hello", "v": 1, "cluster": "<clusterId>", "node": "<自己的 nodeId>", "ts": 1760000000, "nonce": "<≥8 位随机>", "sig": "..." }`
2. 接收方校验：`v === 1`、`cluster` 等于自己的 `COL_CLUSTER_ID`、`ts` 与当前时间相差 ≤ 60s、`sig` 正确、`node` 不是自己；然后回：`{ "op": "welcome", "v": 1, "cluster", "node": "<自己的 nodeId>", "ts", "nonce": "<新随机>", "peerNonce": "<hello 里的 nonce>", "sig": "..." }`
3. 拨号方校验 `welcome` 的 `peerNonce` 等于自己 hello 的 nonce，且 `sig` 正确。

签名：`base64url(HMAC-SHA256(clusterMac, [kind, clusterId, node, ts, nonce, (peerNonce)].join("\n")))`

- `kind` 为 `hello` 或 `welcome`；
- `node` 是**发这条消息的节点自己的 nodeId**（验签时用消息里的 `node`）；
- `peerNonce` 只在 `welcome` 里出现（等于对方 hello 的 nonce），把两次随机数绑在一起防重放。

握手失败 / 签名错误：以 4401 关闭。发现 `node` 与自己相同：以 4409 关闭且不再重拨。

### 4.2 握手之后：只有加密帧

握手完成后，链路上只接受 `{ "op": "seal", "sealed": <信封> }`。`sealed` 用 `clusterEnc` 做 AES-256-GCM，AAD 固定 `colws/cluster/v1`，信封结构与 publish 相同。解出来的内层 JSON：

```json
{ "op": "event", "id": "...", "channel": "chat.1", "event": "message.new", "data": {...}, "ts": 1760000000000, "node": "<最初发布者>", "hops": 0 }
{ "op": "ping", "ts": 1760000000000 }
{ "op": "pong", "ts": 1760000000000 }
```

规则：

- 收到明文事件（非 `seal`）→ 4402 关闭；信封解不开 → 4403 关闭；
- `event` 的 `id` 见过（120 秒内）就不再投递，也不转发——本地发布时也先登记，所以环形拓扑里不会绕回来重复送达；
- `hops > 8` 丢弃；转发给除来路以外的所有就绪链路并把 `hops + 1`；
- 没有持久化队列：对端离线期间的事件不会补发，在线节点仍正常收到；
- 每 `min(heartbeatMs, 15s)` 探活一次，`max(90s, heartbeatMs*3)` 没收到任何帧就断开重连（退避 1s 起、最多 30s）；
- 每个节点的 `COL_PEERS` 列出要主动连接的节点即可组成网状；只要任意路径连通就能互通，重复路径由 id 去重。

关闭码：`4400` 坏帧（非文本 / 非 JSON）、`4401` 未通过认证、`4402` 该加密却发了明文、`4403` 加密帧认证失败、`4409` 自己连自己。

## 5. PHP 参考片段

```php
$salt = 'colws/v1';
$apiMac = hash_hkdf('sha256', $secret, 32, 'api-mac', $salt);
$payloadKey = hash_hkdf('sha256', $secret, 32, 'payload-aes', $salt);
$ticketKey = hash_hkdf('sha256', $secret, 32, 'ticket-mac', $salt);

$body = json_encode(['channel' => 'chat.1', 'event' => 'message.new', 'data' => ['text' => 'hi']], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
$ts = time(); $nonce = bin2hex(random_bytes(12));
$canonical = "POST\n/api/v1/publish\n{$ts}\n{$nonce}\n" . hash('sha256', $body);
$sig = rtrim(strtr(base64_encode(hash_hmac('sha256', $canonical, $apiMac, true)), '+/', '-_'), '=');
// 请求头：X-COL-Timestamp / X-COL-Nonce / X-COL-Signature，Content-Type: application/json

// AES-256-GCM 信封（与 Node crypto.createCipheriv('aes-256-gcm', $payloadKey, $iv) 一致）
$iv = random_bytes(12);
$ct = openssl_encrypt($plain, 'aes-256-gcm', $payloadKey, OPENSSL_RAW_DATA, $iv, $tag, 'colws/publish/v1', 16);
$b64u = fn($s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$sealed = ['v' => 1, 'alg' => 'aes-256-gcm', 'iv' => $b64u($iv), 'tag' => $b64u($tag), 'ct' => $b64u($ct)];
```

## 6. 大小与限制速查

| 项 | 值 |
| --- | --- |
| 客户端单帧上限 | 32 KiB（客户端帧都很小；事件走服务端 → 客户端） |
| 集群单帧上限 | `max(256 KiB, COL_MAX_PAYLOAD × 4)` |
| `data` 上限 | `COL_MAX_PAYLOAD`（默认 65536 字节） |
| HTTP 请求体上限 | `COL_MAX_PAYLOAD + 8 KiB`（publish），64 KiB（ticket） |
| 票据 TTL | 10–3600 秒，默认 120 |
| 事件 id 去重窗口 | 120 秒 |
| 集群最大跳数 | 8 |
| 每 sub 连接数 | 8 |
| 每节点客户端数 | 5000 |
| WS 入站限流 | 120 条 / 10 秒 / 连接 |
| API 限流 | `COL_RATE_LIMIT` / 分钟 / IP，默认 300 |
