# Headscale API Wrapper 对接说明

本文只描述业务调用方需要使用的接口。按“认证 → 请求 → 响应 → 约束”实现即可。

## 目录

- [1. 调用前先确认](#1-调用前先确认)
  - [1.1 地址与认证](#11-地址与认证)
  - [1.2 统一响应与错误](#12-统一响应与错误)
- [2. app-service 专用接口](#2-app-service-专用接口)
  - [2.1 地址](#21-地址)
  - [2.2 读取应用端口规则](#22-读取应用端口规则)
  - [2.3 替换应用端口规则](#23-替换应用端口规则)
  - [2.4 请求约束](#24-请求约束)
- [3. 用户注册 key（Vault / LarePass）](#3-用户注册-keyvault--larepass)
- [4. 设备接口（当前用户自己的设备）](#4-设备接口当前用户自己的设备)
- [5. 同用户设备互访](#5-同用户设备互访)
- [6. Exit node 授权（owner）](#6-exit-node-授权owner)
- [7. 子网路由与内网访问（owner）](#7-子网路由与内网访问owner)
  - [7.1 发布网段](#71-发布网段)
  - [7.2 内网访问 ACL](#72-内网访问-acl)
- [8. Olares 用户与 LAN 组（owner）](#8-olares-用户与-lan-组owner)
  - [查询可授权用户](#查询可授权用户)
  - [LAN 组](#lan-组)
- [9. Vault 服务接口](#9-vault-服务接口)

## 1. 调用前先确认

### 1.1 地址与认证

`/headscale/*` 业务接口：

- 第 3 节预授权 Key 接口直连地址为 `http://headscale-authkey-svc.os-network:9000`，其他业务接口使用 `http://headscale-server-svc.os-network:8000`。
- 经 Olares provider 调用：使用当前用户对应的 provider 入口
- 用户身份：`X-Authorization: Bearer <Olares AccessToken>`
- 经 provider 调用时还要带：`Authorization: Bearer <provider ServiceAccount token>`

两个 token 用途不同：`Authorization` 通过 provider 权限检查，`X-Authorization` 由 wrapper 校验当前用户身份。请求体为 JSON 时带 `Content-Type: application/json`。

第 6～8 节接口只允许 Olares owner 调用；设备接口和 self-mesh 由当前用户操作。

### 1.2 统一响应与错误

成功响应：

```json
{"code":0,"message":"","data":{}}
```

常见 HTTP 状态：

- `200`：成功；同时要求 `code == 0`
- `400`：请求体、用户名、网段或端口格式错误
- `401`：缺少或无效的用户 AccessToken，或当前账号会话已失效
- `403`：当前用户无权操作
- `409`：托管策略结构不支持当前修改，或要删除的组仍被策略引用（主要出现在 policy/subnet/LAN group 接口）
- `500`：wrapper 内部处理失败；设备、preauthkey 和 application-ports 的部分上游错误也会返回此状态
- `502`：owner 校验、Headscale、Kubernetes 或其他上游调用失败（不同接口的映射略有差异）
- `503`：认证依赖服务不可用，或服务尚未准备好处理当前请求（包括 GET 签发 key）
- `504`：带策略操作超时控制的请求超过 30 秒
- 未注册路径可能返回纯文本 `404`

`503` 表示当前无法完成服务处理，不应据此清除 AccessToken 或要求重新登录；可稍后重试，持续失败时检查服务与配置。
策略写入超时后不要直接重复提交；先 GET 当前状态，再决定是否重试。

## 2. app-service 专用接口

这些接口只供 app-service 等后台服务调用，不供用户或前端直接调用。

### 2.1 地址

```text
http://headscale-server-svc.os-network:8001
```

### 2.2 读取应用端口规则

```http
GET /internal/policy/application-ports
```

响应：

```json
{
  "code": 0,
  "message": "",
  "data": {
    "applicationPorts": [
      {"user":"alice","tcp":["5000"],"udp":["5353"]}
    ]
  }
}
```

### 2.3 替换应用端口规则

```http
PUT /internal/policy/application-ports
Content-Type: application/json
```

请求体：

```json
{
  "applicationPorts": [
    {"user":"alice","tcp":["5000","6000-6010"],"udp":["5353"]},
    {"user":"bob","tcp":[],"udp":["5353"]}
  ]
}
```

成功响应：

```json
{
  "code": 0,
  "message": "",
  "data": {}
}
```

### 2.4 请求约束

- `applicationPorts` 必须是数组；省略或 `null` 返回 `400`
- `user` 是策略用户名，不带 `@`
- `tcp`、`udp` 使用单端口或闭区间，范围 `1–65535`
- 不允许 `"*"`
- PUT 是动态应用端口规则的全量替换；未提交用户的动态端口授权会被移除
- 空数组会清空全部动态应用端口规则


## 3. 用户注册 key（Vault / LarePass）

本节保留当前用户的调用方式。Vault 使用服务身份按用户 UUID 操作时见[第 9 节](#9-vault-服务接口)。

签发、查询和作废都要求当前 Olares 用户处于 `Created` 状态且未进入删除流程。账号不可用时返回 403，账号状态查询失败时返回 502。身份初始化尚未完成时，签发和作废返回 503。

查询列表或作废时，如果 Headscale 请求失败、返回非 200 状态或列表格式异常，Wrapper 返回 502。错误日志记录失败类别和可用的 HTTP 状态码，不记录 Key 响应体。

### 获取当前用户的 preauthkey

```http
GET http://headscale-authkey-svc.os-network:9000/headscale/preauthkey
X-Authorization: Bearer <Olares AccessToken>
```

无请求体、无用户名参数。服务端根据 AccessToken 确定当前用户。可选查询参数 `ephemeral=true` 用于注册临时节点，省略或传 `false` 时注册普通节点，其他值返回 400。

注册时使用响应中的 `data.preAuthKey.key`：

```json
{
  "code": 0,
  "message": "",
  "data": {
    "preAuthKey": {
      "key": "hskey-auth-...",
      "reusable": false,
      "expiration": "2026-10-15T10:00:00Z",
      "user": {"name": "alice"}
    }
  }
}
```

每次请求都会生成新的 key，有效期为 5 分钟（以响应中的 `expiration` 为准），仅可用于一次设备注册。每台设备注册前应单独获取 key；过期或已使用后需重新获取。该有效期限制注册凭证，不是已注册设备的在线时长。此前已签发的 key 不会自动失效。

### 查询当前用户的预授权 Key

```http
GET http://headscale-authkey-svc.os-network:9000/headscale/preauthkeys
X-Authorization: Bearer <Olares AccessToken>
```

`data.preAuthKeys` 是当前用户的 Key 元数据数组，包含 `id`、`reusable`、`ephemeral`、`used`、`expiration`、`createdAt`，不含密钥内容。没有记录时返回空数组。

### 作废当前用户的预授权 Key

```http
POST http://headscale-authkey-svc.os-network:9000/headscale/preauthkey/123/expire
X-Authorization: Bearer <Olares AccessToken>
```

路径中的 `123` 为十进制正整数 Key ID，允许前导零（`01` 等同于 `1`），无请求体。成功返回 `{"code":0,"message":"","data":{}}`。无效 ID 返回 400，记录不存在或属于其他用户时返回 404。作废 Key 不会删除已注册节点。

## 4. 设备接口（当前用户自己的设备）

### 查询设备

上游有关联的注册 Key 时，节点保留 `preAuthKey.id` 和 `preAuthKey.ephemeral`。没有关联 Key 时，`preAuthKey` 可能缺失或为 null。

```http
GET /headscale/node
```

```json
{"code":0,"message":"","data":{"nodes":[]}}
```

只返回当前 AccessToken 用户的设备。

### 删除设备

```http
DELETE /headscale/node/:nodeID
```

- `nodeID` 为 Headscale 设备 ID
- 只能删除当前用户的设备
- 成功时 `data` 为 Headscale 删除结果

### 修改设备名称

```http
PATCH /headscale/node/:nodeID
Content-Type: application/json

{"name":"macbook-pro"}
```

`name` 必填且不能为空；请求体只接受 `name` 字段。

## 5. 同用户设备互访

### 查询或修改当前用户开关

```http
GET /headscale/policy/self-mesh
PUT /headscale/policy/self-mesh
```

PUT 请求：

```json
{"enabled":true}
```

响应：

```json
{"code":0,"message":"","data":{"enabled":true,"changed":true}}
```

约束：

- 不传用户名，只操作当前 AccessToken 用户
- `enabled` 必须是 boolean
- `false` 表示关闭
- 重复保存同一值时 `changed` 可能省略

## 6. Exit node 授权（owner）

```http
GET    /headscale/policy/exit-users
PUT    /headscale/policy/exit-users/:username
DELETE /headscale/policy/exit-users/:username
```

PUT、DELETE 无请求体，`:username` 使用 Olares 用户名，不带 `@`。

GET 示例：

```json
{"code":0,"message":"","data":{"users":["alice","bob"]}}
```

PUT/DELETE 示例：

```json
{"code":0,"message":"","data":{"users":["alice"],"changed":true}}
```

- PUT 授权一个用户，DELETE 撤销一个用户
- 重复授权或删除不存在的授权是成功的无变化操作，`changed` 可能省略
- 授权 exit node 不等于授权 subnet router

## 7. 子网路由与内网访问（owner）

发布路由和访问权限是两个独立配置：发布路由只决定客户端是否能得到到该网段的路由；访问权限决定哪些用户/组、哪些协议和端口可以通过 ACL 访问。两者都满足时，流量才可用。

### 7.1 发布网段

```http
GET /headscale/policy/subnet-router/routes
PUT /headscale/policy/subnet-router/routes
```

PUT 请求：

```json
{"routes":["192.168.31.0/24"]}
```

PUT 响应：

```json
{"code":0,"message":"","data":{}}
```

约束：

- `routes` 必须是数组；PUT 是全量替换，不是追加
- `routes: []` 清空业务发布网段
- 只接受 IPv4 CIDR；本次提交的网段之间不能重叠
- 不能覆盖 Olares 集群 Pod/Service 网段

### 7.2 内网访问 ACL

```http
GET /headscale/policy/subnet-router/access
PUT /headscale/policy/subnet-router/access
```

PUT 请求示例：

```json
{
  "access": [
    {
      "users": ["alice", "bob"],
      "target": "192.168.31.0/24",
      "protocol": "udp",
      "ports": ["53"]
    },
    {
      "groups": ["nas-users"],
      "target": "192.168.31.10/32",
      "protocol": "tcp",
      "ports": ["445", "5000-5010"]
    }
  ]
}
```

字段规则：

- `users` 和 `groups` 至少填写一个；两者是“或”关系
- 用户名不带 `@`
- `groups` 填 LAN 组名，例如 `nas-users`
- `target` 是 IPv4 地址或 CIDR
- `protocol` 只能是 `tcp` 或 `udp`，大小写不敏感
- `ports` 是非空数组，支持单端口、闭区间和单独的 `"*"`
- 端口范围为 `1–65535`；`"*"` 必须是该规则唯一的端口项
- 每次最多 256 条规则，每条最多 256 个端口项，请求体最多 1 MiB
- routes 和 access 独立保存；实际访问必须同时存在可达路由和匹配的 ACL

响应：

```json
{"code":0,"message":"","data":{}}
```

- GET 返回当前全部访问规则
- PUT 全量替换全部访问规则；未提交的旧规则会被删除
- `{"access":[]}` 清空全部访问权限
- 没有单条规则 ID，也没有单条 DELETE；删除一条规则时，GET 后移除目标项，再 PUT 全量列表

## 8. Olares 用户与 LAN 组（owner）

### 查询可授权用户

```http
GET /headscale/olares-users
```

```json
{"code":0,"message":"","data":{"users":[{"username":"alice"}]}}
```

只返回状态为 `Created` 且未删除的 Olares 用户；是否已经注册 VPN 不影响返回。授权参数使用 `username`。

### LAN 组

```http
GET    /headscale/policy/lan-groups
PUT    /headscale/policy/lan-groups/:name
DELETE /headscale/policy/lan-groups/:name
```

创建或替换成员：

```http
PUT /headscale/policy/lan-groups/nas-users
Content-Type: application/json

{"users":["alice","bob"]}
```

响应：

```json
{"code":0,"message":"","data":{"name":"nas-users","users":["alice","bob"],"changed":true}}
```

约束：

- 组名只能是 1–40 个小写字母、数字或连字符，且以字母开头
- PUT 替换该组全部成员；`{"users":[]}` 清空成员但保留组
- 成员必须是可用的 Olares 用户
- DELETE 不需要请求体；组被访问规则引用时返回 `409`
- 删除被引用的组前，先从所有 subnet access 规则中移除组引用；不需要先清空成员

## 9. Vault 服务接口

供 `vault-server` 在集群内直接调用。路径前缀为
`http://headscale-authkey-svc.os-network:9000/internal/vault/users/{uuid}`。

- 使用 `Authorization: Bearer <ServiceAccount token>`。Wrapper 通过 Kubernetes TokenReview 校验受众 `headscale-authkey-svc.os-network.svc`，只允许 `system:serviceaccount:os-framework:bfl-vault`。调用端需挂载该受众的 projected ServiceAccount token 并在轮换后重新读取。用户令牌和系统节点的 bootstrap 令牌均不能代替它。
- `{uuid}` 取自原用户的 `bytetrade.io/lldap-user-uuid`，使用小写、带连字符的 LLDAP UUID。请勿传入用户名、User CR 的 `metadata.uid` 或 Headscale 数字 ID。Wrapper 按 `u-<uuid>` 查找现有 Headscale 用户，再用数字 ID 校验归属。不会创建用户或按同名新账号回退。
- 以下路径相对于上述前缀，无请求体。响应遵循第 1.2 节，节点和 Key ID 均为十进制正整数字符串。

| 方法 | 路径 | 成功响应和用途 |
| --- | --- | --- |
| POST | `/preauthkey` | `data.preAuthKey` 包含 `id`、`key`、`expiration`、`reusable=false` 和 `ephemeral`。有效期 5 分钟，只可注册一次。可选 `?ephemeral=true` 用于临时节点，默认 `false`。 |
| GET | `/preauthkeys` | `data.preAuthKeys` 返回第 3 节所列的 Key 元数据，包含使用状态和过期时间，不返回密钥。 |
| POST | `/preauthkey/{id}/expire` | 作废该用户未使用的 Key，返回 `data={}`。已使用时返回 `409`。 |
| GET | `/node` | `data.nodes` 包含在线和离线节点。每项返回 `id` 和 `preAuthKey`。后者为 `{"id":"17","ephemeral":true}` 这样的关联信息，无关联时为 `null`。 |
| DELETE | `/node/{nodeID}` | 仅删除该用户的指定节点，返回 `data={}`。作废未使用的 Key 需单独调用上面的接口。 |

签发要求 LLDAP 中仍有该 UUID，且对应 Olares 用户处于 `Created` 状态、未进入删除流程。每次签发都会生成新 Key，只有签发响应包含明文，请勿记录响应体。列举和清理只依赖原 Headscale 身份，用户从目录删除后仍可操作其残留资源。带标签的节点和 Key 不参与这组接口的列举和清理。

首次身份同步完成前，写请求返回 `503`。令牌缺失或校验失败返回 `401`，服务身份不匹配或签发时账号不可用返回 `403`。Headscale 用户不存在、指定资源不存在或不属于该用户时返回 `404`。上游读取失败返回 `502`，不能当作空列表。清理过程中若有并发注册，请重新列举 Key 和节点确认结果。
