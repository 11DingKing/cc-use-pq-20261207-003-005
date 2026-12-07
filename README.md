# Harbor Identity 设备交付身份证明
储能产品从出厂到跨区域渠道交付，需要将设备签名身份、实际验收的货批以及获准激活的客户对应起来。本服务维护这些业务承诺，客户和设备分别证明自己持有对应私钥后才能完成首次产权激活。激活之后，客户与设备共同申请限定用途的五分钟认证会话，访问详细的注册或售后登记。程序仅处理身份与登记数据，不连接或控制电力设备。

## 启动与验收

使用 Node.js 22.23.4 和 npm 10.9.9，依赖仅为内置模块，包括 SQLite 与 Ed25519。执行 `npm test` 运行实际 HTTP 及持久化业务测试，`npm run build` 检查源码语法，`npm run acceptance` 用本地合成成员、设备及货批实办交付、双签激活、认证、冻结、重启恢复及历史复验，`npm run sharing` 实办家庭共享：购买者为具名成员开通只读共享、成员凭本人密钥与设备证明联合认证读件、撤回其中一位成员并核对已取结果与待办授权、再验证冻结对两类会话的影响。

使用 `npm start` 启动中心。由部署者在可信环境生成独立 Ed25519 中心密钥和管理员密钥，并通过以下变量配置服务。

| 变量 | 用途 |
| --- | --- |
| HARBOR_AUTHORITY_KEY_FILE | 中心私钥 PEM 文件 |
| HARBOR_ADMIN_FILE | JSON 文件，含管理员 id 和 publicKey |
| HARBOR_AUDIT_KEY | 独立随机 32 字节 base64url 审计密钥 |
| HARBOR_DB | SQLite 文件，默认 harbor.sqlite |
| HARBOR_PORT | 本地监听端口，默认 8080 |

数据库 schema 版本为 `PRAGMA user_version=2`（新增 `shares` 表、`sessions` 的 kind/grantee/grant/revoked_at 列与 `member` 人员角色）；首次打开旧的 v1 数据库时会在启动事务外自动重建 people 表并追加共享结构，迁移后审计完整性仍可通过。全新数据库由 `app/schema.js` 直接创建为 v2。

服务监听回环地址。跨主机使用受信 HTTPS 入口，并禁止记录包含客户邀请秘密的请求正文。运行期间配置的密钥和数据库必须访问受控并一致备份。数据库固定中心公钥、管理员公钥和审计密钥标识。安全性依赖管理方真实核实成员和实物身份、公私钥保护、可信系统时间和部署环境的完整性。系统只见到签名人声明，不能代替实际仓库验收、工厂检测或实名核实。

## 命令接口

正当办理使用 `POST /v1/challenge` 和 `POST /v1/command`。后者参数为 operation、request、payload 和 authorization。请求标识由客户端独立生成。先将 actor、operation、request、digest（payload 的 SHA-256）作为 challenge-intent 签名正文申请认证挑战；然后将 challenge 和同样的字段作为 command 签名正文。服务端核对签名、请求绑定、有效期及角色，在一个事务中办理并消费挑战。客户端验证中心签署的 command-result；正文带原 actor、operation、request、digest、result、repeated 以及 acceptedAt。

`app/client.js` 提供 `client({send,id,key,authority})`，其中 send 可以使用 `transport(url)`，key 为私钥对象，authority 是可信中心公钥。调用 run(operation,payload,request) 完成真实请求；plan 和 submit 可保留原签名来件用于安全重试。`app/parties.js` 提供设备、发运方、渠道及客户的证明签名和部分本地核验方法。使用这些接口时调用方须从可信业务输入明确期望设备、客户和用途，不从未经核验的挑战自动推断业务承诺。

成功写入由 (actor,request) 唯一识别。相同请求可找回当时的结果，另一个请求标识须经过现行身份及业务判定。查询以及准备挑战采用新标识，旧结果不代表现在有效。所有者停用后连历史重试也须拒绝，审计方可按授权查看历史。受会话保护的查询即使重试也要当场校验会话现时有效性。

| 角色 | 操作 | payload |
| --- | --- | --- |
| 管理员 | person-enroll | id、role、publicKey；渠道须指定 region |
| 管理员 | person-disable | id、reason |
| 管理员、审计 | person-list | 可选 role、after、limit |
| 工厂 | device-prepare | serial、model、market、publicKey |
| 工厂 | device-register | challenge、identity（device-prepare 的参数）、proof |
| 出厂检验 | device-approve | serial、inspection |
| 工厂 | batch-create | id、market、channel、serials |
| 工厂 | batch-dispatch | id、proof |
| 渠道 | batch-receive | id、serials、proof |
| 渠道 | invitation-create | serial、owner、secretDigest、validFor |
| 渠道 | invitation-cancel | id |
| 客户 | activation-prepare | invitation、secret |
| 客户 | activation-complete | invitation、secret、challenge、customerProof、deviceProof |
| 客户 | service-open | serial、reason |
| 售后 | service-resolve | id、disposition（clear 或 retire）、note |
| 客户 | session-prepare | serial、scope（registration 或 service-status） |
| 客户 | session-establish | serial、scope、challenge、ownerProof、deviceProof |
| 客户 | session-read | certificate、request、scope（产权人或成员证书按证书 kind 分别当场校验） |
| 产权人 | share-create | serial、member（已登记 role=member 的具名家庭成员）、scopes（当前仅 `registration`）、可选 note |
| 产权人 | share-revoke | id、可选 reason；只收回该一位成员的共享 |
| 产权人/成员/管理员/审计 | share-get | id；仅授权各方或管理/审计可读 |
| 产权人/成员/管理员/审计 | share-list | 可选 after、limit、serial、member；产权人只见自己设备的授权，成员只见自己的授权 |
| 产权人 | share-activity | 可选 serial、member；核对名下成员实际取得的全部读件与会话 |
| 家庭成员 | member-session-prepare | serial、scope（仅 registration） |
| 家庭成员 | member-session-establish | serial、scope、challenge、memberProof（`member-session` 用途）、deviceProof（`device-session` 用途） |

具有相应归属或管理资格的人可用 device-get、batch-get、invitation-get、service-get、session-get 查询单件状态，参数分别为 serial 或 id。对应的 -list 操作支持 limit 和 after 分页。设备可按 state 筛选，货批可按 status 筛选，邀请、售后、会话可按 serial 筛选；售后另可按 state 筛选。客户普通设备查询仅含摘要，详细的注册检验记录需使用 registration 会话，售后处置详情需 service-status 会话。工厂和渠道设备查询不返回客户归属。持有有效共享的家庭成员可用 device-get/device-list 取得该设备与产权人摘要（不含设备公钥与检验备注），详细注册资料只能经其共享的 registration 成员会话读取；成员会话不提供 service-status，也不能调用 service-open、service-resolve 等任何产权人/售后操作。

## 家庭共享与成员认证

购买者完成首次产权激活后，可由其本人（role=`owner`）调用 `share-create` 为**具名且已由管理员登记的家庭成员**（role=`member`，各持独立 Ed25519 密钥）创建共享授权 `shares`。每条授权固定绑定产权人同意的三元组：设备 serial、成员 id、用途 scopes（当前只允许 `registration`，即设备登记摘要与获准的详细注册/检验资料）。同一 (serial, member) 至多有一条未撤回授权；撤回后可重新授予。

成员首次认证走与产权人相同强度的挑战-双签机制：`member-session-prepare` 签发 purpose=`session` 的挑战，其绑定由服务端从现行授权与设备代数生成，形如 `{serial, owner(产权人), member, grant, generation, activation, scope}`；成员用本人密钥签 `member-session` 证明，设备用其设备密钥签 `device-session` 证明，两者绑定同一挑战。`member-session-establish` 核验签名、请求绑定、有效期与授权后签发中心 `session-certificate`（body 含 `kind:'member'`、`grant`、`member`），会话有效期同为五分钟。此后 `session-read` 按证书 kind 分派当场校验：成员会话必须仍有未撤回授权、成员本人在场、设备 active 且 generation/activation 未变、期限有效，并且请求 scope 与证书一致。证书与读件记录同样进入 `access_reads` 与 MAC 审计链，`audit-integrity` 会复核共享双方角色、作用域、成员证书及两类联合证明。

撤回某位成员仅调用 `share-revoke`，作用域严格限定该 grant：授权置 revoked，该 grant 下已签发现行会话标记 revoked，绑定该 grant 且未消费的 session 挑战立即作废。办理结果明确区分两类：`alreadyObtained.reads` 交还该成员此前已经取到并持久化的读件（请求标识、时间与完整响应，供购买者核对，历史不擦除）；`pendingAuthorization` 列出仍等待使用的挑战（waiting_use/expired_unused）与已签发会话（revoked/expired）。撤回一位成员不影响其他成员各自的有效授权，也**不推进设备 generation、不改变设备状态**：产权人已有的会话继续当场校验可用，无需重新取得设备签名。

设备因售后 `service-open` 冻结会推进 generation（解除冻结或退役再次推进），产权人会话与全部成员会话都因设备非 active 或代数不符而失去当前访问；冻结前挂起的成员挑战同样不能在代数推进后完成。售后 clear 后设备恢复 active，但旧会话不可恢复，产权人与成员都必须重新完成联合认证取得新会话。管理员停用成员身份时，该成员的命令签名在入口即被拒绝，其会话状态为 holder_disabled。

购买者可用 `share-activity`（可按 serial/member 过滤）核对每条授权的状态、成员实际签发的会话与全部 `session.read` 获准操作；也可由审计角色用 `audit-subject` 查看 `share.created`、`share.revoked`、`member.session.issued`、`session.read` 事件，并用 `audit-activation` + 独立信任公钥 `verifyActivation` 确认设备产权仍为购买者本人。

审计角色使用 audit-activation（serial）导出注册、出货、验收及签名认领的材料，audit-subject（serial）查询设备及货批事件，audit-list（可选 after、limit）分页，audit-integrity 复核外键、业务关联、历史签名及内部审计链，audit-checkpoint 签出审计链位置。最后两者接收空对象。独立核验可用 `verifyActivation(archive, authority, trust)`，trust 提供独立可信的 factoryKey、channelKey、ownerKey，而非仅信任归档自带的公钥。历史核验只确认当时材料的关系。审计检查点需要另行保存，内部 MAC 链本身无法证明数据库没有丢失整个尾部。

## 证据及状态约定

公钥是 Ed25519 SPKI DER 的 base64url，签名是无填充 base64url。签名字节为 UTF-8 下的 `harbor/v1/<用途>`、换行和规范 JSON；对象按键排序、数组顺序不变、仅允许安全整数。签名分别绑定 command、registration、dispatch、receive、owner-activation、device-activation、owner-session、member-session、device-session 等用途。签发的证书和领域回执也有独立用途。所有期限采用 Unix 毫秒左闭右开，邀请有效时长为 60 秒至 24 小时。邀请秘密由渠道产生并安全传给指定客户，仅以摘要登记；邀请和设备/客户联合持有证明均是认领必要条件。

设备经过 pending、qualified、in_transit、received、active 的生命周期。货批封存后不改清单，必须由其指定区域渠道完整验收，渠道才能创建该设备的首次认领邀请。一台设备只能拥有一份已确认的激活证书，处置尚未确认邀请不转移已经确认的产权。售后冻结推进设备认证代数，清除冻结或退役再次推进；旧会话、冻结前挂起的认证挑战均不可恢复成当前权限。现行会话还需验证客户身份、归属、用途、期限。渠道在独立认领完成之后退出，不连带撤回客户的已确认产权或正常会话。

历史单据永久保持原身份与签名。程序数据库不保存成员或设备私钥，也不会在运行时访问外部服务。
