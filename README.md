# 联邦登录争议的审计与隐私保全

分端身份记录以及相互重叠的申诉保全资料的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 办案服务（casework 包）

`python3 -m casework.server` 启动本地办案服务，默认监听 `127.0.0.1:8766`，仅用标准库与本机 OpenSSL。服务把回放资料重放为只追加事件日志（`seq/prev_hash/this_hash` 哈希链），所有写操作都是新事件，不回改历史。

* 身份链三态：`GET /cases/案件?at=时刻` 以 `X-Actor` 标识行为人，按查询时刻已到达的证据输出 `confirmed`（身份已确认）、`unconfirmed`（关联尚未确认，如资格证据晚到、关联被保全遮蔽或已清除）、`missing`（授权依据缺失，如链接 `to_id` 为空）。三态严格按时点重放，不用今天的身份关系替代旧关系；更正只在复核确认之后生效，历史 local 保留在证据中。
* 保全与到期：保全只能覆盖案件 anchors 经 `record_links` 与记录 anchor 可达的必要记录（`GET /cases/案件/scope`，越界批准返回 422）。普通关联到期后日常查询即脱敏，保全仅在该案件授权内保留关联；晚到记录不能复活已清除的关联，解除保全时若另一案件仍有独立保全则继续保留，否则清除。
* 更正与结论：`POST /cases/案件/corrections` 提交、`.../corrections/review` 由复核角色在访问范围内确认或撤回；`POST /cases/案件/conclusions` 冻结当时证据版本（内容哈希、关联状态、更正状态），`GET /cases/案件/evidence?version=N` 回溯该版本与后续更正状态。
* 隔离与自查：日常 `GET /records` 限定行为人租户，跨租户案件访问返回 403；申请人只能查自己的案件进度与更正采纳情况。`GET /audit` 重算哈希链、核对签名来源与每条保全的审批范围，`GET /cases/案件/reconstruct?at=时刻` 查证一笔历史决定能否按当时关系还原，`GET /journal` 导出完整审计事件。


## 资料约定

authorities 描述各记录出具方可以提供的记录种类。record 仅在 source 内唯一，observed 是源端记录时间，timeline.at 表示本地到达时间。所有时间使用演练时钟。local 是当时在该端观察到的身份编号，不跨租户通用。anchor 列为记录声明的业务或认证引用，案件资料里的 anchors 对应提交人要求复查的业务记录编号。records 中包含可在更晚时刻才提交的事件，接收事件本身以 timeline 所列为准。
requesters 是办案入口的身份信息，cases 中 requested_by 为申请人。timeline 中的保全批准给出记录范围，解除保全以案件为单位。proofs 是若干源端提交的签名记录，原始 JSON 字节配二进制 Ed25519 签名，公钥按出具方分别提供。

record_links 是各来源给出的跨端业务凭据引用。from_id 和 to_id 仅在所对应的 from_kind 或 to_kind 中有意义，空值表示没有可用的跨端依据。保全记录编号引用 records，不引用链接行。
