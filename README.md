# 联邦登录争议的审计与隐私保全

分端身份记录以及相互重叠的申诉保全资料的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 资料约定

authorities 描述各记录出具方可以提供的记录种类。record 仅在 source 内唯一，observed 是源端记录时间，timeline.at 表示本地到达时间。所有时间使用演练时钟。local 是当时在该端观察到的身份编号，不跨租户通用。anchor 列为记录声明的业务或认证引用，案件资料里的 anchors 对应提交人要求复查的业务记录编号。records 中包含可在更晚时刻才提交的事件，接收事件本身以 timeline 所列为准。
requesters 是办案入口的身份信息，cases 中 requested_by 为申请人。timeline 中的保全批准给出记录范围，解除保全以案件为单位。proofs 是若干源端提交的签名记录，原始 JSON 字节配二进制 Ed25519 签名，公钥按出具方分别提供。

record_links 是各来源给出的跨端业务凭据引用。from_id 和 to_id 仅在所对应的 from_kind 或 to_kind 中有意义，空值表示没有可用的跨端依据。保全记录编号引用 records，不引用链接行。
