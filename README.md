# Pod 调试一次性许可与会话证据闭环

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

完整调试会话链路：

`python -m cloudlab.workflow --db debug.sqlite --fixture examples/debug-workflow.json`

该命令先按命名空间、Pod UID、容器与命令签发一次性许可，再检查 Pod 快照并开启会话，最后按有序片段封存输出。修改样例中的 Pod UID、许可范围、片段序号或加入 `revoke` 与 `late_segments`，可观察拒绝、缺口与撤销后的违规归责。SQLite 保存授权申请与凭证、会话状态与转换、片段、封存及违规记录，适合在本地逐表核对。

## 局部证据披露（选择性审计）

封存版本会额外生成一棵**有序盲化承诺树**：每个序号对应一个独立随机盲因子，叶承诺为
`H(session, seal_version, ordinal, nonce, payload_digest)`。外部接收者只取得被许可序号的
正文、对应叶子的摘要与盲因子，以及到根的审计路径；未披露序号的任何正文、摘要、盲因子和
叶承诺都不会离开服务端。公开根同时绑定会话、封存版本、预计段数与树大小。

- `EvidenceBook.seal_attestation(session_id, seal_version)`：给出可带外固定的封存指纹
  `published_root`。独立验证必须提供该指纹，否则拒绝。
- `cloudlab.evidence.verify_published(proof, session_id, ordinals, pinned_root, payloads=None)`：
  纯字典验证，不需要 SQLite、不需要其余正文；对调序号、替换为他会话片段、修改预计段数、
  混用其他版本证明、伪造叶开示都会失败。
- `GrantBook.issue_read_permit(...)` / `revoke_read_permit(...)`：读取许可独立绑定接收者、
  会话、封存版本、受众（`internal`/`external`）与允许序号，和一次性执行许可互不相干。
- `EvidenceBook.deliver_local(...)`：按读取许可实际出包；外部许可只返回许可序号与局部证明，
  内部许可返回该版本完整原件并可重算原摘要。两种信任边界都在服务端兑现。

`python -m unittest tests.test_selective_evidence -v` 覆盖以上验收场景。

