# Pod 调试一次性许可与会话证据闭环

离线 Python/SQLite 云原生决策模拟项目。三个独立命令写入版本化证据，并支持跨系统报告重算。

`python -m cloudlab demo --db demo.sqlite`

`python -m unittest discover -s tests -v`

完整调试会话链路：

`python -m cloudlab.workflow --db debug.sqlite --fixture examples/debug-workflow.json`

该命令先按命名空间、Pod UID、容器与命令签发一次性许可，再检查 Pod 快照并开启会话，最后按有序片段封存输出。修改样例中的 Pod UID、许可范围、片段序号或加入 `revoke` 与 `late_segments`，可观察拒绝、缺口与撤销后的违规归责。SQLite 保存授权申请与凭证、会话状态与转换、片段、封存及违规记录，适合在本地逐表核对。

