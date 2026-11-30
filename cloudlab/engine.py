RULE_SYSTEMS=['许可账本', '会话账本', '取证账本']
RULE_CAPABILITIES={'许可账本': ['Pod 身份与命名空间签发', '容器命令最小权限约束', '一次性许可消费与撤销', '许可账本冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任'], '会话账本': ['Pod UID 与重启代际栅栏', '活跃写者独占仲裁', '会话结束与续接状态转换', '会话账本冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任'], '取证账本': ['片段顺序与缺口重封', '撤销后的输出违规归责', '对撤销后的残留执行形成违规追索：依据执行片段和审计事件和持久化证据片段作出独立业务裁定', '取证账本冲突证据归责决定：在两个有效输入相互矛盾时选择保留或隔离并说明责任']}

import json
from .store import Store, digest
from . import rules

SYSTEMS = RULE_SYSTEMS
CAPABILITIES = RULE_CAPABILITIES

def ingest(db,system,event):
    if system not in SYSTEMS: raise ValueError('unknown subsystem')
    object_id=event['id']; version=event['version']
    body=event['body']
    db.put(system,object_id,version,body)
    return evaluate(db,system,object_id)

def evaluate(db,system,object_id):
    row=db.current(system,object_id)
    if row is None: return []
    body=json.loads(row['body'])
    upstream={s:db.current(s,object_id) for s in SYSTEMS if s!=system}
    decisions=[]
    for name in CAPABILITIES[system]:
        if '冲突证据归责决定' in name:
            outcome,reason=('quarantine','conflicting input versions need explicit attribution') if body.get('conflict_inputs') else ('allow','no conflicting source evidence')
        else:
            outcome,reason=rules.evaluate(system,name,body,upstream,db,object_id)
        decisions.append(db.decide(system,object_id,row['version'],name,outcome,reason,{s:(v['digest'] if v else None) for s,v in upstream.items()}))
    return decisions

def reconcile(db,object_id):
    result={}
    for system in SYSTEMS:
        result[system]=evaluate(db,system,object_id)
    return result

def report(db,object_id):
    reconcile(db,object_id)
    return db.report(object_id,'Decision recomputed from current subsystem facts and recorded evidence')
