import json

def unpack(row):
    return json.loads(row['body']) if row else None

def verdict(ok, reason):
    return ('allow', 'contract satisfied') if ok else ('deny', reason)

def evaluate(system, name, body, upstream, db, object_id):
    grant = unpack(upstream.get('许可账本'))
    session = unpack(upstream.get('会话账本'))
    if name == 'Pod 身份与命名空间签发':
        return verdict(body.get('namespace') in body.get('allowed_namespaces', []) and body.get('pod_uid') == body.get('requested_uid'), 'namespace or immutable Pod UID does not match grant')
    if name == '容器命令最小权限约束':
        return verdict(set(body.get('commands', [])) <= set(body.get('allowed_commands', [])) and body.get('container') in body.get('allowed_containers', []), 'command or container exceeds scope')
    if name == '一次性许可消费与撤销':
        return verdict(not body.get('revoked') and not body.get('consumed_by_other'), 'grant revoked or consumed by another session')
    if name == 'Pod UID 与重启代际栅栏':
        return verdict(bool(grant) and grant.get('pod_uid') == body.get('pod_uid') and body.get('restart_epoch') == body.get('authorized_epoch'), 'Pod UID or restart epoch changed')
    if name == '活跃写者独占仲裁':
        return verdict(not (body.get('write') and body.get('existing_writer')), 'active writer already owns this container')
    if name == '会话结束与续接状态转换':
        return verdict(not body.get('closed') and bool(grant) and not grant.get('revoked'), 'closed or revoked session cannot resume')
    if name == '片段顺序与缺口重封':
        return ('allow', 'all expected segment ordinals present') if body.get('segments') == list(range(1, body.get('expected', 0) + 1)) else ('incomplete', 'missing or reordered segment ordinal')
    if name == '撤销后的输出违规归责':
        return ('deny', 'output after grant revocation') if grant and grant.get('revoked') and body.get('executed') else ('allow', 'no post-revocation output')
    if name.startswith('对撤销后的残留执行'):
        return ('deny', 'post-revocation action attributable to session') if grant and grant.get('revoked') and session and body.get('executed') else ('allow', 'no attributable violation')
    return ('allow', 'no conflict evidence')
