"""Local reply-parent mapping and project-scoped Board diagnostic; no live model."""
import hashlib,json,pathlib,os,tempfile,socket,subprocess,time,shutil,urllib.request
from writer_diagnostic import NODE,EXPECTED,ROOT,reserve,tcp
assert hashlib.sha256(NODE.read_bytes()).hexdigest()==EXPECTED
lab=pathlib.Path(tempfile.mkdtemp(prefix='reply-diag-',dir=ROOT))
home=lab/'home';home.mkdir(mode=0o700)
env={'HOME':str(home),'PATH':'/usr/bin:/bin','XDG_CONFIG_HOME':str(home/'config'),'XDG_DATA_HOME':str(home/'data'),'XDG_CACHE_HOME':str(home/'cache'),'PEERPACT_COLDSTART':'off','PEERPACT_PEER_BIND':'127.0.0.1','PEERPACT_UPDATE_OFFLINE':'1','PEERPACT_PROBE_INTERVAL_S':'0'}
children=[]; ports=[]; project='womcloud-reply-fixture'; other='womcloud-reply-other'; result={'pairing':False,'parent_mapping':{},'project_scope':{},'restart':{},'failure':None}
def command(d,p,args):
    return [str(NODE),'--data-dir',str(d),'--mcp-port',str(p[0]),'--peer-port',str(p[1]),'--metrics-port',str(p[2]),'--tunnel-ingress-port',str(p[3])]+args
def call(d,p,args):
    r=subprocess.run(command(d,p,['--json']+args),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    try:v=json.loads(r.stdout)
    except ValueError:raise RuntimeError('invalid_cli_json')
    if r.returncode!=0 or v.get('ok') is not True:raise RuntimeError('cli_failure_'+args[0])
    return v['data']
def start(d,p,phase):
    child=subprocess.Popen(command(d,p,['serve']),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);children.append(child)
    t=time.monotonic()
    while time.monotonic()-t<15:
        if child.poll() is not None:raise RuntimeError(phase+'_child_exit')
        if tcp(p[0]) and child.poll() is None:
            call(d,p,['status']);return child
        time.sleep(.05)
    raise RuntimeError(phase+'_timeout')
def rows(d,p,proj):
    messages=call(d,p,['message','--project-id',proj,'read']).get('messages')
    if not isinstance(messages,list):raise RuntimeError('unexpected_board_schema')
    return messages
def lookup(d,p,mid,proj=project):
    matches=[m for m in rows(d,p,proj) if m.get('msg_id')==mid]
    if len(matches)>1:raise RuntimeError('duplicate_id')
    return matches[0] if matches else None
def wait_row(d,p,mid,fp):
    t=time.monotonic()
    while time.monotonic()-t<15:
        row=lookup(d,p,mid)
        if row:
            if row.get('author_fp')!=fp:raise RuntimeError('wrong_author')
            return row
        time.sleep(.1)
    raise RuntimeError('recipient_timeout')
def seed_local(d,p):
    token=(d/'control.token').read_text().strip()
    request=urllib.request.Request(f'http://127.0.0.1:{p[0]}/v1/tools/peerpact_board_post',
        data=json.dumps({'project_id':project,'channel':'general','text':'synthetic-local-sequence-control'}).encode(),
        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request,timeout=5) as response:
        data=json.loads(response.read())
    if data.get('ok') is not True:raise RuntimeError('local_sequence_control_failed')
    return data['data']['msg_id']
def send(d,p,fp,marker,ref=None):
    args=['message','--project-id',project,'send','--to',fp,'--text',marker]
    if ref is not None: args+=['--ref-seq',str(ref)]
    data=call(d,p,args)
    if data.get('project_id')!=project or data.get('local_persisted') is not True:raise RuntimeError('sender_project_or_persistence')
    return data['msg_id']
def parent_ok(d,p,parent_id,reply_id):
    parent=lookup(d,p,parent_id); reply=lookup(d,p,reply_id)
    if not parent or not reply:return False
    return type(parent.get('seq')) is int and reply.get('ref_seq')==parent['seq']
try:
    ports=reserve()[:8]; a,b=lab/'a',lab/'b'; pa,pb=ports[:4],ports[4:]
    aa=start(a,pa,'A');bb=start(b,pb,'B')
    control_id=seed_local(b,pb)
    if lookup(b,pb,control_id) is None:raise RuntimeError('local_sequence_control_missing')
    opening=call(a,pa,['auth','bound-open','--project-id',project,'--endpoint',f'127.0.0.1:{pa[1]}'])
    opening_path=lab/'opening.json';opening_path.write_text(opening['content'])
    reply=call(b,pb,['auth','bound-reply','--project-id',project,'--role','collaborator','--endpoint',f'127.0.0.1:{pb[1]}','--in',str(opening_path)])
    reply_path=lab/'reply.json';reply_path.write_text(reply['content'])
    imported=call(a,pa,['auth','bound-import','--project-id',project,'--role','collaborator','--in',str(reply_path)])
    a_fp=opening['card']['card']['fingerprint'];b_fp=reply['card']['responder']['fingerprint']
    if imported.get('session_established') is not True or a_fp==b_fp:raise RuntimeError('pairing_failed')
    result['pairing']=True
    ida=send(a,pa,b_fp,'synthetic-parent-A'); row_b=wait_row(b,pb,ida,a_fp); row_a=lookup(a,pa,ida)
    if row_a is None:raise RuntimeError('sender_parent_missing')
    result['parent_mapping']['different_local_parent_seq']=row_a['seq']!=row_b['seq']
    idb=send(b,pb,a_fp,'synthetic-reply-B',row_b['seq']); wait_row(a,pa,idb,b_fp)
    result['parent_mapping']['sender_parent_match']=parent_ok(b,pb,ida,idb)
    result['parent_mapping']['recipient_parent_match']=parent_ok(a,pa,ida,idb)
    if not all(result['parent_mapping'].values()):raise RuntimeError('parent_mapping_not_proven')
    result['project_scope']={'A_other_project_absent':lookup(a,pa,ida,other) is None and lookup(a,pa,idb,other) is None,
        'B_other_project_absent':lookup(b,pb,ida,other) is None and lookup(b,pb,idb,other) is None,
        'send_project_match':True}
    if not all(result['project_scope'].values()):raise RuntimeError('project_scope_failed')
    for child in (aa,bb):child.kill();child.wait(timeout=3)
    aa=start(a,pa,'A_restart');bb=start(b,pb,'B_restart')
    result['restart']={'A_parent_match':parent_ok(a,pa,ida,idb),'B_parent_match':parent_ok(b,pb,ida,idb)}
    if not all(result['restart'].values()):raise RuntimeError('restart_parent_mapping_failed')
except (RuntimeError,KeyError,AssertionError,OSError,subprocess.TimeoutExpired) as e:
    result['failure']=str(e) if isinstance(e,RuntimeError) else type(e).__name__
finally:
    for p in reversed(children):
        if p.poll() is None:p.kill()
        p.wait(timeout=3)
    result['remaining_children']=sum(p.poll() is None for p in children)
    result['ports_released']=all(not tcp(p) for p in ports)
    shutil.rmtree(lab)
    result['lab_removed']=not lab.exists()
result['pass']=result['failure'] is None and result['pairing'] and len(result['parent_mapping'])==3 and all(result['parent_mapping'].values()) and len(result['project_scope'])==3 and all(result['project_scope'].values()) and len(result['restart'])==2 and all(result['restart'].values()) and result['remaining_children']==0 and result['ports_released'] and result['lab_removed']
result['source_sha']='eeb99f21b6096bf98f00ba4cb87204c045728168'
result['node_sha256']=EXPECTED
result['scope']='two synthetic nodes, same Linux host; no model, cross-host or signed receipt verification'
print(json.dumps(result,sort_keys=True))
(ROOT/'reply-diagnostic-result.json').write_text(json.dumps(result,indent=2)+'\n')
raise SystemExit(0 if result['pass'] else 1)
