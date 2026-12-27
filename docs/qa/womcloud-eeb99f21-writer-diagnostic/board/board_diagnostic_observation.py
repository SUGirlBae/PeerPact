"""Two local nodes, authenticated bound pairing, recipient Board after restart."""
import hashlib,json,pathlib,os,tempfile,socket,subprocess,time,shutil
from writer_diagnostic import NODE,EXPECTED,ROOT,reserve,tcp
assert hashlib.sha256(NODE.read_bytes()).hexdigest()==EXPECTED
lab=pathlib.Path(tempfile.mkdtemp(prefix='board-diag-',dir=ROOT))
home=lab/'home';home.mkdir(mode=0o700)
env={'HOME':str(home),'PATH':'/usr/bin:/bin','XDG_CONFIG_HOME':str(home/'config'),'XDG_DATA_HOME':str(home/'data'),'XDG_CACHE_HOME':str(home/'cache'),'PEERPACT_COLDSTART':'off','PEERPACT_PEER_BIND':'127.0.0.1','PEERPACT_UPDATE_OFFLINE':'1','PEERPACT_PROBE_INTERVAL_S':'0'}
children=[]; ports=[]; project='womcloud-board-fixture'; result={'pairing':False,'directions':{},'restart':{},'post_restart':{},'failure':None}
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
def value_has_marker(obj,marker):
    if isinstance(obj,dict):return any(value_has_marker(v,marker) for v in obj.values())
    if isinstance(obj,list):return any(value_has_marker(v,marker) for v in obj)
    return obj==marker
def board(d,p,marker):
    data=call(d,p,['message','--project-id',project,'read'])
    messages=data.get('messages')
    if not isinstance(messages,list):raise RuntimeError('unexpected_board_schema')
    result['board_observation']={'message_count':len(messages),'exact_entry_count':sum(value_has_marker(m,marker) for m in messages),'substring_entry_count':sum(marker in json.dumps(m) for m in messages),'message_keys':sorted(set(k for m in messages if isinstance(m,dict) for k in m))}; return result['board_observation']['exact_entry_count']
def wait_board(d,p,marker):
    t=time.monotonic()
    while time.monotonic()-t<15:
        count=board(d,p,marker)
        if count>1: raise RuntimeError('recipient_duplicate')
        if count==1:return {'recipient_entries':count,'elapsed_ms':round((time.monotonic()-t)*1000)}
        time.sleep(.1)
    raise RuntimeError('recipient_board_timeout')
def send(d,p,fp,marker):
    data=call(d,p,['message','--project-id',project,'send','--to',fp,'--text',marker]); result['send_observation']={'data_keys':sorted(data.keys()) if isinstance(data,dict) else [],'status_fields':{k:v for k,v in data.items() if k in ('status','delivery_status','queued','delivered','acked','ok','sent','delivered_count','pending_count') and isinstance(v,(bool,int,str)) and (not isinstance(v,str) or v in ('queued','delivered','acked','pending','sent','ok','deferred','failed'))} if isinstance(data,dict) else {}}
try:
    ports=reserve()[:8]; a,b=lab/'a',lab/'b'; pa,pb=ports[:4],ports[4:]
    aa=start(a,pa,'A');bb=start(b,pb,'B')
    opening=call(a,pa,['auth','bound-open','--project-id',project,'--endpoint',f'127.0.0.1:{pa[1]}'])
    opening_path=lab/'opening.json';opening_path.write_text(opening['content'])
    reply=call(b,pb,['auth','bound-reply','--project-id',project,'--role','collaborator','--endpoint',f'127.0.0.1:{pb[1]}','--in',str(opening_path)])
    reply_path=lab/'reply.json';reply_path.write_text(reply['content'])
    imported=call(a,pa,['auth','bound-import','--project-id',project,'--role','collaborator','--in',str(reply_path)])
    a_fp=opening['card']['card']['fingerprint'];b_fp=reply['card']['responder']['fingerprint']
    if imported.get('session_established') is not True or a_fp==b_fp:raise RuntimeError('pairing_failed')
    result['pairing']=True
    ma,mb='womcloud-fixture-A-to-B','womcloud-fixture-B-to-A'
    assert board(b,pb,ma)==0 and board(a,pa,mb)==0
    send(a,pa,b_fp,ma);result['directions']['A_to_B']=wait_board(b,pb,ma)
    send(b,pb,a_fp,mb);result['directions']['B_to_A']=wait_board(a,pa,mb)
    for child in (aa,bb):child.kill();child.wait(timeout=3)
    aa=start(a,pa,'A_restart');bb=start(b,pb,'B_restart')
    result['restart']={'A_received_B':board(a,pa,mb),'B_received_A':board(b,pb,ma)}
    if set(result['restart'].values())!={1}:raise RuntimeError('persisted_recipient_entries_not_exactly_one')
    send(a,pa,b_fp,ma+'-after');result['post_restart']['A_to_B']=wait_board(b,pb,ma+'-after')
    send(b,pb,a_fp,mb+'-after');result['post_restart']['B_to_A']=wait_board(a,pa,mb+'-after')
    result['final_old_entries']={'A_received_B':board(a,pa,mb),'B_received_A':board(b,pb,ma)}
    if set(result['final_old_entries'].values())!={1}:raise RuntimeError('old_recipient_duplicates')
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
result['pass']=result['failure'] is None and result['pairing'] and len(result['directions'])==2 and len(result['post_restart'])==2 and result['remaining_children']==0 and result['ports_released'] and result['lab_removed']
result['source_sha']='eeb99f21b6096bf98f00ba4cb87204c045728168'
result['node_sha256']=EXPECTED
result['scope']='two synthetic nodes, same Linux host; no model, cross-host or signed receipt verification'
print(json.dumps(result,sort_keys=True))
(ROOT/'board-diagnostic-result.json').write_text(json.dumps(result,indent=2)+'\n')
raise SystemExit(0 if result['pass'] else 1)
