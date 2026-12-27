"""Independent release-artifact diagnostic, not the original Rust test or QA05."""
import hashlib, json, os, pathlib, socket, subprocess, tempfile, time, shutil, sys
ROOT=pathlib.Path(__file__).resolve().parent
NODE=ROOT/'eeb99f21-bin'/'peerpact-node'
EXPECTED='8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89'
assert hashlib.sha256(NODE.read_bytes()).hexdigest()==EXPECTED
def reserve():
    socks=[]
    try:
        for _ in range(12):
            s=socket.socket(); s.bind(('127.0.0.1',0)); socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:s.close()
def tcp(port):
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=.05): return True
    except OSError: return False
def diagnostic(i):
    lab=pathlib.Path(tempfile.mkdtemp(prefix='writer-diag-',dir=ROOT))
    processes=[]; result={'cycle':i,'phases':{},'refusals':{},'status_checks':{},'failure':None}
    home=lab/'home'; home.mkdir(mode=0o700)
    env={'HOME':str(home),'PATH':'/usr/bin:/bin','XDG_CONFIG_HOME':str(home/'config'),'XDG_DATA_HOME':str(home/'data'),'XDG_CACHE_HOME':str(home/'cache'),'PEERPACT_COLDSTART':'off','PEERPACT_PEER_BIND':'127.0.0.1','PEERPACT_UPDATE_OFFLINE':'1','PEERPACT_PROBE_INTERVAL_S':'0'}
    ports=[]
    def command(d,p,sub,json_mode=False):
        return [str(NODE),'--data-dir',str(d),'--mcp-port',str(p[0]),'--peer-port',str(p[1]),'--metrics-port',str(p[2]),'--tunnel-ingress-port',str(p[3])]+(['--json'] if json_mode else [])+[sub]
    def start(phase,d,p):
        process=subprocess.Popen(command(d,p,'serve'),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        processes.append(process); t=time.monotonic()
        while time.monotonic()-t<15:
            code=process.poll()
            if code is not None: break
            if tcp(p[0]) and process.poll() is None:
                result['phases'][phase]={'ready':True,'elapsed_ms':round((time.monotonic()-t)*1000),'exit_code':None}; return process
            time.sleep(.05)
        result['phases'][phase]={'ready':False,'elapsed_ms':round((time.monotonic()-t)*1000),'exit_code':process.poll()}
        raise RuntimeError(phase+'_not_ready')
    def run(d,p,sub):
        return subprocess.run(command(d,p,sub,True),cwd=lab,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    def status(phase,d,p):
        r=run(d,p,'status')
        try: ok=r.returncode==0 and json.loads(r.stdout).get('ok') is True
        except (ValueError,AttributeError):ok=False
        result['status_checks'][phase]={'ok':ok,'exit_code':r.returncode}
        if not ok:raise RuntimeError(phase+'_status_failed')
    try:
        ports=reserve()
        primary=lab/'primary'; independent=lab/'independent'
        first=start('primary',primary,ports[:4])
        for sub in ('serve','init','mcp-stdio'):
            t=time.monotonic()
            try:
                r=run(primary,ports[4:8],sub)
                recognized=b'local PeerPact replica already open' in (r.stdout+r.stderr)
                ok=r.returncode!=0 and recognized
                result['refusals'][sub]={'ok':ok,'exit_code':r.returncode,'expected_diagnostic':recognized,'elapsed_ms':round((time.monotonic()-t)*1000)}
            except subprocess.TimeoutExpired:
                result['refusals'][sub]={'ok':False,'timeout':True}; ok=False
            if not ok:raise RuntimeError(sub+'_writer_fence_failed')
        status('primary',primary,ports[:4])
        start('independent',independent,ports[4:8]);status('independent',independent,ports[4:8])
        first.kill();first.wait(timeout=3)
        start('restarted',primary,ports[8:]);status('restarted',primary,ports[8:])
    except RuntimeError as e:result['failure']=str(e)
    except (OSError,subprocess.TimeoutExpired) as e:result['failure']=type(e).__name__
    finally:
        for p in reversed(processes):
            if p.poll() is None:p.kill()
            p.wait(timeout=3)
        result['remaining_children']=sum(p.poll() is None for p in processes)
        result['ports_released']=all(not tcp(p) for p in ports)
        shutil.rmtree(lab)
        result['lab_removed']=not lab.exists()
    result['pass']=result['failure'] is None and len(result['phases'])==3 and len(result['refusals'])==3 and len(result['status_checks'])==3 and result['remaining_children']==0 and result['ports_released'] and result['lab_removed']
    return result
if __name__=='__main__':
    n=int(sys.argv[1]) if len(sys.argv)>1 else 1
    cases=[]
    for i in range(1,n+1):
        r=diagnostic(i);cases.append(r);print(json.dumps(r,sort_keys=True),flush=True)
    report={'source_sha':'eeb99f21b6096bf98f00ba4cb87204c045728168','tree':'ad44ec872d4c95d4e77125928632dd081dc88412','node_sha256':EXPECTED,'scope':'same-host release artifact diagnostic; not Rust QA05 replay','cases':cases}
    (ROOT/'writer-diagnostic-result.json').write_text(json.dumps(report,indent=2)+'\n')
    sys.exit(0 if all(c['pass'] for c in cases) else 1)
