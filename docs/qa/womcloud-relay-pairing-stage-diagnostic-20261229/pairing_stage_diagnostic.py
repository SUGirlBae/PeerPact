"""Focused diagnostic, not QA05 replacement. Uses pinned product and QA05 fixture; no guard trial."""
import asyncio, argparse, collections, hashlib, json, pathlib, tempfile, time
import run, membership_lab
from lab import Agent, file_hash, require
from preflight import save
from full import inventory
from source_gate import select,create_archive,unpack,unchanged
from rust_checks import build_membership_fixture
from pairs import execute,MEMBER

COMMIT='eeb99f21b6096bf98f00ba4cb87204c045728168'
TREE='ad44ec872d4c95d4e77125928632dd081dc88412'
HARNESS='474fc73529b1a2847f4b369e13b6d04791548472'
BASE_MANIFEST='83b9c262fe2316bd415afb10815bae0a46be939adad85505b424dfdd630b6c88'
ORIGINAL=run.eventually
CODES={'not_paired','path_escape','symlink_refused','lease_held','rate_limited','budget_exhausted','path_conflict','hash_mismatch','killed','version_unsupported','consent_required','peer_revoked'}
FIELDS=('recipient_board_persisted','recipient_other_applied','accepted_without_write','permanent_rejected','transient_deferred','resolution_unknown')

def count_codes(entries):
    out=collections.Counter()
    for entry in entries:
        for k,v in entry.get('pairing_error_codes',{}).items():
            if type(v) is int and v>=0:
                out[k if k in CODES else 'other']+=v
    return dict(sorted(out.items()))

class StageAgent(Agent):
    async def tool(self,name,**kwargs):
        if name!='pair_join':
            return await super().tool(name,**kwargs)
        start=time.monotonic_ns()
        self.join_observation={'invoked':True,'result':'UNKNOWN'}
        try:
            result=await super().tool(name,**kwargs)
            self.join_observation.update(result='returned',proof_queued=result.get('proof_queued') is True)
            return result
        except Exception:
            self.join_observation['result']='refused_or_unavailable'
            raise
        finally:
            self.join_observation['elapsed_ms']=(time.monotonic_ns()-start)//1000000


class Focused(membership_lab.MembershipScenario):
    agent_factory=StageAgent
    async def stage_snapshot(self):
        # The original host wait has already returned or raised; no reads
        # or extra network requests in the timed wait itself. No retries.
        snapshot={}
        for node in self.nodes:
            side={}
            if node.name=='B':
                side['join_observation']=getattr(node,'join_observation',{'invoked':False,'result':'UNKNOWN'})
            try:
                side['durable_rows']=node.rows("SELECT count(*) FROM peers WHERE project_id=? AND fingerprint=? AND trust_state IN ('pending','pinned')",(self.project,node.other.fp))[0][0]
                # On the isolated store, audit pair.host OK is from host_complete
                # after record_peer; denial may also come from host_pair_answer.
                action='pair.host' if node.name=='A' else 'pair.join'
                side['audit_counts']={r:node.rows("SELECT count(*) FROM audit_log WHERE action=? AND target=? AND result=?",(action,node.other.fp,r))[0][0] for r in ('ok','denied','error')}
                if node.name=='A':
                    side['persisted_host_request_nonempty']=node.rows("SELECT count(*) FROM local_device WHERE k=? AND length(v)>0",('pair.host_request.v1',))[0][0]
                    side['pairing_info_count']=node.rows("SELECT count(*) FROM telemetry_events WHERE project_id=? AND kind='pairing' AND severity='info'",(self.project,))[0][0]
            except Exception:
                side['store_observation']='UNAVAILABLE'
            try:
                data=(await node.api('/v1/connection/report?project_id='+self.project))['data']
                entries=[r for r in data.get('relay_inbound_evidence',[]) if r.get('project_id')==self.project]
                side['relay_resolution_counts']={k:sum(r[k] for r in entries if type(r.get(k)) is int and r[k]>=0) for k in FIELDS}
                side['pairing_error_counts']=count_codes(entries)
                side['relay_observation']='PROJECT_SCOPED_AGGREGATE'
            except Exception:
                side['relay_observation']='UNAVAILABLE'
            side['proof_receive_exact']='UNKNOWN'  # unmodified baseline has no exact proof-receive marker
            snapshot[node.name]=side
        return snapshot

    async def setup(self):
        phases=[]; self.report['pairing_diagnostic']={'phase_waits':phases}
        async def observed(test,label,budget_s=18):
            if label not in ('host relay registration','host did not finish pairing'):
                return await ORIGINAL(test,label,budget_s)
            polls=0; start=time.monotonic(); ok=False
            async def counted():
                nonlocal polls
                polls+=1; return await test()
            try:
                result=await ORIGINAL(counted,label,budget_s); ok=True; return result
            finally:
                phases.append({'phase':'host_ready' if label=='host relay registration' else 'host_peer_row','budget_s':budget_s,'elapsed_ms':round((time.monotonic()-start)*1000),'polls':polls,'ok':ok})
                if label=='host did not finish pairing':
                    # This executes before approve; on timeout the same original exception is re-raised.
                    self.report['pairing_diagnostic']['post_host_wait_before_approve']=await self.stage_snapshot()
        run.eventually=observed
        try:
            await super().setup()
            self.report['pairing_diagnostic']['setup_complete']=True
        except Exception:
            self.report['pairing_diagnostic']['setup_complete']=False
            raise
        finally:
            run.eventually=ORIGINAL
            # Snapshot only after original setup returns/raises, not during the timed wait.
            d=self.report['pairing_diagnostic']; nodes={}
            for n in self.nodes:
                o={'alive':bool(n.process and n.process.returncode is None)}
                try:
                    for state in ('pending','pinned'):
                        o[state]=n.rows('SELECT count(*) FROM peers WHERE project_id=? AND fingerprint=? AND trust_state=?',(self.project,n.other.fp,state))[0][0]
                    o['peer_total']=n.rows('SELECT count(*) FROM peers WHERE project_id=? AND fingerprint=?',(self.project,n.other.fp))[0][0]
                    o['outbox_count']=n.rows('SELECT count(*) FROM outbox WHERE project_id=? AND peer_fp=?',(self.project,n.other.fp))[0][0]
                except Exception as e:o['store_observation_error']=type(e).__name__
                for gname,g in [('server',n.server),('incoming',n.incoming)]:
                    o[gname]={'attempts':g.attempts,'errors':g.errors,'statuses':dict(sorted(collections.Counter(str(t.status) for t in g.transfers).items())),'active_clients':len(g.clients)}
                try:
                    data=(await n.api('/v1/connection/report?project_id='+self.project))['data']
                    relevant=[x for x in data.get('relays',[]) if x.get('project_id')==self.project and x.get('route')=='shared_relay']
                    o['relay_reports']=[{k:x[k] for k in ('drain_requests','failures') if type(x.get(k)) is int} | {'mode':x['mode'] if x.get('mode') in ('ws','wss','http_drain') else 'other'} for x in relevant]
                    fields=('recipient_board_persisted','recipient_other_applied','accepted_without_write','permanent_rejected','transient_deferred','resolution_unknown')
                    o['relay_inbound_counts']={k:sum(int(x.get(k,0)) for x in data.get('relay_inbound_evidence',[])) for k in fields}
                except Exception as e:o['relay_observation_error']=type(e).__name__
                nodes[n.name]=o
            d['nodes']=nodes
            if 'post_host_wait_before_approve' not in d:
                d['early_setup_exit_observation']=await self.stage_snapshot()
            try:
                # This state is from the fresh isolated relay only. Never emit keys or frames.
                raw=(self.root/'server-state'/'state.v1').read_bytes(); magic,checksum,payload=raw.split(b'\n',2)
                require(magic==b'PEERPACT-RELAY-STATE-V1' and len(checksum)==64,'relay state shape')
                v=json.loads(payload); mb={}
                for n in self.nodes:
                    k=[self.project,n.fp]; matched=[x for key,x in v.get('mailboxes',[]) if key==k]
                    counters={}
                    for field in ('watermarks','delivered'):
                        values=[x for key,x in v.get(field,[]) if key==k]
                        if len(values)==1 and type(values[0]) is int:counters[field]=values[0]
                    if len(matched)==1:
                        counters['queued_frames']=len(matched[0].get('frames',[])); counters['next_delivery_seq']=matched[0].get('next_delivery_seq')
                    mb[n.name]=counters
                d['relay_mailbox_counts_observed_not_attested']=mb
            except Exception as e:d['relay_snapshot_observation_error']=type(e).__name__
    async def run(self):
        await self.bootstrap()  # same fixture, setup and active control; never execute expired guard trial

async def sample(pkg,pin,helper,output,cycles):
    original=membership_lab.MembershipScenario; membership_lab.MembershipScenario=Focused
    try:
        for i in range(cycles):
            r=await execute(MEMBER,pkg[0],pkg[1],pin,fixture=('relay','expired',*helper))
            r['scope']='focused local pairing bootstrap, original expiry trial not executed; stage counters and post-wait snapshots, not QA05 acceptance'
            save(output/('cycle-%02d.json'%(i+1)),r)
            print('cycle',i+1,r['status'],'cleanup',r['cleanup'],'phase',r.get('pairing_diagnostic',{}).get('phase_waits'),flush=True)
            require(r['cleanup']=='PASS','diagnostic cleanup failed')
    finally:membership_lab.MembershipScenario=original

def main():
    p=argparse.ArgumentParser();p.add_argument('repo',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--cycles',type=int,default=8);a=p.parse_args();require(1<=a.cycles<=8,'bounded cycles')
    import subprocess
    require(subprocess.check_output(['git','-C',a.repo,'rev-parse','HEAD'],text=True).strip()==HARNESS,'harness mismatch')
    choice=select(a.repo,COMMIT,TREE,full=True)
    with tempfile.TemporaryDirectory(prefix='qa05-focused-pair-') as tmp:
        work=pathlib.Path(tmp).resolve(); create_archive(a.repo,COMMIT,work/'source.tar'); pin=unpack(work/'source.tar',work/'source',choice); pkg=inventory(work,pin,a.output)
        require(pkg[1]==BASE_MANIFEST,'diagnostic dev inventory differs from official')
        helper=build_membership_fixture(work);require(helper[1]=='7649b3fa306b4c961fc7af8a61626cdeb36ab7fe640b5b9ab8b331499a242d7e','fixture mismatch');print('inventory exact, fixture',helper[1],flush=True)
        asyncio.run(sample(pkg,pin,helper,a.output,a.cycles)); unchanged(work/'source',pin)
    print('build/lab removed',not pathlib.Path(tmp).exists(),flush=True)
if __name__=='__main__':main()
