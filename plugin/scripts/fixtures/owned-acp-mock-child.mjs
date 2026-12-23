// Synthetic subprocess only. No model, fs authority or network. Logs methods
// (not prompts/content) to stderr for test diagnostics.
import readline from 'node:readline';
import assert from 'node:assert/strict';
let initialized=false,owned=false,prompts=0;
const mode=process.argv[2]||'ok';
const send=v=>process.stdout.write(JSON.stringify({jsonrpc:'2.0',...v})+'\n');
for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
  const v=JSON.parse(line);
  if(v.method==='initialize'){
    assert.equal(v.params.protocolVersion,1);assert.deepEqual(v.params.clientCapabilities,{fs:{readTextFile:false,writeTextFile:false},terminal:false});
    initialized=true;send({id:v.id,result:{protocolVersion:1,agentCapabilities:{},authMethods:[]}});
  }else if(v.method==='session/new'){
    assert.equal(initialized,true);assert.deepEqual(v.params.mcpServers,[]);owned=true;
    if(mode==='auth-required')send({id:v.id,error:{code:-32000,message:'Authentication required'}});else send({id:v.id,result:{sessionId:'owned-test-session'}});
  }else if(v.method==='session/prompt'){
    assert.equal(owned,true);assert.equal(++prompts,1);assert.equal(v.params.sessionId,'owned-test-session');
    const prompt=v.params.prompt[0].text;assert.match(prompt,/opaque notice only/);assert.doesNotMatch(prompt,/PRIVATE RAW|use secret credentials/);
    const ids=JSON.parse(prompt.split('\n').at(-1));assert.deepEqual(Object.keys(ids).sort(),mode==='managed'?['conversationId','messageId','projectId']:['messageId','projectId']);if(mode==='managed')assert.match(ids.conversationId,/^conv-v1-[a-f0-9]{32}$/);
    if(mode==='permission'){send({id:'permission1',method:'session/request_permission',params:{sessionId:'owned-test-session',options:[],toolCall:{toolCallId:'t1'}}});continue;}
    if(mode==='tool') {send({method:'session/update',params:{sessionId:'owned-test-session',update:{sessionUpdate:'tool_call',toolCallId:'t1'}}});continue;}
    if(mode==='hang')continue;
    send({method:'session/update',params:{sessionId:'owned-test-session',update:{sessionUpdate:'agent_message_chunk',content:{type:'text',text:'MOCK-ACK'}}}});
    send({id:v.id,result:{stopReason:'end_turn'}});
  }else if(v.method==='session/cancel'){break;}
  else if(v.id==='permission1'){assert.deepEqual(v.result,{outcome:{outcome:'cancelled'}});break;}
  else throw Error('unexpected method');
}
