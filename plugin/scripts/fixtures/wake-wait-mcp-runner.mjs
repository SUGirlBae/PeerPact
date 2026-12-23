// Integration fixture only: one bounded tool call via real stdio child, then a
// second short call proving the committed notice is not replayed.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import readline from 'node:readline';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
const script=fileURLToPath(new URL('../wake-wait-mcp.mjs',import.meta.url));
const child=spawn(process.execPath,[script],{env:process.env,stdio:['pipe','pipe','pipe'],shell:false});
child.stderr.resume();
const lines=readline.createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
const send=(id,method,params)=>child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
let timer=setTimeout(()=>child.kill('SIGKILL'),15000);
try{
  send(1,'initialize',{protocolVersion:'2025-03-26',capabilities:{},clientInfo:{name:'synthetic-host',version:'1'}});
  const init=JSON.parse((await lines.next()).value);assert.equal(init.result.serverInfo.name,'peerpact-authorized-wait');
  child.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})+'\n');
  send(2,'tools/list',{});const tools=JSON.parse((await lines.next()).value);
  assert.deepEqual(tools.result.tools.map(t=>t.name),['wake_wait']);
  assert.deepEqual(Object.keys(tools.result.tools[0].inputSchema.properties),['timeout_s']);
  send(3,'tools/call',{name:'wake_wait',arguments:{timeout_s:5}});
  const answer=JSON.parse((await lines.next()).value);assert.equal(answer.id,3);
  const notice=JSON.parse(answer.result.content[0].text);
  assert.equal(notice.status,'notice');assert.deepEqual(Object.keys(notice).sort(),['messageId','projectId','projectionSeq','status']);
  assert.doesNotMatch(JSON.stringify(notice),/PRIVATE RAW/);
  send(4,'tools/call',{name:'wake_wait',arguments:{timeout_s:1}});
  const again=JSON.parse((await lines.next()).value);assert.deepEqual(JSON.parse(again.result.content[0].text),{status:'timeout'});
  console.log(JSON.stringify(notice));
}finally{
  clearTimeout(timer);const done=once(child,'exit');child.stdin.end();
  const kill=setTimeout(()=>child.kill('SIGTERM'),500);try{await done;}finally{clearTimeout(kill);}
}
