import test from 'node:test';
import assert from 'node:assert/strict';
import {proxyRelay} from './worker.mjs';
const env={RELAY_UPSTREAM:'https://relay.example.org'};
const base='https://proxy.example.org';
const request=(path,init={})=>new Request(base+path,init);
const noFetch=()=>assert.fail('unexpected upstream request');
test('only real relay routes and methods',async()=>{
  for(const [path,method] of [['/health','GET'],['/v1/relay/register','POST'],['/v1/relay/submit','POST'],['/v1/relay/ack','POST'],['/v1/relay/drain','GET']]){
    const result=await proxyRelay(request(path,{method,body:method==='POST'?'{}':undefined}),env,async(url,opts)=>{
      assert.equal(url,env.RELAY_UPSTREAM+path);assert.equal(opts.method,method);
      assert.equal(opts.redirect,'manual');assert.equal(opts.cache,'no-store');
      return new Response('ok');
    });
    assert.equal(result.status,200);assert.equal(await result.text(),'ok');
  }
  for(const path of ['/admin','/v1/relay/unknown','/v1/tools','//evil.org/v1/relay/register','/v1/relay/%73ubmit','/health/'])
    assert.equal((await proxyRelay(request(path),env,noFetch)).status,404);
  assert.equal((await proxyRelay(request('/v1/relay/register'),env,noFetch)).status,405);
  assert.equal((await proxyRelay(new Request('http://proxy.example.org/health'),env,noFetch)).status,400);
});
test('reject non-HTTPS/configured private literals, loop and URL credentials',async()=>{
  for(const origin of [undefined,'http://relay.example.org','https://127.0.0.1','https://[::1]','https://relay.local','https://user:pass@relay.example.org','https://relay.example.org/private','https://relay.example.org:8443','https://relay.example.org?x=1','https://proxy.example.org'])
    assert.equal((await proxyRelay(request('/health'),{RELAY_UPSTREAM:origin},noFetch)).status,503);
});
test('preserve bytes and signed headers, strip spoofable headers and cookies',async()=>{
  const data='{"project_id":"demo","frame":"AA+/=="}';
  const res=await proxyRelay(request('/v1/relay/submit',{method:'POST',body:data,headers:{authorization:'Bearer mock','x-peerpact-pubkey':'key','x-peerpact-ts':'1','x-peerpact-sig':'sig','content-type':'application/json',cookie:'no','x-forwarded-host':'bad','host':'bad','cf-access-client-secret':'no'}}),env,async(url,opts)=>{
    assert.equal(await new Response(opts.body).text(),data);
    for(const [k,v] of [['authorization','Bearer mock'],['x-peerpact-pubkey','key'],['x-peerpact-ts','1'],['x-peerpact-sig','sig'],['content-type','application/json']])assert.equal(opts.headers.get(k),v);
    for(const k of ['cookie','x-forwarded-host','host','cf-access-client-secret'])assert.equal(opts.headers.has(k),false);
    return new Response('forbidden',{status:403,headers:{'set-cookie':'unsafe','cache-control':'public'}});
  });
  assert.equal(res.status,403);assert.equal(await res.text(),'forbidden');assert.equal(res.headers.get('cache-control'),'no-store');assert.equal(res.headers.has('set-cookie'),false);
});
test('pass exact query and direct websocket response without consuming',async()=>{
  const result={status:101,webSocket:{mock:true}};
  const query='?project_id=hello%20world&peer=deadbeef&sig=abcdef';
  const res=await proxyRelay(request('/v1/relay/ws'+query,{headers:{upgrade:'websocket','sec-websocket-key':'mock','sec-websocket-version':'13'}}),env,async(url,opts)=>{
    assert.equal(url,env.RELAY_UPSTREAM+'/v1/relay/ws'+query);assert.equal(opts.headers.get('upgrade'),'websocket');
    return result;
  });
  assert.equal(res,result);
  assert.equal((await proxyRelay(request('/v1/relay/ws'),env,noFetch)).status,400);
  assert.equal((await proxyRelay(request('/health',{headers:{upgrade:'websocket'}}),env,noFetch)).status,400);
});
test('redirect and upstream failure fail closed without leaking origin',async()=>{
  assert.equal((await proxyRelay(request('/health'),env,async()=>new Response(null,{status:302,headers:{location:'https://evil.example.org/'}}))).status,502);
  const error=await proxyRelay(request('/health'),env,async()=>{throw new Error('secret upstream')});
  assert.equal(error.status,502);assert.equal(await error.text(),'Relay upstream unavailable');
});
