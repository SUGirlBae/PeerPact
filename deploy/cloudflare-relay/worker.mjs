// Relay-only facade. No mailbox state, keys, messages, or authentication bypass.
// Configure RELAY_UPSTREAM as a Worker secret containing a public HTTPS origin.
const routes = new Map([
  ['/health','GET'],
  ['/v1/relay/register','POST'], ['/v1/relay/submit','POST'],
  ['/v1/relay/drain','GET'], ['/v1/relay/ack','POST'], ['/v1/relay/ws','GET'],
]);
const passthrough = ['authorization','content-type','content-encoding','accept',
  'x-peerpact-pubkey','x-peerpact-ts','x-peerpact-sig',
  'upgrade','connection','sec-websocket-key','sec-websocket-version','sec-websocket-protocol','sec-websocket-extensions'];
const deny=(status,message)=>new Response(message,{status,headers:{'cache-control':'no-store','content-type':'text/plain; charset=utf-8'}});
function upstreamOrigin(value) {
  if(typeof value!=='string'||!value.startsWith('https://')||value!==value.trim())return null;
  try {
    const u=new URL(value);
    // A deployment-controlled public DNS name only; no userinfo, IP, nonstandard
    // port, URL path, fragment or query. Never use a request field as an origin.
    if(u.protocol!=='https:'||u.username||u.password||u.port||u.pathname!=='/'||u.search||u.hash||
      !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(u.hostname)||/^\d+(?:\.\d+){3}$/.test(u.hostname)||
      /\.(?:localhost|local|internal|lan|home|test|invalid|example)$/.test(u.hostname))return null;
    return u.origin;
  } catch{return null;}
}
export async function proxyRelay(request,env,upstreamFetch=fetch) {
  const incoming=new URL(request.url);
  if(incoming.protocol!=='https:')return deny(400,'HTTPS required');
  const method=routes.get(incoming.pathname);
  if(!method)return deny(404,'Not found');
  if(request.method!==method)return deny(405,'Method not allowed');
  const upgrade=(request.headers.get('upgrade')??'').toLowerCase()==='websocket';
  if(incoming.pathname==='/v1/relay/ws'?!upgrade:request.headers.has('upgrade'))return deny(400,'Invalid upgrade');
  if(incoming.search.length>4096)return deny(414,'Query too long');
  const origin=upstreamOrigin(env?.RELAY_UPSTREAM);
  if(!origin||origin===incoming.origin)return deny(503,'Relay upstream unavailable');
  const headers=new Headers();
  for(const name of passthrough)if(request.headers.has(name))headers.set(name,request.headers.get(name));
  if(!upgrade)for(const name of passthrough.filter(x=>x==='upgrade'||x==='connection'||x.startsWith('sec-websocket-')))headers.delete(name);
  // Do not forward cookies, CF Access credentials, spoofed proxy routing
  // headers, or Host. Keep the signed request body and query untouched.
  const target=origin+incoming.pathname+incoming.search;
  try{
    const response=await upstreamFetch(target,{method,headers,body:method==='POST'?request.body:undefined,redirect:'manual',cache:'no-store'});
    if(response.status>=300&&response.status<400)return deny(502,'Relay upstream redirect refused');
    // Return an untouched upgrade response (Cloudflare carries the WebSocket).
    if(response.status===101)return response;
    const resultHeaders=new Headers(response.headers);
    resultHeaders.set('cache-control','no-store');
    resultHeaders.delete('set-cookie');
    return new Response(response.body,{status:response.status,statusText:response.statusText,headers:resultHeaders});
  } catch{return deny(502,'Relay upstream unavailable');}
}
export default {fetch:proxyRelayEntry};
function proxyRelayEntry(request,env){return proxyRelay(request,env);}
