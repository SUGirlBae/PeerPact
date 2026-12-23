// Generic closed-beta limits. No user/account config or network entrypoint.
export const MAX_GRANT_MS=30*24*60*60*1000;
export const NODE_MINUTE=30,NODE_DAY=600,PROJECT_MINUTE=300,PROJECT_DAY=15000;
export function quotaNext(old,now,minuteMax,dayMax){
  if(!Number.isSafeInteger(now)||now<0)return null;
  const minute=Math.floor(now/60000),day=Math.floor(now/86400000);
  if(old){
    if(!['minute','minute_calls','day','day_calls'].every(k=>Number.isSafeInteger(old[k])&&old[k]>=0))return null;
    if(minute<old.minute||day<old.day)return null;
  }
  const m=old?.minute===minute?old.minute_calls:0,d=old?.day===day?old.day_calls:0;
  return m>=minuteMax||d>=dayMax?null:{minute,minute_calls:m+1,day,day_calls:d+1};
}

// Explicit operator lease opt-in. Keep the existing 15-minute default for
// static/legacy credentials, malformed values and non-lifecycle deployments.
export const DEFAULT_WS_LEASE_MS=15*60*1000,MAX_WS_LEASE_MS=60*60*1000;
export function wsLeaseMs(raw,renewableLifecycle){
  if(!renewableLifecycle||typeof raw!=='string'||!/^[1-9][0-9]{0,7}$/.test(raw))return DEFAULT_WS_LEASE_MS;
  const ms=Number(raw);
  if(!Number.isSafeInteger(ms)||ms<DEFAULT_WS_LEASE_MS||ms>MAX_WS_LEASE_MS)return DEFAULT_WS_LEASE_MS;
  return ms;
}
