// Test-only trusted launcher: fixed in-repo mock process, not arbitrary command.
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {once} from 'node:events';
const fixture=fileURLToPath(new URL('./owned-acp-mock-child.mjs',import.meta.url));
export const mockLauncher=(mode='ok')=>{
  let owned;
  return {
    launchOwned:async({cwd})=>{
      owned=spawn(process.execPath,[fixture,mode],{cwd,env:{},stdio:['pipe','pipe','pipe'],shell:false,windowsHide:true});
      return {child:owned,terminate:async child=>{
        if(child.exitCode!==null||child.signalCode!==null)return;
        const exited=once(child,'exit');child.stdin.end();child.kill('SIGTERM');
        const timer=setTimeout(()=>child.kill('SIGKILL'),250);try{await exited;}finally{clearTimeout(timer);}
      }};
    },
    // This proof only identifies the exact synthetic fixture; it is not
    // a sandbox attestation and cannot authorize any real provider launcher.
    verifyEffectiveScope:async({phase,child})=>phase==='before-launch'||child===owned,
  };
};
