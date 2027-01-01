"""Synthetic input-only regression for W5 strict observation fields."""
from w5_guard import error_shape, check_negative
pairs=[('missing_pin','consent_required: restore_pin_missing: synthetic'),('wrong_pin','consent_required: restore_authority_mismatch: synthetic'),('wrong_expected_project','restore_project_mismatch: synthetic'),('invalid_record','hash_mismatch: restore_record_invalid: synthetic'),('stale_generation','version_unsupported: stale membership generation 1 below 2')]
checks=0
for label,msg in pairs:
 env={'ok':False,'error':{'code':'cli_error','message':msg}}
 shape=error_shape(1,env)
 assert check_negative(label,shape,[],[])['strong_pass']; checks+=1
 assert not check_negative(label,error_shape(2,env),[],[])['strong_pass']; checks+=1
 assert not check_negative(label,shape,['table:projects'],[])['strong_pass']; checks+=1
 assert not check_negative(label,shape,[],['persistent_path_added'])['strong_pass']; checks+=1
 for bad in ({'ok':True,'error':env['error']},{'ok':False,'error':{'code':'unknown','message':msg}},{'ok':False,'error':{'code':'cli_error','message':'unrelated: '+msg}}):
  assert not check_negative(label,error_shape(1,bad),[],[])['strong_pass'];checks+=1
assert not check_negative('stale_generation',error_shape(1,{'ok':False,'error':{'code':'cli_error','message':'version_unsupported: unrelated'}}),[],[])['strong_pass'];checks+=1
print('W5 adapter synthetic field self-tests:',checks)
