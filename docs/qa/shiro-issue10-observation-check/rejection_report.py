"""Offline aggregate acceptance-field checker; does not execute or generate test cases.

The expected marker comes independently from the approved contract. The checker
does not verify runtime truth or imply that a test has been run.
"""
def verify_observation(expected_marker, observation):
    failures=[]
    def require(valid,label):
        if not valid:
            failures.append(label)
    if not isinstance(observation,dict):
        return {"fields_valid":False,"errors":["invalid_observation"]}
    require(isinstance(expected_marker,str) and bool(expected_marker),"expected_marker")
    code=observation.get("returncode")
    require(type(code) is int and code>0,"nonzero_normal_exit")
    result=observation.get("result")
    require(isinstance(result,dict) and result.get("code")==expected_marker,"exact_structured_marker")
    require(observation.get("semantic_diff")==[],"semantic_diff_not_empty_or_missing")
    require(observation.get("side_effects")==[],"side_effects_not_empty_or_missing")
    return {"fields_valid":not failures,"errors":failures}
