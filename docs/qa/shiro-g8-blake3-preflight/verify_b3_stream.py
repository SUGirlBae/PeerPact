"""Offline G8 checksum-tool rehearsal; no PeerPact or network transfers."""
import argparse, hashlib, json, pathlib, resource, subprocess, time
parser=argparse.ArgumentParser()
parser.add_argument("--binary",required=True,type=pathlib.Path)
parser.add_argument("--vectors",required=True,type=pathlib.Path)
parser.add_argument("--output",required=True,type=pathlib.Path)
a=parser.parse_args()
binary=a.binary.resolve(strict=True)
vectors=json.loads(a.vectors.read_bytes())["cases"]
assert len(vectors)==35
pattern=bytes(range(251))
def hash_input(buf,mode):
    r=subprocess.run([binary,mode,"-"],input=buf,stdout=subprocess.PIPE,check=True,timeout=30)
    h,n=r.stdout.decode().split()
    assert int(n)==len(buf)
    return h
cases=[]
for v in vectors:
    n=v["input_len"]
    data=(pattern*((n+250)//251))[:n]
    for mode in ("64k","1m"): assert hash_input(data,mode)==v["hash"][:64]
cases.append({"label":"official_unkeyed_vectors_two_buffer_sizes","pass":True,"vectors":len(vectors),"checks":len(vectors)*2})
for mib,want in [(16,"869b1292c8bed5bdb2e0075e0c50ccf8b24b33a0f81071c86206bd8fdb269579"),(64,"6837ea41ffe5fe2612df38ae49ca6e52341714f1a117d98ae400e4ac7885701d")]:
    n=mib*1024**2
    data=(pattern*((n+250)//251))[:n]
    for mode in ("64k","1m"): assert hash_input(data,mode)==want
    cases.append({"label":f"prior_G8_regenerated_{mib}MiB_source","pass":True,"checks":2,"blake3":want})
del data
size=2*1024**3
runs=[]
for mode in ("64k","1m"):
    start=time.monotonic()
    prod=subprocess.Popen(["head","-c",str(size),"/dev/zero"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    con=None
    try:
        con=subprocess.Popen([binary,mode,"-"],stdin=prod.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        prod.stdout.close()
        out,err=con.communicate(timeout=75)
        prod.wait(timeout=5)
        assert con.returncode==prod.returncode==0
        h,n=out.decode().split()
        assert int(n)==size and len(h)==64
        runs.append({"buffer":mode,"bytes":int(n),"blake3":h,"elapsed_s":round(time.monotonic()-start,3),"max_child_rss_kib":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss})
    finally:
        for p in (con,prod):
            if p is not None and p.poll() is None:p.kill();p.wait()
assert runs[0]["blake3"]==runs[1]["blake3"]
r={"scope":"independent offline portable C BLAKE3 preflight; regenerated source only, no PeerPact transfer","upstream_commit":"df610ddc3b93841ffc59a87e3da659a15910eb46","binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),"implementation":"official portable C, unkeyed BLAKE3 32 bytes","cases":cases,"two_gib_zero_stream_hash_only":runs,"full_transfer_not_run":True,"all_checks_pass":True}
with a.output.open("x",encoding="utf-8") as f: json.dump(r,f,indent=2);f.write("\n")
print(json.dumps(r,indent=2))
