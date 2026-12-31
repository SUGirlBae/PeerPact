"""Read-only semantic fingerprint of a disposable synthetic recovery target.
Never call on real replicas. No key extraction, row or digest publication.
"""
import hashlib,sqlite3,struct,pathlib
from contextlib import closing
def ident(x):return '"'+x.replace('"','""')+'"'
def frame(data):return struct.pack(">Q",len(data))+data
def value(x):
    if x is None:return b"N"
    if type(x) is int:return b"I"+struct.pack(">q",x)
    if type(x) is float:return b"F"+struct.pack(">d",x)
    if type(x) is str:return b"T"+frame(x.encode("utf-8"))
    if type(x) is bytes:return b"B"+frame(x)
    raise TypeError("unsupported SQLite value")
def rowhash(row):
    h=hashlib.sha256();h.update(struct.pack(">Q",len(row)))
    for x in row:h.update(frame(value(x)))
    return h.digest()
def open_readonly(path):
    db=sqlite3.connect(pathlib.Path(path).resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("pragma query_only=ON")
        db.execute("pragma trusted_schema=OFF")
        if db.execute("pragma query_only").fetchone()!=(1,) or db.execute("pragma trusted_schema").fetchone()!=(0,):
            raise RuntimeError("required read-only safety pragmas unavailable")
        return db
    except BaseException:
        db.close()
        raise
LOCAL_DEVICE_PROJECTION="""select k,case when
    substr(k,1,length('project_membership_authority.v1.')) = 'project_membership_authority.v1.' collate binary
    or substr(k,1,length('seq.')) = 'seq.' collate binary
    then v else null end from local_device"""
def fingerprint(path):
    p=pathlib.Path(path)
    if not p.is_file():return {"db_absent":True}
    result={}
    with closing(open_readonly(p)) as db:
        db.execute("BEGIN")
        schemas=db.execute("select type,name,tbl_name,sql from sqlite_schema order by type,name").fetchall()
        result["schema"]=hashlib.sha256(b"".join(rowhash(r) for r in schemas)).digest()
        for kind,name,_,_ in schemas:
            if kind!="table":continue
            # Preserve set of all keys, but never read unapproved local_device values.
            # Authority pin and seq are public/monotonic recovery metadata.
            if name=="local_device":
                sql=LOCAL_DEVICE_PROJECTION
            else:sql="select * from "+ident(name)
            rows=sorted(rowhash(r) for r in db.execute(sql))
            result["table:"+name]=hashlib.sha256(struct.pack(">Q",len(rows))+b"".join(rows)).digest()
        result["pragma:user_version"]=rowhash(db.execute("pragma user_version").fetchone())
        result["pragma:application_id"]=rowhash(db.execute("pragma application_id").fetchone())
    return result
def changed(before,after):
    return sorted(k for k in before.keys()|after.keys() if before.get(k)!=after.get(k))
