from __future__ import annotations
import base64, hashlib, hmac, json, re, tomllib
from pathlib import Path
from typing import Any

SCHEMA="DependencyProof/1"
SBOM_SCHEMA="DependencyProofSBOM/1"
HEX=re.compile(r"^[0-9a-fA-F]+$")
class DependencyProofError(ValueError): pass
class LockfileError(DependencyProofError): pass
class SBOMError(DependencyProofError): pass
class ChainError(DependencyProofError): pass

def canonical(v:Any)->str:
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest_bytes(data:bytes,algorithm="sha256")->str:
    try: h=hashlib.new(algorithm)
    except ValueError as e: raise DependencyProofError("unsupported hash algorithm") from e
    h.update(data); return h.hexdigest()
def digest_text(text:str)->str: return digest_bytes(text.encode("utf-8"))
def normalize_name(name:str)->str:
    return re.sub(r"[-_.]+","-",str(name)).lower()
def identity(pkg:dict)->str:
    return normalize_name(pkg.get("name",""))+"@"+str(pkg.get("version",""))
def redact(value:Any)->Any:
    if isinstance(value,dict):
        out={}
        for k,v in value.items():
            if re.search(r"(?i)(token|secret|password|credential|private.?key|api.?key|authorization)",str(k)):
                out[k]="[REDACTED]"
            elif re.search(r"(?i)(url|resolved|source_url|repository)",str(k)):
                out[k]="[REDACTED-URL]" if isinstance(v,str) and re.match(r"(?i)^(https?|git\+|ssh:)",v) else redact(v)
            else: out[k]=redact(v)
        return out
    if isinstance(value,list): return [redact(x) for x in value]
    if isinstance(value,str):
        value=re.sub(r"(?i)(https?|git\+ssh|git\+https)://[^\s\"']+","[REDACTED-URL]",value)
        value=re.sub(r"(?i)(token|password|secret|api[_-]?key)=([^&\s]+)",r"\1=[REDACTED]",value)
    return value
def _hash_list(values)->list[dict]:
    out=[]
    if not isinstance(values,list): return out
    for value in values:
        if not isinstance(value,str): continue
        if "://" in value or value.startswith("git+"): continue
        if "=" in value:
            alg, val=value.split("=",1)
            sizes={"sha1":20,"sha256":32,"sha384":48,"sha512":64}
            if alg.lower() in sizes and HEX.fullmatch(val) and len(val)==sizes[alg.lower()]*2:
                out.append({"algorithm":alg.lower(),"digest":val.lower()})
        elif value.startswith("sha256:") and HEX.fullmatch(value[7:]) and len(value[7:])==64:
            out.append({"algorithm":"sha256","digest":value[7:].lower()})
    return sorted(out,key=lambda x:(x["algorithm"],x["digest"]))
def _sri(value)->list[dict]:
    out=[]
    if not isinstance(value,str): return out
    for token in value.split():
        if "-" not in token: continue
        alg,b64=token.split("-",1)
        if alg not in {"sha256","sha384","sha512"}: continue
        try: raw=base64.b64decode(b64,validate=True)
        except Exception: continue
        expected={"sha256":32,"sha384":48,"sha512":64}[alg]
        if len(raw)==expected: out.append({"algorithm":alg,"digest":raw.hex()})
    return out
def _pkg(name,version,source="lockfile",hashes=None,license_value=None,git=False,url=False,pinned=True,metadata=None):
    if not isinstance(name,str) or not name.strip(): raise LockfileError("dependency name missing")
    if version is None: version=""
    version=str(version).strip()
    return {"name":name,"normalized_name":normalize_name(name),"version":version,
      "source":source,"pinned":bool(pinned and version and version not in {"*","latest"}),
      "floating":not bool(pinned and version and version not in {"*","latest"}),
      "git_dependency":bool(git),"url_dependency":bool(url),
      "hashes":hashes or [],"license":license_value if isinstance(license_value,str) else None,
      "license_evidence":"DECLARED" if isinstance(license_value,str) and license_value else "NOT_PROVIDED",
      "metadata":metadata or {}}
def parse_requirements(text:str)->dict:
    packages=[]; ignored=[]
    for n,raw in enumerate(text.splitlines(),1):
        line=raw.strip()
        if not line or line.startswith("#"): continue
        if line.startswith(("-r ","--requirement ","-c ","--constraint ","-e ","--editable ")):
            ignored.append({"line":n,"reason":"nested/editable requirement directive unsupported"}); continue
        line=re.split(r"\s+#",line,maxsplit=1)[0].strip()
        if line.startswith("--"): ignored.append({"line":n,"reason":"global pip option"}); continue
        hashes=re.findall(r"--hash=(sha(?:256|384|512):[0-9a-fA-F]+)",line)
        clean=re.sub(r"\s+--hash=[^\s]+","",line)
        req,_,marker=clean.partition(";"); req=req.strip()
        direct=re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*@\s*(\S+)$",req)
        if direct:
            name,url=direct.groups()
            packages.append(_pkg(name,"DIRECT-URL","requirements.txt",_hash_list(hashes),git=url.startswith("git+"),url=True,pinned=False,metadata={"line":n,"marker":marker.strip(),"source_reference_present":True})); continue
        m=re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$",req)
        if not m: raise LockfileError("malformed requirements line "+str(n))
        name,spec=m.groups()
        exact=re.fullmatch(r"==\s*([A-Za-z0-9_.+!-]+)",spec.strip())
        version=exact.group(1) if exact else spec.strip() or ""
        pinned=bool(exact)
        packages.append(_pkg(name,version,"requirements.txt",_hash_list(hashes),pinned=pinned,metadata={"line":n,"specifier":spec.strip(),"marker":marker.strip()}))
    return {"format":"requirements.txt","packages":packages,"ignored":ignored}
def parse_poetry_lock(text:str)->dict:
    try: data=tomllib.loads(text)
    except tomllib.TOMLDecodeError as e: raise LockfileError("malformed poetry.lock TOML") from e
    packages=[]
    for p in data.get("package",[]):
        source=p.get("source") or {}
        stype=source.get("type","")
        url=source.get("url","")
        git=stype=="git" or bool(p.get("source",{}).get("reference") and "git" in str(p.get("source",{}).get("type","")))
        hashes=[]
        for f in p.get("files",[]) or []:
            h=f.get("hash","") if isinstance(f,dict) else ""
            if h.startswith("sha256:"): hashes.extend(_hash_list([h]))
        lic=p.get("license")
        packages.append(_pkg(p.get("name"),p.get("version"),"poetry.lock",hashes,lic,git=git,url=bool(url and not git),metadata={"category":p.get("category"),"source_type":stype,"source_reference_present":bool(source.get("reference"))}))
    return {"format":"poetry.lock","packages":packages,"ignored":[]}
def parse_pipfile_lock(text:str)->dict:
    try: data=json.loads(text)
    except json.JSONDecodeError as e: raise LockfileError("malformed Pipfile.lock JSON") from e
    packages=[]
    for section in ("default","develop"):
        entries=data.get(section,{})
        if not isinstance(entries,dict): raise LockfileError("Pipfile.lock section must be an object")
        for name,p in entries.items():
            if not isinstance(p,dict): raise LockfileError("invalid Pipfile.lock package")
            version=str(p.get("version",""))
            pinned=bool(re.fullmatch(r"==[^*]+",version))
            packages.append(_pkg(name,version,"Pipfile.lock",_hash_list(p.get("hashes",[])),p.get("license"),
                git=bool(p.get("git")),url=bool(p.get("file") or p.get("path")),pinned=pinned,
                metadata={"section":section,"markers":p.get("markers")}))
    return {"format":"Pipfile.lock","packages":packages,"ignored":[]}
def _npm_package(name:str,p:dict,source:str)->dict:
    version=p.get("version","")
    resolved=p.get("resolved","")
    integrity=_sri(p.get("integrity"))
    git=bool(re.search(r"(?i)(git\+|github:|gitlab:|bitbucket:)",str(resolved)))
    url=bool(resolved and re.match(r"(?i)^(file:|link:)",str(resolved)))
    lic=p.get("license") if isinstance(p.get("license"),str) else None
    return _pkg(name,version,source,integrity,lic,git=git,url=url,pinned=bool(version),metadata={"resolved_present":bool(resolved),"resolved_remote":bool(re.match(r"(?i)^https?://",str(resolved))),"dev":p.get("dev") is True,"optional":p.get("optional") is True})
def parse_package_lock(text:str)->dict:
    try: data=json.loads(text)
    except json.JSONDecodeError as e: raise LockfileError("malformed package-lock JSON") from e
    if not isinstance(data,dict): raise LockfileError("package-lock root must be an object")
    packages=[]
    if isinstance(data.get("packages"),dict):
        root=data["packages"].get("",{})
        root_specs={}
        if isinstance(root,dict):
            for section in ("dependencies","devDependencies","optionalDependencies"):
                if isinstance(root.get(section),dict): root_specs.update(root[section])
        for path,p in data["packages"].items():
            if not path or not isinstance(p,dict): continue
            name=p.get("name")
            if not name:
                parts=path.split("node_modules/")
                name=parts[-1] if len(parts)>1 else path
            item=_npm_package(str(name),p,"package-lock.json")
            spec=str(root_specs.get(str(name),""))
            if spec.startswith(("git+","github:","gitlab:","bitbucket:")): item["git_dependency"]=True
            elif re.match(r"(?i)^(https?|file:)",spec): item["url_dependency"]=True
            packages.append(item)
    elif isinstance(data.get("dependencies"),dict):
        def walk(items,prefix=""):
            for name,p in items.items():
                if not isinstance(p,dict): raise LockfileError("invalid nested package-lock dependency")
                packages.append(_npm_package(name,p,"package-lock.json"))
                if isinstance(p.get("dependencies"),dict): walk(p["dependencies"],prefix+name+"/")
        walk(data["dependencies"])
    else: raise LockfileError("package-lock has no packages or dependencies map")
    return {"format":"package-lock.json","packages":packages,"ignored":[]}
def parse_yarn_lock(text:str)->dict:
    packages=[]; current=None; fields={}
    def flush():
        if current is None: return
        name=None
        for selector in current.split(","):
            selector=selector.strip().strip('"').strip("'")
            if not selector: continue
            # Yarn selectors commonly look like package@^1.0 or @scope/name@^1.
            idx=selector.rfind("@")
            if idx>0:
                candidate=selector[:idx]
                if candidate: name=candidate
        if not name: raise LockfileError("cannot determine package name in yarn.lock selector")
        version=fields.get("version","")
        resolved=fields.get("resolved","")
        hashes=_sri(fields.get("integrity",""))
        git=bool(re.search(r"(?i)(git\+|github\.com[:/])",resolved))
        url=bool(re.match(r"(?i)^https?://",current))
        selector_url=bool(re.search(r"@(?:https?|file):",current,re.I))
        packages.append(_pkg(name,version,"yarn.lock",hashes,fields.get("license"),git=git,url=url or selector_url,pinned=bool(version),metadata={"resolved_present":bool(resolved)}))
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"): continue
        if not line.startswith((" ","\t")) and line.rstrip().endswith(":"):
            flush(); current=line.rstrip()[:-1]; fields={}; continue
        m=re.match(r"^\s+(version|resolved|integrity|license)\s+(.+?)\s*$",line)
        if m and current is not None:
            fields[m.group(1)]=m.group(2).strip().strip('"').strip("'")
    flush()
    if not packages: raise LockfileError("no yarn.lock dependency blocks found")
    return {"format":"yarn.lock","packages":packages,"ignored":[]}
def parse_lockfile(path:str|Path)->dict:
    p=Path(path); text=p.read_text(encoding="utf-8")
    name=p.name.lower()
    if name=="requirements.txt" or name.endswith(".requirements.txt"): return parse_requirements(text)
    if name=="poetry.lock": return parse_poetry_lock(text)
    if name=="pipfile.lock": return parse_pipfile_lock(text)
    if name in {"package-lock.json","npm-shrinkwrap.json"}: return parse_package_lock(text)
    if name=="yarn.lock": return parse_yarn_lock(text)
    raise LockfileError("unsupported lockfile name: "+p.name)
def detect_conflicts(packages:list[dict])->dict:
    grouped={}
    for p in packages: grouped.setdefault(normalize_name(p.get("name","")),[]).append(str(p.get("version","")))
    conflicts=[]; duplicates=[]
    for name,versions in sorted(grouped.items()):
        uniq=sorted(set(versions))
        if len(versions)>1 and len(uniq)==1: duplicates.append({"name":name,"version":uniq[0],"count":len(versions)})
        if len(uniq)>1: conflicts.append({"name":name,"versions":uniq})
    return {"conflicts":conflicts,"duplicates":duplicates,"conflict_count":len(conflicts),"duplicate_count":len(duplicates)}
def generate_sbom(parsed:dict,project_name="local-project",lockfile_sha256=None)->dict:
    if not isinstance(parsed,dict) or not isinstance(parsed.get("packages"),list): raise SBOMError("parsed lockfile package list required")
    components=[]
    for p in parsed["packages"]:
        hashes=p.get("hashes",[])
        components.append({"type":"library","name":p["name"],"normalized_name":normalize_name(p["name"]),
            "version":p.get("version",""),"purl":f"pkg:generic/{normalize_name(p['name'])}@{p.get('version','')}",
            "source_lockfile":p.get("source",parsed.get("format","unknown")),"hashes":hashes,
            "license":p.get("license"),"license_evidence":p.get("license_evidence","NOT_PROVIDED"),
            "pinned":p.get("pinned") is True,"floating":p.get("floating") is True,
            "git_dependency":p.get("git_dependency") is True,"url_dependency":p.get("url_dependency") is True,
            "metadata":p.get("metadata",{})})
    sbom={"schema":SBOM_SCHEMA,"project":{"name":project_name},"source":{"lockfile_format":parsed.get("format","unknown"),"sha256":lockfile_sha256},
          "components":components,"analysis":detect_conflicts(components)}
    sbom["content_sha256"]=digest_text(canonical({k:v for k,v in sbom.items() if k!="content_sha256"}))
    return sbom
def validate_sbom(sbom:dict)->dict:
    if not isinstance(sbom,dict) or sbom.get("schema")!=SBOM_SCHEMA: raise SBOMError("unsupported SBOM schema")
    comps=sbom.get("components")
    if not isinstance(comps,list): raise SBOMError("SBOM components must be a list")
    seen=set()
    for c in comps:
        if not isinstance(c,dict) or not isinstance(c.get("name"),str) or not c["name"] or not isinstance(c.get("version"),str):
            raise SBOMError("malformed SBOM component")
        for h in c.get("hashes",[]):
            if not isinstance(h,dict) or h.get("algorithm") not in {"sha1","sha256","sha384","sha512"} or not HEX.fullmatch(str(h.get("digest",""))):
                raise SBOMError("malformed component hash")
    body={k:v for k,v in sbom.items() if k!="content_sha256"}
    expected=digest_text(canonical(body))
    if not hmac.compare_digest(str(sbom.get("content_sha256","")),expected): raise SBOMError("SBOM content digest mismatch")
    return {"valid":True,"component_count":len(comps),"sha256":expected}
def compare_sboms(before:dict,after:dict)->dict:
    validate_sbom(before); validate_sbom(after)
    def index(s): return {normalize_name(c["name"]):c for c in s["components"]}
    a,b=index(before),index(after); added=[]; removed=[]; drift=[]
    for n in sorted(b.keys()-a.keys()): added.append({"name":b[n]["name"],"version":b[n]["version"]})
    for n in sorted(a.keys()-b.keys()): removed.append({"name":a[n]["name"],"version":a[n]["version"]})
    for n in sorted(a.keys()&b.keys()):
        if a[n]["version"]!=b[n]["version"]: drift.append({"name":a[n]["name"],"before":a[n]["version"],"after":b[n]["version"]})
    return {"changed":bool(added or removed or drift),"added":added,"removed":removed,"version_drift":drift}
def _version_tuple(v:str):
    nums=re.findall(r"\d+",str(v))
    return tuple(int(x) for x in nums[:8]) if nums else ()
def _advisory_matches(version:str,adv:dict)->bool:
    exact=adv.get("affected_versions",[])
    if isinstance(exact,list) and version in exact: return True
    introduced=adv.get("introduced"); fixed=adv.get("fixed")
    current=_version_tuple(version)
    if introduced and current and current < _version_tuple(introduced): return False
    if fixed and current and current >= _version_tuple(fixed): return False
    return bool(introduced or fixed)
def evaluate_advisories(sbom:dict,advisories:dict)->dict:
    validate_sbom(sbom)
    if not isinstance(advisories,dict) or advisories.get("schema")!="DependencyProofAdvisories/1" or not isinstance(advisories.get("advisories"),list):
        raise DependencyProofError("malformed local advisory database")
    hits=[]
    byname={}
    for a in advisories["advisories"]:
        if not isinstance(a,dict) or not isinstance(a.get("package"),str): raise DependencyProofError("malformed advisory entry")
        byname.setdefault(normalize_name(a["package"]),[]).append(a)
    for c in sbom["components"]:
        for a in byname.get(normalize_name(c["name"]),[]):
            if _advisory_matches(c["version"],a):
                hits.append({"package":c["name"],"version":c["version"],"advisory_id":a.get("id","UNSPECIFIED"),"severity":a.get("severity","UNKNOWN"),"source":a.get("source","LOCAL_FIXTURE")})
    return {"advisory_hits":hits,"hit_count":len(hits),"source":"LOCAL_ADVISORY_DATA_ONLY"}
def verify_artifact_hashes(sbom:dict,observed:dict)->dict:
    validate_sbom(sbom)
    if not isinstance(observed,dict): raise DependencyProofError("observed hashes must be an object")
    results=[]
    for c in sbom["components"]:
        key=identity(c); actual=observed.get(key)
        for expected in c.get("hashes",[]):
            alg=expected["algorithm"]; got=actual.get(alg) if isinstance(actual,dict) else None
            results.append({"dependency":key,"algorithm":alg,"status":"MISSING_OBSERVATION" if got is None else ("PASS" if str(got).lower()==expected["digest"].lower() else "MISMATCH")})
    return {"results":results,"mismatch_count":sum(x["status"]=="MISMATCH" for x in results),"missing_count":sum(x["status"]=="MISSING_OBSERVATION" for x in results)}
def policy_check(sbom:dict,policy:dict|None=None)->dict:
    validate_sbom(sbom); policy=policy if isinstance(policy,dict) else {}
    violations=[]
    for c in sbom["components"]:
        if policy.get("require_pinned",True) and not c.get("pinned"): violations.append({"code":"UNPINNED_OR_FLOATING","dependency":identity(c)})
        if policy.get("block_git",True) and c.get("git_dependency"): violations.append({"code":"GIT_DEPENDENCY","dependency":identity(c)})
        if policy.get("block_url",True) and c.get("url_dependency"): violations.append({"code":"URL_DEPENDENCY","dependency":identity(c)})
        if policy.get("require_hash",False) and not c.get("hashes"): violations.append({"code":"HASH_MISSING","dependency":identity(c)})
        if policy.get("require_license_evidence",False) and c.get("license_evidence")!="DECLARED": violations.append({"code":"LICENSE_EVIDENCE_MISSING","dependency":identity(c)})
    conflicts=detect_conflicts(sbom["components"])
    for x in conflicts["conflicts"]: violations.append({"code":"CONFLICTING_VERSIONS","dependency":x["name"],"versions":x["versions"]})
    return {"decision":"PASS" if not violations else "BLOCKED","violations":violations,"conflicts":conflicts}
def ingest_apkproof_report(report:dict)->dict:
    if not isinstance(report,dict): raise DependencyProofError("ApkProof report must be an object")
    sha=report.get("sha256")
    if not isinstance(sha,str) or not re.fullmatch(r"[0-9a-fA-F]{64}",sha): raise DependencyProofError("ApkProof report SHA-256 missing or malformed")
    manifest=report.get("manifest") if isinstance(report.get("manifest"),dict) else {}
    return {"kind":"APKPROOF_REFERENCE","evidence_sha256":sha.lower(),"package":manifest.get("package"),"dependency_coverage":"NOT_PROVIDED_BY_APKPROOF"}
def ingest_signproof_verdict(verdict:dict)->dict:
    if not isinstance(verdict,dict) or verdict.get("schema")!="SignProofVerdict/1": raise DependencyProofError("invalid SignProof verdict")
    h=verdict.get("evidence_sha256")
    if not isinstance(h,str) or not re.fullmatch(r"[0-9a-fA-F]{64}",h): raise DependencyProofError("SignProof evidence digest missing")
    return {"kind":"SIGNPROOF_REFERENCE","evidence_sha256":h.lower(),"decision":verdict.get("decision"),"dependency_coverage":"NOT_PROVIDED_BY_SIGNPROOF"}
def evidence_report(sbom:dict,policy:dict,advisories:dict|None=None,related:list|None=None)->dict:
    validate_sbom(sbom)
    report={"schema":SCHEMA,"sbom":sbom,"policy":policy_check(sbom,policy),
      "advisory_results":evaluate_advisories(sbom,advisories) if advisories is not None else {"source":"NOT_SUPPLIED","hit_count":None},
      "related_evidence":related or []}
    report=redact(report)
    report["report_sha256"]=digest_text(canonical(report))
    return report
def verify_report(report:dict)->bool:
    if not isinstance(report,dict) or report.get("schema")!=SCHEMA: return False
    body={k:v for k,v in report.items() if k!="report_sha256"}
    return hmac.compare_digest(str(report.get("report_sha256","")),digest_text(canonical(redact(body))))
def audit_report(report:dict,path:str|Path)->dict:
    if not verify_report(report): raise SBOMError("evidence report digest invalid")
    return AuditLog(path).append({"event":"DEPENDENCY_EVIDENCE_REPORT","report_sha256":report["report_sha256"],"report":redact(report)})
def verify_audit_chain(lines:list[str])->dict:
    prev="0"*64
    for n,line in enumerate(lines,1):
        try: row=json.loads(line)
        except Exception as e: raise ChainError("invalid audit JSON line "+str(n)) from e
        if row.get("seq")!=n or row.get("prev_hash")!=prev: raise ChainError("audit sequence/previous hash mismatch at "+str(n))
        expected=digest_text(prev+canonical({k:v for k,v in row.items() if k!="hash"}))
        if not hmac.compare_digest(str(row.get("hash","")),expected): raise ChainError("audit hash mismatch at "+str(n))
        prev=row["hash"]
    return {"valid":True,"entries":len(lines),"last_hash":prev}
class AuditLog:
    def __init__(self,path): self.path=Path(path)
    def append(self,event):
        lines=self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        chain=verify_audit_chain(lines); row={"seq":len(lines)+1,"prev_hash":chain["last_hash"],"event":redact(event)}
        row["hash"]=digest_text(row["prev_hash"]+canonical(row)); self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.path.open("a",encoding="utf-8") as f: f.write(canonical(row)+"\n")
        return {"seq":row["seq"],"hash":row["hash"]}
    def verify(self): return verify_audit_chain(self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else [])
