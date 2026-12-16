import argparse,json
from pathlib import Path
from .core import *
def load(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def main():
 p=argparse.ArgumentParser(prog="dependencyproof",description="Offline lockfile/SBOM integrity and provenance verifier")
 s=p.add_subparsers(dest="cmd",required=True)
 a=s.add_parser("parse"); a.add_argument("lockfile"); a.add_argument("--out",default="parsed-lockfile.json")
 b=s.add_parser("sbom"); b.add_argument("lockfile"); b.add_argument("--project",default="local-project"); b.add_argument("--out",required=True)
 v=s.add_parser("validate-sbom"); v.add_argument("sbom")
 d=s.add_parser("diff"); d.add_argument("before"); d.add_argument("after")
 q=s.add_parser("policy"); q.add_argument("sbom"); q.add_argument("--policy")
 x=s.add_parser("advisories"); x.add_argument("sbom"); x.add_argument("advisories")
 h=s.add_parser("verify-hashes"); h.add_argument("sbom"); h.add_argument("observed")
 r=s.add_parser("report"); r.add_argument("sbom"); r.add_argument("--policy"); r.add_argument("--advisories"); r.add_argument("--out",required=True)
 z=s.add_parser("verify-report"); z.add_argument("report")
 i=s.add_parser("import-apkproof"); i.add_argument("report"); i.add_argument("--out",default="apkproof-reference.json")
 j=s.add_parser("import-signproof"); j.add_argument("verdict"); j.add_argument("--out",default="signproof-reference.json")
 c=s.add_parser("verify-audit"); c.add_argument("audit")
 ar=s.add_parser("audit-report"); ar.add_argument("report"); ar.add_argument("--audit",required=True)
 args=p.parse_args()
 try:
  if args.cmd=="parse":
   result=parse_lockfile(args.lockfile); Path(args.out).write_text(json.dumps(result,indent=2)+"\n"); print(json.dumps({"out":args.out,"format":result["format"],"packages":len(result["packages"]),"conflicts":detect_conflicts(result["packages"]) })); return 0
  if args.cmd=="sbom":
   parsed=parse_lockfile(args.lockfile); sb=generate_sbom(parsed,args.project,digest_bytes(Path(args.lockfile).read_bytes())); Path(args.out).write_text(json.dumps(sb,indent=2)+"\n"); print(json.dumps({"out":args.out,"components":len(sb["components"]),"sha256":sb["content_sha256"]})); return 0
  if args.cmd=="validate-sbom":
   print(json.dumps(validate_sbom(load(args.sbom)))); return 0
  if args.cmd=="diff":
   print(json.dumps(compare_sboms(load(args.before),load(args.after)),indent=2)); return 0
  if args.cmd=="policy":
   out=policy_check(load(args.sbom),load(args.policy) if args.policy else None); print(json.dumps(out,indent=2)); return 0 if out["decision"]=="PASS" else 2
  if args.cmd=="advisories":
   out=evaluate_advisories(load(args.sbom),load(args.advisories)); print(json.dumps(out,indent=2)); return 2 if out["hit_count"] else 0
  if args.cmd=="verify-hashes":
   out=verify_artifact_hashes(load(args.sbom),load(args.observed)); print(json.dumps(out,indent=2)); return 2 if out["mismatch_count"] or out["missing_count"] else 0
  if args.cmd=="report":
   sb=load(args.sbom); policy=load(args.policy) if args.policy else {}; adv=load(args.advisories) if args.advisories else None
   out=evidence_report(sb,policy,adv); Path(args.out).write_text(json.dumps(out,indent=2)+"\n"); print(json.dumps({"out":args.out,"verified":verify_report(out),"policy":out["policy"]["decision"]})); return 0
  if args.cmd=="verify-report":
   ok=verify_report(load(args.report)); print(json.dumps({"valid":ok})); return 0 if ok else 2
  if args.cmd=="import-apkproof":
   out=ingest_apkproof_report(load(args.report)); Path(args.out).write_text(json.dumps(out,indent=2)+"\n"); print(json.dumps(out)); return 0
  if args.cmd=="import-signproof":
   out=ingest_signproof_verdict(load(args.verdict)); Path(args.out).write_text(json.dumps(out,indent=2)+"\n"); print(json.dumps(out)); return 0
  if args.cmd=="verify-audit":
   print(json.dumps(verify_audit_chain(Path(args.audit).read_text().splitlines()),indent=2)); return 0
  if args.cmd=="audit-report":
   print(json.dumps(audit_report(load(args.report),args.audit),indent=2)); return 0
 except (DependencyProofError,OSError,ValueError,KeyError,TypeError) as e:
  print(json.dumps({"valid":False,"error":type(e).__name__,"message":str(e)})); return 2
if __name__=="__main__": raise SystemExit(main())
