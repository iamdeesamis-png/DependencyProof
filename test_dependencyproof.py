import copy,json,random,re,subprocess,sys,tempfile,unittest
from pathlib import Path
from dependencyproof.core import *
ROOT=Path(__file__).parent
def load(p): return json.loads((ROOT/p).read_text())
def sbom_req():
 p=parse_requirements((ROOT/"fixtures/requirements.txt").read_text())
 return generate_sbom(p,"fixture",digest_bytes((ROOT/"fixtures/requirements.txt").read_bytes()))
def sbom_npm():
 p=parse_package_lock((ROOT/"fixtures/package-lock.json").read_text())
 return generate_sbom(p,"fixture","a"*64)
class DependencyProofTests(unittest.TestCase):
 def test_parse_requirements(self):
  p=parse_requirements((ROOT/"fixtures/requirements.txt").read_text())
  self.assertEqual(len(p["packages"]),4); self.assertEqual(p["packages"][0]["hashes"][0]["digest"],"a"*64)
 def test_direct_url_not_retained(self):
  p=parse_requirements("private-pkg @ https://example.invalid/private.whl")
  self.assertEqual(p["packages"][0]["version"],"DIRECT-URL")
  self.assertNotIn("example.invalid",json.dumps(p))
 def test_parse_poetry_lock(self):
  p=parse_poetry_lock((ROOT/"fixtures/poetry.lock").read_text())
  self.assertEqual(len(p["packages"]),2); self.assertEqual(p["packages"][1]["license"],"MIT")
 def test_parse_pipfile_lock(self):
  p=parse_pipfile_lock((ROOT/"fixtures/Pipfile.lock").read_text())
  self.assertEqual(len(p["packages"]),3); self.assertTrue(any(x["git_dependency"] for x in p["packages"]))
 def test_parse_package_lock_v3(self):
  p=parse_package_lock((ROOT/"fixtures/package-lock.json").read_text())
  self.assertEqual(len(p["packages"]),3); self.assertTrue(any(x["git_dependency"] for x in p["packages"]))
 def test_parse_package_lock_legacy_nested(self):
  p=parse_package_lock('{"dependencies":{"parent":{"version":"1.0.0","dependencies":{"child":{"version":"2.0.0"}}}}}')
  self.assertEqual({x["name"] for x in p["packages"]},{"parent","child"})
 def test_registry_tarball_not_misclassified_as_direct_url(self):
  p=parse_package_lock((ROOT/"fixtures/package-lock.json").read_text())
  normal=next(x for x in p["packages"] if x["name"]=="lodash")
  self.assertFalse(normal["url_dependency"])
 def test_direct_npm_url_dependency_flagged(self):
  raw='{"packages":{"":{"dependencies":{"remote":"https://example.invalid/pkg.tgz"}},"node_modules/remote":{"version":"1.0.0","resolved":"https://example.invalid/pkg.tgz"}}}'
  p=parse_package_lock(raw)
  self.assertTrue(p["packages"][0]["url_dependency"])
 def test_parse_yarn_lock(self):
  p=parse_yarn_lock((ROOT/"fixtures/yarn.lock").read_text())
  self.assertEqual(len(p["packages"]),2); self.assertEqual(p["packages"][1]["name"],"@scope/core")
 def test_npm_sri_digest_length_validated(self):
  p=parse_package_lock((ROOT/"fixtures/package-lock.json").read_text())
  lodash=next(x for x in p["packages"] if x["name"]=="lodash")
  self.assertEqual(len(lodash["hashes"][0]["digest"]),128)
 def test_invalid_sri_ignored_fail_closed(self):
  p=parse_package_lock('{"packages":{"node_modules/x":{"version":"1.0.0","integrity":"sha512-YWJjZA=="}}}')
  self.assertEqual(p["packages"][0]["hashes"],[])
 def test_malformed_requirements(self):
  with self.assertRaises(LockfileError): parse_requirements("???bad==")
 def test_malformed_poetry(self):
  with self.assertRaises(LockfileError): parse_poetry_lock("[[package]\nname='oops'\n")
 def test_malformed_package_json(self):
  with self.assertRaises(LockfileError): parse_package_lock("{broken")
 def test_malformed_yarn(self):
  with self.assertRaises(LockfileError): parse_yarn_lock("# empty")
 def test_sbom_generate_validate(self):
  s=sbom_req(); self.assertTrue(validate_sbom(s)["valid"])
 def test_sbom_tamper_detected(self):
  s=sbom_req(); s["components"][0]["version"]="9.9.9"
  with self.assertRaises(SBOMError): validate_sbom(s)
 def test_hash_match_pass(self):
  s=sbom_req(); r=verify_artifact_hashes(s,load("fixtures/observed-hashes-good.json"))
  self.assertEqual(r["mismatch_count"],0); self.assertEqual(r["missing_count"],0)
 def test_hash_mismatch_detected(self):
  s=sbom_req(); r=verify_artifact_hashes(s,load("fixtures/observed-hashes-bad.json"))
  self.assertEqual(r["mismatch_count"],1)
 def test_hash_missing_detected(self):
  r=verify_artifact_hashes(sbom_req(),{})
  self.assertEqual(r["missing_count"],2)
 def test_version_drift_detected(self):
  a=sbom_req(); b=copy.deepcopy(a); b["components"][0]["version"]="2.0.0"
  b["components"][0]["purl"]="pkg:generic/requests@2.0.0"
  b["content_sha256"]=digest_text(canonical({k:v for k,v in b.items() if k!="content_sha256"}))
  d=compare_sboms(a,b); self.assertEqual(d["version_drift"][0]["name"],"requests")
 def test_unexpected_add_remove_detected(self):
  a=sbom_req(); b=copy.deepcopy(a); b["components"].pop(); b["components"].append({"type":"library","name":"added","normalized_name":"added","version":"1.0","purl":"pkg:generic/added@1.0","source_lockfile":"synthetic","hashes":[],"license":None,"license_evidence":"NOT_PROVIDED","pinned":True,"floating":False,"git_dependency":False,"url_dependency":False,"metadata":{}})
  b["content_sha256"]=digest_text(canonical({k:v for k,v in b.items() if k!="content_sha256"}))
  d=compare_sboms(a,b); self.assertEqual(len(d["added"]),1); self.assertEqual(len(d["removed"]),1)
 def test_advisory_hit(self):
  p=parse_requirements("requests==2.31.0\n"); s=generate_sbom(p)
  a=evaluate_advisories(s,load("fixtures/advisories.json")); self.assertEqual(a["hit_count"],1)
 def test_advisory_fixed_version_not_hit(self):
  p=parse_package_lock('{"packages":{"node_modules/lodash":{"version":"4.18.0"}}}')
  a=evaluate_advisories(generate_sbom(p),load("fixtures/advisories.json")); self.assertEqual(a["hit_count"],0)
 def test_advisory_malformed_rejected(self):
  with self.assertRaises(DependencyProofError): evaluate_advisories(sbom_req(),{})
 def test_policy_flags_floating_git_url(self):
  s=sbom_req(); r=policy_check(s,load("examples/policy.json"))
  codes={x["code"] for x in r["violations"]}
  self.assertIn("UNPINNED_OR_FLOATING",codes); self.assertIn("GIT_DEPENDENCY",codes)
 def test_yarn_registry_tarball_not_direct_url(self):
  p=parse_yarn_lock((ROOT/"fixtures/yarn.lock").read_text())
  self.assertFalse(any(x["url_dependency"] for x in p["packages"]))
 def test_policy_blocks_conflicting_versions(self):
  p=parse_package_lock('{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/x/node_modules/a":{"version":"2.0.0"}}}')
  result=policy_check(generate_sbom(p))
  self.assertIn("CONFLICTING_VERSIONS",{x["code"] for x in result["violations"]})
 def test_duplicate_conflict_detection(self):
  p=[{"name":"Foo","version":"1.0"},{"name":"foo","version":"2.0"},{"name":"bar","version":"1.0"},{"name":"bar","version":"1.0"}]
  d=detect_conflicts(p); self.assertEqual(d["conflict_count"],1); self.assertEqual(d["duplicate_count"],1)
 def test_license_evidence_capture(self):
  p=parse_package_lock((ROOT/"fixtures/package-lock.json").read_text())
  lodash=next(x for x in p["packages"] if x["name"]=="lodash")
  self.assertEqual(lodash["license_evidence"],"DECLARED")
 def test_apkproof_readonly_reference(self):
  r=ingest_apkproof_report({"sha256":"a"*64,"manifest":{"package":"org.example.app"}})
  self.assertEqual(r["dependency_coverage"],"NOT_PROVIDED_BY_APKPROOF")
 def test_signproof_readonly_reference(self):
  r=ingest_signproof_verdict({"schema":"SignProofVerdict/1","evidence_sha256":"b"*64,"decision":"ALLOW"})
  self.assertEqual(r["decision"],"ALLOW")
 def test_signproof_malformed_rejected(self):
  with self.assertRaises(DependencyProofError): ingest_signproof_verdict({})
 def test_evidence_report_and_tamper(self):
  r=evidence_report(sbom_req(),{},load("fixtures/advisories.json"))
  self.assertTrue(verify_report(r)); r["policy"]["decision"]="PASS"; self.assertFalse(verify_report(r))
 def test_redaction(self):
  r=redact({"url":"https://user:fixture@example.invalid/token","api_key":"dont-show"})
  self.assertNotIn("example.invalid",json.dumps(r)); self.assertNotIn("dont-show",json.dumps(r))
 def test_audit_chain_tamper(self):
  with tempfile.TemporaryDirectory() as d:
   log=AuditLog(Path(d)/"audit.jsonl"); log.append({"action":"scan","secret":"nope"})
   self.assertTrue(log.verify()["valid"])
   p=Path(d)/"audit.jsonl"; p.write_text(p.read_text().replace('"action":"scan"','"action":"tamper"'))
   with self.assertRaises(ChainError): log.verify()
 def test_evidence_report_hash_chained(self):
  report=evidence_report(sbom_req(),{},load("fixtures/advisories.json"))
  with tempfile.TemporaryDirectory() as d:
   result=audit_report(report,Path(d)/"reports.jsonl")
   self.assertEqual(result["seq"],1)
   self.assertTrue(AuditLog(Path(d)/"reports.jsonl").verify()["valid"])
 def test_cli_sbom_and_validation(self):
  with tempfile.TemporaryDirectory() as d:
   out=Path(d)/"sbom.json"
   c=subprocess.run([sys.executable,"-m","dependencyproof","sbom","fixtures/requirements.txt","--out",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr)
   v=subprocess.run([sys.executable,"-m","dependencyproof","validate-sbom",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stdout+v.stderr)
 def test_cli_diff(self):
  with tempfile.TemporaryDirectory() as d:
   a=Path(d)/"a.json"; b=Path(d)/"b.json"
   s=sbom_req(); a.write_text(json.dumps(s)); t=copy.deepcopy(s); t["components"][0]["version"]="9.0"; t["content_sha256"]=digest_text(canonical({k:v for k,v in t.items() if k!="content_sha256"})); b.write_text(json.dumps(t))
   c=subprocess.run([sys.executable,"-m","dependencyproof","diff",str(a),str(b)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr); self.assertTrue(json.loads(c.stdout)["changed"])
 def test_cli_import_apkproof(self):
  with tempfile.TemporaryDirectory() as d:
   src=Path(d)/"apk.json"; out=Path(d)/"ref.json"; src.write_text(json.dumps({"sha256":"a"*64,"manifest":{"package":"org.example"}}))
   c=subprocess.run([sys.executable,"-m","dependencyproof","import-apkproof",str(src),"--out",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr); self.assertTrue(out.exists())
 def test_cli_import_signproof(self):
  with tempfile.TemporaryDirectory() as d:
   src=Path(d)/"sign.json"; out=Path(d)/"ref.json"
   src.write_text(json.dumps({"schema":"SignProofVerdict/1","evidence_sha256":"b"*64,"decision":"ALLOW"}))
   c=subprocess.run([sys.executable,"-m","dependencyproof","import-signproof",str(src),"--out",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr); self.assertTrue(out.exists())
 def test_cli_evidence_report(self):
  with tempfile.TemporaryDirectory() as d:
   sb=Path(d)/"sbom.json"; out=Path(d)/"report.json"; sb.write_text(json.dumps(sbom_req()))
   c=subprocess.run([sys.executable,"-m","dependencyproof","report",str(sb),"--out",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr)
   v=subprocess.run([sys.executable,"-m","dependencyproof","verify-report",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stdout+v.stderr)
 def test_fuzz_lockfile_json(self):
  rng=random.Random(20261216)
  for _ in range(100):
   bad="".join(rng.choice("{}[],:xyz012") for _ in range(rng.randrange(1,30)))
   try: parse_package_lock(bad)
   except LockfileError: pass
   else: self.fail("malformed lockfile accepted")
 def test_fuzz_sbom_types(self):
  rng=random.Random(91)
  for _ in range(100):
   s={"schema":SBOM_SCHEMA,"components":rng.choice([None,{},["bad"],[{"name":None,"version":1}]]),"content_sha256":"bad"}
   with self.assertRaises(SBOMError): validate_sbom(s)
if __name__=="__main__": unittest.main(verbosity=2)
