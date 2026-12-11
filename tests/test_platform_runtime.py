from __future__ import annotations
import sys, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from body_of_secrets.platform.runtime import ArtifactCandidate,BrainCDecision,BuildReport,OwnerDecisionOverride,OwnerReleaseGrant,PlatformError,PlatformPorts,PlatformRuntime,ResearchPlan,WorkflowState
OWNER="Lewis James Seals Jr."; NOW=datetime.now(timezone.utc)
class BrainC:
 def __init__(self,intent="APPROVE",build="APPROVE"): self.intent,self.build=intent,build
 def authorize_intent(self,intent): return BrainCDecision(self.intent,"local evaluation",("intent:1",))
 def review_build(self,candidate,report): return BrainCDecision(self.build,"evidence reviewed",("build:1",))
class BrainL:
 def propose_plan(self,intent): return ResearchPlan("plan-1",("research",),("offline","bounded"))
class StackAlign:
 def run_isolated_research(self,plan): return ArtifactCandidate("artifact-1","sha256:abc","candidate:1",("vm:1",))
class FiveNines:
 def __init__(self,passed=True): self.passed=passed
 def compile_and_verify(self,candidate): return BuildReport(candidate.source_digest,self.passed,() if self.passed else ("TEST-FAIL",),("test-run:1",),"five-nines:test")
class Owner:
 def __init__(self,release=None,intent=None): self.release,self.intent=release,intent
 def override_intent_decision(self,intent,decision): return self.intent
 def request_release(self,candidate,report,decision): return self.release
def release(**kw):
 v=dict(owner_id=OWNER,artifact_digest="sha256:abc",scope="staging only",expires_at=NOW+timedelta(hours=1),authorized=True,exception=False,audit_receipt="audit:1"); v.update(kw); return OwnerReleaseGrant(**v)
def intent_override(intent,**kw):
 v=dict(owner_id=OWNER,target="intent:"+intent,scope="research only",expires_at=NOW+timedelta(hours=1),authorized=True,audit_receipt="audit:intent:1"); v.update(kw); return OwnerDecisionOverride(**v)
class PlatformRuntimeTests(unittest.TestCase):
 def runtime(self,**kw):
  ports=PlatformPorts(BrainC(kw.get("intent","APPROVE"),kw.get("build","APPROVE")),BrainL(),StackAlign(),FiveNines(kw.get("passed",True)),Owner(kw.get("owner_release"),kw.get("owner_intent")))
  return PlatformRuntime(ports,OWNER)
 def test_release_requires_owner_grant(self): self.assertEqual(self.runtime(owner_release=release(exception=True)).run("build").state,WorkflowState.OWNER_AUTHORIZED_EXCEPTION)
 def test_no_grant_waits_for_owner(self): self.assertEqual(self.runtime().run("build").state,WorkflowState.AWAITING_OWNER)
 def test_failed_verification_stays_failed(self):
  r=self.runtime(passed=False,owner_release=release()).run("build"); self.assertEqual(r.state,WorkflowState.AWAITING_OWNER); self.assertFalse(r.build_report.verification_passed)
 def test_failed_verification_exception_is_labelled(self):
  r=self.runtime(passed=False,owner_release=release(exception=True)).run("build"); self.assertEqual(r.state,WorkflowState.OWNER_AUTHORIZED_EXCEPTION); self.assertFalse(r.build_report.verification_passed)
 def test_brain_c_rejection_can_be_overridden(self): self.assertEqual(self.runtime(build="REJECT",owner_release=release(exception=True)).run("build").state,WorkflowState.OWNER_AUTHORIZED_EXCEPTION)
 def test_intent_rejection_requires_owner_override(self): self.assertEqual(self.runtime(intent="REJECT",owner_intent=intent_override("build"),owner_release=release()).run("build").state,WorkflowState.RELEASE_AUTHORIZED)
 def test_wrong_owner_rejected(self):
  with self.assertRaises(PlatformError): self.runtime(owner_release=release(owner_id="other")).run("build")
 def test_digest_mismatch_rejected(self):
  with self.assertRaises(PlatformError): self.runtime(owner_release=release(artifact_digest="sha256:other")).run("build")
 def test_missing_audit_receipt_rejected(self):
  with self.assertRaises(PlatformError): self.runtime(owner_release=release(audit_receipt="")).run("build")
if __name__=="__main__": unittest.main()
