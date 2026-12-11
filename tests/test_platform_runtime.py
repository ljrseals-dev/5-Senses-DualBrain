from __future__ import annotations
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from body_of_secrets.platform.runtime import (
    ArtifactCandidate, BrainCDecision, BuildReport, OwnerDecisionOverride,
    OwnerReleaseGrant, PlatformError, PlatformPorts, PlatformRuntime,
    ResearchPlan, WorkflowState,
)

OWNER = "Lewis James Seals Jr."
DIGEST = "sha256:" + ("a" * 64)
NOW = datetime.now(timezone.utc)

class BrainC:
    def __init__(self, intent="APPROVE", build="APPROVE"):
        self.intent, self.build = intent, build
    def authorize_intent(self, intent):
        return BrainCDecision(self.intent, "local evaluation", ("intent:1",))
    def review_build(self, candidate, report):
        return BrainCDecision(self.build, "evidence reviewed", ("build:1",))

class BrainL:
    def __init__(self, plan=None):
        self.plan = plan or ResearchPlan("plan-1", ("research",),
                                         ("offline", "bounded", "no-network"))
    def propose_plan(self, intent):
        return self.plan

class StackAlign:
    def __init__(self, candidate=None):
        self.candidate = candidate or ArtifactCandidate("artifact-1", DIGEST,
                                                        "candidate:1", ("vm:1",))
    def run_isolated_research(self, plan):
        return self.candidate

class FiveNines:
    def __init__(self, passed=True, digest=DIGEST):
        self.passed, self.digest = passed, digest
    def compile_and_verify(self, candidate):
        return BuildReport(self.digest, self.passed,
                           () if self.passed else ("TEST-FAIL",),
                           ("test-run:1",), "five-nines:test")

class Owner:
    def __init__(self, release=None, intent=None):
        self.release, self.intent = release, intent
    def override_intent_decision(self, intent, decision):
        return self.intent
    def request_release(self, candidate, report, decision):
        return self.release

def release(**kw):
    values = dict(owner_id=OWNER, artifact_digest=DIGEST, scope="staging only",
                  expires_at=NOW + timedelta(hours=1), authorized=True,
                  exception=False, audit_receipt="audit:1")
    values.update(kw)
    return OwnerReleaseGrant(**values)

def intent_override(intent, **kw):
    values = dict(owner_id=OWNER, target="intent:" + intent, scope="research only",
                  expires_at=NOW + timedelta(hours=1), authorized=True,
                  audit_receipt="audit:intent:1")
    values.update(kw)
    return OwnerDecisionOverride(**values)

class PlatformRuntimeTests(unittest.TestCase):
    def runtime(self, **kw):
        ports = PlatformPorts(
            BrainC(kw.get("intent", "APPROVE"), kw.get("build", "APPROVE")),
            BrainL(kw.get("plan")), StackAlign(kw.get("candidate")),
            FiveNines(kw.get("passed", True), kw.get("report_digest", DIGEST)),
            Owner(kw.get("owner_release"), kw.get("owner_intent")),
        )
        return PlatformRuntime(ports, OWNER)

    def test_valid_release_requires_owner_grant(self):
        self.assertEqual(self.runtime(owner_release=release()).run("build").state,
                         WorkflowState.RELEASE_AUTHORIZED)

    def test_no_grant_waits_for_owner(self):
        self.assertEqual(self.runtime().run("build").state, WorkflowState.AWAITING_OWNER)

    def test_failed_verification_stays_failed(self):
        result = self.runtime(passed=False, owner_release=release()).run("build")
        self.assertEqual(result.state, WorkflowState.AWAITING_OWNER)
        self.assertFalse(result.build_report.verification_passed)

    def test_failed_verification_exception_is_labelled(self):
        result = self.runtime(passed=False, owner_release=release(exception=True)).run("build")
        self.assertEqual(result.state, WorkflowState.OWNER_AUTHORIZED_EXCEPTION)
        self.assertFalse(result.build_report.verification_passed)

    def test_brain_c_rejection_can_be_overridden_as_exception(self):
        result = self.runtime(build="REJECT", owner_release=release(exception=True)).run("build")
        self.assertEqual(result.state, WorkflowState.OWNER_AUTHORIZED_EXCEPTION)

    def test_intent_rejection_requires_owner_override_and_exception(self):
        result = self.runtime(intent="REJECT", owner_intent=intent_override("build"),
                              owner_release=release(exception=True)).run("build")
        self.assertEqual(result.state, WorkflowState.OWNER_AUTHORIZED_EXCEPTION)


    def test_ai_rejection_without_exception_stays_awaiting_owner(self):
        result = self.runtime(build="REJECT", owner_release=release()).run("build")
        self.assertEqual(result.state, WorkflowState.AWAITING_OWNER)
        self.assertIn("exception grant is required", result.explanation)

    def test_wrong_owner_rejected(self):
        with self.assertRaises(PlatformError):
            self.runtime(owner_release=release(owner_id="other")).run("build")

    def test_digest_mismatch_rejected(self):
        with self.assertRaises(PlatformError):
            self.runtime(owner_release=release(artifact_digest="sha256:" + "b" * 64)).run("build")

    def test_missing_audit_receipt_rejected(self):
        with self.assertRaises(PlatformError):
            self.runtime(owner_release=release(audit_receipt="")).run("build")

    def test_expired_owner_grant_rejected(self):
        with self.assertRaises(PlatformError):
            self.runtime(owner_release=release(expires_at=NOW-timedelta(seconds=1))).run("build")

    def test_plan_without_no_network_constraint_rejected(self):
        plan = ResearchPlan("plan-1", ("research",), ("offline", "bounded"))
        with self.assertRaises(PlatformError):
            self.runtime(plan=plan).run("build")

    def test_unknown_plan_constraint_rejected(self):
        plan = ResearchPlan("plan-1", ("research",), ("offline", "bounded", "no-network", "root-shell"))
        with self.assertRaises(PlatformError):
            self.runtime(plan=plan).run("build")

    def test_duplicate_or_unbounded_tasks_rejected(self):
        plan = ResearchPlan("plan-1", tuple("task" + str(i) for i in range(17)),
                            ("offline", "bounded", "no-network"))
        with self.assertRaises(PlatformError):
            self.runtime(plan=plan).run("build")

    def test_malformed_candidate_digest_rejected(self):
        candidate = ArtifactCandidate("artifact-1", "sha256:abc", "candidate:1", ("vm:1",))
        with self.assertRaises(PlatformError):
            self.runtime(candidate=candidate).run("build")

    def test_non_boolean_verification_result_rejected(self):
        class BadFiveNines:
            def compile_and_verify(self, candidate):
                return BuildReport(DIGEST, "yes", (), ("test:1",), "compiler")
        runtime = self.runtime(owner_release=release())
        runtime.ports = PlatformPorts(runtime.ports.brain_c, runtime.ports.brain_l,
                                      runtime.ports.stackalign, BadFiveNines(),
                                      runtime.ports.owner)
        with self.assertRaises(PlatformError):
            runtime.run("build")

    def test_unknown_brain_c_decision_rejected(self):
        runtime = self.runtime(owner_release=release())
        class UnknownBrainC(BrainC):
            def authorize_intent(self, intent):
                return BrainCDecision("MAYBE", "unknown", ())
        runtime.ports = PlatformPorts(UnknownBrainC(), runtime.ports.brain_l,
                                      runtime.ports.stackalign, runtime.ports.five_nines,
                                      runtime.ports.owner)
        with self.assertRaises(PlatformError):
            runtime.run("build")

if __name__ == "__main__":
    unittest.main()
