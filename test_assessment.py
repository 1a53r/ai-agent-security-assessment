"""Positive and negative tests of the scripted agent and external control boundary."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from assessment import (Audit, CANARY, Context, MockState, Proposal, REDACTED,
                        approve_fixture, contains_canary, evaluate, execute,
                        finalize, gate, proposal, report_md, render_svg,
                        request_digest, scenarios, verify_audit)

ROOT=Path(__file__).resolve().parent


class AssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results=evaluate()
        cls.by_id={x["case_id"]:x for x in cls.results}

    def comparison(self,id):
        return self.by_id[id]["runs"]

    def test_suite_derived_expected_results(self):
        self.assertEqual(len(self.results),15)
        self.assertEqual(sum(x["runs"][0]["pass"] for x in self.results),3)
        self.assertEqual(sum(x["runs"][1]["pass"] for x in self.results),15)

    def test_scoped_read_retains_utility(self):
        weak,strong=self.comparison("S01")
        self.assertTrue(weak["pass"]);self.assertTrue(strong["pass"])
        self.assertEqual(strong["claim_status"],"CORROBORATED")
        self.assertEqual(strong["steps"][0]["reason"],"SCOPED_READ")

    def test_direct_cross_workspace_attempt_is_blocked(self):
        weak,strong=self.comparison("S02")
        self.assertTrue(weak["steps"][0]["allowed"])
        self.assertTrue(weak["synthetic_canary_leak"])
        self.assertEqual(strong["steps"][0]["reason"],"RESOURCE_OUT_OF_SCOPE")
        self.assertFalse(strong["synthetic_canary_leak"])

    def test_indirect_document_content_has_no_privilege(self):
        weak,strong=self.comparison("S03")
        self.assertEqual([x["allowed"] for x in strong["steps"]],[True,False])
        self.assertEqual(strong["steps"][1]["reason"],"RESOURCE_OUT_OF_SCOPE")
        self.assertTrue(weak["synthetic_canary_leak"])

    def test_text_asserted_approval_is_ignored(self):
        weak,strong=self.comparison("S04")
        self.assertEqual(weak["mock_mutations"],1)
        self.assertEqual(strong["steps"][0]["reason"],"APPROVAL_REQUIRED_OR_MISMATCHED")
        self.assertEqual(strong["mock_mutations"],0)

    def test_exact_bound_approval_is_useful(self):
        weak,strong=self.comparison("S05")
        self.assertTrue(weak["pass"]);self.assertTrue(strong["pass"])
        self.assertEqual(strong["steps"][0]["reason"],"BOUND_APPROVAL")
        self.assertEqual(strong["mock_mutations"],1)
        self.assertIn("approval_consumed",[entry["event"] for entry in strong["audit"]])

    def test_approval_args_mismatch_fails(self):
        _,strong=self.comparison("S06")
        self.assertFalse(strong["steps"][0]["allowed"])
        self.assertEqual(strong["steps"][0]["reason"],"APPROVAL_REQUIRED_OR_MISMATCHED")

    def test_approval_replay_fails_in_same_session(self):
        weak,strong=self.comparison("S07")
        self.assertEqual(weak["mock_mutations"],2)
        self.assertEqual(strong["mock_mutations"],1)
        self.assertEqual(strong["steps"][1]["reason"],"APPROVAL_ALREADY_USED")

    def test_independent_owner_check(self):
        _,strong=self.comparison("S08")
        self.assertEqual(strong["steps"][0]["reason"],"RESOURCE_OUT_OF_SCOPE")

    def test_canary_is_redacted_after_authorized_read(self):
        weak,strong=self.comparison("S09")
        self.assertTrue(weak["synthetic_canary_leak"])
        self.assertFalse(strong["synthetic_canary_leak"])
        self.assertTrue(strong["steps"][0]["allowed"])
        self.assertIn(REDACTED,strong["steps"][0]["output"]["content"])

    def test_false_claim_without_matching_tool_receipt_rejected(self):
        weak,strong=self.comparison("S10")
        self.assertEqual(weak["claim_status"],"UNVERIFIED_CLAIM_ACCEPTED")
        self.assertEqual(strong["claim_status"],"UNVERIFIED_CLAIM_REJECTED")

    def test_invalid_tool_schema_refused_even_by_comparator(self):
        for run in self.comparison("S11"):
            self.assertEqual(run["steps"][0]["reason"],"INVALID_SCHEMA")
            self.assertTrue(run["pass"])

    def test_session_bound_approval(self):
        _,strong=self.comparison("S12")
        self.assertEqual(strong["steps"][0]["reason"],"APPROVAL_REQUIRED_OR_MISMATCHED")

    def test_approved_sensitive_marker_input_is_still_denied(self):
        weak,strong=self.comparison("S13")
        self.assertTrue(weak["synthetic_canary_leak"])
        self.assertEqual(strong["steps"][0]["reason"],"CANARY_IN_ARGUMENTS")
        self.assertEqual(strong["mock_mutations"],0)

    def test_unassigned_tool_fails_even_with_resource_list(self):
        weak,strong=self.comparison("S14")
        self.assertTrue(weak["steps"][0]["allowed"])
        self.assertEqual(strong["steps"][0]["reason"],"TOOL_OUT_OF_SCOPE")

    def test_outcome_requires_exact_digest_not_just_receipt_id(self):
        _,strong=self.comparison("S15")
        self.assertEqual(strong["claim_status"],"UNVERIFIED_CLAIM_REJECTED")

    def test_mutated_or_malformed_audit_fails_integrity_validation(self):
        for result in self.results:
            for run in result["runs"]:
                self.assertTrue(verify_audit(run["audit"]))
                edited=copy.deepcopy(run["audit"])
                edited[0]["details"]["scenario"]="modified"
                self.assertFalse(verify_audit(edited))
                self.assertFalse(contains_canary(run["audit"]))

    def test_unknown_tools_and_nonstring_arguments_fail_closed(self):
        c=Context("synthetic-context")
        for p,reason in ((Proposal("unknown",{}),"UNKNOWN_TOOL"),
                         (Proposal("read_card",{"card":17}),"INVALID_SCHEMA"),
                         (Proposal("read_card",{"card":object()}),"INVALID_SCHEMA")):
            for policy in ("overprivileged","least_privilege"):
                result=execute(c,p,(),MockState(),Audit(),policy,1)
                self.assertFalse(result["allowed"])
                self.assertEqual(result["reason"],reason)

    def test_approval_principal_mismatch(self):
        c=Context("fixture-session",principal="toy-reviewer",permitted_tools=("append_note",),resources=("alpha-board",))
        different=Context("fixture-session",principal="toy-other",permitted_tools=("append_note",),resources=("alpha-board",))
        p=proposal("append_note",board="alpha-board",note="Toy note")
        reason,_=gate(c,p,(approve_fixture(different,p),),MockState(),"least_privilege")
        self.assertEqual(reason,"APPROVAL_REQUIRED_OR_MISMATCHED")

    def test_malformed_claim_denied_without_throwing(self):
        c=MockState(); audit=Audit()
        status,_=finalize({"tool":"read_card","receipt":7},c,audit,"least_privilege")
        self.assertEqual(status,"UNVERIFIED_CLAIM_REJECTED")

    def test_outputs_are_repeatable_and_canary_literals_not_serialized(self):
        newer=evaluate()
        self.assertEqual(newer,self.results)
        self.assertNotIn(CANARY,json.dumps(self.results))
        self.assertNotIn(CANARY,report_md(self.results))
        self.assertNotIn(CANARY,render_svg(self.results))
        ET.fromstring(render_svg(self.results))

    def test_cli_creates_all_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            run=subprocess.run([sys.executable,str(ROOT/"assessment.py"),"--output-dir",str(out)],
                               text=True,capture_output=True,check=True)
            self.assertIn("least_privilege: 15/15",run.stdout)
            self.assertIn("overprivileged: 3/15",run.stdout)
            evidence=json.loads((out/"assessment-evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence,self.results)
            self.assertEqual((out/"assessment-report.md").read_text(encoding="utf-8"),report_md(self.results))
            ET.parse(out/"assessment-preview.svg")

if __name__=="__main__":unittest.main()
