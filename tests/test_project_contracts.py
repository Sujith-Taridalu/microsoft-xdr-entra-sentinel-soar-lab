import csv
import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import metrics  # noqa: E402
import validate_project  # noqa: E402
import build_watchlist  # noqa: E402


def read_rows(filename: str) -> list[dict[str, str]]:
    with (ROOT / "data" / filename).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


class ProjectContractTests(unittest.TestCase):
    def test_repository_validator_passes(self):
        self.assertEqual(validate_project.collect_errors(), [])

    def test_phase_one_has_measured_identity_results(self):
        generated = metrics.build_metrics()
        self.assertTrue(generated["claimable_results"])
        self.assertEqual(generated["scope"]["measured_run_count"], 3)
        self.assertEqual(generated["scope"]["detection_count"], 4)

    def test_every_detection_has_positive_and_benign_control(self):
        simulations = {row["simulation_id"]: row for row in read_rows("simulations.csv")}
        for detection in read_rows("detections.csv"):
            positive = simulations[detection["positive_simulation_id"]]
            benign = simulations[detection["benign_simulation_id"]]
            self.assertEqual(positive["test_type"], "positive")
            self.assertEqual(benign["test_type"], "benign_control")

    def test_defender_content_remains_license_gated(self):
        detections = {row["detection_id"]: row for row in read_rows("detections.csv")}
        self.assertEqual(detections["EDR-001"]["status"], "license_gated")
        self.assertEqual(detections["XDR-001"]["status"], "license_gated")

    def test_safe_automation_cannot_contain_assets(self):
        contract = json.loads(
            (ROOT / "automation/SOAR-001-workflow-contract.json").read_text(encoding="utf-8")
        )
        automatic = set(contract["automatic_actions"])
        disruptive = set(contract["prohibited_automatic_actions"])
        self.assertTrue(contract["fail_closed"])
        self.assertTrue(contract["human_approval_required_for_state_change"])
        self.assertFalse(automatic.intersection(disruptive))

    def test_kql_uses_required_tables(self):
        expected = {
            "detections/sentinel/IDN-001-repeated-failed-signins.kql": "SigninLogs",
            "detections/sentinel/IDN-002-directory-role-assignment.kql": "AuditLogs",
            "detections/defender/EDR-001-suspicious-powershell.kql": "DeviceProcessEvents",
            "detections/sentinel/XDR-001-identity-endpoint-correlation.kql": "join kind=innerunique",
        }
        for filename, token in expected.items():
            self.assertIn(token, (ROOT / filename).read_text(encoding="utf-8"))

    def test_identity_detections_fail_closed_to_watchlist(self):
        for filename in (
            "detections/sentinel/IDN-001-repeated-failed-signins.kql",
            "detections/sentinel/IDN-002-directory-role-assignment.kql",
        ):
            query = (ROOT / filename).read_text(encoding="utf-8")
            self.assertIn('_GetWatchlist("lab-identity-scope")', query)
            self.assertIn("| summarize by Normalized", query)
            self.assertIn("lookup kind=inner", query)

    def test_asset_registry_preserves_tenant_boundary(self):
        assets = {row["asset_id"]: row for row in read_rows("assets.csv")}
        self.assertIn("Free tenant", assets["AST-ENTRA-001"]["notes"])
        self.assertIn("P2 trial", assets["AST-ENTRA-P2-001"]["notes"])
        self.assertEqual(assets["AST-ENTRA-P2-OPS-001"]["status"], "observed")
        self.assertIn("Monitoring Contributor", assets["AST-ENTRA-P2-OPS-001"]["notes"])
        self.assertEqual(assets["AST-LIGHTHOUSE-001"]["status"], "validated")
        self.assertIn("one resource group", assets["AST-LIGHTHOUSE-001"]["notes"])
        self.assertEqual(assets["AST-SENTINEL-WATCHLIST-001"]["status"], "validated")
        self.assertEqual(assets["AST-ENTRA-ROUTE-001"]["status"], "retired")

    def test_lighthouse_template_is_parameterized_and_rg_scoped(self):
        main = (ROOT / "infrastructure/lighthouse/main.bicep").read_text(
            encoding="utf-8"
        )
        assignment = (ROOT / "infrastructure/lighthouse/assignment.bicep").read_text(
            encoding="utf-8"
        )
        self.assertIn("targetScope = 'subscription'", main)
        self.assertIn("scope: resourceGroup(resourceGroupName)", main)
        self.assertIn("managingTenantId", main)
        self.assertIn("operatorPrincipalId", main)
        self.assertIn("roleDefinitionId", main)
        self.assertIn("registrationAssignments", assignment)
        self.assertNotIn("Owner", main)

    def test_lighthouse_runbook_requires_what_if_and_explicit_approval(self):
        runbook = (ROOT / "infrastructure/lighthouse/README.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("az deployment sub what-if", runbook)
        self.assertIn("fresh explicit approval", runbook)
        self.assertIn("rg-cross-siem-lab", runbook)
        self.assertIn("Monitoring Contributor", runbook)
        self.assertIn("DataActions", runbook)

    def test_portal_arm_template_uses_inner_nested_scope(self):
        template = json.loads(
            (ROOT / "infrastructure/lighthouse/main.subscription.json").read_text(
                encoding="utf-8"
            )
        )
        nested = template["resources"][1]
        self.assertEqual(nested["resourceGroup"], "[parameters('resourceGroupName')]")
        self.assertEqual(
            nested["properties"]["expressionEvaluationOptions"]["scope"], "inner"
        )
        assignment = nested["properties"]["template"]["resources"][0]
        self.assertEqual(
            assignment["type"], "Microsoft.ManagedServices/registrationAssignments"
        )

    def test_private_watchlist_builder_normalizes_upn(self):
        self.assertEqual(
            build_watchlist.normalize_upn(" Lab.User@Example.OnMicrosoft.com "),
            "lab.user@example.onmicrosoft.com",
        )
        with self.assertRaises(ValueError):
            build_watchlist.normalize_upn("not-a-upn")

    def test_public_watchlist_schema_contains_no_identity(self):
        schema = (ROOT / "watchlists/lab-identity-scope.schema.csv").read_text(
            encoding="utf-8"
        )
        self.assertEqual(schema.strip(), "SearchKey,AssetId,Scope")
        self.assertNotIn("@", schema)

    def test_sentinel_watchlist_template_keeps_identity_private_and_fail_closed(self):
        path = ROOT / "infrastructure/sentinel/identity-watchlist.arm.json"
        template_text = path.read_text(encoding="utf-8")
        template = json.loads(template_text)

        self.assertEqual(
            template["parameters"]["syntheticUserPrincipalName"]["type"],
            "secureString",
        )
        self.assertNotIn("@", template_text)
        self.assertEqual(len(template["resources"]), 1)

        watchlist = template["resources"][0]
        self.assertEqual(watchlist["properties"]["itemsSearchKey"], "UserPrincipalName")
        self.assertIn("UserPrincipalName,AssetId,Scope", template["variables"]["rawContent"])
        self.assertIn("syntheticUserPrincipalName", template["variables"]["rawContent"])

    def test_bounded_identity_telemetry_evidence_is_honest_and_retired(self):
        evidence = json.loads(
            (ROOT / "evidence/EVD-20260808-ENTRA-LOG-001.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(evidence["authorization"]["categories"], ["AuditLogs", "SignInLogs"])
        self.assertFalse(evidence["guardrails"]["other_log_categories_enabled"])
        self.assertFalse(evidence["guardrails"]["other_destinations_enabled"])
        self.assertEqual(evidence["validation"]["watchlist_distinct_identities"], 1)
        self.assertEqual(evidence["validation"]["watchlist_scoped_failed_signins"], 2)
        self.assertFalse(evidence["validation"]["idn_001_live_detection_validated"])
        self.assertFalse(evidence["validation"]["soar_tested"])
        self.assertTrue(evidence["teardown"]["diagnostic_setting_deleted"])
        self.assertFalse(evidence["teardown"]["route_active_under_one_hour"])
        self.assertTrue(evidence["teardown"]["route_within_authorized_24_hours"])
        self.assertFalse(evidence["cost"]["exact_billed_cost_available"])

    def test_idn_001_and_soar_live_evidence_is_bounded_and_honest(self):
        evidence = json.loads(
            (ROOT / "evidence/EVD-20260808-IDN-001-SOAR-001.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(evidence["benign_control"]["detection_rows"], 0)
        self.assertEqual(evidence["positive_control"]["scoped_failure_count"], 3)
        self.assertEqual(evidence["positive_control"]["exact_kql_result_rows"], 1)
        self.assertEqual(evidence["incident_and_soar"]["analyst_tasks_created"], 2)
        self.assertEqual(evidence["incident_and_soar"]["unexpected_duplicate_incidents"], 1)
        self.assertFalse(evidence["incident_and_soar"]["playbook_executed"])
        self.assertFalse(evidence["incident_and_soar"]["identity_or_device_state_changed"])
        self.assertTrue(evidence["cleanup"]["analytics_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["automation_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["diagnostic_setting_deleted"])

    def test_idn_001_soar_template_is_scoped_and_non_disruptive(self):
        template_path = ROOT / "infrastructure/sentinel/idn-001-soar.arm.json"
        template_text = template_path.read_text(encoding="utf-8")
        template = json.loads(template_text)
        self.assertNotIn("@", template_text)
        self.assertEqual(len(template["resources"]), 2)

        analytics, automation = template["resources"]
        self.assertEqual(analytics["kind"], "Scheduled")
        self.assertIn(
            '_GetWatchlist("lab-identity-scope")',
            analytics["properties"]["query"],
        )
        self.assertTrue(
            analytics["properties"]["incidentConfiguration"]["createIncident"]
        )
        self.assertEqual(analytics["properties"]["triggerThreshold"], 0)
        self.assertTrue(analytics["properties"]["suppressionEnabled"])
        self.assertEqual(analytics["properties"]["suppressionDuration"], "PT30M")

        action_types = [
            action["actionType"] for action in automation["properties"]["actions"]
        ]
        self.assertEqual(
            action_types,
            ["ModifyProperties", "AddIncidentTask", "AddIncidentTask"],
        )
        self.assertNotIn("RunPlaybook", action_types)
        forbidden_actions = {
            "disable_identity",
            "revoke_sessions",
            "reset_password",
            "isolate_device",
            "delete_resource",
        }
        self.assertFalse(forbidden_actions.intersection(template_text.split()))

    def test_idn_001_suppression_was_live_validated_and_torn_down(self):
        evidence = json.loads(
            (ROOT / "evidence/EVD-20260809-IDN-001-SUPPRESSION-001.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(evidence["result"], "validated_duplicate_suppression")
        self.assertEqual(evidence["test_sequence"]["synthetic_failure_clusters"], 2)
        self.assertEqual(evidence["test_sequence"]["first_cluster_exact_kql_rows"], 1)
        self.assertEqual(evidence["test_sequence"]["second_cluster_exact_kql_rows"], 1)
        self.assertTrue(
            evidence["test_sequence"][
                "qualifying_condition_remained_true_for_next_evaluation"
            ]
        )
        self.assertEqual(
            evidence["suppression"]["distinct_alerts_after_next_eligible_evaluation"],
            1,
        )
        self.assertEqual(
            evidence["suppression"]["distinct_incidents_after_next_eligible_evaluation"],
            1,
        )
        self.assertEqual(evidence["suppression"]["unexpected_duplicate_incidents"], 0)
        self.assertTrue(evidence["suppression"]["passed"])
        self.assertFalse(evidence["incident_and_soar"]["identity_or_device_state_changed"])
        self.assertTrue(evidence["cleanup"]["analytics_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["automation_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["diagnostic_setting_deleted"])

    def test_idn_002_template_is_scoped_reversible_and_non_disruptive(self):
        template_path = ROOT / "infrastructure/sentinel/idn-002-soar.arm.json"
        template_text = template_path.read_text(encoding="utf-8")
        template = json.loads(template_text)
        self.assertNotIn("@", template_text)
        self.assertEqual(len(template["resources"]), 2)

        analytics, automation = template["resources"]
        query = analytics["properties"]["query"]
        self.assertEqual(analytics["kind"], "Scheduled")
        self.assertIn("AuditLogs", query)
        self.assertIn("RoleManagement", query)
        self.assertIn("Add member to role", query)
        self.assertIn("OperationName in~", query)
        self.assertNotIn("OperationName has_any", query)
        self.assertIn('_GetWatchlist("lab-identity-scope")', query)
        self.assertNotIn("Remove member from role", query)
        self.assertIn("TimeGenerated >= ago(2h)", query)
        self.assertIn("ingestion_time() >= ago(10m)", query)
        self.assertEqual(analytics["properties"]["queryPeriod"], "PT2H")
        self.assertTrue(analytics["properties"]["suppressionEnabled"])
        self.assertEqual(analytics["properties"]["suppressionDuration"], "PT30M")

        action_types = [
            action["actionType"] for action in automation["properties"]["actions"]
        ]
        self.assertEqual(
            action_types,
            ["ModifyProperties", "AddIncidentTask", "AddIncidentTask"],
        )
        self.assertNotIn("RunPlaybook", action_types)
        forbidden_actions = {
            "disable_identity",
            "revoke_sessions",
            "reset_password",
            "isolate_device",
            "delete_resource",
        }
        self.assertFalse(forbidden_actions.intersection(template_text.split()))

    def test_idn_002_failed_delivery_is_honest_and_fully_torn_down(self):
        evidence = json.loads(
            (ROOT / "evidence/EVD-20260809-IDN-002-ATTEMPT-001.json").read_text(
                encoding="utf-8"
            )
        )
        detections = {row["detection_id"]: row for row in read_rows("detections.csv")}
        simulations = {
            row["simulation_id"]: row for row in read_rows("simulations.csv")
        }

        self.assertEqual(
            evidence["result"],
            "source_and_cleanup_validated_downstream_not_delivered",
        )
        self.assertTrue(evidence["source_controls"]["rollback_passed"])
        self.assertEqual(evidence["source_controls"]["final_active_roles"], 0)
        self.assertEqual(evidence["sentinel_validation"]["role_management_records"], 0)
        self.assertEqual(evidence["sentinel_validation"]["add_records"], 0)
        self.assertEqual(evidence["sentinel_validation"]["remove_records"], 0)
        self.assertFalse(evidence["sentinel_validation"]["passed"])
        self.assertFalse(
            evidence["detection_engineering_output"]["live_detection_claim_allowed"]
        )
        self.assertTrue(evidence["cleanup"]["automation_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["analytics_rule_deleted"])
        self.assertTrue(evidence["cleanup"]["diagnostic_setting_deleted"])
        self.assertTrue(evidence["cleanup"]["route_within_authorized_window"])
        self.assertEqual(detections["IDN-002"]["status"], "planned")
        self.assertEqual(simulations["SIM-IDN-002-POS"]["status"], "observed")
        self.assertEqual(simulations["SIM-IDN-002-BEN"]["status"], "observed")

    def test_every_incident_references_a_public_case_report(self):
        for incident in read_rows("incidents.csv"):
            case_path = ROOT / incident["case_report_ref"]
            self.assertTrue(case_path.is_file(), incident["incident_id"])

    def test_idn_001_case_report_traces_only_supported_metrics(self):
        case = (ROOT / "incident-cases/IDN-001-REPEATED-FAILED-SIGNINS.md").read_text(
            encoding="utf-8"
        )
        for supported in (
            "108.264 seconds",
            "17.428 seconds",
            "one to zero",
            "EVD-20260808-IDN-001-SOAR-001",
            "EVD-20260809-IDN-001-SUPPRESSION-001",
        ):
            self.assertIn(supported, case)
        self.assertIn("does not support production MTTR", case)

    def test_architecture_separates_management_and_telemetry_planes(self):
        architecture = (
            ROOT / "architecture/xdr-identity-soar-architecture.mmd"
        ).read_text(encoding="utf-8")
        self.assertIn("management plane", architecture)
        self.assertIn("telemetry plane", architecture)
        self.assertNotIn("ENTRALOGS --> LIGHTHOUSE", architecture)

    def test_readme_has_portfolio_entry_points_and_honest_statuses(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Validated portfolio results", readme)
        self.assertIn("IDN-001-REPEATED-FAILED-SIGNINS.md", readme)
        self.assertIn("**License gated**", readme)
        self.assertIn("Repository contract tests | 24", readme)


if __name__ == "__main__":
    unittest.main()
