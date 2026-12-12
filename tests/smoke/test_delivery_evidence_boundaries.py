"""Evidence-tier separation tests for SDLC-001 platform cells and skill ablation."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from literate_ai.delivery_evidence_boundaries import (
    DELIVERY_EVIDENCE_BOUNDARY_REPORT_SCHEMA,
    PLATFORM_CELL_EVIDENCE_SCHEMA,
    DeliveryEvidenceBoundaryError,
    DeliveryEvidenceTier,
    PlatformCellEvidenceRecord,
    summarize_delivery_evidence_boundaries,
)
from tests.smoke.test_schema_catalog import SchemaCatalog

REPOSITORY = Path(__file__).resolve().parents[2]
REVISION = "49e2518280000000"
STALE_REVISION = "1111111111111111"


class DeliveryEvidenceBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schemas = SchemaCatalog()

    def _validate_schema(self, payload: dict[str, object], schema_id: str) -> None:
        schema, base = self.schemas.resolve(schema_id)
        self.schemas._validate(schema, payload, "$", base)

    def test_inspection_and_simulation_cannot_claim_platform_or_skill_qualification(
        self,
    ) -> None:
        for tier in (
            DeliveryEvidenceTier.SOURCE_INSPECTION,
            DeliveryEvidenceTier.LOCAL_SIMULATION,
        ):
            with self.subTest(tier=tier, claim="native_platform"):
                with self.assertRaises(DeliveryEvidenceBoundaryError) as exc:
                    PlatformCellEvidenceRecord(
                        record_id=f"{tier.value}-bad-platform",
                        tier=tier,
                        source_revision=REVISION,
                        subject="stub check",
                        passed=True,
                        qualifies_native_platform=True,
                    )
                self.assertEqual(
                    exc.exception.code, "delivery.evidence_tier_conflation"
                )

            with self.subTest(tier=tier, claim="skill_behavior"):
                with self.assertRaises(DeliveryEvidenceBoundaryError) as exc:
                    PlatformCellEvidenceRecord(
                        record_id=f"{tier.value}-bad-skill",
                        tier=tier,
                        source_revision=REVISION,
                        subject="instruction review",
                        passed=True,
                        qualifies_skill_behavior=True,
                    )
                self.assertEqual(
                    exc.exception.code, "delivery.evidence_tier_conflation"
                )

    def test_production_deployment_qualification_is_always_refused(self) -> None:
        with self.assertRaises(DeliveryEvidenceBoundaryError) as exc:
            PlatformCellEvidenceRecord(
                record_id="prod-claim",
                tier=DeliveryEvidenceTier.LOCAL_SIMULATION,
                source_revision=REVISION,
                subject="stub deploy",
                passed=True,
                qualifies_production_deployment=True,
            )
        self.assertEqual(
            exc.exception.code, "delivery.production_deployment_unqualified"
        )

    def test_skill_behavioral_record_requires_blinded_ablation_parameters(self) -> None:
        with self.assertRaises(DeliveryEvidenceBoundaryError) as exc:
            PlatformCellEvidenceRecord(
                record_id="skill-too-few-reps",
                tier=DeliveryEvidenceTier.SKILL_BEHAVIORAL,
                source_revision=REVISION,
                subject="ablation",
                passed=True,
                scorecard_path="verification/self-eval-blinded-ablation-scorecard.json",
                task_count=3,
                repetitions_per_cell=4,
                randomized_order=True,
                qualifies_skill_behavior=True,
            )
        self.assertEqual(exc.exception.code, "delivery.skill_behavioral_incomplete")

    def test_partitions_tiers_tracks_missing_platforms_and_binds_ablation_scorecard(
        self,
    ) -> None:
        scorecard_path = (
            REPOSITORY / "verification" / "self-eval-blinded-ablation-scorecard.json"
        )
        self.assertTrue(scorecard_path.is_file())
        scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
        task_ids = {entry["task_id"] for entry in scorecard.get("arm_summaries", [])}
        self.assertGreaterEqual(len(task_ids), 3)

        records = (
            PlatformCellEvidenceRecord(
                record_id="inspect-sdlc-001",
                tier=DeliveryEvidenceTier.SOURCE_INSPECTION,
                source_revision=REVISION,
                subject="audited adopt/release/worker modules",
                passed=True,
            ),
            PlatformCellEvidenceRecord(
                record_id="sim-deploy-recovery",
                tier=DeliveryEvidenceTier.LOCAL_SIMULATION,
                source_revision=REVISION,
                subject="stub deployment rollback and timeout controls",
                passed=True,
            ),
            PlatformCellEvidenceRecord(
                record_id="skill-ablation-fresh-cohort",
                tier=DeliveryEvidenceTier.SKILL_BEHAVIORAL,
                source_revision=REVISION,
                subject="45-attempt 3-task x 3-arm x 5-rep blinded skill ablation",
                passed=True,
                scorecard_path="verification/self-eval-blinded-ablation-scorecard.json",
                task_count=3,
                repetitions_per_cell=5,
                randomized_order=True,
                qualifies_skill_behavior=True,
            ),
            PlatformCellEvidenceRecord(
                record_id="native-linux-adopt",
                tier=DeliveryEvidenceTier.NATIVE_PLATFORM_CELL,
                source_revision=REVISION,
                subject="Linux native adopt/upgrade/remove/wheel-smoke",
                passed=True,
                platform_id="linux-x86_64",
                observed_host_os="linux",
                action="native-adopt-and-wheel-smoke",
                qualifies_native_platform=True,
            ),
            PlatformCellEvidenceRecord(
                record_id="stale-macos-cell",
                tier=DeliveryEvidenceTier.NATIVE_PLATFORM_CELL,
                source_revision=STALE_REVISION,
                subject="older macOS cell must not qualify current revision",
                passed=True,
                platform_id="macos-arm64",
                observed_host_os="macos",
                action="native-adopt",
                qualifies_native_platform=True,
            ),
        )
        for record in records:
            self._validate_schema(record.to_dict(), PLATFORM_CELL_EVIDENCE_SCHEMA)
            self.assertEqual(
                PlatformCellEvidenceRecord.from_dict(record.to_dict()), record
            )

        report = summarize_delivery_evidence_boundaries(
            records, expected_revision=REVISION
        )
        self._validate_schema(report, DELIVERY_EVIDENCE_BOUNDARY_REPORT_SCHEMA)
        self.assertEqual(report["qualified_native_platforms"], ["linux"])
        self.assertEqual(
            report["unqualified_native_platforms"], ["macos", "windows", "freebsd"]
        )
        self.assertTrue(report["skill_behavioral_qualified"])
        self.assertFalse(report["production_deployment_qualified"])
        self.assertEqual(report["stale_record_ids"], ["stale-macos-cell"])
        self.assertEqual(len(report["tiers"]["source-inspection"]), 1)
        self.assertEqual(len(report["tiers"]["local-simulation"]), 1)
        self.assertEqual(len(report["tiers"]["skill-behavioral"]), 1)
        self.assertEqual(len(report["tiers"]["native-platform-cell"]), 2)


if __name__ == "__main__":
    unittest.main()
