"""Model-free current inputs for independently reviewed authored evidence.

The receiver starts from an externally reviewed file reference, not a plan taken
from the candidate archive. Historical provider/model intent is reprojected using
the existing logical planner. No coding CLI is selected, observed or invoked.
This scope grants no producer execution, publication or importer admission rights.
"""

import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from literate_ai._filesystem import require_safe_directory
from literate_ai.adapters.authored_qualification_authority import (
    read_current_authored_qualification_authority,
)
from literate_ai.adapters.authored_qualification_oracles import (
    CurrentAuthoredQualificationOracles,
    read_current_authored_qualification_oracles,
)
from literate_ai.adapters.authored_qualification_planning import (
    CurrentAuthoredQualificationPlan,
    _reviews,
)
from literate_ai.adapters.generation_preparation import (
    LockedComponentModelSelectionAdapter,
)
from literate_ai.adapters.project_validation import validated_project_authority_identity
from literate_ai.adapters.standard_lifecycle_binding import (
    ResolvedStandardProjectLifecycleDriver,
    resolve_standard_project_lifecycle_driver,
)
from literate_ai.adapters.standard_project import (
    FilesystemStandardProjectPlanningAdapter,
)
from literate_ai.application.generation_preparation import GenerationPreparationRequest
from literate_ai.contracts import StandardProjectLifecycleDriver
from literate_ai.contracts.authored_qualification_receiving import (
    AuthoredQualificationReceivingReview,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_json_bytes
from literate_ai.contracts.paths import canonical_relative_posix_paths
from literate_ai.projects import (
    PROJECT_FILENAME,
    LoadedProject,
    PinnedInputClosure,
    ProjectConfigurationStore,
)


@dataclass(frozen=True, slots=True)
class ReviewedAuthoredQualificationInputs:
    """Original bounded read scope; decoded review bytes cannot restore it."""

    importer: LoadedProject
    review: AuthoredQualificationReceivingReview
    oracles: CurrentAuthoredQualificationOracles
    binding: ResolvedStandardProjectLifecycleDriver
    _check: object = field(repr=False, compare=False)

    @property
    def plan(self):
        return self.review.plan

    def require_unchanged(self):
        self._check(self)


def is_authored_qualification_evidence_owner(current):
    """Closed owner set for read-only evidence checks, never execution dispatch."""
    return isinstance(current, CurrentAuthoredQualificationPlan) or (
        type(current) is ReviewedAuthoredQualificationInputs
    )


def authored_qualification_model_intent(current):
    if not is_authored_qualification_evidence_owner(current):
        raise TypeError("original authored qualification evidence owner required")
    current.require_unchanged()
    if isinstance(current, CurrentAuthoredQualificationPlan):
        return current.standard.coding_cli.name, current._pipeline_model
    if type(current) is ReviewedAuthoredQualificationInputs:
        return current.review.coding_provider, current.review.pipeline_model
    raise TypeError("original authored qualification evidence owner required")


@contextmanager
def open_reviewed_authored_qualification_inputs(
    importer_project_root,
    *,
    review_path,
    reviewed_review,
    configured_store_id,
    provider_project_root,
    selection,
    native_sdk_inputs=None,
    maximum_review_bytes=16 * 1024**2,
    reviewer=validated_project_authority_identity,
    binding_resolver=resolve_standard_project_lifecycle_driver,
):
    """Reopen independently approved bytes plus real current provider inputs.

    reviewed_review must come from the importing maintainer's authority, never
    hashing a candidate file as approval. Store and provider coordinates come
    from current operator configuration, not archive data. A native receiving
    transaction must additionally check actual provider publication, importer
    review, retained wrapper custody, full consumer gates and current tools.
    """
    if (
        type(maximum_review_bytes) is not int
        or not 0 < maximum_review_bytes <= 256 * 1024**2
        or type(reviewed_review) is not BlobRef
        or reviewed_review.media_type != "application/json"
        or not 0 < reviewed_review.size <= maximum_review_bytes
    ):
        raise ValueError("qualification.authored.receiving_review_limit")
    if not isinstance(selection, GenerationPreparationRequest):
        raise TypeError("original provider generation selection required")
    canonical_relative_posix_paths(
        (PROJECT_FILENAME, review_path), label="independent receiving review files"
    )
    if len(review_path) > 128:
        raise ValueError("qualification.authored.receiving_review_path")
    importer_root = Path(importer_project_root).absolute()
    if ".." in importer_root.parts:
        raise ValueError("qualification.authored.receiving_importer_path")
    require_safe_directory(importer_root)
    configuration = ProjectConfigurationStore(
        importer_root, maximum_bytes=maximum_review_bytes
    ).read()
    inputs = PinnedInputClosure(
        maximum_files=2,
        maximum_file_bytes=maximum_review_bytes,
        maximum_total_bytes=2 * maximum_review_bytes,
    )
    inputs.pin(
        configuration.root / PROJECT_FILENAME,
        boundary=configuration.root,
        label="receiving-importer-project",
        expected_content=configuration.content,
    )
    content = inputs.pin(
        configuration.root / review_path,
        boundary=configuration.root,
        label="independently-reviewed-authored-producer",
        expected_identity=reviewed_review.identity,
    )
    if len(content) != reviewed_review.size:
        raise ValueError("qualification.authored.receiving_review_size")
    data = json.loads(content)
    if canonical_json_bytes(data) != content:
        raise ValueError("qualification.authored.receiving_review_canonical")
    review = AuthoredQualificationReceivingReview.from_dict(data)
    if (
        review.importer_project_id != configuration.definition.project_id
        or review.source_store_id != configured_store_id
    ):
        raise ValueError("qualification.authored.receiving_importer_mismatch")
    authority = read_current_authored_qualification_authority(
        provider_project_root, selection
    )
    oracles = read_current_authored_qualification_oracles(
        authority, review.profile_path
    )
    driver = authority.project.definition.lifecycle_driver
    if not isinstance(driver, StandardProjectLifecycleDriver):
        raise ValueError("qualification.authored.standard_driver_required")
    binding = binding_resolver(driver)
    if (
        type(binding) is not ResolvedStandardProjectLifecycleDriver
        or binding.driver != driver
    ):
        raise TypeError("original resolved Standard binding required")
    importer = LoadedProject(configuration.root, configuration.definition)
    active = True

    def check(candidate):
        if not active:
            raise ValueError("qualification.authored.receiving_owner_expired")
        if (
            candidate is not owner
            or candidate.importer is not importer
            or candidate.review is not review
            or candidate.oracles is not oracles
            or candidate.binding is not binding
        ):
            raise ValueError("qualification.authored.original_receiving_owner_required")
        inputs.require_unchanged()
        oracles.require_unchanged()
        binding.require_unchanged()
        plan = review.plan
        # This existing planner resolves logical model intent from current
        # authoring. It never calls its executable coding_cli_selector.
        execution_plan = FilesystemStandardProjectPlanningAdapter(
            model_selector=LockedComponentModelSelectionAdapter(
                pipeline_model=review.pipeline_model
            ),
            native_sdk_inputs=native_sdk_inputs,
        ).plan_for_coding_cli(authority.locked, coding_cli=review.coding_provider)
        if (
            authority.origin != plan.origin
            or oracles.identity != plan.oracle_set_identity
            or oracles.profile.identity != plan.profile_identity
            or oracles.profile.minimum_clean_runs != plan.minimum_clean_runs
            or execution_plan != plan.execution_plan
            or _reviews(oracles, reviewer) != plan.project_reviews
            or binding.driver.identity != plan.driver_identity
            or binding.policy.identity != plan.lifecycle_policy_identity
            or binding.distribution.identity != plan.framework_distribution_identity
        ):
            raise ValueError("qualification.authored.receiving_provider_mismatch")
        inputs.require_unchanged()
        oracles.require_unchanged()
        binding.require_unchanged()

    owner = ReviewedAuthoredQualificationInputs(
        importer, review, oracles, binding, check
    )
    try:
        with oracles.capture_current():
            owner.require_unchanged()
            yield owner
            owner.require_unchanged()
    finally:
        active = False
