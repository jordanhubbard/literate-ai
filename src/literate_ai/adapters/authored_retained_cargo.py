"""Authored Cargo receiving under original importer/provider/publication owners.

Reopening is model-free. The existing native package materializer and consumer
gates remain separate; no source-promotion record is constructed or bypassed.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field

from literate_ai.adapters.authored_publication_files import AuthoredPublicationFiles
from literate_ai.adapters.authored_qualification_projection import (
    CurrentAuthoredQualificationProjection,
    open_current_authored_qualification_projection,
    reopen_projected_authored_qualification,
)
from literate_ai.adapters.authored_qualification_publication import (
    _read_committed_authored_reference,
)
from literate_ai.adapters.authored_qualification_receiving import (
    ReviewedAuthoredQualificationInputs,
)
from literate_ai.adapters.qualification_archive import reopen_qualification_archive
from literate_ai.adapters.retained_cargo_current import RetainedCargoImporterAuthority
from literate_ai.adapters.retained_cargo_files import RetainedCargoFileSnapshot
from literate_ai.adapters.retained_cargo_materialization import (
    _materialize_verified_retained_cargo_packages,
)
from literate_ai.adapters.retained_cargo_plan import (
    _verify_retained_cargo_package_values,
    reopen_retained_cargo_plan,
)
from literate_ai.contracts.authored_retained_cargo import AuthoredRetainedCargoBinding


@dataclass(frozen=True, slots=True)
class AuthoredRetainedCargoInputs:
    files: RetainedCargoFileSnapshot
    importer: RetainedCargoImporterAuthority
    provider: ReviewedAuthoredQualificationInputs
    projection: CurrentAuthoredQualificationProjection
    _check: object = field(repr=False, compare=False)

    def require_unchanged(self):
        self._check(self)

    def preflight(self, *, max_plan_bytes):
        self.require_unchanged()
        plan = reopen_retained_cargo_plan(
            self.files.plan_content,
            self.files.binding,
            max_bytes=max_plan_bytes,
        )
        if plan != self.files.plan:
            raise ValueError("retained.authored.cargo.plan-mismatch")
        self.require_unchanged()
        return plan


@contextmanager
def open_authored_retained_cargo_inputs(
    files,
    importer,
    provider,
    *,
    native_sdk_inputs=None,
    maximum_archive_bytes=256 * 1024**2,
):
    """Hold real current review and the provider's actual named commit marker.

    The publisher already checked original run retirement before committing this
    marker. A receiver neither interprets historical scratch coordinates on its
    own host nor acquires deletion rights from them. Archive semantics and the
    importing consumer's full native gates are still mandatory.
    """
    if (
        type(files) is not RetainedCargoFileSnapshot
        or type(files.binding) is not AuthoredRetainedCargoBinding
        or type(importer) is not RetainedCargoImporterAuthority
        or type(provider) is not ReviewedAuthoredQualificationInputs
    ):
        raise TypeError("retained.authored.cargo.original-inputs-required")
    if (
        type(maximum_archive_bytes) is not int
        or not 0 < maximum_archive_bytes <= 256 * 1024**2
    ):
        raise ValueError("retained.authored.cargo.archive-limit")
    active = True
    with (
        open_current_authored_qualification_projection(
            provider, native_sdk_inputs=native_sdk_inputs
        ) as projection,
        AuthoredPublicationFiles(provider, writable=False) as publication,
    ):

        def check(candidate):
            if not active:
                raise ValueError("retained.authored.cargo.owner-expired")
            if (
                candidate is not owner
                or candidate.files is not files
                or candidate.importer is not importer
                or candidate.provider is not provider
                or candidate.projection is not projection
            ):
                raise ValueError("retained.authored.cargo.original-owner-required")
            files.require_authored_unchanged()
            importer.require_unchanged()
            provider.require_unchanged()
            projection.require_unchanged()
            binding = files.binding
            binding.require_producer_review(provider.review)
            if (
                files.project.root != importer.project.root
                or provider.importer.root != importer.project.root
                or binding.importer_project_id != importer.project.definition.project_id
                or binding.identity != importer.reviewed_binding_identity
                or binding.source_store_id != importer.configured_store_id
                or files.plan.gates != importer.gates.commands
            ):
                raise ValueError("retained.authored.cargo.importer-mismatch")
            targets = tuple(
                target
                for target in projection.cargo_targets
                if target.component_revision
                == provider.plan.execution_plan.root_revision
            )
            if len(targets) != 1 or not targets[0].library:
                raise ValueError("retained.authored.cargo.library-target-required")
            target = targets[0]
            if (
                files.plan.cargo_identity != target.build_system_toolchain_identity
                or files.plan.rustc_identity != target.language_compiler_identity
                or not {
                    target.build_system_toolchain_identity,
                    target.language_compiler_identity,
                }
                <= set(importer.gates.toolchains)
            ):
                raise ValueError("retained.authored.cargo.current-tools-mismatch")
            reference, _, _ = _read_committed_authored_reference(
                publication,
                provider,
                binding.reference.attempt,
                maximum_archive_bytes,
                expected_identity=binding.reference.identity,
            )
            if reference != binding.reference:
                raise ValueError("retained.authored.cargo.publication-mismatch")
            files.require_authored_unchanged()
            importer.require_unchanged()
            projection.require_unchanged()

        owner = AuthoredRetainedCargoInputs(
            files, importer, provider, projection, check
        )
        try:
            owner.require_unchanged()
            yield owner
            owner.require_unchanged()
        finally:
            active = False


def verify_authored_retained_cargo_archive(
    *,
    read_current,
    read_archive,
    max_plan_bytes,
    max_archive_bytes,
    max_records,
    max_package_bytes,
):
    """Verify every authored run, then select the exact reviewed native package set."""
    if any(
        type(value) is not int or value <= 0
        for value in (max_plan_bytes, max_archive_bytes, max_records, max_package_bytes)
    ):
        raise ValueError("retained.authored.cargo.limits-invalid")
    if not callable(read_current) or not callable(read_archive):
        raise TypeError("retained.authored.cargo.explicit-readers-required")
    current = read_current()
    if type(current) is not AuthoredRetainedCargoInputs:
        raise TypeError("retained.authored.cargo.original-inputs-required")
    plan = current.preflight(max_plan_bytes=max_plan_bytes)
    binding = current.files.binding
    reference = binding.qualification_archive
    if reference.size > max_archive_bytes:
        raise ValueError("retained.authored.cargo.archive-limit")
    content = read_archive(binding.source_store_id, reference, max_archive_bytes)
    reader = reopen_qualification_archive(
        content, reference, max_bytes=max_archive_bytes, max_records=max_records
    )
    reopened = reopen_projected_authored_qualification(
        current.projection,
        reader,
        binding.reference.products_identity,
        max_package_bytes=max_package_bytes,
    )
    if reopened.membership.result.identity != binding.qualification_identity:
        raise ValueError("retained.authored.cargo.qualification-mismatch")
    captures = tuple(
        capture
        for capture in reopened.captures
        if capture.run.request.run_identity == binding.run_identity
    )
    if len(captures) != 1 or captures[0].exports != binding.exports:
        raise ValueError("retained.authored.cargo.run-exports-mismatch")
    capture = captures[0]
    _verify_retained_cargo_package_values(
        plan,
        binding,
        capture,
        max_package_bytes=max_package_bytes,
        max_entries=max_records,
    )
    current.require_unchanged()
    latest = read_current()
    if type(latest) is not AuthoredRetainedCargoInputs or latest is not current:
        raise ValueError("retained.authored.cargo.original-inputs-changed")
    latest.preflight(max_plan_bytes=max_plan_bytes)
    current.require_unchanged()
    return plan, capture


def materialize_authored_retained_cargo_archive(
    files, *, read_current, read_archive, environment=None, **limits
):
    """Compose authored verification with the unchanged native package writer."""
    if (
        type(files) is not RetainedCargoFileSnapshot
        or type(files.binding) is not AuthoredRetainedCargoBinding
        or files.manifest_state != "after"
        or files.package_state not in {"absent", "provision", "present"}
    ):
        raise ValueError("retained.authored.cargo.after-state-required")
    files.require_unchanged()
    observed = []

    def current():
        value = read_current()
        if type(value) is not AuthoredRetainedCargoInputs or value.files is not files:
            raise TypeError("retained.authored.cargo.original-inputs-required")
        observed.append(value)
        return value

    plan, capture = verify_authored_retained_cargo_archive(
        read_current=current, read_archive=read_archive, **limits
    )
    return _materialize_verified_retained_cargo_packages(
        files,
        plan=plan,
        capture=capture,
        baseline=observed[-1],
        read_current=current,
        max_package_bytes=limits["max_package_bytes"],
        max_records=limits["max_records"],
        environment=environment,
    )
