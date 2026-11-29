from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = (
    Path(__file__).parents[2]
    / "docs"
    / "presentations"
    / "literate-ai-manager-overview"
    / "publish_google_workspace.py"
)
SPEC = importlib.util.spec_from_file_location("publish_google_workspace", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
PUBLISHER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISHER)


def _metadata(*_args: object, **_kwargs: object) -> dict[str, object]:
    return {
        "id": "stable-id",
        "name": "Stable resource",
        "mimeType": PUBLISHER.SLIDES_GOOGLE,
        "version": "1",
        "parents": ["shared-drive"],
        "capabilities": {
            "canEdit": True,
            "canDownload": True,
            "canShare": True,
        },
    }


class GoogleWorkspacePublicationTests(unittest.TestCase):
    def test_preflight_rejects_anonymous_reader(self) -> None:
        permissions = [
            {
                "type": "domain",
                "domain": "nvidia.com",
                "role": "reader",
                "allowFileDiscovery": False,
            },
            {
                "type": "anyone",
                "domain": None,
                "role": "reader",
                "allowFileDiscovery": False,
            },
        ]
        with (
            mock.patch.object(PUBLISHER, "_json", _metadata),
            mock.patch.object(PUBLISHER, "_permissions", return_value=permissions),
            self.assertRaisesRegex(RuntimeError, "organization-restricted"),
        ):
            PUBLISHER._resource_preflight(
                "token",
                member="presentation",
                file_id="stable-id",
                expected_mime=PUBLISHER.SLIDES_GOOGLE,
            )

    def test_preflight_accepts_declared_domain_reader(self) -> None:
        permissions = [
            {
                "type": "domain",
                "domain": "nvidia.com",
                "role": "reader",
                "allowFileDiscovery": False,
            },
            {
                "type": "user",
                "domain": None,
                "role": "owner",
                "allowFileDiscovery": None,
            },
        ]
        with (
            mock.patch.object(PUBLISHER, "_json", _metadata),
            mock.patch.object(PUBLISHER, "_permissions", return_value=permissions),
        ):
            result = PUBLISHER._resource_preflight(
                "token",
                member="presentation",
                file_id="stable-id",
                expected_mime=PUBLISHER.SLIDES_GOOGLE,
            )

        self.assertIs(result["organization_reader_present"], True)

    def test_same_role_principal_replacement_is_refused(self) -> None:
        before = [
            {
                "id": "owner-1",
                "type": "user",
                "domain": None,
                "role": "owner",
                "allowFileDiscovery": None,
            },
            {
                "id": "reader-a",
                "type": "user",
                "domain": None,
                "role": "reader",
                "allowFileDiscovery": None,
            },
        ]
        after = [before[0], {**before[1], "id": "reader-b"}]
        with self.assertRaisesRegex(RuntimeError, "sharing changed"):
            PUBLISHER.require_access_unchanged(
                "presentation", before, after, added_org_reader=False
            )

    def test_unchanged_sharing_in_any_order_is_accepted(self) -> None:
        before = [
            {
                "id": "a",
                "type": "domain",
                "domain": "nvidia.com",
                "role": "reader",
                "allowFileDiscovery": False,
            },
            {
                "id": "b",
                "type": "user",
                "domain": None,
                "role": "owner",
                "allowFileDiscovery": None,
            },
        ]
        PUBLISHER.require_access_unchanged(
            "presentation", before, list(reversed(before)), added_org_reader=False
        )

    def test_only_the_publisher_added_org_reader_is_tolerated(self) -> None:
        before = [
            {
                "id": "b",
                "type": "user",
                "domain": None,
                "role": "owner",
                "allowFileDiscovery": None,
            },
        ]
        org = {
            "id": "n",
            "type": "domain",
            "domain": "nvidia.com",
            "role": "reader",
            "allowFileDiscovery": False,
        }
        PUBLISHER.require_access_unchanged(
            "narrative", before, [*before, org], added_org_reader=True
        )
        with self.assertRaisesRegex(RuntimeError, "sharing changed"):
            PUBLISHER.require_access_unchanged(
                "narrative", before, [*before, org], added_org_reader=False
            )
        with self.assertRaisesRegex(RuntimeError, "sharing changed"):
            PUBLISHER.require_access_unchanged(
                "narrative",
                before,
                [*before, {**org, "domain": "example.com"}],
                added_org_reader=True,
            )

    def test_export_content_must_match_local_members(self) -> None:
        here = SCRIPT.parent
        pptx = here / "literate-ai-manager-and-engineering-overview.pptx"
        docx = here / "literate-ai-manager-and-engineering-overview.docx"
        identity = PUBLISHER.require_matching_exports(
            pptx=pptx, exported_pptx=pptx, docx=docx, exported_docx=docx
        )
        self.assertEqual(set(identity), {"presentation", "narrative"})
        slides = PUBLISHER.pptx_content(pptx)
        self.assertEqual(len(slides), 26)
        self.assertTrue(all(slide["notes"] for slide in slides))
        changed = [dict(slide) for slide in slides]
        changed[20] = {**changed[20], "notes": changed[20]["notes"] + " stale"}
        with (
            mock.patch.object(PUBLISHER, "pptx_content", side_effect=[slides, changed]),
            self.assertRaisesRegex(RuntimeError, r"differing \[21\]"),
        ):
            PUBLISHER.require_matching_exports(
                pptx=pptx, exported_pptx=pptx, docx=docx, exported_docx=docx
            )
        narrative = PUBLISHER.docx_content(docx)
        self.assertGreater(len(narrative["headings"]), 0)
        stale = {**narrative, "paragraphs": narrative["paragraphs"][:-1]}
        with (
            mock.patch.object(
                PUBLISHER, "docx_content", side_effect=[narrative, stale]
            ),
            self.assertRaisesRegex(RuntimeError, "Google Doc content differs"),
        ):
            PUBLISHER.require_matching_exports(
                pptx=pptx, exported_pptx=pptx, docx=docx, exported_docx=docx
            )


if __name__ == "__main__":
    unittest.main()
