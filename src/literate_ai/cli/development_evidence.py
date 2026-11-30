"""CLI adapter for explicit development-evidence key creation (k2, inactive).

``litai development-evidence key create --acknowledge-development-key`` creates
one new purpose-bound key at the fixed destination
``<config_root>/development-evidence/ed25519.key`` and prints only its public
key. It has no path, force, seed, import or conversion argument, and it writes
no configuration, trust policy or revocation: nothing is trusted or activated.
It creates only that private directory (and a missing configuration root) with
mode 0700. Non-POSIX hosts are refused because key custody there needs ACLs.

The command is source wiring under review; it is not to be run on a
development host. ``created_by`` in the document is a declaration, not proof of
key origin; a hand-wrapped seed is outside the trusted same-operator model.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

DEVELOPMENT_EVIDENCE_KEY_CREATED_SCHEMA = (
    "literate-ai/development-evidence-key-created@1"
)
# Truthful for every phase the owner may report as unconfirmed; names no path.
KEY_CREATE_UNCONFIRMED_MESSAGE = (
    "development key creation or cleanup could not be confirmed; private key "
    "entries may remain in the development-evidence directory; nothing was "
    "configured or trusted"
)


def development_evidence_key_destination() -> Path:
    from literate_ai.adapters.user_paths import resolve_user_paths

    return (
        Path(resolve_user_paths().config_root) / "development-evidence" / "ed25519.key"
    )


def development_evidence_from_args(
    args: argparse.Namespace,
) -> tuple[dict[str, Any], int]:
    from literate_ai._filesystem import UnsafeFilesystemPathError, ensure_safe_directory
    from literate_ai.adapters.development_evidence_key import (
        DEVELOPMENT_EVIDENCE_PURPOSE,
        DevelopmentEvidenceKeyError,
        create_development_evidence_key,
    )

    from .errors import CliFailure

    if (
        getattr(args, "development_evidence_command", None) != "key"
        or getattr(args, "key_command", None) != "create"
    ):
        raise CliFailure("cli.usage", "development-evidence key create is required")
    if args.acknowledge_development_key is not True:
        raise CliFailure(
            "development_evidence.acknowledgement_required",
            "pass --acknowledge-development-key to create a development key",
        )
    if os.name != "posix":
        raise CliFailure(
            "development_evidence.platform_unsupported",
            "development key custody requires POSIX file permissions",
        )
    destination = development_evidence_key_destination()
    try:
        ensure_safe_directory(destination.parent, mode=0o700)
        public_key = create_development_evidence_key(destination)
    except DevelopmentEvidenceKeyError as exc:
        raise CliFailure(
            exc.code,
            KEY_CREATE_UNCONFIRMED_MESSAGE
            if exc.code == "development_evidence.key_create_unconfirmed"
            else "development key was not created",
        ) from None
    except (OSError, UnsafeFilesystemPathError):
        raise CliFailure(
            "development_evidence.key_destination_invalid",
            "development key directory is unsafe",
        ) from None
    return {
        "schema": DEVELOPMENT_EVIDENCE_KEY_CREATED_SCHEMA,
        "purpose": DEVELOPMENT_EVIDENCE_PURPOSE,
        "public_key": public_key.hex(),
    }, 0


def add_development_evidence_parser(commands: argparse._SubParsersAction) -> None:
    root = commands.add_parser(
        "development-evidence",
        help="explicit, inactive development-evidence operator commands",
        description=(
            "Creates a purpose-bound development-evidence key only on explicit "
            "acknowledgement. Nothing is configured, trusted or activated."
        ),
    )
    groups = root.add_subparsers(dest="development_evidence_command", required=True)
    key = groups.add_parser("key", help="development-evidence key custody")
    actions = key.add_subparsers(dest="key_command", required=True)
    create = actions.add_parser(
        "create",
        help="create one new key at the fixed private destination",
        description=(
            "Generates one new Ed25519 key, writes it once as a private "
            "purpose-bound document under the user configuration root, and "
            "prints only its public key. It refuses an existing key and never "
            "imports, converts or trusts anything."
        ),
    )
    create.add_argument(
        "--acknowledge-development-key",
        action="store_true",
        required=True,
        help="acknowledge creating a same-operator development key",
    )
