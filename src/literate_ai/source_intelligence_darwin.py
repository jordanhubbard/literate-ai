"""macOS closed provider broker: precise STATUS, gated parts, typed refusal (ADR
0082 §12).

The Darwin requirement is OPEN. Nothing here is completion, and every
production entry refuses typed (``project.source_intelligence_confinement_
unavailable``) BEFORE any custody exists.

Why the C2 broker is blocked on macOS (not merely unqualified):

- Per-run custody needs the owner to CREATE private directories (the sealed
  snapshot copy, the bundle copy, the output store) and to prove each node is
  the one it created. Darwin has NO unprivileged creating primitive that
  returns a handle to the created directory (``DARWIN-CUSTODY-DESIGN.md``
  rev 4, P1: ``O_CREAT|O_DIRECTORY`` is EINVAL; ``openbyid_np`` needs an
  entitlement). The candidates are settled and are NOT re-proposed here:
  C1 (0300 name-secrecy fence) REFUTED; C7 (``UF_APPEND`` held parent)
  REFUTED natively (rename-over); C6 (tight APFS object-id bracket) on
  TECHNICAL HOLD (no published allocation contract); C2-C5 refuted or
  forbidden. B1 typed refusal before ``mkdirat`` is safety-only.
- Output authenticity: macOS has no anonymous file a same-uid peer cannot
  reach; the provider (SQLite) writes its outputs by path, so the output
  store stays writable by a same-uid peer. A different principal is a
  PROPOSAL only (no dedicated user or privileged helper is authorized).

What is implemented here, because it does not depend on the refuted custody:
the deterministic deny-default Seatbelt (SBPL) profile text for a run whose
directories ALREADY have proven custody (they do not, today), and the typed
refusal. Neither has executed on macOS. A CodeGraph Darwin bundle profile
(Mach-O binding, code-signature identity) is NOT implemented: the binding
refuses ``provider_shape_unsupported`` for every Darwin machine."""

from __future__ import annotations

from literate_ai.project_source_index import ProjectSourceIntelligenceError

UNAVAILABLE = "project.source_intelligence_confinement_unavailable"

STATUS = {
    "platform": "darwin",
    "implemented": [
        "deterministic deny-default Seatbelt profile text (unexecuted)",
        "typed refusal before any custody",
    ],
    "not_implemented": [
        "Darwin CodeGraph bundle binding (Mach-O load commands, code signatures)",
        "launcher (sandbox_init / posix_spawn) and kqueue EVFILT_PROC shutdown witness",
        "task_for_pid denial witness (hardened runtime without get-task-allow)",
    ],
    "blocked": [
        "per-run directory creating custody: no unprivileged creating primitive; "
        "C1 and C7 REFUTED, C6 on TECHNICAL HOLD (DARWIN-CUSTODY-DESIGN rev 4)",
        "same-uid by-path output authenticity (proposals only; no new princ"
        "ipal authorized)",
    ],
    "qualified": False,
}


def _quote(text: str) -> str:
    if any(ord(character) < 0x20 for character in text) or not text.startswith("/"):
        raise ValueError(f"an SBPL path must be absolute and printable: {text!r}")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def seatbelt_profile(read_roots: list[str], write_root: str) -> str:
    """Deny-default SBPL: reads only below the per-run sealed copies, writes
    only below the per-run output store, no fork/exec after launch, no
    network, no Mach lookups, no IPC. UNEXECUTED; the roots' creation
    custody is the blocked item above."""
    if write_root in read_roots:
        raise ValueError("the output store must not be an input root")
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-info-pidinfo (target self))",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        '(allow file-read-metadata (literal "/"))',
    ]
    for root in sorted(set(read_roots)):
        lines.append(f"(allow file-read* (subpath {_quote(root)}))")
    lines.append(f"(allow file-read* file-write* (subpath {_quote(write_root)}))")
    lines += [
        "(deny process-fork)",
        "(deny process-exec)",
        "(deny network*)",
        "(deny mach-lookup)",
        "(deny ipc*)",
    ]
    return "\n".join(lines) + "\n"


def require_darwin_support(deadline) -> None:
    """The production entry on macOS: typed refusal before ANY custody."""
    deadline.require("support probe")
    raise ProjectSourceIntelligenceError(
        UNAVAILABLE,
        "the macOS closed provider broker is BLOCKED: no unprivileged directory "
        "creating custody (C1/C7 refuted, C6 on hold) and no same-uid output "
        "authenticity; the Darwin requirement stays OPEN (not completion)",
    )


__all__ = ["STATUS", "require_darwin_support", "seatbelt_profile"]
