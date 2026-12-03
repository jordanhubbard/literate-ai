"""Core CLI command names shared by dispatch and documentation diagnostics.

The parser parity control keeps this vocabulary tied to registered commands.
It grants no execution authority and describes no external tool commands.
"""

TOP_LEVEL_COMMANDS = frozenset(
    {
        "build",
        "cache",
        "catalog",
        "clean",
        "component",
        "config",
        "design",
        "development-evidence",
        "doctor",
        "document",
        "flavor",
        "generate",
        "graph",
        "help",
        "init",
        "learn",
        "lock",
        "matrix",
        "onboard",
        "orchestrate",
        "package",
        "perf",
        "plan",
        "profile",
        "project",
        "prompt",
        "really-clean",
        "rebuild",
        "release",
        "render",
        "reparent",
        "run",
        "shadow",
        "skills",
        "spec",
        "status",
        "test",
        "update",
        "verify",
        "version",
        "video",
        "work",
        "worker",
    }
)
