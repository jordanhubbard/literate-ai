"""Software-neutral contracts and lifecycle services for literate programming."""

import os as _os

if "LITAI_PROTECTED_OWNER" in _os.environ:
    # ADR 0082 §10: the protected owner's entry witness (the exact descriptor
    # table and the sealed original inputs) is taken at the FIRST package
    # import, before any other module (or ctypes/libffi) opens a descriptor.
    from .protected_owner import consume_entry as _consume_entry

    _consume_entry()

from .version import DISTRIBUTION_VERSION

__version__ = DISTRIBUTION_VERSION

__all__ = ["DISTRIBUTION_VERSION", "__version__"]
