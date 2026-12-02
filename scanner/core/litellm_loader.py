"""
Bawbel Scanner - the one place that imports litellm.

Importing litellm makes a network request: it fetches its model price list from a public URL, before
any key is checked, and falls back to a local copy when it cannot. Nothing from the user's files is
in that request, but a scan that is meant to work offline should make no request at all.

LITELLM_LOCAL_MODEL_COST_MAP=True makes litellm use its bundled copy. The scanner sets it in the
process before every import of litellm, so every place that imports it goes through here. A value the
user already set is kept: setdefault, not an assignment.

The setting has no effect once litellm is already imported, for example by the program that called
the scanner. The scanner cannot undo that.
"""

from __future__ import annotations

import importlib
import os
from types import ModuleType

COST_MAP_ENV = "LITELLM_LOCAL_MODEL_COST_MAP"


def import_litellm() -> ModuleType:
    """Import litellm with its price list fetch switched off. Raises ImportError if it is absent."""
    os.environ.setdefault(COST_MAP_ENV, "True")
    return importlib.import_module("litellm")
