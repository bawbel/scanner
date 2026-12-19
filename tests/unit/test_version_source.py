"""
The package has one version (issue #303).

`scanner/__init__.py` holds `__version__`, and `pyproject.toml` reads it (a dynamic version), so the
version of the installed package, the one `pip` reports, cannot differ from it. Before this change
the number was typed in both files and nothing compared them.

The test passes while the two numbers agree. It fails when only one of them is changed and the
package is installed again, which is the mistake it is here to catch.

Run: pytest tests/unit/test_version_source.py -q
"""

from importlib.metadata import version

import scanner


def test_the_version_in_the_source_is_the_version_of_the_installed_package():
    assert scanner.__version__ == version("bawbel-scanner")
