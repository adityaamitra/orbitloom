import importlib

import lifeguard

SUBPACKAGES = ["registry", "policies", "approvals", "executor", "adapters", "audit"]


def test_version_is_set():
    assert lifeguard.__version__


def test_subpackages_import():
    for name in SUBPACKAGES:
        module = importlib.import_module(f"lifeguard.{name}")
        assert module.__doc__, f"lifeguard.{name} should document its purpose"
