"""CLAUDE.md security rule 4: lifeguard never imports from apps/ or integrations/."""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "lifeguard"
FORBIDDEN_PREFIXES = ("orbitloom_api", "integrations", "apps")


def _imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(), filename=str(path))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.append(node.module)
    return names


def _violations(path: Path) -> list[str]:
    return [name for name in _imported_modules(path) if name.split(".")[0] in FORBIDDEN_PREFIXES]


def test_lifeguard_source_has_no_forbidden_imports():
    sources = sorted(SRC.rglob("*.py"))
    assert sources, "expected lifeguard source files"
    offenders = {str(p.relative_to(SRC)): v for p in sources if (v := _violations(p))}
    assert offenders == {}


def test_boundary_check_detects_a_forbidden_import(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("from orbitloom_api.main import create_app\nimport integrations.whoop\n")
    assert _violations(bad) == ["orbitloom_api.main", "integrations.whoop"]
