"""pytest runs with --import-mode=importlib (pytest.ini). There a file named
test_x.int.py is imported as the module `test_x.int`, which first creates an empty
parent module `test_x`; a test_x.py beside it then resolves to that empty module and
none of its tests are collected, without any error. Keep the two names distinct."""
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]


def test_no_dotted_test_file_shadows_a_plain_one():
    shadowed = []
    for f in TESTS.rglob("test_*.py"):
        stem = f.name[: -len(".py")]
        if "." in stem:
            plain = f.with_name(stem.split(".", 1)[0] + ".py")
            if plain.exists():
                shadowed.append(f"{f.relative_to(TESTS)} hides {plain.relative_to(TESTS)}")
    assert not shadowed, shadowed
