from src.app import is_valid_name


def test_accepts_a_non_empty_name() -> None:
    assert is_valid_name("Tether")


def test_rejects_an_empty_name() -> None:
    assert not is_valid_name("  ")
