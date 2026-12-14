from safe_utils import parse_literal

TEST_PASSWORD = "fixture-only-password"


def test_parse_literal():
    assert parse_literal("[1, 2]") == [1, 2]
