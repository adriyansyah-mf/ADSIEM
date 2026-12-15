# tests/server-api/test_query_builder.py
from app.core.query_builder import tree_to_query


def test_one_of_uses_terms_on_keyword_field():
    q = tree_to_query({"field": "log_type", "operator": "one_of", "value": ["a", "b"]})
    assert q == {"terms": {"log_type": ["a", "b"]}}


def test_not_one_of_is_must_not_terms():
    q = tree_to_query({"field": "log_type", "operator": "not_one_of", "value": ["a"]})
    assert q == {"bool": {"must_not": [{"terms": {"log_type": ["a"]}}]}}


def test_between_is_inclusive_range():
    q = tree_to_query({"field": "created_at", "operator": "between", "value": ["2026-01-01", "2026-01-02"]})
    assert q == {"range": {"created_at": {"gte": "2026-01-01", "lte": "2026-01-02"}}}


def test_negate_wraps_condition_in_must_not():
    q = tree_to_query({"field": "decoded_fields.user.name", "operator": "equals", "value": "root", "negate": True})
    assert q == {"bool": {"must_not": [{"term": {"decoded_fields.user.name.keyword": "root"}}]}}


def test_disabled_condition_is_dropped():
    assert tree_to_query({"field": "log_type", "operator": "equals", "value": "x", "disabled": True}) is None


def test_empty_one_of_and_half_between_are_dropped():
    assert tree_to_query({"field": "log_type", "operator": "one_of", "value": []}) is None
    assert tree_to_query({"field": "created_at", "operator": "between", "value": ["2026-01-01"]}) is None


def test_old_tree_without_new_keys_unchanged():
    old = {"logic": "AND", "children": [{"field": "log_type", "operator": "equals", "value": "x"}]}
    assert tree_to_query(old) == {"bool": {"must": [{"term": {"log_type": "x"}}]}}


def test_disallowed_field_still_rejected():
    assert tree_to_query({"field": "_id", "operator": "one_of", "value": ["x"]}) is None
