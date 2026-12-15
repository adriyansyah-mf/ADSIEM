"""Saved search columns: the request model accepts only searchable fields,
at most 20 (runs without the stack; the round trip is in
test_saved_searches_api.int.py)."""
import pytest
from pydantic import ValidationError

from app.api.routes.saved_searches import SavedSearchIn, SavedSearchOut
from app.models.models import SavedSearch


def test_model_has_a_columns_attribute():
    assert hasattr(SavedSearch, "columns")
    assert "columns" in SavedSearchOut.model_fields


def test_columns_default_to_none_and_accept_allowed_fields():
    assert SavedSearchIn(name="a").columns is None
    body = SavedSearchIn(name="a", columns=["log_type", "decoded_fields.user.name"])
    assert body.columns == ["log_type", "decoded_fields.user.name"]


def test_a_field_that_cannot_be_searched_is_refused():
    with pytest.raises(ValidationError):
        SavedSearchIn(name="a", columns=["_id"])


def test_at_most_twenty_columns():
    SavedSearchIn(name="a", columns=["log_type"] * 20)
    with pytest.raises(ValidationError):
        SavedSearchIn(name="a", columns=["log_type"] * 21)
