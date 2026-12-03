
import re
import pytest

from core.attck_loader import load_attck_data


@pytest.fixture(scope="module")
def attck_chunks():
    return load_attck_data()


def test_attck_data_loads(attck_chunks):
    """The loader should return a non-empty list of chunks."""
    assert isinstance(attck_chunks, list)
    assert len(attck_chunks) > 0


def test_chunks_have_required_fields(attck_chunks):
    """Every chunk should contain the fields required by ChromaDB."""
    for chunk in attck_chunks:
        assert chunk.get("id")
        assert chunk.get("text")
        assert isinstance(chunk["text"], str)
        assert len(chunk["text"].strip()) > 0


def test_chunk_ids_are_unique(attck_chunks):
    """Duplicate STIX IDs should not be present."""
    ids = [chunk["id"] for chunk in attck_chunks]
    assert len(ids) == len(set(ids))


def test_important_attack_objects_exist(attck_chunks):
    """Check that important ATT&CK object types were loaded."""
    object_types = {chunk["function"] for chunk in attck_chunks}

    expected_types = {
        "attack-pattern",
        "malware",
        "intrusion-set",
        "course-of-action",
        "tool",
    }

    missing = expected_types - object_types

    assert not missing, f"Missing ATT&CK object types: {missing}"


def test_attack_patterns_contain_attack_ids(attck_chunks):
    """Techniques should contain ATT&CK IDs such as T1059."""
    techniques = [
        chunk for chunk in attck_chunks
        if chunk["function"] == "attack-pattern"
    ]

    assert techniques, "No attack patterns were loaded"

    with_ids = [
        chunk for chunk in techniques
        if re.search(r"\bT\d{4}(?:\.\d{3})?\b", chunk["text"])
    ]

    assert with_ids, "No ATT&CK technique IDs found in descriptions"
