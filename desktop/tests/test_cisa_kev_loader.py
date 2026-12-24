import pytest
import re
import json
import core.kev_loader as kev_loader

from pathlib import Path
from core.kev_loader import load_kev_data 



@pytest.fixture(scope="module")
def kev_chunks():
    """Fixture to load CISA KEV data for testing."""
    return load_kev_data()


def test_kev_data_loads(kev_chunks):
    """The loader should return a non-empty list of chunks."""
    assert isinstance(kev_chunks, list)
    assert len(kev_chunks) > 0, "No KEV data loaded"


def test_chunks_have_required_fields(kev_chunks):
    """Every chunk should contain the fields required by the RAG pipeline."""
    for chunk in kev_chunks:
        assert chunk.get("id"), "Missing 'id' field"
        assert chunk.get("text"), "Missing 'text' field"
        assert isinstance(chunk["text"], str)
        assert len(chunk["text"].strip()) > 0
        assert chunk.get("title"), "Missing 'title' field"
        assert chunk.get("version"), "Missing 'version' field"
        assert chunk.get("source_url"), "Missing 'source_url' field"


def test_chunk_ids_are_unique(kev_chunks):
    """Duplicate CVE IDs should not be present."""
    ids = [chunk["id"] for chunk in kev_chunks]
    assert len(ids) == len(set(ids)), "Duplicate CVE IDs found"


def test_kev_function_and_category(kev_chunks):
    """Each chunk should have the correct 'function' and 'category' fields."""
    for chunk in kev_chunks:
        assert chunk.get("function") == "vulnerability", "Invalid 'function' field"
        assert chunk.get("category") == "Known Exploited Vulnerability", "Invalid 'category' field"


def test_source_urls_are_valid(kev_chunks):
    """All source URLs should be valid NVD links."""
    for chunk in kev_chunks:
        url = chunk.get("source_url")
        assert url.startswith("https://nvd.nist.gov/vuln/detail/"), "Invalid source URL format"


def test_cve_ids_are_present_in_text(kev_chunks):
    """Each chunk should contain its CVE ID in the 'text' field."""
    for chunk in kev_chunks:
        cve_id = chunk["id"]
        text = chunk["text"]
        assert cve_id in text, f"CVE ID {cve_id} missing from text"


def test_version_field_is_present(kev_chunks):
    """The 'version' field should be present and non-empty."""
    for chunk in kev_chunks:
        assert chunk["version"], "Missing or empty 'version' field"



def test_loader_handles_missing_file(tmp_path, monkeypatch):
    """A missing KEV dataset should raise FileNotFoundError."""
    fake_loader = tmp_path / "core" / "kev_loader.py"
    fake_loader.parent.mkdir()

    monkeypatch.setattr(kev_loader, "__file__", str(fake_loader))

    with pytest.raises(FileNotFoundError):
        load_kev_data()


def test_loader_handles_invalid_json(tmp_path, monkeypatch):
    """An invalid JSON dataset should raise ValueError."""
    fake_loader = tmp_path / "core" / "kev_loader.py"
    dataset_dir = tmp_path / "data" / "cisa-kev"
    dataset_dir.mkdir(parents=True)

    dataset_file = dataset_dir / "known_exploited_vulnerabilities.json"
    dataset_file.write_text("{invalid json", encoding="utf-8")

    monkeypatch.setattr(kev_loader, "__file__", str(fake_loader))

    with pytest.raises(ValueError, match="Invalid JSON"):
        load_kev_data()


def test_loader_handles_invalid_dataset_structure(tmp_path, monkeypatch):
    """A dataset without a vulnerabilities list should raise ValueError."""
    fake_loader = tmp_path / "core" / "kev_loader.py"
    dataset_dir = tmp_path / "data" / "cisa-kev"
    dataset_dir.mkdir(parents=True)

    dataset_file = dataset_dir / "known_exploited_vulnerabilities.json"
    dataset_file.write_text(
        json.dumps({"catalogVersion": "test"}),
        encoding="utf-8",
    )

    monkeypatch.setattr(kev_loader, "__file__", str(fake_loader))

    with pytest.raises(ValueError, match="vulnerabilities"):
        load_kev_data()
