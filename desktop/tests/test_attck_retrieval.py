
import pytest

from core.vectorstore import (
    query_frameworks_hybrid,
    seed_framework_chunks,
)


@pytest.fixture(scope="module", autouse=True)
def seed_attck_test_data():
    """Seed isolated ATT&CK records for retrieval tests."""

    chunks = [
        {
            "id": "T1059.001",
            "title": "PowerShell",
            "text": (
                "Adversaries may abuse PowerShell commands and scripts "
                "to execute malicious code, run commands, and perform "
                "unauthorised actions on compromised systems."
            ),
            "version": "ATT&CK test fixture",
        },
        {
            "id": "T1003",
            "title": "OS Credential Dumping",
            "text": (
                "Adversaries may steal user credentials by dumping "
                "password hashes, extracting credentials, and accessing "
                "authentication information."
            ),
            "version": "ATT&CK test fixture",
        },
        {
            "id": "G0032",
            "title": "Lazarus Group",
            "text": (
                "Lazarus Group is a threat group associated with "
                "malicious cyber operations, including ransomware attacks."
            ),
            "version": "ATT&CK test fixture",
        },
        {
            "id": "M1027",
            "title": "Password Policies",
            "text": (
                "Organisations can prevent credential theft by enforcing "
                "strong password policies, protecting authentication "
                "information, and using secure credential management."
            ),
            "version": "ATT&CK test fixture",
        },
    ]

    seed_framework_chunks(
        framework="MITRE_ATTACK",
        chunks=chunks,
    )


def test_retrieve_powershell_technique():
    results = query_frameworks_hybrid(
        query="How do attackers execute malicious PowerShell commands?",
        top_k=5,
        framework="MITRE_ATTACK",
    )

    assert results, "No ATT&CK results returned"

    combined_text = " ".join(
        result["text"] for result in results
    ).lower()

    assert "powershell" in combined_text


def test_retrieve_credential_access():
    results = query_frameworks_hybrid(
        query="How do attackers steal user credentials?",
        top_k=5,
        framework="MITRE_ATTACK",
    )

    assert results, "No credential access results returned"


def test_retrieve_threat_groups():
    results = query_frameworks_hybrid(
        query="Which threat groups are associated with ransomware attacks?",
        top_k=5,
        framework="MITRE_ATTACK",
    )

    assert results, "No threat group results returned"


def test_retrieve_mitigations():
    results = query_frameworks_hybrid(
        query="How can an organisation prevent credential theft?",
        top_k=5,
        framework="MITRE_ATTACK",
    )

    assert results, "No mitigation results returned"
