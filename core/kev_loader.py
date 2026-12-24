import json
from pathlib import Path


def load_kev_data():
    """Load the CISA KEV catalogue and convert vulnerabilities into RAG chunks."""

    data_dir = Path(__file__).resolve().parent.parent / "data"
    file_path = (
        data_dir
        / "cisa-kev"
        / "known_exploited_vulnerabilities.json"
    )

    if not file_path.is_file():
        raise FileNotFoundError(
            f"[CISA KEV] Dataset not found: {file_path}"
        )

    try:
        with file_path.open("r", encoding="utf-8-sig") as f:
            data = json.load(f)

    except json.JSONDecodeError as e:
        raise ValueError(
            f"[CISA KEV] Invalid JSON format: {e}"
        ) from e

    if not isinstance(data, dict):
        raise ValueError(
            "[CISA KEV] Invalid dataset: expected a JSON object"
        )

    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError(
            "[CISA KEV] Invalid dataset: missing vulnerabilities list"
        )

    chunks = []
    seen_cves = set()

    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue

        cve_id = vulnerability.get("cveID")

        if not isinstance(cve_id, str) or not cve_id.strip():
            continue

        if cve_id in seen_cves:
            continue

        seen_cves.add(cve_id)

        vendor = vulnerability.get("vendorProject", "")
        product = vulnerability.get("product", "")
        name = vulnerability.get("vulnerabilityName", "")
        description = vulnerability.get("shortDescription", "")
        date_added = vulnerability.get("dateAdded", "")
        due_date = vulnerability.get("dueDate", "")
        required_action = vulnerability.get("requiredAction", "")
        known_ransomware = vulnerability.get(
            "knownRansomwareCampaignUse", "Unknown"
        )
        notes = vulnerability.get("notes", "")

        text_parts = [
            f"CISA KEV Vulnerability: {cve_id}",
            f"Name: {name}" if name else "",
            f"Vendor: {vendor}" if vendor else "",
            f"Product: {product}" if product else "",
            f"Description: {description}" if description else "",
            f"Date Added: {date_added}" if date_added else "",
            f"Remediation Due Date: {due_date}" if due_date else "",
            f"Required Action: {required_action}" if required_action else "",
            f"Known Ransomware Campaign Use: {known_ransomware}",
            f"Notes: {notes}" if notes else "",
        ]

        text = "\n".join(part for part in text_parts if part)

        chunks.append({
            "id": cve_id,
            "text": text,
            "title": name or cve_id,
            "version": data.get("catalogVersion", ""),
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "function": "vulnerability",
            "category": "Known Exploited Vulnerability",
        })

    print(f"[CISA KEV] Loaded {len(chunks)} unique vulnerabilities.")
    print(
        f"[CISA KEV] Catalogue version: "
        f"{data.get('catalogVersion', 'Unknown')}"
    )

    return chunks
