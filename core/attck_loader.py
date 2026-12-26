
import json
from pathlib import Path


# Only load the canonical datasets.
# Do not recursively load historical version files.
ATTACK_DATASETS = (
    Path("enterprise-attack") / "enterprise-attack.json",
    Path("ics-attack") / "ics-attack.json",
    Path("mobile-attack") / "mobile-attack.json",
)

# External reference names used by the three ATT&CK domains.
ATTACK_SOURCE_NAMES = {
    "mitre-attack",
    "mitre-ics-attack",
    "mitre-mobile-attack",
}


def load_attck_data():
    """Load canonical MITRE ATT&CK STIX datasets and convert objects into RAG chunks."""

    attck_data = {}
    duplicate_count = 0

    data_dir = Path(__file__).resolve().parent.parent / "data"

    if not data_dir.exists():
        print(f"[MITRE] Data directory not found: {data_dir}")
        return []

    def add_object(obj, source_file):
        if not isinstance(obj, dict):
            return

        obj_id = obj.get("id")
        obj_type = obj.get("type")

        if not obj_id or not obj_type:
            return

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            return

        name = obj.get("name", "")
        description = obj.get("description", "")

        attack_id = ""
        source_url = ""

        for ref in obj.get("external_references", []):
            if not isinstance(ref, dict):
                continue

            source_name = ref.get("source_name", "").lower()

            if source_name in ATTACK_SOURCE_NAMES:
                attack_id = ref.get("external_id", "")
                source_url = ref.get("url", "")
                if attack_id:
                    break

        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
            if isinstance(phase, dict)
        ]

        platforms = obj.get("x_mitre_platforms", [])

        text_parts = [
            f"MITRE ATT&CK Object Type: {obj_type}",
            f"Name: {name}" if name else "",
            f"ATT&CK ID: {attack_id}" if attack_id else "",
            f"Description: {description}" if description else "",
            f"Tactics: {', '.join(tactics)}" if tactics else "",
            f"Platforms: {', '.join(platforms)}" if platforms else "",
        ]

        detection = obj.get("x_mitre_detection")
        if detection:
            text_parts.append(f"Detection: {detection}")

        data_sources = obj.get("x_mitre_data_sources", [])
        if data_sources:
            text_parts.append(
                f"Data Sources: {', '.join(data_sources)}"
            )

        aliases = obj.get("aliases", [])
        if aliases:
            text_parts.append(f"Aliases: {', '.join(aliases)}")

        text = "\n".join(part for part in text_parts if part)

        if not text:
            return

        # Duplicate STIX objects are identical across the canonical datasets.
        # Keep the first occurrence and count subsequent occurrences.
        if obj_id in attck_data:
            nonlocal duplicate_count
            duplicate_count += 1
            return

        attck_data[obj_id] = {
            "id": obj_id,
            "attack_id": attack_id,
            "text": text,
            "title": name or obj_id,
            "version": obj.get("x_mitre_version", ""),
            "source_url": source_url,
            "function": obj_type,
            "category": tactics[0] if tactics else obj_type,
        }

    for filename in ATTACK_DATASETS:
        file_path = data_dir / filename

        if not file_path.is_file():
            print(f"[MITRE] Dataset not found: {file_path}")
            continue

        try:
            with file_path.open("r", encoding="utf-8-sig") as f:
                data = json.load(f)

            if not isinstance(data, dict):
                print(f"[MITRE] Invalid dataset structure: {filename}")
                continue

            if data.get("type") == "bundle":
                for obj in data.get("objects", []):
                    add_object(obj, filename)
            else:
                add_object(data, filename)

            print(f"[MITRE] Processed {filename}")

        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as e:
            print(f"[MITRE] Could not load {file_path}: {e}")

    chunks = list(attck_data.values())

    print(f"[MITRE] Loaded {len(chunks)} unique ATT&CK objects " f"from {len(ATTACK_DATASETS)} canonical datasets.")
    print(f"[MITRE] Skipped {duplicate_count} identical duplicate objects.")

    return chunks