import json
from pathlib import Path


def load_attck_data():
    """Load MITRE ATT&CK STIX objects and convert them into RAG chunks."""

    attck_data = {}

    data_dir = Path(__file__).resolve().parent.parent / "data"

    if not data_dir.exists():
        print(f"[MITRE] Data directory not found: {data_dir}")
        return []

    def add_object(obj):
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
            if ref.get("source_name", "").lower() == "mitre-attack":
                attack_id = ref.get("external_id", "")
                source_url = ref.get("url", "")
                break

        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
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

        if obj.get("x_mitre_detection"):
            text_parts.append(f"Detection: {obj['x_mitre_detection']}")

        if obj.get("x_mitre_data_sources"):
            text_parts.append(
                f"Data Sources: {', '.join(obj['x_mitre_data_sources'])}"
            )

        if obj.get("aliases"):
            text_parts.append(f"Aliases: {', '.join(obj['aliases'])}")

        text = "\n".join(part for part in text_parts if part)

        if not text:
            return

        attck_data[obj_id] = {
            "id": obj_id,
            "text": text,
            "title": name or obj_id,
            "version": obj.get("x_mitre_version", ""),
            "source_url": source_url,
            "function": obj_type,
            "category": tactics[0] if tactics else obj_type,
        }

    for file_path in data_dir.rglob("*.json"):
        try:
            with file_path.open("r", encoding="utf-8-sig") as f:
                data = json.load(f)

            if data.get("type") == "bundle":
                for obj in data.get("objects", []):
                    add_object(obj)
            else:
                add_object(data)

        except (json.JSONDecodeError, OSError) as e:
            print(f"[MITRE] Could not load {file_path}: {e}")

    chunks = list(attck_data.values())

    print(f"[MITRE] Loaded {len(chunks)} ATT&CK objects")

    return chunks