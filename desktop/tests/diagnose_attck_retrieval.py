import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from core.vectorstore import _frameworks, query_frameworks_hybrid
from core.embeddings import embed_texts

print("\n--- 1. MITRE_ATTACK COLLECTION CHECK ---")

print("Total collection records:", _frameworks.count())

stored = _frameworks.get(where={"framework": "MITRE_ATTACK"}, limit=5, include=["metadatas", "documents"])

print("Records matching framework filter:", len(stored["ids"]))

if stored["ids"]:
    print("Example ID:", stored["ids"][0])
    print("Example metadata:", stored["metadatas"][0])
    print("Example document:", stored["documents"][0][:300])

from collections import Counter

print("\n--- COLLECTION CONTENTS ---")
print("Collection name:", _frameworks.name)
print("Collection metadata:", _frameworks.metadata)

sample = _frameworks.get(limit=10, include=["metadatas", "documents"])

framework_counts = Counter((metadata or {}).get("framework", "<missing>")
    for metadata in sample["metadatas"]
)

print("Framework values in first 10 records:", framework_counts)

for i, (record_id, metadata, document) in enumerate(
    zip(sample["ids"], sample["metadatas"], sample["documents"])
):
    print(f"\nRecord {i + 1}:")
    print("ID:", record_id)
    print("Metadata:", metadata)
    print("Document:", (document or "")[:200])

print("\n--- 2. DIRECT VECTOR SEARCH ---")

query = "How do attackers execute malicious PowerShell commands?"

try:
    query_embedding = embed_texts([query])

    direct_results = _frameworks.query(query_embeddings=query_embedding, n_results=5, where={"framework": "MITRE_ATTACK"}, include=["documents", "metadatas", "distances"])

    print("Direct results:", len(direct_results["ids"][0]))

    for i, result_id in enumerate(direct_results["ids"][0]):
        print("\nResult:", i + 1)
        print("ID:", result_id)
        print("Metadata:", direct_results["metadatas"][0][i])
        print("Distance:", direct_results["distances"][0][i])
        print("Text:", direct_results["documents"][0][i][:300])

except Exception as e:
    print("Direct search error:", repr(e))

print("\n--- 3. HYBRID SEARCH ---")

try:
    results = query_frameworks_hybrid(query=query, top_k=5, framework="MITRE_ATTACK")

    print("Hybrid results:", len(results))

    for result in results:
        print("\nMetadata:", result.get("metadata"))
        print("Text:", result.get("text", "")[:300])

except Exception as e:
    print("Hybrid search error:", repr(e))




print("\n--- 1. NIST_CSF COLLECTION CHECK ---")

print("Total collection records:", _frameworks.count())

stored = _frameworks.get(where={"framework": "NIST_CSF"}, limit=5, include=["metadatas", "documents"])

print("Records matching framework filter:", len(stored["ids"]))

if stored["ids"]:
    print("Example ID:", stored["ids"][0])
    print("Example metadata:", stored["metadatas"][0])
    print("Example document:", stored["documents"][0][:300])

from collections import Counter

print("\n--- COLLECTION CONTENTS ---")
print("Collection name:", _frameworks.name)
print("Collection metadata:", _frameworks.metadata)

sample = _frameworks.get(limit=10, include=["metadatas", "documents"])

framework_counts = Counter((metadata or {}).get("framework", "<missing>")
    for metadata in sample["metadatas"]
)

print("Framework values in first 10 records:", framework_counts)

for i, (record_id, metadata, document) in enumerate(
    zip(sample["ids"], sample["metadatas"], sample["documents"])
):
    print(f"\nRecord {i + 1}:")
    print("ID:", record_id)
    print("Metadata:", metadata)
    print("Document:", (document or "")[:200])

print("\n--- 2. DIRECT VECTOR SEARCH ---")

query = "How do attackers execute malicious PowerShell commands?"

try:
    query_embedding = embed_texts([query])

    direct_results = _frameworks.query(query_embeddings=query_embedding, n_results=5, where={"framework": "NIST_CSF"}, include=["documents", "metadatas", "distances"])

    print("Direct results:", len(direct_results["ids"][0]))

    for i, result_id in enumerate(direct_results["ids"][0]):
        print("\nResult:", i + 1)
        print("ID:", result_id)
        print("Metadata:", direct_results["metadatas"][0][i])
        print("Distance:", direct_results["distances"][0][i])
        print("Text:", direct_results["documents"][0][i][:300])

except Exception as e:
    print("Direct search error:", repr(e))

print("\n--- 3. HYBRID SEARCH ---")

try:
    results = query_frameworks_hybrid(query=query, top_k=5, framework="NIST_CSF")

    print("Hybrid results:", len(results))

    for result in results:
        print("\nMetadata:", result.get("metadata"))
        print("Text:", result.get("text", "")[:300])

except Exception as e:
    print("Hybrid search error:", repr(e))
