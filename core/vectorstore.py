import uuid
import re
from typing import List, Dict, Optional

import chromadb
from chromadb.config import Settings as ChromaSettings

from .config import settings
from . import bm25 as bm25_index
from .embeddings import embed_texts, embed_query

from .attck_loader import load_attck_data
from . import bm25 as bm25_index

_client = chromadb.PersistentClient(
    path=settings.chroma_persist_dir,
    settings=ChromaSettings(anonymized_telemetry=False),
)

USER_DOCS_COLLECTION = "user_documents"
FRAMEWORKS_COLLECTION = "security_frameworks"

_user_docs = _client.get_or_create_collection(USER_DOCS_COLLECTION)
_frameworks = _client.get_or_create_collection(FRAMEWORKS_COLLECTION)


def add_user_document_chunks(
    engagement_id: str,
    filename: str,
    chunks: List[str],
) -> int:
    if not chunks:
        return 0
    ids = [f"{engagement_id}::{filename}::{i}::{uuid.uuid4().hex[:8]}" for i in range(len(chunks))]
    metadatas = [
        {"engagement_id": engagement_id, "filename": filename, "chunk_index": i}
        for i in range(len(chunks))
    ]
    embeddings = embed_texts(chunks)
    _user_docs.add(ids=ids, embeddings=embeddings, documents=chunks, metadatas=metadatas)
    bm25_index.mark_dirty(USER_DOCS_COLLECTION)
    return len(chunks)


def query_user_documents(engagement_id: str, query: str, top_k: int) -> List[Dict]:
    result = _user_docs.query(
        query_embeddings=[embed_query(query)],
        n_results=top_k,
        where={"engagement_id": engagement_id},
    )
    return _flatten(result)



def query_frameworks(
    query: str,
    top_k: int,
    framework: Optional[str] = None,
    object_type: Optional[str] = None,
) -> List[Dict]:
    """Dense retrieval with optional framework and object-type filters."""
    conditions = []

    if framework:
        conditions.append({"framework": framework})

    if object_type:
        conditions.append({"function": object_type})

    where = None
    if len(conditions) == 1:
        where = conditions[0]
    elif len(conditions) > 1:
        where = {"$and": conditions}

    result = _frameworks.query(
        query_embeddings=[embed_query(query)],
        n_results=top_k,
        where=where,
    )
    return _flatten(result)



def seed_framework_chunks(
    framework: str,
    chunks: List[Dict[str, str]],
    force: bool = False,
    batch_size: int = 256
) -> None:
    """
    Seed framework chunks into ChromaDB in batches.

    Each chunk must contain at least:
        {"id": control_id, "text": control_text}

    Optional metadata:
        title, version, source_url, function, category

    If force=True, existing entries for this framework are deleted
    before inserting the new dataset.
    """

    if not chunks:
        print(f"[Vectorstore] No chunks supplied for {framework}")
        return

    # Check whether this framework has already been seeded.
    existing = _frameworks.get(where={"framework": framework})

    if existing["ids"]:
        if not force:
            print(f"[Vectorstore] {framework} already contains " f"{len(existing['ids'])} records. Skipping.")
            return

        print(f"[Vectorstore] Replacing existing {framework} records...")
        _frameworks.delete(ids=existing["ids"])

    total = len(chunks)
    print(f"[Vectorstore] Seeding {total} records for {framework} " f"in batches of {batch_size}...")

    # Insert records in manageable batches.
    for start in range(0, total, batch_size):
        batch = chunks[start:start + batch_size]

        ids = [f"{framework}::{chunk['id']}" for chunk in batch]
        texts = [ chunk["text"] for chunk in batch ]
        metadatas = []

        for chunk in batch:
            meta = {
                "framework": framework,
                "control_id": chunk["id"],
                "source_type": {
                    "MITRE_ATTACK": "mitre_stix",
                    "CISA_KEV": "cisa_kev",
                }.get(framework, "built_in")
            }

            for optional_key in ("title", "version", "source_url", "function", "category", "attack_id"):
                if chunk.get(optional_key):
                    meta[optional_key] = chunk[optional_key]

            metadatas.append(meta)

        # Generate embeddings for this batch only.
        embeddings = embed_texts(texts)

        # Insert this batch into ChromaDB.
        _frameworks.add(ids=ids, embeddings=embeddings, documents=texts, metadatas=metadatas)
        completed = min(start + batch_size, total)
        print(f"[Vectorstore] Progress: {completed}/{total} " f"({completed / total * 100:.1f}%)")

    # Update the BM25 index after all records have been inserted.
    bm25_index.mark_dirty(FRAMEWORKS_COLLECTION)

    print(f"[Vectorstore] Successfully seeded {total} records " f"for {framework}.")


def load_verbatim_framework_document(framework: str, source_name: str, chunks: List[str]) -> int:
    """Ingests a user-supplied official standard document (e.g. the literal
    NIST/OWASP/CIS PDF, parsed and chunked the same way as an uploaded client
    document) as the authoritative text for `framework`, replacing any
    built-in paraphrased seed for that framework. See app/frameworks/loader.py."""
    if not chunks:
        return 0
    existing = _frameworks.get(where={"framework": framework})
    if existing["ids"]:
        _frameworks.delete(ids=existing["ids"])

    ids = [f"{framework}::verbatim::{i}::{uuid.uuid4().hex[:8]}" for i in range(len(chunks))]
    metadatas = [
        {
            "framework": framework,
            "control_id": f"{source_name} chunk {i}",
            "source_type": "verbatim_official",
            "source_name": source_name,
        }
        for i in range(len(chunks))
    ]
    embeddings = embed_texts(chunks)
    _frameworks.add(ids=ids, embeddings=embeddings, documents=chunks, metadatas=metadatas)
    bm25_index.mark_dirty(FRAMEWORKS_COLLECTION)
    return len(chunks)


def get_document_chunks(engagement_id: str, filename: str) -> List[str]:
    """Returns all chunks for one uploaded file, in original order -- used by
    the map-reduce analysis pass to process a full document rather than a
    similarity-search subset."""
    result = _user_docs.get(where={"$and": [
        {"engagement_id": engagement_id}, {"filename": filename}
    ]})
    pairs = sorted(
        zip(result["metadatas"], result["documents"]),
        key=lambda p: p[0]["chunk_index"],
    )
    return [text for _, text in pairs]


def list_engagement_files(engagement_id: str) -> List[str]:
    result = _user_docs.get(where={"engagement_id": engagement_id})
    return sorted({m["filename"] for m in result["metadatas"]})


def clear_engagement(engagement_id: str) -> None:
    ids = _user_docs.get(where={"engagement_id": engagement_id})["ids"]
    if ids:
        _user_docs.delete(ids=ids)
        bm25_index.mark_dirty(USER_DOCS_COLLECTION)


def _rrf_fuse(dense_hits: List[Dict], bm25_hits: List[Dict], top_k: int, k: int) -> List[Dict]:
    """Reciprocal Rank Fusion of dense and BM25 result lists. Hits are keyed
    by (text, metadata) identity since dense hits carry no chroma id."""

    def _key(hit: Dict):
        return (hit["text"], tuple(sorted((hit["metadata"] or {}).items())))

    fused = {}
    for rank, hit in enumerate(dense_hits, start=1):
        fused.setdefault(_key(hit), {"hit": hit, "score": 0.0})
        fused[_key(hit)]["score"] += 1.0 / (k + rank)
    for rank, hit in enumerate(bm25_hits, start=1):
        fused.setdefault(_key(hit), {"hit": hit, "score": 0.0})
        fused[_key(hit)]["score"] += 1.0 / (k + rank)
    ranked = sorted(fused.values(), key=lambda entry: entry["score"], reverse=True)
    return [entry["hit"] for entry in ranked[:top_k]]


def query_user_documents_hybrid(
    engagement_id: str, query: str, top_k: int, candidate_multiplier: int = 4
) -> List[Dict]:
    """Dense retrieval fused with BM25 keyword scoring (RRF). The BM25 index
    is scoped to the engagement via a metadata getter, mirroring the dense
    where filter. Returns the same shape as query_user_documents."""
    dense = query_user_documents(engagement_id, query, top_k * candidate_multiplier)

    def _getter():
        return _user_docs.get(where={"engagement_id": engagement_id})

    bm25_hits = bm25_index.search(
        USER_DOCS_COLLECTION,
        engagement_id,
        _getter,
        query,
        top_k * candidate_multiplier,
        where_pred=lambda meta: (meta or {}).get("engagement_id") == engagement_id,
    )
    return _rrf_fuse(dense, bm25_hits, top_k, settings.bm25_rrf_k)



def query_frameworks_hybrid(
    query: str,
    top_k: int,
    candidate_multiplier: int = 4,
    framework: Optional[str] = None,
    object_type: Optional[str] = None,
) -> List[Dict]:
    """Hybrid retrieval with optional framework and object-type filters."""

    # Exact lookup for explicit MITRE ATT&CK technique IDs.
    # Avoid relying on semantic similarity to retrieve a known identifier.
    if framework == "MITRE_ATTACK":
        match = re.search(r"\bT\d{4}(?:\.\d{3})?\b", query.upper())

        if match:
            attack_id = match.group(0)

            exact = _frameworks.get(
                where={
                    "$and": [
                        {"framework": "MITRE_ATTACK"},
                        {"attack_id": attack_id},
                        {"function": "attack-pattern"},
                    ]
                },
                include=["metadatas", "documents"],
            )

            if exact["ids"]:
                return [
                    {
                        "id": record_id,
                        "document": document,
                        "metadata": metadata,
                        "distance": 0.0,
                    }
                    for record_id, document, metadata in zip(
                        exact["ids"],
                        exact["documents"],
                        exact["metadatas"],
                    )
                ][:top_k]

    dense = query_frameworks(
        query,
        top_k * candidate_multiplier,
        framework=framework,
        object_type=object_type,
    )

    def _pred(meta) -> bool:
        meta = meta or {}

        if framework and meta.get("framework") != framework:
            return False

        if object_type and meta.get("function") != object_type:
            return False

        return True

    def _getter():
        """Retrieve framework records in batches to avoid SQLite variable limits."""
        batch_size = 500
        total = _frameworks.count()

        results = {
            "ids": [],
            "metadatas": [],
            "documents": [],
        }

        for offset in range(0, total, batch_size):
            batch = _frameworks.get(
                limit=batch_size,
                offset=offset,
                include=["metadatas", "documents"],
            )

            results["ids"].extend(batch.get("ids", []))
            results["metadatas"].extend(batch.get("metadatas", []))
            results["documents"].extend(batch.get("documents", []))

        return results

    # Keep separate BM25 indexes for different object-type filters.
    index_key = framework or "_all"
    if object_type:
        index_key = f"{index_key}::{object_type}"

    bm25_hits = bm25_index.search(
        FRAMEWORKS_COLLECTION,
        index_key,
        _getter,
        query,
        top_k * candidate_multiplier,
        where_pred=_pred,
    )

    return _rrf_fuse(
        dense,
        bm25_hits,
        top_k,
        settings.bm25_rrf_k,
    )


def _flatten(result: Dict) -> List[Dict]:
    out = []
    docs = result.get("documents", [[]])[0]
    metas = result.get("metadatas", [[]])[0]
    dists = result.get("distances", [[]])[0] if result.get("distances") else [None] * len(docs)
    for doc, meta, dist in zip(docs, metas, dists):
        out.append({"text": doc, "metadata": meta, "distance": dist})
    return out


def initialize_vectorstore():
    """Initialize and seed framework data."""

    attck_data = load_attck_data()
    seed_framework_chunks(framework="MITRE_ATTACK", chunks=attck_data)