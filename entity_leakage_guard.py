"""Graph-theoretic Zero-Entity-Leakage dataset splitter (Union-Find).

Partitions qualified PDF documents into train and eval splits while guaranteeing
mathematically zero vendor or SKU overlap across splits.
"""

import hashlib
from dataclasses import dataclass
from typing import Final

from pdf_layout_solver import QualifiedDocument

DEFAULT_EVAL_RATIO: Final[float] = 0.20
MAX_EVAL_RATIO: Final[float] = 0.50


class DisjointEntityGraph:
    """Deterministic Union-Find structure with lexicographical root order."""

    __slots__ = ("_parent",)

    def __init__(self) -> None:
        """Initialize an empty disjoint-set forest."""
        self._parent: dict[str, str] = {}

    def register(self, node: str) -> None:
        """Ensure an entity node exists in the disjoint-set forest."""
        if node not in self._parent:
            self._parent[node] = node

    def find(self, node: str) -> str:
        """Return canonical root of node using iterative path compression."""
        self.register(node)
        root = node
        while self._parent[root] != root:
            root = self._parent[root]
        curr = node
        while curr != root:
            nxt = self._parent[curr]
            self._parent[curr] = root
            curr = nxt
        return root

    def union(self, node_a: str, node_b: str) -> str:
        """Merge two entity sets deterministically by lexicographical root."""
        root_a = self.find(node_a)
        root_b = self.find(node_b)
        if root_a == root_b:
            return root_a
        if root_a < root_b:
            self._parent[root_b] = root_a
            return root_a
        self._parent[root_a] = root_b
        return root_b


@dataclass(frozen=True, slots=True)
class EntityCluster:
    """Connected component of documents sharing transitive vendor or SKU links."""

    cluster_id: str
    documents: tuple[QualifiedDocument, ...]
    vendor_ids: frozenset[str]
    skus: frozenset[str]


@dataclass(frozen=True, slots=True)
class LeakageAuditSplit:
    """Mathematically verified zero-leakage train/eval dataset partition."""

    total_documents: int
    cluster_count: int
    train_docs: tuple[QualifiedDocument, ...]
    eval_docs: tuple[QualifiedDocument, ...]
    train_entity_count: int
    eval_entity_count: int


def _normalize_entity(raw: str) -> str:
    """Canonicalize vendor or SKU identifiers for case-insensitive matching."""
    normalized = raw.strip().upper()
    if not normalized:
        raise ValueError("Entity identifier cannot be empty or whitespace.")
    return normalized


def _sha256_hex(payload: str) -> str:
    """Compute deterministic SHA-256 hex digest for hash-ring cluster ordering."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _doc_id_key(doc: QualifiedDocument) -> str:
    """Return deterministic document sort key."""
    return doc.doc_id


def _cluster_hash_key(cluster: EntityCluster) -> tuple[str, str]:
    """Return permutation-invariant hash-ring sort key for an entity cluster."""
    return (_sha256_hex(cluster.cluster_id), cluster.cluster_id)


def _cluster_anchor_key(cluster: EntityCluster) -> tuple[int, str, str]:
    """Order largest cluster first with deterministic SHA-256 tie-breaking."""
    return (
        -len(cluster.documents),
        _sha256_hex(cluster.cluster_id),
        cluster.cluster_id,
    )


def _cluster_min_size_key(cluster: EntityCluster) -> tuple[int, str, str]:
    """Order smallest cluster first with deterministic SHA-256 tie-breaking."""
    return (len(cluster.documents), _sha256_hex(cluster.cluster_id), cluster.cluster_id)


def build_entity_clusters(
    documents: tuple[QualifiedDocument, ...],
) -> tuple[EntityCluster, ...]:
    """Group documents into connected components over bipartite Vendor-SKU edges."""
    seen_doc_ids: set[str] = set()
    graph = DisjointEntityGraph()
    for doc in documents:
        if doc.doc_id in seen_doc_ids:
            raise ValueError(f"Duplicate doc_id in leakage splitter: {doc.doc_id!r}")
        seen_doc_ids.add(doc.doc_id)
        vendor_node = f"VENDOR::{_normalize_entity(doc.vendor_entity_id)}"
        graph.register(vendor_node)
        for item in doc.line_items:
            sku_node = f"SKU::{_normalize_entity(item.sku)}"
            graph.union(vendor_node, sku_node)

    grouped_docs: dict[str, list[QualifiedDocument]] = {}
    grouped_vendors: dict[str, set[str]] = {}
    grouped_skus: dict[str, set[str]] = {}
    for doc in documents:
        norm_vendor = _normalize_entity(doc.vendor_entity_id)
        root = graph.find(f"VENDOR::{norm_vendor}")
        grouped_docs.setdefault(root, []).append(doc)
        grouped_vendors.setdefault(root, set()).add(norm_vendor)
        sku_bucket = grouped_skus.setdefault(root, set())
        for item in doc.line_items:
            sku_bucket.add(_normalize_entity(item.sku))

    clusters: list[EntityCluster] = []
    for root in sorted(grouped_docs):
        ordered_docs = tuple(sorted(grouped_docs[root], key=_doc_id_key))
        clusters.append(
            EntityCluster(
                cluster_id=root,
                documents=ordered_docs,
                vendor_ids=frozenset(grouped_vendors[root]),
                skus=frozenset(grouped_skus[root]),
            )
        )
    return tuple(clusters)


def _select_eval_cluster_ids(
    clusters: tuple[EntityCluster, ...],
    target_eval_docs: int,
) -> frozenset[str]:
    """Select whole entity clusters for eval without emptying the train split."""
    if len(clusters) <= 1:
        return frozenset()
    anchor_train = min(clusters, key=_cluster_anchor_key)
    candidates = sorted(
        (c for c in clusters if c.cluster_id != anchor_train.cluster_id),
        key=_cluster_hash_key,
    )
    eval_ids: set[str] = set()
    eval_doc_count = 0
    for cluster in candidates:
        size = len(cluster.documents)
        curr_gap = abs(eval_doc_count - target_eval_docs)
        next_gap = abs((eval_doc_count + size) - target_eval_docs)
        if next_gap < curr_gap or (eval_doc_count == 0 and next_gap == curr_gap):
            eval_ids.add(cluster.cluster_id)
            eval_doc_count += size
    if not eval_ids:
        smallest = min(candidates, key=_cluster_min_size_key)
        eval_ids.add(smallest.cluster_id)
    return frozenset(eval_ids)


def _collect_split_entities(
    docs: tuple[QualifiedDocument, ...],
) -> tuple[set[str], set[str], set[str]]:
    """Collect document IDs, normalized vendor IDs, and SKUs for one split."""
    doc_ids: set[str] = set()
    vendors: set[str] = set()
    skus: set[str] = set()
    for doc in docs:
        doc_ids.add(doc.doc_id)
        vendors.add(_normalize_entity(doc.vendor_entity_id))
        for item in doc.line_items:
            skus.add(_normalize_entity(item.sku))
    return (doc_ids, vendors, skus)


def verify_zero_entity_leakage(
    train_docs: tuple[QualifiedDocument, ...],
    eval_docs: tuple[QualifiedDocument, ...],
) -> tuple[int, int]:
    """Prove empty Vendor, SKU, and Document intersections between train and eval."""
    train_ids, train_vendors, train_skus = _collect_split_entities(train_docs)
    eval_ids, eval_vendors, eval_skus = _collect_split_entities(eval_docs)
    if train_ids & eval_ids:
        raise RuntimeError("Document ID leakage detected across train and eval splits.")
    if train_vendors & eval_vendors:
        raise RuntimeError("Vendor entity leakage detected between train and eval.")
    if train_skus & eval_skus:
        raise RuntimeError("SKU entity leakage detected between train and eval.")
    return (len(train_vendors) + len(train_skus), len(eval_vendors) + len(eval_skus))


def partition_zero_leakage(
    documents: tuple[QualifiedDocument, ...],
    eval_ratio: float = DEFAULT_EVAL_RATIO,
) -> LeakageAuditSplit:
    """Partition qualified documents into zero-leakage train and eval splits."""
    if not 0.0 < eval_ratio <= MAX_EVAL_RATIO:
        raise ValueError(
            f"eval_ratio must be in (0.0, {MAX_EVAL_RATIO}], got {eval_ratio}."
        )
    if not documents:
        return LeakageAuditSplit(
            total_documents=0,
            cluster_count=0,
            train_docs=(),
            eval_docs=(),
            train_entity_count=0,
            eval_entity_count=0,
        )
    clusters = build_entity_clusters(documents)
    target_eval = max(1, round(len(documents) * eval_ratio))
    eval_cluster_ids = _select_eval_cluster_ids(clusters, target_eval)

    train_list: list[QualifiedDocument] = []
    eval_list: list[QualifiedDocument] = []
    for cluster in sorted(clusters, key=_cluster_hash_key):
        if cluster.cluster_id in eval_cluster_ids:
            eval_list.extend(cluster.documents)
        else:
            train_list.extend(cluster.documents)

    train_docs = tuple(sorted(train_list, key=_doc_id_key))
    eval_docs = tuple(sorted(eval_list, key=_doc_id_key))
    if len(train_docs) + len(eval_docs) != len(documents):
        raise RuntimeError("Partition document conservation law violated.")

    train_entities, eval_entities = verify_zero_entity_leakage(train_docs, eval_docs)
    return LeakageAuditSplit(
        total_documents=len(documents),
        cluster_count=len(clusters),
        train_docs=train_docs,
        eval_docs=eval_docs,
        train_entity_count=train_entities,
        eval_entity_count=eval_entities,
    )
