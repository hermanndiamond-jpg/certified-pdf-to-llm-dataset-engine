"""Adversarial graph-theoretic tests for zero-entity-leakage splitting."""

from collections.abc import Callable
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from entity_leakage_guard import (
    DisjointEntityGraph,
    build_entity_clusters,
    partition_zero_leakage,
    verify_zero_entity_leakage,
)
from pdf_layout_solver import QualifiedDocument, VerifiedLineItem


def _make_qualified_doc(
    doc_id: str,
    vendor_id: str,
    skus: tuple[str, ...],
) -> QualifiedDocument:
    """Construct a minimal QualifiedDocument with given vendor and SKU edges."""
    items = tuple(
        VerifiedLineItem(sku, f"Part {sku}", 1, Decimal("10.00"), Decimal("10.00"))
        for sku in skus
    )
    subtotal = Decimal(10 * len(skus)).quantize(Decimal("0.01"))
    return QualifiedDocument(
        doc_id=doc_id,
        vendor_entity_id=vendor_id,
        reconstructed_text=f"Doc {doc_id}",
        detected_columns=2,
        line_items=items,
        subtotal=subtotal,
        grand_total=subtotal,
    )


def _expect_exc(exc_type: type[Exception], fn: Callable[[], object]) -> None:
    """Assert that fn raises exc_type."""
    try:
        fn()
    except exc_type:
        return
    raise AssertionError(f"Expected {exc_type.__name__} was not raised.")


def test_disjoint_graph_compression_and_tie_order() -> None:
    """Verify Union-Find path compression and lexicographical root merging."""
    graph = DisjointEntityGraph()
    graph.union("N4", "N3")
    graph.union("N2", "N1")
    graph.union("N1", "N4")
    assert graph.union("N2", "N3") == "N1"
    assert graph.find("N4") == "N1"


def test_transitive_vendor_sku_bridging() -> None:
    """Verify transitive Vendor-SKU chains never split across train and eval."""
    docs = (
        _make_qualified_doc("D1", "VENDOR_A", ("SKU_TRACTOR", "SKU_SHARED")),
        _make_qualified_doc("D2", "VENDOR_B", ("SKU_SHARED", "SKU_SEEDER")),
        _make_qualified_doc("D3", "VENDOR_C", ("SKU_DRONE",)),
        _make_qualified_doc("D4", "VENDOR_D", ()),
    )
    clusters = build_entity_clusters(docs)
    assert len(clusters) == 3
    split = partition_zero_leakage(docs, eval_ratio=0.25)
    assert split.total_documents == 4
    assert len(split.train_docs) + len(split.eval_docs) == 4
    train_ids = {d.doc_id for d in split.train_docs}
    assert ("D1" in train_ids) == ("D2" in train_ids)


def test_empty_single_and_large_candidate_fallbacks() -> None:
    """Verify empty batch, single cluster, and oversized candidate fallback."""
    empty_split = partition_zero_leakage(())
    assert empty_split.total_documents == 0
    assert not empty_split.eval_docs

    single_cluster = (
        _make_qualified_doc("S1", "ONLY_VENDOR", ("K1",)),
        _make_qualified_doc("S2", "ONLY_VENDOR", ("K2",)),
    )
    single_split = partition_zero_leakage(single_cluster, eval_ratio=0.20)
    assert len(single_split.train_docs) == 2
    assert not single_split.eval_docs

    anchor_docs = tuple(
        _make_qualified_doc(f"A-{i}", "ANCHOR_V", ("SKU_A",)) for i in range(10)
    )
    cand_docs = tuple(
        _make_qualified_doc(f"C-{i}", "CAND_V", ("SKU_C",)) for i in range(9)
    )
    fallback_split = partition_zero_leakage((*anchor_docs, *cand_docs), eval_ratio=0.05)
    assert len(fallback_split.train_docs) == 10
    assert len(fallback_split.eval_docs) == 9


def test_leakage_detector_and_validation_guards() -> None:
    """Verify explicit RuntimeError on doc, vendor, or SKU contamination."""
    doc_a = _make_qualified_doc("D1", "Tavol", ("TL-704",))
    doc_dup_vendor = _make_qualified_doc("D2", "tavol", ("OTHER",))
    doc_dup_sku = _make_qualified_doc("D3", "OtherVendor", ("tl-704",))

    _expect_exc(ValueError, lambda: partition_zero_leakage((doc_a,), eval_ratio=0.0))
    _expect_exc(ValueError, lambda: partition_zero_leakage((doc_a,), eval_ratio=0.75))
    _expect_exc(ValueError, lambda: build_entity_clusters((doc_a, doc_a)))
    _expect_exc(
        ValueError,
        lambda: build_entity_clusters((_make_qualified_doc("D9", "  ", ()),)),
    )

    _expect_exc(RuntimeError, lambda: verify_zero_entity_leakage((doc_a,), (doc_a,)))
    _expect_exc(
        RuntimeError, lambda: verify_zero_entity_leakage((doc_a,), (doc_dup_vendor,))
    )
    _expect_exc(
        RuntimeError, lambda: verify_zero_entity_leakage((doc_a,), (doc_dup_sku,))
    )


@settings(max_examples=300)
@given(
    specs=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=8),
            st.lists(st.integers(min_value=0, max_value=10), min_size=0, max_size=3),
        ),
        min_size=1,
        max_size=18,
    ),
    eval_ratio=st.floats(
        min_value=0.10, max_value=0.45, allow_nan=False, allow_infinity=False
    ),
)
def test_property_zero_leakage_and_order_invariance(
    specs: list[tuple[int, list[int]]],
    eval_ratio: float,
) -> None:
    """Prove 0% vendor/SKU overlap and permutation invariance on arbitrary graphs."""
    docs = tuple(
        _make_qualified_doc(
            f"DOC-{idx:03d}",
            f"VEND-{v_idx}",
            tuple(f"SKU-{s_idx}" for s_idx in sku_list),
        )
        for idx, (v_idx, sku_list) in enumerate(specs)
    )
    forward = partition_zero_leakage(docs, eval_ratio=eval_ratio)
    backward = partition_zero_leakage(tuple(reversed(docs)), eval_ratio=eval_ratio)

    assert forward.train_docs == backward.train_docs
    assert forward.eval_docs == backward.eval_docs
    assert len(forward.train_docs) + len(forward.eval_docs) == len(docs)
    verify_zero_entity_leakage(forward.train_docs, forward.eval_docs)
