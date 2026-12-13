"""Adversarial property, snapshot, and accounting tests for pdf_layout_solver."""

import math
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st
from syrupy.assertion import SnapshotAssertion

from pdf_layout_solver import (
    PdfTextBox,
    QualifiedDocument,
    QuarantinedDocument,
    QuarantineReason,
    RawPdfDocument,
    RawTableRow,
    detect_column_gutter,
    parse_strict_money,
    process_pdf_batch,
    qualify_pdf_document,
    reconstruct_reading_order,
    validate_box_geometry,
)


def _assert_bad_money(raw_value: str) -> None:
    """Verify that parse_strict_money raises ValueError on malformed input."""
    try:
        parse_strict_money(raw_value)
    except ValueError:
        return
    raise AssertionError(f"Expected ValueError for {raw_value!r} was not raised.")


def _build_rows_from_cents(
    items: list[tuple[int, int]],
) -> tuple[tuple[RawTableRow, ...], int]:
    """Construct formatted RawTableRow tuples and exact subtotal in integer cents."""
    rows: list[RawTableRow] = []
    sub_cents = 0
    for idx, (qty, unit_c) in enumerate(items):
        line_c = qty * unit_c
        sub_cents += line_c
        unit_str = f"{Decimal(unit_c) / Decimal(100):.2f}"
        line_str = f"{Decimal(line_c) / Decimal(100):.2f}"
        rows.append(RawTableRow(f"SKU-{idx}", f"Item {idx}", qty, unit_str, line_str))
    return (tuple(rows), sub_cents)


def test_parse_strict_money_contracts() -> None:
    """Verify US/EU/ISO fixed-point parsing and rejection of ambiguous or bad inputs."""
    assert parse_strict_money("€ 6,659.00") == Decimal("6659.00")
    assert parse_strict_money("$1,260.50") == Decimal("1260.50")
    assert parse_strict_money("1.260,50 €") == Decimal("1260.50")
    assert parse_strict_money("€1260,50") == Decimal("1260.50")
    assert parse_strict_money("1.234.567,89 €") == Decimal("1234567.89")
    assert parse_strict_money("1.234.567 €") == Decimal("1234567.00")
    assert parse_strict_money("1 260,50 €") == Decimal("1260.50")
    assert parse_strict_money("1\u00a0260,50 €") == Decimal("1260.50")
    assert parse_strict_money("1\u202f260,50 €") == Decimal("1260.50")
    assert parse_strict_money("1 250 €") == Decimal("1250.00")
    assert parse_strict_money("48,5 €") == Decimal("48.50")
    assert parse_strict_money("£0.00") == Decimal("0.00")
    assert parse_strict_money("0,00 €") == Decimal("0.00")
    invalid_cases = (
        "   ",
        "€",
        "abc",
        "-0.01",
        "NaN",
        "Infinity",
        "10.129",
        "1.250",
        "1,250",
        "1.250 €",
        "$1,250",
        "12,34.56",
        "12.34,56",
        "0,500.00",
        "012.50",
        "12€34",
        "1 234.567,89",
    )
    for invalid in invalid_cases:
        _assert_bad_money(invalid)


def test_european_invoice_crossfoot_and_ambiguity_quarantine() -> None:
    """Verify exact Decimal cross-footing on EU invoices and DLQ routing on ambiguity."""
    boxes = (
        PdfTextBox(40.0, 40.0, 250.0, 55.0, "Fattura Fornitore Varese"),
        PdfTextBox(320.0, 40.0, 540.0, 55.0, "Consegna Franco Fabrica"),
    )
    eu_doc = RawPdfDocument(
        doc_id="INV-EU-001",
        vendor_name="AGRO_MECCANICA_SRL",
        page_width=600.0,
        page_height=840.0,
        boxes=boxes,
        table_rows=(
            RawTableRow("PUMP-EU", "Pompa Solare", 2, "1.260,50 €", "2\u202f521,00 €"),
        ),
        stated_subtotal="2.521,00 €",
        stated_tax="554,62 €",
        stated_grand_total="3.075,62 €",
    )
    verdict = qualify_pdf_document(eu_doc)
    assert isinstance(verdict, QualifiedDocument)
    assert verdict.grand_total == Decimal("3075.62")

    ambiguous_doc = RawPdfDocument(
        doc_id="INV-AMB-002",
        vendor_name="AGRO_MECCANICA_SRL",
        page_width=600.0,
        page_height=840.0,
        boxes=boxes,
        table_rows=(
            RawTableRow("SKU-AMB", "Ambiguous Unit Price", 1, "1.250 €", "1.250 €"),
        ),
        stated_subtotal="1.250 €",
        stated_tax="0,00 €",
        stated_grand_total="1.250 €",
    )
    amb_verdict = qualify_pdf_document(ambiguous_doc)
    assert isinstance(amb_verdict, QuarantinedDocument)
    assert amb_verdict.reason == QuarantineReason.DECIMAL_PARSE_FAILURE


def test_validate_box_geometry_bounds() -> None:
    """Verify finiteness and strict 2D bounding-box checks."""
    page = (600.0, 840.0)
    assert (
        validate_box_geometry(PdfTextBox(10.0, 10.0, 200.0, 30.0, "OK"), page) is None
    )
    assert (
        validate_box_geometry(PdfTextBox(math.nan, 0.0, 5.0, 5.0, "X"), page)
        is not None
    )
    assert (
        validate_box_geometry(PdfTextBox(1.0, 1.0, 5.0, 5.0, "X"), (0.0, 800.0))
        is not None
    )
    assert validate_box_geometry(PdfTextBox(-1.0, 1.0, 5.0, 5.0, "X"), page) is not None
    assert (
        validate_box_geometry(PdfTextBox(50.0, 1.0, 50.0, 5.0, "X"), page) is not None
    )
    assert validate_box_geometry(PdfTextBox(1.0, -2.0, 5.0, 5.0, "X"), page) is not None
    assert (
        validate_box_geometry(PdfTextBox(1.0, 50.0, 5.0, 850.0, "X"), page) is not None
    )


def test_gutter_detection_and_fallbacks() -> None:
    """Verify single-column fallbacks and unbalanced band rendering."""
    single_box = (PdfTextBox(40.0, 20.0, 260.0, 36.0, "Only left"),)
    assert detect_column_gutter(single_box, 600.0) is None

    overlapping = (
        PdfTextBox(40.0, 20.0, 250.0, 35.0, "A"),
        PdfTextBox(200.0, 40.0, 310.0, 55.0, "B"),
    )
    assert detect_column_gutter(overlapping, 600.0) is None

    clustered_left = (
        PdfTextBox(20.0, 20.0, 120.0, 35.0, "L1"),
        PdfTextBox(150.0, 20.0, 250.0, 35.0, "L2"),
    )
    assert detect_column_gutter(clustered_left, 600.0) is None

    text_1col, cols_1 = reconstruct_reading_order(overlapping, 600.0)
    assert cols_1 == 1
    assert text_1col == "A\nB"

    two_col_with_empty_bottom_right = (
        PdfTextBox(40.0, 20.0, 250.0, 35.0, "TopLeft"),
        PdfTextBox(340.0, 20.0, 540.0, 35.0, "TopRight"),
        PdfTextBox(40.0, 60.0, 540.0, 78.0, "--- SECTION DIVIDER ---"),
        PdfTextBox(40.0, 100.0, 240.0, 115.0, "BottomLeftOnly"),
    )
    text_2col, cols_2 = reconstruct_reading_order(
        two_col_with_empty_bottom_right,
        600.0,
    )
    assert cols_2 == 2
    assert text_2col.splitlines() == [
        "TopLeft",
        "TopRight",
        "--- SECTION DIVIDER ---",
        "BottomLeftOnly",
    ]


def test_agritech_two_column_invoice_snapshot(snapshot: SnapshotAssertion) -> None:
    """Lock canonical 2-column AgriTech invoice reconstruction via Syrupy snapshot."""
    doc = RawPdfDocument(
        doc_id="INV-TAVOL-2026-01",
        vendor_entity_id="SHANDONG_TAVOL",
        page_size=(600.0, 840.0),
        boxes=(
            PdfTextBox(
                40.0,
                20.0,
                560.0,
                42.0,
                "PROFORMA INVOICE TLK0731 - AGRITECH FLEET",
            ),
            PdfTextBox(40.0, 70.0, 130.0, 86.0, "Buyer:"),
            PdfTextBox(135.0, 71.5, 260.0, 86.0, "SCOOPS Haho"),
            PdfTextBox(340.0, 70.0, 550.0, 86.0, "Port of Loading: Qingdao"),
            PdfTextBox(40.0, 96.0, 260.0, 112.0, "Spec: 70hp 4WD Cabin Tractor"),
            PdfTextBox(340.0, 96.0, 550.0, 112.0, "Port of Discharge: Lome"),
        ),
        table_rows=(
            RawTableRow("TL704", "70hp 4WD Tractor", 1, "€6,659.00", "€6,659.00"),
            RawTableRow("2BGYF-4", "Precision Corn Seeder", 2, "€711.00", "€1,422.00"),
        ),
        totals_raw=("€8,081.00", "€404.05", "€8,485.05"),
    )
    outcome = qualify_pdf_document(doc)
    assert isinstance(outcome, QualifiedDocument)
    assert outcome.tax_amount == Decimal("404.05")
    rendered = (
        f"cols={outcome.detected_columns} | sub={outcome.subtotal} "
        f"| tax={outcome.tax_amount} | total={outcome.grand_total}\n"
        f"{outcome.reconstructed_text}"
    )
    assert rendered == snapshot


def test_geometry_and_empty_dlq_quarantines() -> None:
    """Verify Dead-Letter Queue quarantine reasons on malformed boxes or IDs."""
    valid_box = PdfTextBox(30.0, 30.0, 220.0, 50.0, "Header")
    missing_id = RawPdfDocument(
        "",
        "V1",
        (600.0, 800.0),
        (valid_box,),
        (),
        ("0", "0", "0"),
    )
    res_missing = qualify_pdf_document(missing_id)
    assert isinstance(res_missing, QuarantinedDocument)
    assert res_missing.reason == QuarantineReason.EMPTY_TEXT_PAYLOAD

    no_boxes = RawPdfDocument("D1", "V1", (600.0, 800.0), (), (), ("0", "0", "0"))
    res_empty = qualify_pdf_document(no_boxes)
    assert isinstance(res_empty, QuarantinedDocument)
    assert res_empty.reason == QuarantineReason.EMPTY_TEXT_PAYLOAD

    bad_geo = RawPdfDocument(
        "D2",
        "V1",
        (600.0, 800.0),
        (PdfTextBox(700.0, 10.0, 750.0, 20.0, "Out"),),
        (),
        ("0", "0", "0"),
    )
    res_geo = qualify_pdf_document(bad_geo)
    assert isinstance(res_geo, QuarantinedDocument)
    assert res_geo.reason == QuarantineReason.INVALID_BBOX_GEOMETRY

    blank_box = RawPdfDocument(
        "D3",
        "V1",
        (600.0, 800.0),
        (PdfTextBox(10.0, 10.0, 90.0, 20.0, "   "),),
        (),
        ("0", "0", "0"),
    )
    res_blank = qualify_pdf_document(blank_box)
    assert isinstance(res_blank, QuarantinedDocument)
    assert res_blank.reason == QuarantineReason.EMPTY_TEXT_PAYLOAD


def test_accounting_dlq_and_batch_conservation() -> None:
    """Verify table cross-footing quarantines and batch flow conservation."""
    box = (PdfTextBox(30.0, 30.0, 240.0, 50.0, "Invoice"),)
    cases: tuple[
        tuple[str, RawTableRow, tuple[str, str, str], QuarantineReason], ...
    ] = (
        (
            "Q1",
            RawTableRow("", "Plow", 1, "10.00", "10.00"),
            ("10.00", "0.00", "10.00"),
            QuarantineReason.EMPTY_TEXT_PAYLOAD,
        ),
        (
            "Q2",
            RawTableRow("S1", "Plow", 0, "10.00", "0.00"),
            ("0.00", "0.00", "0.00"),
            QuarantineReason.INVALID_TABLE_QUANTITY,
        ),
        (
            "Q3",
            RawTableRow("S1", "Plow", 1, "ERR", "10.00"),
            ("10.00", "0.00", "10.00"),
            QuarantineReason.DECIMAL_PARSE_FAILURE,
        ),
        (
            "Q4",
            RawTableRow("7CX-4", "Trailer", 1, "1,260.00", "1,692.00"),
            ("1,692.00", "0.00", "1,692.00"),
            QuarantineReason.LINE_ARITHMETIC_MISMATCH,
        ),
        (
            "Q5",
            RawTableRow("S1", "Plow", 1, "10.00", "10.00"),
            ("BAD", "0.00", "10.00"),
            QuarantineReason.DECIMAL_PARSE_FAILURE,
        ),
        (
            "Q6",
            RawTableRow("S1", "Plow", 1, "10.00", "10.00"),
            ("12.00", "0.00", "12.00"),
            QuarantineReason.SUBTOTAL_CROSSFOOT_MISMATCH,
        ),
        (
            "Q7",
            RawTableRow("S1", "Plow", 1, "10.00", "10.00"),
            ("10.00", "2.00", "15.00"),
            QuarantineReason.GRAND_TOTAL_MISMATCH,
        ),
    )
    docs = [
        RawPdfDocument(doc_id, "V1", (600.0, 800.0), box, (row,), totals)
        for doc_id, row, totals, _ in cases
    ]
    clean_doc = RawPdfDocument(
        "OK-1",
        "V1",
        (600.0, 800.0),
        box,
        (RawTableRow("S1", "Plow", 2, "50.00", "100.00"),),
        ("100.00", "18.00", "118.00"),
    )
    batch = process_pdf_batch((*docs, clean_doc, clean_doc))
    assert batch.total_input_docs == len(cases) + 2
    assert len(batch.qualified) == 1
    assert len(batch.quarantined) == len(cases)
    assert batch.duplicate_doc_ids == ("OK-1",)
    for item, expected in zip(batch.quarantined, cases, strict=True):
        assert item.reason == expected[3]


@settings(max_examples=300)
@given(
    left_count=st.integers(min_value=1, max_value=6),
    right_count=st.integers(min_value=1, max_value=6),
)
def test_property_two_column_zero_horizontal_bleed(
    left_count: int,
    right_count: int,
) -> None:
    """Prove 2-column reconstruction never interleaves left and right columns."""
    boxes: list[PdfTextBox] = []
    for idx in range(left_count):
        y_top = 40.0 + idx * 24.0
        boxes.append(PdfTextBox(35.0, y_top, 245.0, y_top + 14.0, f"LEFT_{idx}"))
    for idx in range(right_count):
        y_top = 40.0 + idx * 24.0
        boxes.append(PdfTextBox(345.0, y_top, 555.0, y_top + 14.0, f"RIGHT_{idx}"))
    reconstructed, col_count = reconstruct_reading_order(tuple(boxes), 600.0)
    assert col_count == 2
    assert reconstructed.splitlines() == [
        *(f"LEFT_{i}" for i in range(left_count)),
        *(f"RIGHT_{j}" for j in range(right_count)),
    ]


@settings(max_examples=300)
@given(
    items=st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=25),
            st.integers(min_value=10, max_value=50_000),
        ),
        min_size=1,
        max_size=5,
    ),
    tax_cents=st.integers(min_value=0, max_value=10_000),
    tamper_cents=st.integers(min_value=1, max_value=500),
)
def test_property_fixed_point_crossfoot_and_tamper_detection(
    items: list[tuple[int, int]],
    tax_cents: int,
    tamper_cents: int,
) -> None:
    """Prove exact Decimal accounting passes and any cent tamper is quarantined."""
    box = (PdfTextBox(20.0, 20.0, 250.0, 40.0, "Spec"),)
    rows, sub_cents = _build_rows_from_cents(items)
    sub_str = f"{Decimal(sub_cents) / Decimal(100):.2f}"
    tax_str = f"{Decimal(tax_cents) / Decimal(100):.2f}"
    grand_dec = Decimal(sub_cents + tax_cents) / Decimal(100)

    ok_res = qualify_pdf_document(
        RawPdfDocument(
            "P-OK",
            "V-PROP",
            (600.0, 800.0),
            box,
            rows,
            (sub_str, tax_str, f"{grand_dec:.2f}"),
        )
    )
    assert isinstance(ok_res, QualifiedDocument)
    assert ok_res.grand_total == grand_dec

    tampered_str = f"{Decimal(sub_cents + tax_cents + tamper_cents) / Decimal(100):.2f}"
    bad_res = qualify_pdf_document(
        RawPdfDocument(
            "P-BAD",
            "V-PROP",
            (600.0, 800.0),
            box,
            rows,
            (sub_str, tax_str, tampered_str),
        )
    )
    assert isinstance(bad_res, QuarantinedDocument)
    assert bad_res.reason == QuarantineReason.GRAND_TOTAL_MISMATCH
