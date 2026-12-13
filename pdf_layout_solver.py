"""Deterministic multi-column PDF geometric layout solver and accounting guard.

Reconstructs human reading order from 2D PDF bounding boxes without horizontal
column bleed, and enforces fixed-point Decimal cross-footing on extracted tables.
"""

import math
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from enum import StrEnum
from typing import Final

CENT_QUANTUM: Final[Decimal] = Decimal("0.01")
ZERO_MONEY: Final[Decimal] = Decimal("0.00")
CURRENCY_SYMBOLS: Final[frozenset[str]] = frozenset(("€", "$", "£"))
MIN_GUTTER_PT: Final[float] = 18.0
LINE_MERGE_TOLERANCE_PT: Final[float] = 3.0
MAX_COLUMN_WIDTH_RATIO: Final[float] = 0.55
GUTTER_ZONE_MIN_RATIO: Final[float] = 0.22
GUTTER_ZONE_MAX_RATIO: Final[float] = 0.78


class QuarantineReason(StrEnum):
    """Machine-readable Dead-Letter Queue rejection reasons for PDF extraction."""

    INVALID_BBOX_GEOMETRY = "INVALID_BBOX_GEOMETRY"
    EMPTY_TEXT_PAYLOAD = "EMPTY_TEXT_PAYLOAD"
    INVALID_TABLE_QUANTITY = "INVALID_TABLE_QUANTITY"
    DECIMAL_PARSE_FAILURE = "DECIMAL_PARSE_FAILURE"
    LINE_ARITHMETIC_MISMATCH = "LINE_ARITHMETIC_MISMATCH"
    SUBTOTAL_CROSSFOOT_MISMATCH = "SUBTOTAL_CROSSFOOT_MISMATCH"
    GRAND_TOTAL_MISMATCH = "GRAND_TOTAL_MISMATCH"


@dataclass(frozen=True, slots=True)
class PdfTextBox:
    """Immutable 2D PDF text bounding box in typographical points."""

    x0: float
    y0: float
    x1: float
    y1: float
    text: str


@dataclass(frozen=True, slots=True)
class RawTableRow:
    """Unvalidated table line item extracted from a technical or invoice PDF."""

    sku: str
    description: str
    quantity: int
    unit_price_raw: str
    line_total_raw: str


@dataclass(frozen=True, slots=True)
class RawPdfDocument:
    """Raw structured representation of a single multi-column PDF document."""

    doc_id: str
    vendor_entity_id: str
    page_size: tuple[float, float]
    boxes: tuple[PdfTextBox, ...]
    table_rows: tuple[RawTableRow, ...]
    totals_raw: tuple[str, str, str]


@dataclass(frozen=True, slots=True)
class VerifiedLineItem:
    """Cross-footed fixed-point monetary line item."""

    sku: str
    description: str
    quantity: int
    unit_price: Decimal
    line_total: Decimal


@dataclass(frozen=True, slots=True)
class QualifiedDocument:
    """QA-certified PDF document ready for Excel and QLoRA dataset export."""

    doc_id: str
    vendor_entity_id: str
    reconstructed_text: str
    detected_columns: int
    line_items: tuple[VerifiedLineItem, ...]
    subtotal: Decimal
    grand_total: Decimal

    @property
    def tax_amount(self) -> Decimal:
        """Return exact verified tax amount derived from grand total and subtotal."""
        return self.grand_total - self.subtotal


@dataclass(frozen=True, slots=True)
class QuarantinedDocument:
    """Dead-Letter Queue record for any PDF failing geometric or accounting checks."""

    doc_id: str
    vendor_entity_id: str
    reason: QuarantineReason
    diagnostic: str


@dataclass(frozen=True, slots=True)
class LayoutBatchResult:
    """Batch output enforcing exact mathematical document flow conservation."""

    total_input_docs: int
    qualified: tuple[QualifiedDocument, ...]
    quarantined: tuple[QuarantinedDocument, ...]
    duplicate_doc_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _VerifiedFinancials:
    """Internal container for cross-footed line items and invoice totals."""

    items: tuple[VerifiedLineItem, ...]
    subtotal: Decimal
    grand_total: Decimal


def _box_y_x_key(box: PdfTextBox) -> tuple[float, float]:
    """Return top-to-bottom, left-to-right sort key for a PDF text box."""
    return (box.y0, box.x0)


def _box_x_key(box: PdfTextBox) -> float:
    """Return left-to-right horizontal sort key for a PDF text box."""
    return box.x0


def _interval_start_key(interval: tuple[float, float]) -> tuple[float, float]:
    """Return sort key for 1D horizontal X-projection intervals."""
    return (interval[0], interval[1])


def _is_ascii_digits(segment: str) -> bool:
    """Return True when segment is a non-empty ASCII decimal digit string."""
    return segment.isascii() and segment.isdigit()


def _is_valid_plain_int(int_part: str) -> bool:
    """Return True when int_part is '0' or a non-zero-prefixed ASCII integer."""
    return _is_ascii_digits(int_part) and (int_part == "0" or int_part[0] != "0")


def _is_valid_cents(frac_part: str) -> bool:
    """Return True when fractional part has 1 or 2 ASCII decimal digits."""
    return _is_ascii_digits(frac_part) and len(frac_part) <= 2


def _is_valid_thousands_grouped(int_part: str, sep: str) -> bool:
    """Return True when int_part follows strict 1..3 + (3)+ ASCII digit grouping."""
    groups = int_part.split(sep)
    head = groups[0]
    valid_head = _is_ascii_digits(head) and head[0] != "0" and len(head) <= 3
    if len(groups) < 2 or not valid_head:
        return False
    return all(_is_ascii_digits(grp) and len(grp) == 3 for grp in groups[1:])


def _strip_currency_envelope(raw_value: str) -> str:
    """Normalize Unicode spaces and strip one leading or trailing currency symbol."""
    token = raw_value.replace("\u00a0", " ").replace("\u202f", " ").strip()
    if not token:
        raise ValueError("Empty monetary string.")
    if token[0] in CURRENCY_SYMBOLS:
        token = token[1:].strip()
    elif token[-1] in CURRENCY_SYMBOLS:
        token = token[:-1].strip()
    if not token:
        raise ValueError("Empty monetary string.")
    return token


def _parse_dual_separator_money(token: str, raw_value: str) -> str:
    """Normalize a token containing both '.' and ',' into canonical Decimal text."""
    if " " in token:
        raise ValueError(f"Mixed separators in monetary value: {raw_value!r}")
    dec_sep, grp_sep = (".", ",") if token.rfind(".") > token.rfind(",") else (",", ".")
    if token.count(dec_sep) != 1:
        raise ValueError(f"Repeated decimal separator in monetary value: {raw_value!r}")
    int_part, frac_part = token.split(dec_sep)
    if not _is_valid_thousands_grouped(int_part, grp_sep) or not _is_valid_cents(
        frac_part
    ):
        raise ValueError(f"Malformed grouped monetary value: {raw_value!r}")
    return f"{int_part.replace(grp_sep, '')}.{frac_part}"


def _parse_single_punct_money(token: str, sep: str, raw_value: str) -> str:
    """Normalize a token containing either '.' or ',' (never both)."""
    if token.count(sep) >= 2:
        if " " not in token and _is_valid_thousands_grouped(token, sep):
            return f"{token.replace(sep, '')}.00"
        raise ValueError(f"Malformed multi-group monetary value: {raw_value!r}")
    int_part, frac_part = token.split(sep)
    valid_int = _is_valid_plain_int(int_part) or _is_valid_thousands_grouped(
        int_part, " "
    )
    if not valid_int or not _is_valid_cents(frac_part):
        raise ValueError(f"Ambiguous or malformed monetary value: {raw_value!r}")
    return f"{int_part.replace(' ', '')}.{frac_part}"


def _normalize_money_token(raw_value: str) -> str:
    """Convert unambiguous US, EU, or ISO currency strings into canonical text."""
    token = _strip_currency_envelope(raw_value)
    if "." in token and "," in token:
        return _parse_dual_separator_money(token, raw_value)
    if "." in token or "," in token:
        sep = "," if "," in token else "."
        return _parse_single_punct_money(token, sep, raw_value)
    if _is_valid_plain_int(token) or _is_valid_thousands_grouped(token, " "):
        return f"{token.replace(' ', '')}.00"
    raise ValueError(f"Malformed monetary value: {raw_value!r}")


def parse_strict_money(raw_value: str) -> Decimal:
    """Parse US, EU, or ISO currency strings into a non-negative two-decimal Decimal."""
    canonical = _normalize_money_token(raw_value)
    try:
        parsed = Decimal(canonical)
    except InvalidOperation as exc:
        raise ValueError(f"Malformed monetary value: {raw_value!r}") from exc
    if not parsed.is_finite() or parsed < ZERO_MONEY:
        raise ValueError(f"Non-finite or negative monetary value: {raw_value!r}")
    quantized = parsed.quantize(CENT_QUANTUM, rounding=ROUND_HALF_EVEN)
    if parsed != quantized:
        raise ValueError(f"Sub-cent fractional precision rejected: {raw_value!r}")
    return quantized


def _is_ordered_span(low: float, high: float, limit: float) -> bool:
    """Return True when interval [low, high] lies strictly within [0.0, limit]."""
    return 0.0 <= low < high <= limit


def validate_box_geometry(
    box: PdfTextBox,
    page_size: tuple[float, float],
) -> str | None:
    """Validate finiteness and strict 2D page bounds of a PDF bounding box."""
    page_width, page_height = page_size
    coords = (page_width, page_height, box.x0, box.y0, box.x1, box.y1)
    if not all(math.isfinite(val) for val in coords):
        return "Non-finite NaN or Infinity coordinate detected."
    if min(page_width, page_height) <= 0.0:
        return f"Non-positive page dimensions: {page_width}x{page_height}."
    if not _is_ordered_span(box.x0, box.x1, page_width):
        return f"Horizontal bounds violation: [{box.x0}, {box.x1}] on {page_width}."
    if not _is_ordered_span(box.y0, box.y1, page_height):
        return f"Vertical bounds violation: [{box.y0}, {box.y1}] on {page_height}."
    return None


def _merge_x_intervals(
    boxes: tuple[PdfTextBox, ...],
    max_col_width: float,
) -> list[tuple[float, float]]:
    """Project narrow column boxes onto merged 1D horizontal X intervals."""
    raw_intervals = [
        (box.x0, box.x1) for box in boxes if (box.x1 - box.x0) <= max_col_width
    ]
    if len(raw_intervals) < 2:
        return []
    ordered = sorted(raw_intervals, key=_interval_start_key)
    merged: list[tuple[float, float]] = [ordered[0]]
    for start_x, end_x in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start_x <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end_x))
        else:
            merged.append((start_x, end_x))
    return merged


def detect_column_gutter(
    boxes: tuple[PdfTextBox, ...],
    page_width: float,
) -> float | None:
    """Detect the central vertical whitespace gutter x-coordinate in 2-column PDFs."""
    merged = _merge_x_intervals(boxes, MAX_COLUMN_WIDTH_RATIO * page_width)
    if len(merged) < 2:
        return None
    if merged[0][0] > 0.35 * page_width or merged[-1][1] < 0.65 * page_width:
        return None
    min_zone = GUTTER_ZONE_MIN_RATIO * page_width
    max_zone = GUTTER_ZONE_MAX_RATIO * page_width
    best_gap = 0.0
    best_midpoint: float | None = None
    for idx in range(len(merged) - 1):
        left_end = merged[idx][1]
        right_start = merged[idx + 1][0]
        gap = right_start - left_end
        midpoint = (left_end + right_start) / 2.0
        if gap >= MIN_GUTTER_PT and min_zone <= midpoint <= max_zone and gap > best_gap:
            best_gap = gap
            best_midpoint = midpoint
    return best_midpoint


def _render_column_lines(column_boxes: list[PdfTextBox]) -> list[str]:
    """Cluster single-column boxes into horizontal lines and sort left-to-right."""
    if not column_boxes:
        return []
    sorted_by_y = sorted(column_boxes, key=_box_y_x_key)
    lines: list[list[PdfTextBox]] = [[sorted_by_y[0]]]
    anchor_y = sorted_by_y[0].y0
    for box in sorted_by_y[1:]:
        if box.y0 - anchor_y <= LINE_MERGE_TOLERANCE_PT:
            lines[-1].append(box)
        else:
            lines.append([box])
            anchor_y = box.y0
    rendered: list[str] = []
    for line_boxes in lines:
        ordered = sorted(line_boxes, key=_box_x_key)
        rendered.append(" ".join(item.text.strip() for item in ordered))
    return rendered


def _partition_bands(
    boxes: tuple[PdfTextBox, ...],
    split_x: float,
    max_col_width: float,
) -> tuple[list[PdfTextBox], list[list[PdfTextBox]]]:
    """Segment boxes into full-width spanning dividers and vertical column bands."""
    spanning: list[PdfTextBox] = []
    column_items: list[PdfTextBox] = []
    for box in boxes:
        spans_gutter = box.x0 < split_x < box.x1
        is_wide = (box.x1 - box.x0) > max_col_width
        if spans_gutter and is_wide:
            spanning.append(box)
        else:
            column_items.append(box)
    ordered_spans = sorted(spanning, key=_box_y_x_key)
    bands: list[list[PdfTextBox]] = [[] for _ in range(len(ordered_spans) + 1)]
    for box in column_items:
        y_mid = (box.y0 + box.y1) / 2.0
        band_idx = sum(1 for span in ordered_spans if y_mid > span.y0)
        bands[band_idx].append(box)
    return (ordered_spans, bands)


def reconstruct_reading_order(
    boxes: tuple[PdfTextBox, ...],
    page_width: float,
) -> tuple[str, int]:
    """Reconstruct deterministic human reading order without multi-column bleed."""
    split_x = detect_column_gutter(boxes, page_width)
    if split_x is None:
        single_col_lines = _render_column_lines(list(boxes))
        return ("\n".join(single_col_lines), 1)
    ordered_spans, bands = _partition_bands(
        boxes,
        split_x,
        MAX_COLUMN_WIDTH_RATIO * page_width,
    )
    output_lines: list[str] = []
    for idx, band_boxes in enumerate(bands):
        left_col = [b for b in band_boxes if (b.x0 + b.x1) / 2.0 < split_x]
        right_col = [b for b in band_boxes if (b.x0 + b.x1) / 2.0 >= split_x]
        output_lines.extend(_render_column_lines(left_col))
        output_lines.extend(_render_column_lines(right_col))
        if idx < len(ordered_spans):
            output_lines.append(ordered_spans[idx].text.strip())
    return ("\n".join(output_lines), 2)


def _quarantine(
    doc: RawPdfDocument,
    reason: QuarantineReason,
    diagnostic: str,
) -> QuarantinedDocument:
    """Build a deterministic Dead-Letter Queue quarantine record."""
    return QuarantinedDocument(
        doc_id=doc.doc_id.strip(),
        vendor_entity_id=doc.vendor_entity_id.strip(),
        reason=reason,
        diagnostic=diagnostic,
    )


def _validate_all_boxes(doc: RawPdfDocument) -> QuarantinedDocument | None:
    """Verify non-emptiness and 2D coordinate bounds across all document boxes."""
    if not doc.doc_id.strip() or not doc.vendor_entity_id.strip():
        return _quarantine(
            doc,
            QuarantineReason.EMPTY_TEXT_PAYLOAD,
            "Missing doc_id or vendor_entity_id.",
        )
    if not doc.boxes:
        return _quarantine(
            doc,
            QuarantineReason.EMPTY_TEXT_PAYLOAD,
            "Document contains zero text boxes.",
        )
    for box in doc.boxes:
        geo_error = validate_box_geometry(box, doc.page_size)
        if geo_error is not None:
            return _quarantine(doc, QuarantineReason.INVALID_BBOX_GEOMETRY, geo_error)
        if not box.text.strip():
            return _quarantine(
                doc,
                QuarantineReason.EMPTY_TEXT_PAYLOAD,
                "Whitespace-only text box detected.",
            )
    return None


def _verify_single_row(
    row: RawTableRow,
    doc: RawPdfDocument,
) -> VerifiedLineItem | QuarantinedDocument:
    """Validate fixed-point horizontal arithmetic on a single table line item."""
    sku_clean = row.sku.strip()
    desc_clean = row.description.strip()
    if not sku_clean or not desc_clean:
        return _quarantine(
            doc,
            QuarantineReason.EMPTY_TEXT_PAYLOAD,
            "Table row has empty SKU or description.",
        )
    if row.quantity <= 0:
        return _quarantine(
            doc,
            QuarantineReason.INVALID_TABLE_QUANTITY,
            f"Non-positive quantity {row.quantity} for SKU {sku_clean}.",
        )
    try:
        unit_price = parse_strict_money(row.unit_price_raw)
        line_total = parse_strict_money(row.line_total_raw)
    except ValueError as exc:
        return _quarantine(doc, QuarantineReason.DECIMAL_PARSE_FAILURE, str(exc))
    expected = (Decimal(row.quantity) * unit_price).quantize(
        CENT_QUANTUM,
        rounding=ROUND_HALF_EVEN,
    )
    if expected != line_total:
        return _quarantine(
            doc,
            QuarantineReason.LINE_ARITHMETIC_MISMATCH,
            f"SKU {sku_clean}: {row.quantity} x {unit_price} != {line_total}.",
        )
    return VerifiedLineItem(
        sku=sku_clean,
        description=desc_clean,
        quantity=row.quantity,
        unit_price=unit_price,
        line_total=line_total,
    )


def _verify_financial_table(
    doc: RawPdfDocument,
) -> _VerifiedFinancials | QuarantinedDocument:
    """Enforce horizontal and vertical fixed-point cross-footing across a PDF table."""
    verified_items: list[VerifiedLineItem] = []
    computed_subtotal = ZERO_MONEY
    for row in doc.table_rows:
        checked = _verify_single_row(row, doc)
        if isinstance(checked, QuarantinedDocument):
            return checked
        verified_items.append(checked)
        computed_subtotal += checked.line_total
    sub_raw, tax_raw, grand_raw = doc.totals_raw
    try:
        subtotal = parse_strict_money(sub_raw)
        tax_amount = parse_strict_money(tax_raw)
        grand_total = parse_strict_money(grand_raw)
    except ValueError as exc:
        return _quarantine(doc, QuarantineReason.DECIMAL_PARSE_FAILURE, str(exc))
    if computed_subtotal != subtotal:
        return _quarantine(
            doc,
            QuarantineReason.SUBTOTAL_CROSSFOOT_MISMATCH,
            f"Computed lines {computed_subtotal} != subtotal {subtotal}.",
        )
    if subtotal + tax_amount != grand_total:
        return _quarantine(
            doc,
            QuarantineReason.GRAND_TOTAL_MISMATCH,
            f"Subtotal {subtotal} + tax {tax_amount} != grand total {grand_total}.",
        )
    return _VerifiedFinancials(
        items=tuple(verified_items),
        subtotal=subtotal,
        grand_total=grand_total,
    )


def qualify_pdf_document(
    doc: RawPdfDocument,
) -> QualifiedDocument | QuarantinedDocument:
    """Validate 2D layout geometry, reconstruct reading order, and cross-foot totals."""
    box_failure = _validate_all_boxes(doc)
    if box_failure is not None:
        return box_failure
    reconstructed, col_count = reconstruct_reading_order(doc.boxes, doc.page_size[0])
    financials = _verify_financial_table(doc)
    if isinstance(financials, QuarantinedDocument):
        return financials
    return QualifiedDocument(
        doc_id=doc.doc_id.strip(),
        vendor_entity_id=doc.vendor_entity_id.strip(),
        reconstructed_text=reconstructed,
        detected_columns=col_count,
        line_items=financials.items,
        subtotal=financials.subtotal,
        grand_total=financials.grand_total,
    )


def process_pdf_batch(
    documents: tuple[RawPdfDocument, ...],
) -> LayoutBatchResult:
    """Process a PDF batch with deterministic deduplication and flow conservation."""
    qualified: list[QualifiedDocument] = []
    quarantined: list[QuarantinedDocument] = []
    duplicates: list[str] = []
    seen_ids: set[str] = set()
    for doc in documents:
        clean_id = doc.doc_id.strip()
        if clean_id and clean_id in seen_ids:
            duplicates.append(clean_id)
            continue
        if clean_id:
            seen_ids.add(clean_id)
        outcome = qualify_pdf_document(doc)
        if isinstance(outcome, QualifiedDocument):
            qualified.append(outcome)
        else:
            quarantined.append(outcome)
    total_input = len(documents)
    accounted = len(qualified) + len(quarantined) + len(duplicates)
    if accounted != total_input:
        raise RuntimeError(
            f"Flow conservation invariant violated: {accounted} != {total_input}."
        )
    return LayoutBatchResult(
        total_input_docs=total_input,
        qualified=tuple(qualified),
        quarantined=tuple(quarantined),
        duplicate_doc_ids=tuple(duplicates),
    )
