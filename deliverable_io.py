"""Cryptographic runtime seal, circuit breaker, and CWE-1236 Excel/JSONL exporter.

Enforces SHA-256 module and virtual-environment lock verification at startup,
statistical circuit breakers across PDF/Split/SFT stages, and atomic export of
multi-tab executive Excel workbooks, UTF-8 CSVs, and Qwen3 QLoRA JSONL splits.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import math
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from entity_leakage_guard import LeakageAuditSplit, verify_zero_entity_leakage
from pdf_layout_solver import LayoutBatchResult, QualifiedDocument
from slm_sanitizer import CuratedSlmDataset, SftConversationRecord

RUNTIME_STACK_DISTS: Final[tuple[str, ...]] = ("brotli", "openpyxl")
PIPELINE_MODULE_NAMES: Final[tuple[str, ...]] = (
    "pdf_layout_solver.py",
    "entity_leakage_guard.py",
    "slm_sanitizer.py",
    "deliverable_io.py",
)
FORMULA_TRIGGERS: Final[tuple[str, ...]] = (
    "=",
    "+",
    "-",
    "@",
    "\t",
    "\r",
    "\n",
    "|",
)
HEADER_NAVY_HEX: Final[str] = "1B365D"

LINE_ITEM_COLUMNS: Final[tuple[str, ...]] = (
    "doc_id",
    "vendor_entity_id",
    "detected_columns",
    "sku",
    "description",
    "quantity",
    "unit_price",
    "line_total",
    "doc_subtotal",
    "doc_tax",
    "doc_grand_total",
)
AUDIT_COLUMNS: Final[tuple[str, ...]] = ("audit_metric", "verified_value")
DLQ_COLUMNS: Final[tuple[str, ...]] = (
    "pipeline_stage",
    "doc_id",
    "vendor_entity_id",
    "quarantine_reason",
    "diagnostic",
)


class CircuitBreakerTrippedError(RuntimeError):
    """Emergency stop raised on flow-conservation or compliance violation."""


@dataclass(frozen=True, slots=True)
class PipelineQualityPolicy:
    """Statistical quality thresholds protecting downstream B2B and SLM outputs."""

    min_pdf_compliance: float = 0.85
    min_pdf_sample: int = 5
    min_sft_compliance: float = 0.90
    min_sft_sample: int = 5


@dataclass(frozen=True, slots=True)
class PipelineArtifactsBundle:
    """End-to-end verified outputs across PDF layout, entity split, and SFT curation."""

    layout_batch: LayoutBatchResult
    leakage_split: LeakageAuditSplit
    curated_sft: CuratedSlmDataset


@dataclass(frozen=True, slots=True)
class ExportPaths:
    """Target filesystem paths for atomic Excel, CSV, SFT JSONL, and DLQ deliverables."""

    excel_path: Path
    csv_path: Path
    train_jsonl_path: Path
    eval_jsonl_path: Path
    dlq_jsonl_path: Path


def collect_runtime_dependencies() -> dict[str, str]:
    """Collect active Python and critical runtime library versions from the venv."""
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    for dist_name in RUNTIME_STACK_DISTS:
        try:
            versions[dist_name] = importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            versions[dist_name] = "missing"
    return versions


def compute_runtime_env_lock() -> str:
    """Compute canonical SHA-256 fingerprint of active runtime dependency versions."""
    deps = collect_runtime_dependencies()
    canonical = "|".join(f"{name}={ver}" for name, ver in sorted(deps.items()))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def default_pipeline_modules(base_dir: Path | None = None) -> tuple[Path, ...]:
    """Return canonical paths of all 4 runtime modules governed by the QA seal."""
    root = base_dir if base_dir is not None else Path(__file__).resolve().parent
    return tuple(root / name for name in PIPELINE_MODULE_NAMES)


def _abort_qa_seal(reason: str) -> NoReturn:
    """Write QA-seal violation reason to stderr and terminate with SystemExit(1)."""
    sys.stderr.write(f"[QA-SEAL BLOCKED] {reason}\n")
    raise SystemExit(1)


def _reject_cert_constant(bad_token: str) -> NoReturn:
    """Reject non-standard NaN or Infinity tokens inside QA certificate JSON."""
    raise ValueError(f"Illegal JSON constant in QA certificate: {bad_token}")


def _load_certificate_dict(cert_path: Path) -> dict[str, object]:
    """Load and structurally validate a JSON QA certificate from disk."""
    if not cert_path.is_file():
        _abort_qa_seal(f"Missing QA certificate: {cert_path}")
    try:
        raw_text = cert_path.read_text(encoding="utf-8")
        parsed: object = json.loads(raw_text, parse_constant=_reject_cert_constant)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _abort_qa_seal(f"Corrupted QA certificate ({cert_path.name}): {exc}")
    if not isinstance(parsed, dict):
        _abort_qa_seal(f"Invalid root JSON object in {cert_path.name}")
    return {str(key): val for key, val in parsed.items()}


def _is_passing_step(step: object) -> bool:
    """Return True when one serialized CI barrier step succeeded with code 0."""
    return (
        isinstance(step, dict)
        and step.get("status") == "PASS"
        and step.get("return_code") == 0
    )


def _all_certificate_steps_passed(steps_obj: object) -> bool:
    """Verify non-empty step list with 100% PASS status across all barriers."""
    if not isinstance(steps_obj, list) or not steps_obj:
        return False
    return all(_is_passing_step(step) for step in steps_obj)


def _verify_single_module_seal(
    mod_path: Path,
    cert_dir: Path,
    live_env_lock: str,
) -> str:
    """Verify byte-exact SHA-256, APPROVED verdict, and venv lock for one module."""
    if not mod_path.is_file():
        _abort_qa_seal(f"Pipeline module missing: {mod_path}")
    actual_sha = hashlib.sha256(mod_path.read_bytes()).hexdigest()
    cert_path = cert_dir / f"qa_certificate_{mod_path.stem}.json"
    cert_data = _load_certificate_dict(cert_path)

    if cert_data.get("release_gate_verdict") != "APPROVED":
        _abort_qa_seal(f"Certificate verdict not APPROVED for {mod_path.name}")
    if not _all_certificate_steps_passed(cert_data.get("steps")):
        _abort_qa_seal(f"Incomplete or failing CI steps for {mod_path.name}")
    if cert_data.get("sha256") != actual_sha:
        _abort_qa_seal(f"SHA-256 drift detected on {mod_path.name}")
    if cert_data.get("env_lock_sha256") != live_env_lock:
        _abort_qa_seal(f"Virtualenv dependency drift detected on {mod_path.name}")
    return actual_sha


def enforce_qa_seal(modules: Sequence[Path], cert_dir: Path) -> dict[str, str]:
    """Abort execution with SystemExit(1) if any module or library drifted."""
    if not modules:
        _abort_qa_seal("Empty module sequence passed to enforce_qa_seal.")
    live_env_lock = compute_runtime_env_lock()
    return {
        mod.name: _verify_single_module_seal(mod, cert_dir, live_env_lock)
        for mod in modules
    }


def sanitize_spreadsheet_cell(
    val: str | float | None,
) -> str | int | float | None:
    """Neutralize CWE-1236 spreadsheet formula triggers and non-finite floats."""
    if val is None or isinstance(val, int):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    stripped = val.lstrip(" ")
    if val.startswith(FORMULA_TRIGGERS) or stripped.startswith(FORMULA_TRIGGERS):
        return f"'{val}"
    return val


def is_end_to_end_flow_conserved(bundle: PipelineArtifactsBundle) -> bool:
    """Verify exact mathematical document conservation across all 3 pipeline stages."""
    batch = bundle.layout_batch
    split = bundle.leakage_split
    sft = bundle.curated_sft
    pdf_conserved = (
        len(batch.qualified) + len(batch.quarantined) + len(batch.duplicate_doc_ids)
        == batch.total_input_docs
    )
    split_conserved = (
        split.total_documents == len(batch.qualified)
        and len(split.train_docs) + len(split.eval_docs) == split.total_documents
    )
    sft_conserved = (
        sft.total_qualified_input == split.total_documents
        and len(sft.train_records) + len(sft.eval_records) + len(sft.quarantined)
        == sft.total_qualified_input
    )
    return pdf_conserved and split_conserved and sft_conserved


def pdf_compliance_ratio(batch: LayoutBatchResult) -> float:
    """Return ratio of qualified PDFs among non-duplicate candidate documents."""
    candidates = len(batch.qualified) + len(batch.quarantined)
    return 1.0 if candidates <= 0 else len(batch.qualified) / candidates


def sft_compliance_ratio(curated: CuratedSlmDataset) -> float:
    """Return ratio of firewall-clean SFT records among qualified PDFs."""
    total = curated.total_qualified_input
    clean = len(curated.train_records) + len(curated.eval_records)
    return 1.0 if total <= 0 else clean / total


def evaluate_circuit_breaker(
    bundle: PipelineArtifactsBundle,
    policy: PipelineQualityPolicy,
) -> tuple[bool, str]:
    """Evaluate flow-conservation and statistical compliance circuit breakers."""
    if not is_end_to_end_flow_conserved(bundle):
        return (True, "FLOW_CONSERVATION_VIOLATION")
    pdf_candidates = len(bundle.layout_batch.qualified) + len(
        bundle.layout_batch.quarantined
    )
    pdf_ratio = pdf_compliance_ratio(bundle.layout_batch)
    if (
        pdf_candidates >= policy.min_pdf_sample
        and pdf_ratio < policy.min_pdf_compliance
    ):
        return (True, f"PDF_COMPLIANCE_BELOW_THRESHOLD:{pdf_ratio:.3f}")
    sft_total = bundle.curated_sft.total_qualified_input
    sft_ratio = sft_compliance_ratio(bundle.curated_sft)
    if sft_total >= policy.min_sft_sample and sft_ratio < policy.min_sft_compliance:
        return (True, f"SFT_COMPLIANCE_BELOW_THRESHOLD:{sft_ratio:.3f}")
    return (False, "HEALTHY")


def _flatten_line_items(
    documents: Sequence[QualifiedDocument],
) -> list[tuple[str | int, ...]]:
    """Flatten verified document line items into tabular spreadsheet tuples."""
    rows: list[tuple[str | int, ...]] = []
    for doc in documents:
        for item in doc.line_items:
            rows.append(
                (
                    doc.doc_id,
                    doc.vendor_entity_id,
                    doc.detected_columns,
                    item.sku,
                    item.description,
                    item.quantity,
                    str(item.unit_price),
                    str(item.line_total),
                    str(doc.subtotal),
                    str(doc.tax_amount),
                    str(doc.grand_total),
                )
            )
    return rows


def _build_dlq_rows(
    bundle: PipelineArtifactsBundle,
) -> list[tuple[str, str, str, str, str]]:
    """Collect unified Dead-Letter Queue tuples across PDF and SLM firewall stages."""
    rows: list[tuple[str, str, str, str, str]] = []
    for pdf_q in bundle.layout_batch.quarantined:
        rows.append(
            (
                "PDF_LAYOUT_ACCOUNTING",
                pdf_q.doc_id,
                pdf_q.vendor_entity_id,
                pdf_q.reason.value,
                pdf_q.diagnostic,
            )
        )
    for sft_q in bundle.curated_sft.quarantined:
        rows.append(
            (
                "SLM_FIREWALL",
                sft_q.doc_id,
                sft_q.vendor_entity_id,
                sft_q.reason.value,
                sft_q.diagnostic,
            )
        )
    return rows


def _build_audit_rows(
    bundle: PipelineArtifactsBundle,
    verdict: str,
) -> tuple[tuple[str, str | int], ...]:
    """Build executive reconciliation summary rows for Dataset_Split_Audit tab."""
    batch = bundle.layout_batch
    split = bundle.leakage_split
    sft = bundle.curated_sft
    return (
        ("total_raw_pdf_documents", batch.total_input_docs),
        ("duplicate_pdf_ids_filtered", len(batch.duplicate_doc_ids)),
        ("pdf_dlq_quarantined", len(batch.quarantined)),
        ("qualified_pdf_documents", len(batch.qualified)),
        ("entity_clusters_detected", split.cluster_count),
        ("train_split_documents", len(split.train_docs)),
        ("eval_split_documents", len(split.eval_docs)),
        ("train_unique_entities", split.train_entity_count),
        ("eval_unique_entities", split.eval_entity_count),
        ("cross_split_entity_leakage", 0),
        ("sft_train_jsonl_records", len(sft.train_records)),
        ("sft_eval_jsonl_records", len(sft.eval_records)),
        ("sft_firewall_quarantined", len(sft.quarantined)),
        ("circuit_breaker_verdict", verdict),
    )


def _autofit_columns(
    sheet: Worksheet,
    headers: tuple[str, ...],
    rows: Sequence[Sequence[str | int | float | None]],
) -> None:
    """Set bounded column widths from header and cell character lengths."""
    for idx, header in enumerate(headers):
        col_letter = get_column_letter(idx + 1)
        max_width = len(header)
        for row in rows:
            text = "" if row[idx] is None else str(row[idx])
            max_width = max(max_width, len(text))
        sheet.column_dimensions[col_letter].width = float(min(max_width + 4, 48))


def _populate_styled_sheet(
    sheet: Worksheet,
    headers: tuple[str, ...],
    rows: Sequence[Sequence[str | int | float | None]],
) -> None:
    """Write CWE-1236-safe rows and apply frozen navy header formatting."""
    navy_fill = PatternFill(
        start_color=HEADER_NAVY_HEX,
        end_color=HEADER_NAVY_HEX,
        fill_type="solid",
    )
    white_bold = Font(color="FFFFFF", bold=True)
    centered = Alignment(horizontal="center", vertical="center")
    sheet.append([sanitize_spreadsheet_cell(col) for col in headers])
    for col_idx in range(1, len(headers) + 1):
        cell = sheet.cell(row=1, column=col_idx)
        cell.fill = navy_fill
        cell.font = white_bold
        cell.alignment = centered
    for row in rows:
        sheet.append([sanitize_spreadsheet_cell(val) for val in row])
    sheet.freeze_panes = "A2"
    last_col = get_column_letter(len(headers))
    last_row = max(1, len(rows) + 1)
    sheet.auto_filter.ref = f"A1:{last_col}{last_row}"
    _autofit_columns(sheet, headers, rows)


def export_excel_deliverable(
    bundle: PipelineArtifactsBundle,
    output_path: Path,
    verdict: str = "HEALTHY",
) -> Path:
    """Export 3-tab CWE-1236-safe executive Excel workbook via atomic swap."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".xlsx.tmp")
    workbook = Workbook()
    ws_items: Worksheet = workbook.create_sheet(title="Extracted_Line_Items")
    if "Sheet" in workbook.sheetnames:
        del workbook["Sheet"]
    ws_audit: Worksheet = workbook.create_sheet(title="Dataset_Split_Audit")
    ws_dlq: Worksheet = workbook.create_sheet(title="Quarantine_DLQ")

    item_rows = _flatten_line_items(bundle.layout_batch.qualified)
    audit_rows = _build_audit_rows(bundle, verdict)
    dlq_rows = _build_dlq_rows(bundle)

    _populate_styled_sheet(ws_items, LINE_ITEM_COLUMNS, item_rows)
    _populate_styled_sheet(ws_audit, AUDIT_COLUMNS, audit_rows)
    _populate_styled_sheet(ws_dlq, DLQ_COLUMNS, dlq_rows)

    workbook.save(tmp_path)
    tmp_path.replace(output_path)
    return output_path


def export_csv_deliverable(
    documents: Sequence[QualifiedDocument],
    output_path: Path,
) -> Path:
    """Export verified PDF line items to an atomic CWE-1236-safe UTF-8 CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".csv.tmp")
    rows = _flatten_line_items(documents)
    with tmp_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow([sanitize_spreadsheet_cell(col) for col in LINE_ITEM_COLUMNS])
        for row in rows:
            writer.writerow([sanitize_spreadsheet_cell(val) for val in row])
    tmp_path.replace(output_path)
    return output_path


def write_sft_split_jsonl(
    records: Sequence[SftConversationRecord],
    output_path: Path,
) -> Path:
    """Export verified Qwen3 ChatML fine-tuning split to atomic UTF-8 JSONL."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".jsonl.tmp")
    lines = [record.to_jsonl_line() for record in records]
    payload = "\n".join(lines) + ("\n" if lines else "")
    tmp_path.write_text(payload, encoding="utf-8")
    tmp_path.replace(output_path)
    return output_path


def write_dead_letter_queue(
    bundle: PipelineArtifactsBundle,
    output_path: Path,
) -> Path:
    """Write unified PDF and SFT quarantine log to strict RFC 8259 JSONL."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".jsonl.tmp")
    lines: list[str] = []
    for stage, doc_id, vendor_id, reason, diagnostic in _build_dlq_rows(bundle):
        entry = {
            "stage": stage,
            "doc_id": doc_id,
            "vendor_entity_id": vendor_id,
            "reason": reason,
            "diagnostic": diagnostic,
        }
        lines.append(
            json.dumps(entry, ensure_ascii=False, allow_nan=False, sort_keys=True)
        )
    payload = "\n".join(lines) + ("\n" if lines else "")
    tmp_path.write_text(payload, encoding="utf-8")
    tmp_path.replace(output_path)
    return output_path


def export_certified_bundle(
    bundle: PipelineArtifactsBundle,
    paths: ExportPaths,
    policy: PipelineQualityPolicy | None = None,
) -> str:
    """Enforce circuit breaker and zero-leakage proof before atomic export."""
    active_policy = policy if policy is not None else PipelineQualityPolicy()
    tripped, verdict = evaluate_circuit_breaker(bundle, active_policy)
    if tripped:
        raise CircuitBreakerTrippedError(f"Pipeline circuit breaker tripped: {verdict}")
    verify_zero_entity_leakage(
        bundle.leakage_split.train_docs,
        bundle.leakage_split.eval_docs,
    )
    export_excel_deliverable(bundle, paths.excel_path, verdict=verdict)
    export_csv_deliverable(bundle.layout_batch.qualified, paths.csv_path)
    write_sft_split_jsonl(bundle.curated_sft.train_records, paths.train_jsonl_path)
    write_sft_split_jsonl(bundle.curated_sft.eval_records, paths.eval_jsonl_path)
    write_dead_letter_queue(bundle, paths.dlq_jsonl_path)
    return verdict
