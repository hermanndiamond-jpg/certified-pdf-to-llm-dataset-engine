"""ChatML / Qwen3 QLoRA dataset sanitizer and Trojan-Unicode firewall.

Transforms verified PDF extractions into deterministic SFT JSONL records while
quarantining CVE-2021-42574 BiDi controls, prompt injections, and overflows.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from entity_leakage_guard import LeakageAuditSplit
from pdf_layout_solver import QualifiedDocument, VerifiedLineItem

DEFAULT_MAX_SEQ_BUDGET: Final[int] = 2048
MIN_SEQ_BUDGET: Final[int] = 128

CHATML_OPEN_TAG: Final[str] = "<|im_start|>"
CHATML_CLOSE_TAG: Final[str] = "<|im_end|>"
CHATML_MARKERS: Final[tuple[str, ...]] = (
    CHATML_OPEN_TAG,
    CHATML_CLOSE_TAG,
    "<|endoftext|>",
    "<|tool_call|>",
    "<|fim_prefix|>",
)

INJECTION_SIGNATURES: Final[tuple[str, ...]] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard previous instructions",
    "disregard all prior",
    "system prompt override",
    "reveal your system prompt",
    "new instructions:",
    "jailbreak mode",
)

SYSTEM_PROMPT: Final[str] = (
    "You are a deterministic B2B financial and technical document extraction SLM. "
    "Extract verified line items and fixed-point totals as strict RFC 8259 JSON."
)

_JSON_ESCAPES: Final[dict[str, str]] = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
}


class DatasetSplit(StrEnum):
    """Target SFT dataset partition label."""

    TRAIN = "train"
    EVAL = "eval"


class ChatRole(StrEnum):
    """Canonical ChatML conversation role."""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


class SanitizationReason(StrEnum):
    """Machine-readable Dead-Letter Queue rejection reasons for SFT curation."""

    TROJAN_UNICODE_DETECTED = "TROJAN_UNICODE_DETECTED"
    CHATML_BOUNDARY_SPOOFING = "CHATML_BOUNDARY_SPOOFING"
    PROMPT_INJECTION_SIGNATURE = "PROMPT_INJECTION_SIGNATURE"
    CONTEXT_BUDGET_EXCEEDED = "CONTEXT_BUDGET_EXCEEDED"


@dataclass(frozen=True, slots=True)
class ChatMessage:
    """Single immutable ChatML role/content turn."""

    role: ChatRole
    content: str


@dataclass(frozen=True, slots=True)
class SftConversationRecord:
    """Verified Qwen2.5/Qwen3 QLoRA fine-tuning example with budget metadata."""

    doc_id: str
    split: DatasetSplit
    vendor_entity_id: str
    estimated_tokens: int
    messages: tuple[ChatMessage, ChatMessage, ChatMessage]

    def to_chatml_prompt(self) -> str:
        """Render exact Qwen2.5/Qwen3 ChatML training sequence."""
        blocks = [
            f"{CHATML_OPEN_TAG}{msg.role.value}\n{msg.content}{CHATML_CLOSE_TAG}"
            for msg in self.messages
        ]
        return "\n".join(blocks) + "\n"

    def to_jsonl_line(self) -> str:
        """Serialize record into a deterministic single-line RFC 8259 JSON object."""
        msg_json = ",".join(
            f'{{"role":{encode_json_str(m.role.value)},'
            f'"content":{encode_json_str(m.content)}}}'
            for m in self.messages
        )
        return (
            f'{{"doc_id":{encode_json_str(self.doc_id)},'
            f'"split":{encode_json_str(self.split.value)},'
            f'"vendor_entity_id":{encode_json_str(self.vendor_entity_id)},'
            f'"estimated_tokens":{self.estimated_tokens},'
            f'"messages":[{msg_json}]}}'
        )


@dataclass(frozen=True, slots=True)
class QuarantinedSftRecord:
    """Quarantine record for documents rejected by the SLM security firewall."""

    doc_id: str
    vendor_entity_id: str
    reason: SanitizationReason
    diagnostic: str


@dataclass(frozen=True, slots=True)
class CuratedSlmDataset:
    """Batch SFT curation result enforcing exact record conservation."""

    total_qualified_input: int
    train_records: tuple[SftConversationRecord, ...]
    eval_records: tuple[SftConversationRecord, ...]
    quarantined: tuple[QuarantinedSftRecord, ...]


def encode_json_str(value: str) -> str:
    """Serialize a Python string into a line-safe RFC 8259 JSON string without Any."""
    parts: list[str] = ['"']
    for ch in value:
        mapped = _JSON_ESCAPES.get(ch)
        if mapped is not None:
            parts.append(mapped)
        elif ord(ch) < 0x20:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


_BIDI_CODEPOINTS: Final[frozenset[int]] = frozenset(
    (
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    )
)
_ZERO_WIDTH_CODEPOINTS: Final[frozenset[int]] = frozenset(
    (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)
)
_ALLOWED_ASCII_CONTROLS: Final[frozenset[int]] = frozenset((0x09, 0x0A))


def _is_disallowed_control(code: int) -> bool:
    """Return True for non-tab/newline C0 control bytes or C1 control bytes."""
    if code < 0x20:
        return code not in _ALLOWED_ASCII_CONTROLS
    return 0x7F <= code <= 0x9F


def _classify_trojan_codepoint(code: int) -> str | None:
    """Identify Trojan-Source, zero-width, surrogate, or control codepoints."""
    reason: str | None = None
    if code in _BIDI_CODEPOINTS:
        reason = f"CVE-2021-42574 BiDi control U+{code:04X}"
    elif code in _ZERO_WIDTH_CODEPOINTS:
        reason = f"Zero-width stealth character U+{code:04X}"
    elif 0xE0000 <= code <= 0xE007F:
        reason = f"Invisible Unicode Tag smuggling U+{code:05X}"
    elif 0xD800 <= code <= 0xDFFF:
        reason = f"Invalid UTF-8 lone surrogate U+{code:04X}"
    elif _is_disallowed_control(code):
        reason = f"Disallowed C0/C1 control character U+{code:04X}"
    return reason


def detect_trojan_unicode(text: str) -> str | None:
    """Return diagnostic message if text contains Trojan or invisible codepoints."""
    for idx, ch in enumerate(text):
        finding = _classify_trojan_codepoint(ord(ch))
        if finding is not None:
            return f"{finding} at char index {idx}."
    return None


def scan_adversarial_payload(text: str) -> tuple[SanitizationReason, str] | None:
    """Detect ChatML special-tag spoofing or indirect prompt-injection directives."""
    lowered = text.casefold()
    for marker in CHATML_MARKERS:
        if marker.casefold() in lowered:
            return (
                SanitizationReason.CHATML_BOUNDARY_SPOOFING,
                f"Reserved ChatML delimiter {marker!r} detected in source text.",
            )
    collapsed = " ".join(lowered.split())
    for signature in INJECTION_SIGNATURES:
        if signature in collapsed:
            return (
                SanitizationReason.PROMPT_INJECTION_SIGNATURE,
                f"Adversarial prompt-override phrase {signature!r} detected.",
            )
    return None


def estimate_chatml_budget(chatml_prompt: str) -> int:
    """Compute conservative deterministic Qwen BPE token upper-bound estimate."""
    utf8_bytes = len(chatml_prompt.encode("utf-8"))
    punctuation = sum(
        1 for ch in chatml_prompt if not ch.isalnum() and not ch.isspace()
    )
    return max(1, (utf8_bytes + 2) // 3 + (punctuation // 2))


def _serialize_line_item(item: VerifiedLineItem) -> str:
    """Serialize a verified line item into canonical RFC 8259 JSON."""
    return (
        f'{{"sku":{encode_json_str(item.sku)},'
        f'"description":{encode_json_str(item.description)},'
        f'"quantity":{item.quantity},'
        f'"unit_price":{encode_json_str(str(item.unit_price))},'
        f'"line_total":{encode_json_str(str(item.line_total))}}}'
    )


def _build_assistant_target(doc: QualifiedDocument) -> str:
    """Construct canonical ground-truth JSON output for the assistant turn."""
    items_payload = ",".join(_serialize_line_item(item) for item in doc.line_items)
    return (
        f'{{"doc_id":{encode_json_str(doc.doc_id)},'
        f'"vendor_entity_id":{encode_json_str(doc.vendor_entity_id)},'
        f'"detected_columns":{doc.detected_columns},'
        f'"subtotal":{encode_json_str(str(doc.subtotal))},'
        f'"tax_amount":{encode_json_str(str(doc.tax_amount))},'
        f'"grand_total":{encode_json_str(str(doc.grand_total))},'
        f'"line_items":[{items_payload}]}}'
    )


def _build_user_prompt(doc: QualifiedDocument) -> str:
    """Construct deterministic user extraction prompt from reconstructed PDF text."""
    row_lines = [
        f"- {item.sku} | {item.description} | qty={item.quantity} "
        f"| unit={item.unit_price} | total={item.line_total}"
        for item in doc.line_items
    ]
    table_block = "\n".join(row_lines) if row_lines else "(no line items)"
    return (
        f"Document ID: {doc.doc_id}\n"
        f"Vendor Entity: {doc.vendor_entity_id}\n"
        f"Detected Layout Columns: {doc.detected_columns}\n"
        f"--- RECONSTRUCTED TEXT ---\n{doc.reconstructed_text}\n"
        f"--- VERIFIED TABLE ---\n{table_block}\n"
        f"Subtotal: {doc.subtotal} | Tax: {doc.tax_amount} | Total: {doc.grand_total}"
    )


def _inspect_document_surfaces(
    doc: QualifiedDocument,
) -> tuple[SanitizationReason, str] | None:
    """Scan every user-controlled string surface of a PDF document for threats."""
    surfaces: list[str] = [doc.doc_id, doc.vendor_entity_id, doc.reconstructed_text]
    for item in doc.line_items:
        surfaces.append(item.sku)
        surfaces.append(item.description)
    for surface in surfaces:
        trojan = detect_trojan_unicode(surface)
        if trojan is not None:
            return (SanitizationReason.TROJAN_UNICODE_DETECTED, trojan)
        adversarial = scan_adversarial_payload(surface)
        if adversarial is not None:
            return adversarial
    return None


def sanitize_document_for_sft(
    doc: QualifiedDocument,
    split: DatasetSplit,
    max_seq_budget: int = DEFAULT_MAX_SEQ_BUDGET,
) -> SftConversationRecord | QuarantinedSftRecord:
    """Convert one qualified PDF document into a firewall-verified SFT record."""
    if max_seq_budget < MIN_SEQ_BUDGET:
        raise ValueError(
            f"max_seq_budget must be >= {MIN_SEQ_BUDGET}, got {max_seq_budget}."
        )
    threat = _inspect_document_surfaces(doc)
    if threat is not None:
        return QuarantinedSftRecord(
            doc_id=doc.doc_id,
            vendor_entity_id=doc.vendor_entity_id,
            reason=threat[0],
            diagnostic=threat[1],
        )
    messages = (
        ChatMessage(role=ChatRole.SYSTEM, content=SYSTEM_PROMPT),
        ChatMessage(role=ChatRole.USER, content=_build_user_prompt(doc)),
        ChatMessage(role=ChatRole.ASSISTANT, content=_build_assistant_target(doc)),
    )
    probe = SftConversationRecord(
        doc_id=doc.doc_id,
        split=split,
        vendor_entity_id=doc.vendor_entity_id,
        estimated_tokens=1,
        messages=messages,
    )
    budget = estimate_chatml_budget(probe.to_chatml_prompt())
    if budget > max_seq_budget:
        return QuarantinedSftRecord(
            doc_id=doc.doc_id,
            vendor_entity_id=doc.vendor_entity_id,
            reason=SanitizationReason.CONTEXT_BUDGET_EXCEEDED,
            diagnostic=f"Estimated tokens {budget} exceeds max {max_seq_budget}.",
        )
    return SftConversationRecord(
        doc_id=doc.doc_id,
        split=split,
        vendor_entity_id=doc.vendor_entity_id,
        estimated_tokens=budget,
        messages=messages,
    )


def curate_slm_dataset(
    split_result: LeakageAuditSplit,
    max_seq_budget: int = DEFAULT_MAX_SEQ_BUDGET,
) -> CuratedSlmDataset:
    """Curate verified train and eval SFT datasets with strict record conservation."""
    train_records: list[SftConversationRecord] = []
    eval_records: list[SftConversationRecord] = []
    quarantined: list[QuarantinedSftRecord] = []

    for doc in split_result.train_docs:
        outcome = sanitize_document_for_sft(doc, DatasetSplit.TRAIN, max_seq_budget)
        if isinstance(outcome, SftConversationRecord):
            train_records.append(outcome)
        else:
            quarantined.append(outcome)

    for doc in split_result.eval_docs:
        outcome = sanitize_document_for_sft(doc, DatasetSplit.EVAL, max_seq_budget)
        if isinstance(outcome, SftConversationRecord):
            eval_records.append(outcome)
        else:
            quarantined.append(outcome)

    total_in = len(split_result.train_docs) + len(split_result.eval_docs)
    accounted = len(train_records) + len(eval_records) + len(quarantined)
    if accounted != total_in:
        raise RuntimeError(
            f"SLM curation conservation law violated: {accounted} != {total_in}."
        )
    return CuratedSlmDataset(
        total_qualified_input=total_in,
        train_records=tuple(train_records),
        eval_records=tuple(eval_records),
        quarantined=tuple(quarantined),
    )
