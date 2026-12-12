# Certified Multi-Column PDF-to-Excel & Zero-Leakage SLM Dataset Engine

[![9-Barrier Institutional QA & 10/10 Mutation Gate](https://github.com/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine/actions/workflows/qa_gate.yml/badge.svg)](https://github.com/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine/actions/workflows/qa_gate.yml)
![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![Mypy Strict 0 Any](https://img.shields.io/badge/Mypy_Strict-0_Any-2EA44F)
![Pylint 10.00/10](https://img.shields.io/badge/Pylint-10.00%2F10-2EA44F)
![Mutation Score 100%](https://img.shields.io/badge/Mutation_Gate-10%2F10_(100%25)-2EA44F)
![Entity Leakage 0.00%](https://img.shields.io/badge/Train%2FEval_Leakage-0.00%25-1B365D)

Production-grade Python 3.14 document engineering and **Sovereign Data-to-SLM (Qwen2.5 / Qwen3 QLoRA)** curation pipeline. Built for B2B operations and AI teams requiring **deterministic 2-column PDF reconstruction**, **fixed-point `Decimal` invoice cross-footing**, **0.00% train/eval entity leakage**, and **CWE-1236 formula-safe executive Excel deliverables**.

> **Download Live Sample Deliverables:** Inspect the 3-tab executive Excel workbook (`AgriTech_PDF_to_SLM_Certified_Sample.xlsx`), Qwen3 ChatML `train.jsonl` / `eval.jsonl` splits, Dead-Letter Queue (`dead_letter_queue_sample.jsonl`), and SHA-256 QA certificates in [**Releases**](../../releases).

---

## Why Standard PDF Parsers & LLM Dataset Scripts Fail in Production

Naive PDF-to-JSON scripts silently corrupt B2B databases and poison fine-tuned models in five predictable ways:

1. **Horizontal Multi-Column Bleed:** Standard text extractors read across the full page width, merging left-column specifications with right-column shipping or legal notes.
2. **Silent OCR & Supplier Arithmetic Drift:** Floating-point rounding (`float`) or unverified invoice tables ingest rows where `qty * unit_price != line_total` directly into ERP sheets and training targets.
3. **Train / Eval Entity Contamination:** Random row-level `80/20` splits leak the same vendor or transitive SKU families into both `train.jsonl` and `eval.jsonl`, artificially inflating evaluation benchmarks.
4. **Indirect Prompt Injection & Trojan Unicode (`CVE-2021-42574`):** Untrusted PDFs smuggle invisible BiDi overrides, Unicode Tag characters (`U+E0000-U+E007F`), or `<|im_end|>` ChatML delimiters into SFT datasets.
5. **Spreadsheet Formula Injection (`CWE-1236`):** Unsanitized `=`, `+`, `-`, `@`, or `|` prefixes execute arbitrary payloads when opened by analysts in Excel.

---

## 4-Stage Deterministic Architecture

| Module | Engineering Responsibility | Enforced Mathematical & Security Invariants |
| :--- | :--- | :--- |
| `pdf_layout_solver.py` | 2D bounding-box X-projection gutter detection, multi-band reading-order reconstruction, and fixed-point `Decimal` table verification. | Zero horizontal column bleed; exact horizontal (`qty * unit == line`) and vertical (`sum(lines) == subtotal`, `subtotal + tax == total`) cross-footing. |
| `entity_leakage_guard.py` | Graph-theoretic connected-components partitioning (`Union-Find` over bipartite `Vendor <-> SKU` edges) with SHA-256 hash-ring ordering. | Permutation-invariant splits with runtime set-disjointness proof (`V_train & V_eval == empty` and `S_train & S_eval == empty`). |
| `slm_sanitizer.py` | Qwen2.5 / Qwen3 ChatML SFT formatter, conservative BPE token-budget guard, and adversarial Unicode / prompt-injection firewall. | Blocks `CVE-2021-42574` BiDi controls, zero-width stealth tokens, ChatML tag spoofing, and indirect prompt overrides into structured DLQ records. |
| `deliverable_io.py` | Boot-time SHA-256 + virtualenv lock seal (`enforce_qa_seal`), end-to-end statistical circuit breakers, and atomic `.xlsx` / `.csv` / `.jsonl` exporters. | Exact 3-stage document conservation (`raw == qualified + dlq + duplicates`), CWE-1236 cell neutralization, and atomic `.tmp` file swaps. |

---

## 9 Blocking Institutional QA Gates + 10/10 Mutation Proof

Every push to `main` runs in a clean-room Ubuntu Python 3.14 container and must pass all **9 blocking barriers** (`audit_institutionnel_v3.py`) plus a **100% semantic mutation gate** (`scripts/ci_proof_runner.py`):

1. **AST Seam & Anti-Suppression Guard:** Zero `Any`, zero `# type: ignore`, zero `# noqa`, zero silent `except:`.
2. **Ruff Syntax & Modernization:** Strict Python 3.14 lint compliance.
3. **Mypy Algebraic Type Proof:** `--strict --disallow-any-unimported --disallow-any-expr --disallow-any-explicit`.
4. **Radon Cyclomatic Complexity:** 100% of functions/methods strictly in Rank **A** or **B** (`CC <= 10`).
5. **Vulture Dead-Code Audit:** Zero unused symbols or residual scaffolding.
6. **Bandit OWASP SAST:** Zero high/medium/low security findings.
7. **Pylint Architecture Gate:** Exact **`10.00/10`** score across all modules.
8. **Pip-Audit Supply-Chain Gate:** Zero known CVEs in locked dependencies.
9. **Pytest + Hypothesis + Syrupy:** 1,500+ adversarial property-based examples + golden snapshots + **10/10 killed semantic mutants**.

---

## Local Verification

```bash
python -m pip install -r requirements-ci.txt

python audit_institutionnel_v3.py --target pdf_layout_solver.py --ci --max-any 0
python audit_institutionnel_v3.py --target entity_leakage_guard.py --ci --max-any 0
python audit_institutionnel_v3.py --target slm_sanitizer.py --ci --max-any 0
python audit_institutionnel_v3.py --target deliverable_io.py --ci --max-any 0
python audit_institutionnel_v3.py --target audit_institutionnel_v3.py --ci --max-any 0

python -m scripts.ci_proof_runner
```

## License

MIT License - Copyright (c) 2026 Niamien Hermann Wintler De Monny Kouame.
