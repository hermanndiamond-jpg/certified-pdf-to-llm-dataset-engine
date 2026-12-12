"""
Portail d'audit logiciel institutionnel v3.3 (Zero-Trust Code Factory v4.0).

Exécute sans aucun sous-processus shell jusqu'à 9 barrières de qualité bloquantes :
1. AST JSS Guard + Coutures Inter-Bibliothèques (Brotli, JSON NaN, SSRF, CWE-1236).
2. Ruff (qualité syntaxique, règles modernes Python 3.14 et anti-patterns).
3. Mypy Zéro-Fuite (--disallow-any-unimported --disallow-any-expr sur noyau pur).
4. Radon CC (complexité cyclomatique strictement plafonnée aux rangs A et B <= 10).
5. Vulture (détection du code mort et des résidus de génération LLM).
6. Bandit (audit de cybersécurité interne OWASP, zéro appel shell).
7. Pylint 10/10 (note d'architecture et de maintenabilité exigée à 10.00/10).
8. Pip-Audit --local (contrôle des vulnérabilités CVE de l'environnement isolé).
9. Pytest + Hypothesis / Syrupy (preuve sémantique dès que test_<module>.py existe).
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import sys
import time
import tokenize
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ANSI_HEADER = "\033[95m"
ANSI_CYAN = "\033[96m"
ANSI_GREEN = "\033[92m"
ANSI_WARN = "\033[93m"
ANSI_RED = "\033[91m"
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"

RUNTIME_STACK_DISTS: tuple[str, ...] = ("brotli", "openpyxl")

ADAPTER_OR_CLI_MODULES: frozenset[str] = frozenset(
    {
        "argparse",
        "brotli",
        "curl_cffi",
        "hypothesis",
        "json",
        "nodriver",
        "openpyxl",
        "primp",
        "pytest",
        "syrupy",
        "trl",
        "unsloth",
    }
)

UNSTUBBED_THIRD_PARTY: frozenset[str] = frozenset(
    {
        "brotli",
        "curl_cffi",
        "nodriver",
        "openpyxl",
        "primp",
        "trl",
        "unsloth",
    }
)

BLOCKING_ASYNC_CALLS: dict[str, str] = {
    "time.sleep": "Bloque l'event loop -> utiliser 'await asyncio.sleep(...)'",
    "requests.get": "HTTP synchrone -> utiliser 'curl_cffi AsyncSession'",
    "requests.post": "HTTP synchrone -> utiliser 'curl_cffi AsyncSession'",
    "requests.put": "HTTP synchrone -> utiliser un client asynchrone",
    "requests.delete": "HTTP synchrone -> utiliser un client asynchrone",
    "requests.request": "HTTP synchrone -> utiliser un client asynchrone",
    "urllib.request.urlopen": "HTTP synchrone -> utiliser un client asynchrone",
    "subprocess.run": "Bloquant en async -> utiliser 'asyncio.create_subprocess_exec'",
    "subprocess.call": "Bloquant en async -> utiliser 'asyncio.create_subprocess_exec'",
    "subprocess.check_output": "Bloquant en async -> 'asyncio.create_subprocess_exec'",
    "input": "Saisie bloquante en async -> déporter via 'asyncio.to_thread'",
}

FORBIDDEN_PRAGMAS: tuple[tuple[str, str], ...] = (
    ("type:" + " ignore", "Contournement Mypy interdit"),
    ("no" + "qa", "Contournement Ruff/Flake8 interdit"),
    ("no" + "sec", "Contournement Bandit interdit"),
    ("pylint:" + " disable", "Contournement Pylint interdit"),
)


@dataclass(frozen=True)
class AstFinding:
    """Anomalie structurelle, inter-bibliothèques ou sécurité détectée dans l'AST."""

    severity: str
    category: str
    line: int
    message: str


@dataclass(frozen=True)
class AuditToolSpec:
    """Définition déclarative d'une étape de vérification du portail QA."""

    key: str
    name: str
    role: str
    module_check: str | None
    pip_hint: str
    requires_file: bool


@dataclass
class StepRecord:
    """Résultat horodaté de l'exécution d'un outil d'audit individuel."""

    tool_id: str
    tool_name: str
    status: str
    return_code: int
    elapsed_s: float
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, str | int | float | list[str]]:
        """Sérialise l'étape sans recourir à dataclasses.asdict (0 Any)."""
        return {
            "tool_id": self.tool_id,
            "tool_name": self.tool_name,
            "status": self.status,
            "return_code": self.return_code,
            "elapsed_s": self.elapsed_s,
            "notes": list(self.notes),
        }


@dataclass
class SymbolInventory:
    """Inventaire des imports racines, appels qualifiés et arguments nommés vus."""

    root_imports: set[str] = field(default_factory=set)
    calls_seen: set[str] = field(default_factory=set)
    kwargs_seen: set[str] = field(default_factory=set)


@dataclass
class AstScanContext:
    """État mutable à 5 attributs accumulé lors du parcours récursif de l'AST."""

    findings: list[AstFinding] = field(default_factory=list)
    symbols: SymbolInventory = field(default_factory=SymbolInventory)
    async_depth: int = 0
    any_count: int = 0
    max_seq_length: int | None = None


def collect_runtime_dependencies() -> dict[str, str]:
    """Relève les versions exactes de Python et des bibliothèques d'exécution du venv."""
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    for dist_name in RUNTIME_STACK_DISTS:
        try:
            versions[dist_name] = importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            versions[dist_name] = "missing"
    return versions


def compute_runtime_env_lock() -> tuple[str, dict[str, str]]:
    """Calcule le condensat SHA-256 déterministe de la matrice des bibliothèques."""
    deps = collect_runtime_dependencies()
    canonical = "|".join(f"{name}={ver}" for name, ver in sorted(deps.items()))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest(), deps


def ensure_unix_final_newline(target: Path) -> None:
    """Normalise les fins de lignes en LF et garantit le saut de ligne final POSIX."""
    raw = target.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    normalized = raw.rstrip("\n") + "\n"
    if normalized.encode("utf-8") != target.read_bytes():
        target.write_text(normalized, encoding="utf-8")


def _resolve_dotted_call(func_node: ast.expr) -> str:
    """Reconstruit le nom qualifié 'module.fonction' d'un appel AST."""
    parts: list[str] = []
    cur: ast.expr = func_node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _has_shell_true(node: ast.Call) -> bool:
    """Vérifie si un appel passe explicitement l'argument shell=True."""
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
            return kw.value.value is True
    return False


def _is_broad_silent_handler(node: ast.ExceptHandler) -> bool:
    """Détecte un bloc except global qui étouffe l'erreur par pass ou continue."""
    broad_names = ("Exception", "BaseException")
    is_broad = node.type is None or (
        isinstance(node.type, ast.Name) and node.type.id in broad_names
    )
    is_noop = len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue))
    return is_broad and is_noop


def _check_import_nodes(node: ast.Import | ast.ImportFrom, ctx: AstScanContext) -> None:
    """Enregistre les paquets racines importés dans l'inventaire des symboles."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            ctx.symbols.root_imports.add(alias.name.split(".", 1)[0])
    elif node.module:
        ctx.symbols.root_imports.add(node.module.split(".", 1)[0])


def _check_assign_node(node: ast.Assign, ctx: AstScanContext) -> None:
    """Capture la constante entière max_seq_length dans un script de fine-tuning."""
    if not isinstance(node.value, ast.Constant) or not isinstance(
        node.value.value, int
    ):
        return
    for target in node.targets:
        if isinstance(target, ast.Name) and target.id == "max_seq_length":
            ctx.max_seq_length = node.value.value


def _check_name_or_except(
    node: ast.Name | ast.ExceptHandler, ctx: AstScanContext
) -> None:
    """Comptabilise le type dynamique Any et bloque les exceptions globales muettes."""
    if isinstance(node, ast.Name):
        if node.id == "Any" and isinstance(node.ctx, ast.Load):
            ctx.any_count += 1
    elif _is_broad_silent_handler(node):
        msg = "Exception globale muette (pass/continue) interdite en production."
        ctx.findings.append(
            AstFinding("CRITICAL", "SILENT_EXCEPTION", node.lineno, msg)
        )


def _audit_security_call(dotted: str, node: ast.Call, ctx: AstScanContext) -> None:
    """Contrôle les appels critiques de transtypage ou d'exécution système."""
    if dotted in ("cast", "typing.cast"):
        ctx.findings.append(
            AstFinding("CRITICAL", "REWARD_HACKING", node.lineno, "cast() interdit.")
        )
    elif dotted in ("eval", "exec", "os.system"):
        msg = f"Appel '{dotted}()' interdit."
        ctx.findings.append(AstFinding("CRITICAL", "SECURITY", node.lineno, msg))
    elif dotted.startswith("subprocess.") and _has_shell_true(node):
        msg = "Paramètre shell=True interdit."
        ctx.findings.append(AstFinding("CRITICAL", "SECURITY", node.lineno, msg))


def _check_call_node(node: ast.Call, ctx: AstScanContext) -> None:
    """Inspecte un appel de fonction pour la sécurité et l'absence de gel asyncio."""
    dotted = _resolve_dotted_call(node.func)
    ctx.symbols.calls_seen.add(dotted)
    for kw in node.keywords:
        if kw.arg:
            ctx.symbols.kwargs_seen.add(kw.arg)
    _audit_security_call(dotted, node, ctx)
    if ctx.async_depth > 0 and dotted in BLOCKING_ASYNC_CALLS:
        msg = f"{dotted}() : {BLOCKING_ASYNC_CALLS[dotted]}"
        ctx.findings.append(AstFinding("CRITICAL", "ASYNCIO_FREEZE", node.lineno, msg))


def _inspect_ast_node(node: ast.AST, ctx: AstScanContext) -> None:
    """Route chaque noeud de l'arbre syntaxique vers son vérificateur dédié."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        _check_import_nodes(node, ctx)
    elif isinstance(node, ast.Assign):
        _check_assign_node(node, ctx)
    elif isinstance(node, (ast.Name, ast.ExceptHandler)):
        _check_name_or_except(node, ctx)
    elif isinstance(node, ast.Call):
        _check_call_node(node, ctx)


def _walk_ast_tree(node: ast.AST, ctx: AstScanContext) -> None:
    """Parcourt récursivement l'arbre AST en suivant l'imbrication async def."""
    is_async = isinstance(node, ast.AsyncFunctionDef)
    if is_async:
        ctx.async_depth += 1
    _inspect_ast_node(node, ctx)
    for child in ast.iter_child_nodes(node):
        _walk_ast_tree(child, ctx)
    if is_async:
        ctx.async_depth -= 1


def _scan_forbidden_comments(source: str) -> list[AstFinding]:
    """Détecte dans les commentaires toute directive désactivant un vérificateur."""
    found: list[AstFinding] = []
    stream = tokenize.generate_tokens(io.StringIO(source).readline)
    for tok_type, tok_str, (line_no, _), _, _ in stream:
        if tok_type != tokenize.COMMENT:
            continue
        low = tok_str.lower()
        for pragma, label in FORBIDDEN_PRAGMAS:
            if pragma in low:
                found.append(AstFinding("CRITICAL", "REWARD_HACKING", line_no, label))
    return found


def _evaluate_network_seams(ctx: AstScanContext) -> list[AstFinding]:
    """Vérifie les coutures de sécurité réseau curl_cffi x ipaddress et HTTP x brotli."""
    roots = ctx.symbols.root_imports
    calls = ctx.symbols.calls_seen
    kwargs = ctx.symbols.kwargs_seen
    alerts: list[AstFinding] = []
    if "brotli" in roots and "brotli.decompress" in calls:
        alerts.append(
            AstFinding(
                "CRITICAL",
                "CROSS_LIB_SEAM",
                1,
                "brotli.decompress() brut interdit -> Decompressor + output_buffer_limit.",
            )
        )
    if "brotli.Decompressor" in calls and "output_buffer_limit" not in kwargs:
        alerts.append(
            AstFinding(
                "CRITICAL",
                "CROSS_LIB_SEAM",
                1,
                "brotli.Decompressor sans 'output_buffer_limit' (risque bombe OOM).",
            )
        )
    if "curl_cffi" in roots and "ipaddress" not in roots:
        alerts.append(
            AstFinding(
                "CRITICAL",
                "CROSS_LIB_SEAM",
                1,
                "Client curl_cffi sans garde 'ipaddress' anti-SSRF sur URLs externes.",
            )
        )
    return alerts


def _evaluate_serialization_seams(ctx: AstScanContext) -> list[AstFinding]:
    """Vérifie les coutures json.loads (NaN RFC 8259) et openpyxl (CWE-1236)."""
    roots = ctx.symbols.root_imports
    calls = ctx.symbols.calls_seen
    kwargs = ctx.symbols.kwargs_seen
    alerts: list[AstFinding] = []
    if "json.loads" in calls and "parse_constant" not in kwargs:
        alerts.append(
            AstFinding(
                "CRITICAL",
                "CROSS_LIB_SEAM",
                1,
                "json.loads() sans 'parse_constant' (fuite NaN/Inf vers solveur/Excel).",
            )
        )
    uses_workbook = "Workbook" in calls or "openpyxl.Workbook" in calls
    if (
        "openpyxl" in roots
        and uses_workbook
        and "sanitize_spreadsheet_cell" not in calls
    ):
        alerts.append(
            AstFinding(
                "CRITICAL",
                "CROSS_LIB_SEAM",
                1,
                "openpyxl Workbook sans neutralisation CWE-1236 sanitize_spreadsheet_cell.",
            )
        )
    return alerts


def _evaluate_unsloth_rules(ctx: AstScanContext) -> list[AstFinding]:
    """Vérifie les garde-fous de spécialisation LLM/SLM lorsque Unsloth est importé."""
    if "unsloth" not in ctx.symbols.root_imports:
        return []
    alerts: list[AstFinding] = []
    if "eval_dataset" not in ctx.symbols.kwargs_seen:
        alerts.append(
            AstFinding(
                "CRITICAL",
                "UNSLOTH_JSS_GUARD",
                1,
                "SFTTrainer sans 'eval_dataset' held-out obligatoire.",
            )
        )
    if not any("train_on_responses_only" in call for call in ctx.symbols.calls_seen):
        alerts.append(
            AstFinding(
                "WARNING",
                "UNSLOTH_JSS_GUARD",
                1,
                "Unsloth sans 'train_on_responses_only' (risque de fuite de gradient).",
            )
        )
    if ctx.max_seq_length is not None and ctx.max_seq_length <= 2048:
        alerts.append(
            AstFinding(
                "WARNING",
                "UNSLOTH_JSS_GUARD",
                1,
                f"max_seq_length={ctx.max_seq_length} : déclarer PARAMETER num_ctx.",
            )
        )
    return alerts


def inspect_module_ast(file_path: Path) -> AstScanContext:
    """Analyse l'arbre syntaxique d'un fichier Python et ses coutures inter-librairies."""
    source = file_path.read_text(encoding="utf-8")
    ctx = AstScanContext(findings=_scan_forbidden_comments(source))
    _walk_ast_tree(ast.parse(source, filename=str(file_path)), ctx)
    ctx.findings.extend(_evaluate_network_seams(ctx))
    ctx.findings.extend(_evaluate_serialization_seams(ctx))
    ctx.findings.extend(_evaluate_unsloth_rules(ctx))
    return ctx


def run_ast_jss_guard(
    file_path: Path, max_any: int = 0
) -> tuple[int, list[AstFinding]]:
    """Exécute l'audit lexical, AST et inter-bibliothèques complet."""
    ctx = inspect_module_ast(file_path)
    findings = list(ctx.findings)
    if ctx.any_count > max_any:
        findings.append(
            AstFinding(
                "CRITICAL",
                "TYPE_DILUTION",
                1,
                f"Usage excessif de 'Any' ({ctx.any_count} > {max_any} autorisés).",
            )
        )
    findings.sort(key=lambda item: (0 if item.severity == "CRITICAL" else 1, item.line))
    has_critical = any(item.severity == "CRITICAL" for item in findings)
    return (1 if has_critical else 0), findings


TOOLS_SPEC: dict[str, AuditToolSpec] = {
    "1": AuditToolSpec(
        "1",
        "AST JSS & Cross-Library Seam Guard (Anti-Reward-Hacking & Frontières I/O)",
        "Bloque pragmas, cast, gel asyncio et failles Brotli/JSON-NaN/SSRF/CWE-1236.",
        None,
        "Inclus nativement",
        True,
    ),
    "2": AuditToolSpec(
        "2",
        "Ruff (Qualité Syntaxique & Standards Python 3.14)",
        "Contrôle les imports, règles modernes UP/SIM/BLE/S et erreurs logiques.",
        "ruff",
        "pip install ruff",
        True,
    ),
    "3": AuditToolSpec(
        "3",
        "Mypy Zéro-Fuite (--strict + --disallow-any-expr sur noyau pur)",
        "Active automatiquement --disallow-any-unimported et --disallow-any-expr.",
        "mypy",
        "pip install mypy",
        True,
    ),
    "4": AuditToolSpec(
        "4",
        "Radon CC (Complexité Cyclomatique Strictement A/B <= 10)",
        "Affiche les scores et échoue si un seul bloc atteint le rang C, D, E ou F.",
        "radon",
        "pip install radon",
        True,
    ),
    "5": AuditToolSpec(
        "5",
        "Vulture (Détecteur de Code Mort & Résidus LLM)",
        "Traque les fonctions, variables et attributs définis mais jamais utilisés.",
        "vulture",
        "pip install vulture",
        True,
    ),
    "6": AuditToolSpec(
        "6",
        "Bandit (Audit Cybersécurité OWASP Interne)",
        "Scanne le code source contre les failles CWE/OWASP sans tolérance pragma.",
        "bandit",
        "pip install bandit",
        True,
    ),
    "7": AuditToolSpec(
        "7",
        "Pylint 10/10 (Architecture & Maintenabilité Stricte)",
        "Exige la note maximale de 10.00/10 (--fail-under=10.0).",
        "pylint",
        "pip install pylint",
        True,
    ),
    "8": AuditToolSpec(
        "8",
        "Pip-Audit --local (Cybersécurité Supply-Chain Venv)",
        "Vérifie l'absence de CVE dans les paquets de l'environnement virtuel isolé.",
        "pip_audit",
        "pip install pip-audit",
        False,
    ),
    "9": AuditToolSpec(
        "9",
        "Pytest, Hypothesis & Syrupy (Preuve Sémantique & Golden Snapshots)",
        "Exécute les invariants Hypothesis et snapshots associés au module cible.",
        "pytest",
        "pip install pytest hypothesis syrupy coverage",
        True,
    ),
    "10": AuditToolSpec(
        "10",
        "Mutmut (Tests par Mutation AST à la Demande)",
        "Injecte des fautes logiques (< vs <=) pour mesurer le Mutation Kill Score.",
        "mutmut",
        "pip install mutmut",
        True,
    ),
    "11": AuditToolSpec(
        "11",
        "PORTAIL CI/CD COMPLET V3.3 (9 Barrières + Scellement SHA-256 & Env-Lock)",
        "Valide toutes les barrières + coutures inter-librairies et scelle le JSON.",
        None,
        "pip install ruff mypy radon vulture bandit pylint pip-audit pytest hypothesis",
        True,
    ),
}

STATIC_CI_SEQUENCE: tuple[str, ...] = ("1", "2", "3", "4", "5", "6", "7", "8")


def _is_tool_available(mod_name: str | None) -> bool:
    """Vérifie la disponibilité d'un module ou binaire dans l'environnement actif."""
    if mod_name is None or importlib.util.find_spec(mod_name) is not None:
        return True
    bin_dir = Path(sys.executable).parent
    exe_name = f"{mod_name}.exe" if sys.platform == "win32" else mod_name
    return (bin_dir / exe_name).exists()


def _build_mypy_command(py_exe: str, target: Path) -> list[str]:
    """Sélectionne le niveau d'isolation Mypy maximal selon les imports du module."""
    roots = inspect_module_ast(target).symbols.root_imports
    if roots.isdisjoint(ADAPTER_OR_CLI_MODULES):
        return [
            py_exe,
            "-m",
            "mypy",
            "--strict",
            "--disallow-any-unimported",
            "--disallow-any-expr",
            "--disallow-any-explicit",
            str(target),
        ]
    if roots.isdisjoint(UNSTUBBED_THIRD_PARTY):
        return [py_exe, "-m", "mypy", "--strict", str(target)]
    return [py_exe, "-m", "mypy", "--strict", "--ignore-missing-imports", str(target)]


def _resolve_companion_test(target: Path) -> Path | None:
    """Trouve le fichier test_<module>.py compagnon lorsqu'il existe sur disque."""
    if target.name.startswith("test_"):
        return target
    candidate = target.parent / f"test_{target.name}"
    return candidate if candidate.is_file() else None


def _build_tool_commands(tool_key: str, target: Path | None) -> list[list[str]]:
    """Construit les listes d'arguments d'exécution directe sans interpréteur shell."""
    py_exe = sys.executable
    t_str = str(target) if target is not None else ""
    ruff_bin = Path(py_exe).parent / ("ruff.exe" if sys.platform == "win32" else "ruff")
    ruff_cmd = (
        [str(ruff_bin), "check", t_str]
        if ruff_bin.exists()
        else [
            py_exe,
            "-m",
            "ruff",
            "check",
            t_str,
        ]
    )
    test_path = _resolve_companion_test(target) if target is not None else None
    t_pytest = str(test_path) if test_path is not None else t_str
    table: dict[str, list[list[str]]] = {
        "2": [ruff_cmd],
        "3": [_build_mypy_command(py_exe, target)] if target is not None else [],
        "4": [[py_exe, "-m", "radon", "cc", t_str, "-s", "-a"]],
        "5": [[py_exe, "-m", "vulture", t_str, "--min-confidence", "80"]],
        "6": [[py_exe, "-m", "bandit", "-r", t_str]],
        "7": [[py_exe, "-m", "pylint", "--fail-under=10.0", t_str]],
        "8": [[py_exe, "-m", "pip_audit", "--local"]],
        "9": [[py_exe, "-m", "pytest", "-q", t_pytest]],
        "10": [[py_exe, "-m", "mutmut", "run"]],
    }
    return table.get(tool_key, [])


async def _exec_argv(argv: list[str], capture: bool = False) -> tuple[int, str]:
    """Exécute un processus enfant de manière asynchrone sans module subprocess."""
    if not capture:
        print(f"{ANSI_WARN}🚀 Exécution directe : {' '.join(argv)}{ANSI_RESET}")
        print("-" * 74)
        proc = await asyncio.create_subprocess_exec(*argv)
        rc = await proc.wait()
        print("-" * 74)
        return (rc if rc is not None else 1), ""

    proc_cap = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out_bytes, _ = await proc_cap.communicate()
    rc_cap = proc_cap.returncode if proc_cap.returncode is not None else 1
    return rc_cap, out_bytes.decode("utf-8", errors="replace").strip()


def _run_step_ast(spec: AuditToolSpec, target: Path, max_any: int) -> StepRecord:
    """Exécute l'étape 1 (AST JSS & Seam Guard) et affiche le détail des anomalies."""
    t0 = time.perf_counter()
    rc, findings = run_ast_jss_guard(target, max_any=max_any)
    elapsed = round(time.perf_counter() - t0, 2)
    notes: list[str] = []
    if not findings:
        print(
            f"{ANSI_GREEN}✔ AST & Seam Guard : 0 anomalie sur {target.name}.{ANSI_RESET}"
        )
        notes.append(
            "0 anomalie AST / Coutures Inter-Bibliothèques / Asyncio / Unsloth"
        )
    for item in findings:
        col = ANSI_RED if item.severity == "CRITICAL" else ANSI_WARN
        msg = f"[{item.severity}] Ligne {item.line} ({item.category}) : {item.message}"
        print(f"{col}{msg}{ANSI_RESET}")
        notes.append(msg)
    return StepRecord(
        spec.key, spec.name, "PASS" if rc == 0 else "FAIL", rc, elapsed, notes
    )


async def _enforce_radon_rank_ab(target: Path) -> tuple[int, list[str]]:
    """Interroge Radon avec le filtre -n C pour bloquer toute complexité >= 11."""
    argv = [sys.executable, "-m", "radon", "cc", str(target), "-n", "C", "-s"]
    _, bad_blocks = await _exec_argv(argv, capture=True)
    if not bad_blocks:
        print(
            f"{ANSI_GREEN}✔ Radon Gate : 100 % des blocs en rang A/B (<= 10).{ANSI_RESET}"
        )
        return 0, []
    print(
        f"{ANSI_RED}❌ Radon Gate : blocs de complexité C/D/E/F (> 10) détectés :{ANSI_RESET}"
    )
    print(f"{ANSI_RED}{bad_blocks}{ANSI_RESET}")
    return 1, bad_blocks.splitlines()


async def _run_external_tool_step(
    spec: AuditToolSpec, target: Path | None
) -> StepRecord:
    """Exécute un outil CLI installé dans le venv et applique la barrière Radon."""
    t0 = time.perf_counter()
    final_rc = 0
    notes: list[str] = []
    for argv in _build_tool_commands(spec.key, target):
        rc, _ = await _exec_argv(argv, capture=False)
        if rc != 0:
            final_rc = rc
            break

    if spec.key == "4" and target is not None and final_rc == 0:
        final_rc, notes = await _enforce_radon_rank_ab(target)

    elapsed = round(time.perf_counter() - t0, 2)
    return StepRecord(
        spec.key,
        spec.name,
        "PASS" if final_rc == 0 else "FAIL",
        final_rc,
        elapsed,
        notes,
    )


async def execute_tool_step(
    tool_key: str,
    target: Path | None,
    max_any: int = 0,
) -> StepRecord:
    """Orchestre l'exécution d'un outil unique et retourne son enregistrement QA."""
    spec = TOOLS_SPEC[tool_key]
    if spec.requires_file and target is None:
        return StepRecord(tool_key, spec.name, "FAIL", 2, 0.0, ["Fichier cible requis"])
    if tool_key == "1" and target is not None:
        return _run_step_ast(spec, target, max_any=max_any)
    if not _is_tool_available(spec.module_check):
        note = f"Outil manquant dans le venv -> {spec.pip_hint}"
        print(f"{ANSI_RED}❌ {spec.name} absent ({spec.pip_hint}){ANSI_RESET}")
        return StepRecord(tool_key, spec.name, "MISSING_TOOL", 127, 0.0, [note])
    return await _run_external_tool_step(spec, target)


def _write_qa_certificate(
    target: Path,
    cert_dir: Path,
    sha256_hex: str,
    records: list[StepRecord],
) -> tuple[bool, Path]:
    """Scelle le certificat JSON SHA-256 avec l'empreinte env_lock_sha256 du venv."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    all_passed = all(rec.status == "PASS" for rec in records)
    env_lock_sha, dep_versions = compute_runtime_env_lock()
    imported_roots = sorted(inspect_module_ast(target).symbols.root_imports)
    payload: dict[str, object] = {
        "schema_version": "3.3",
        "generated_utc": datetime.now(UTC).isoformat(),
        "target_file": target.name,
        "sha256": sha256_hex,
        "env_lock_sha256": env_lock_sha,
        "runtime_dependencies": dep_versions,
        "imported_roots": imported_roots,
        "python_version": sys.version.split()[0],
        "gates_count": len(records),
        "release_gate_verdict": "APPROVED" if all_passed else "BLOCKED",
        "steps": [rec.to_dict() for rec in records],
    }
    cert_path = cert_dir / f"qa_certificate_{target.stem}.json"
    cert_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return all_passed, cert_path


def _print_ci_summary(
    approved: bool, cert_path: Path, records: list[StepRecord]
) -> None:
    """Affiche le tableau récapitulatif final des barrières et le chemin du certificat."""
    v_color = ANSI_GREEN if approved else ANSI_RED
    total = len(records)
    v_text = f"APPROVED ({total}/{total} PASS)" if approved else "BLOCKED"
    print("\n" + "=" * 78)
    print(f"{ANSI_BOLD}VERDICT PORTAIL JSS : {v_color}{v_text}{ANSI_RESET}")
    for rec in records:
        s_col = ANSI_GREEN if rec.status == "PASS" else ANSI_RED
        print(
            f"  [{s_col}{rec.status:14s}{ANSI_RESET}] {rec.tool_name} ({rec.elapsed_s:.2f}s)"
        )
    print(f"Certificat QA JSON : {cert_path.resolve()}")
    print("=" * 78)


def _build_ci_sequence(target: Path) -> tuple[str, ...]:
    """Ajoute automatiquement la 9e barrière Pytest si test_<target>.py existe."""
    companion = _resolve_companion_test(target)
    if companion is not None and not target.name.startswith("test_"):
        return (*STATIC_CI_SEQUENCE, "9")
    return STATIC_CI_SEQUENCE


async def run_full_ci_gate(target: Path, cert_dir: Path, max_any: int = 0) -> int:
    """Exécute toutes les barrières bloquantes et retourne 0 uniquement sur un sans-faute."""
    ensure_unix_final_newline(target)
    sha256_hex = hashlib.sha256(target.read_bytes()).hexdigest()
    env_sha, _ = compute_runtime_env_lock()
    seq = _build_ci_sequence(target)
    total = len(seq)
    print(f"\n{ANSI_HEADER}{ANSI_BOLD}" + "=" * 78)
    print(
        f"  PORTAIL QA / JSS UPWORK V3.3 ({total} BARRIÈRES BLOQUANTES) : {target.name}"
    )
    print(f"  SHA-256 Code : {sha256_hex[:24]}... | Env-Lock : {env_sha[:16]}...")
    print("=" * 78 + f"{ANSI_RESET}")

    records: list[StepRecord] = []
    for idx, key in enumerate(seq, start=1):
        label = TOOLS_SPEC[key].name
        print(
            f"\n{ANSI_CYAN}{ANSI_BOLD}>>> Étape [{idx}/{total}] : {label}{ANSI_RESET}"
        )
        step_target = target if TOOLS_SPEC[key].requires_file else None
        records.append(await execute_tool_step(key, step_target, max_any=max_any))

    approved, cert_path = _write_qa_certificate(target, cert_dir, sha256_hex, records)
    _print_ci_summary(approved, cert_path, records)
    return 0 if approved else 1


def build_cli_parser() -> argparse.ArgumentParser:
    """Construit l'interface CLI compatible avec la validation stricte Python 3.14."""
    parser = argparse.ArgumentParser(
        description="Portail d audit institutionnel v3.3 (Coutures + Env-Lock SHA-256)."
    )
    parser.add_argument(
        "--target", required=True, help="Fichier Python cible a auditer"
    )
    parser.add_argument(
        "--ci", action="store_true", help="Executer toutes les barrieres CI"
    )
    parser.add_argument("--tool", default="11", help="Outil individuel (1 a 11)")
    parser.add_argument(
        "--max-any", type=int, default=0, help="Plafond autorise de Any"
    )
    parser.add_argument(
        "--cert-dir", default="qa_certificates", help="Dossier certificats"
    )
    return parser


async def async_main() -> int:
    """Point d'entrée asynchrone exécutant le portail CI/CD ou un outil ciblé."""
    args = build_cli_parser().parse_args()
    cert_dir = Path(args.cert_dir)
    if args.tool == "8" and not args.ci:
        rec = await execute_tool_step("8", None, max_any=args.max_any)
        return rec.return_code

    target_path = Path(args.target)
    if not target_path.is_file():
        print(
            f"{ANSI_RED}Erreur : fichier cible introuvable '{target_path}'.{ANSI_RESET}"
        )
        return 2
    if args.ci or args.tool == "11":
        return await run_full_ci_gate(target_path, cert_dir, max_any=args.max_any)
    if args.tool not in TOOLS_SPEC:
        print(f"{ANSI_RED}Outil inconnu : {args.tool}{ANSI_RESET}")
        return 2
    ensure_unix_final_newline(target_path)
    rec = await execute_tool_step(args.tool, target_path, max_any=args.max_any)
    return rec.return_code


if __name__ == "__main__":
    raise SystemExit(asyncio.run(async_main()))
