"""Static source-code assisted cryptanalysis for CTF challenges.

This module parses source with ``ast`` only. It never imports or executes challenge
code. Supported automatic recovery models are deliberately narrow and evidence-based.
"""
from __future__ import annotations

import ast
import base64
import binascii
import itertools
import json
import math
import platform
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
FLAG_PATTERN = re.compile(rb"(?i)(?:flag|ctf|htb|picoctf|inctf|ductf|corctf|uiuctf)\{[^\r\n{}]{1,200}\}")


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _safe_eval(node: ast.AST, constants: dict[str, Any]) -> Any:
    """Evaluate a tiny literal-expression subset; never call eval/exec."""
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError):
        pass
    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id]
    if isinstance(node, ast.UnaryOp):
        value = _safe_eval(node.operand, constants)
        if isinstance(node.op, ast.USub) and isinstance(value, (int, float)):
            return -value
        if isinstance(node.op, ast.UAdd) and isinstance(value, (int, float)):
            return value
    if isinstance(node, ast.BinOp):
        left = _safe_eval(node.left, constants)
        right = _safe_eval(node.right, constants)
        if isinstance(left, (int, str, bytes, tuple, list)) and isinstance(right, (int, str, bytes, tuple, list)):
            try:
                if isinstance(node.op, ast.Add): return left + right
                if isinstance(node.op, ast.Mult): return left * right
                if isinstance(node.op, ast.Sub) and isinstance(left, int) and isinstance(right, int): return left - right
                if isinstance(node.op, ast.FloorDiv) and isinstance(left, int) and isinstance(right, int) and right: return left // right
            except (TypeError, ValueError, OverflowError):
                return None
    return None


@dataclass
class ParsedSource:
    path: str
    tree: ast.Module
    source: str
    constants: dict[str, Any] = field(default_factory=dict)
    imports: set[str] = field(default_factory=set)
    calls: set[str] = field(default_factory=set)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    findings: list[dict[str, str]] = field(default_factory=list)


class _FactsVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.imports: set[str] = set()
        self.calls: set[str] = set()
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.xor_ops = 0
        self.random_calls: list[str] = []
        self.crypto_calls: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        self.imports.update(alias.name for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            self.imports.add(node.module)
            self.imports.update(f"{node.module}.{alias.name}" for alias in node.names)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions[node.name] = node
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)
        if name:
            self.calls.add(name)
            if name.startswith(("random.", "secrets.")):
                self.random_calls.append(name)
            if any(token in name.lower() for token in ("aes", "cipher", "encrypt", "decrypt", "hash", "pbkdf", "scrypt", "sha")):
                self.crypto_calls.append(name)
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.BitXor):
            self.xor_ops += 1
        self.generic_visit(node)


def _extract_constants(tree: ast.Module) -> dict[str, Any]:
    constants: dict[str, Any] = {}
    # Iterate a few passes so simple references to earlier constants resolve.
    for _ in range(3):
        changed = False
        for node in tree.body:
            targets: list[ast.Name] = []
            value_node: ast.AST | None = None
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value_node = node.value
                raw_targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                targets = [target for target in raw_targets if isinstance(target, ast.Name)]
            if value_node is None:
                continue
            for target in targets:
                value = _safe_eval(value_node, constants)
                if isinstance(value, (str, bytes, int, float, bool, tuple, list)) and len(repr(value)) <= 100_000:
                    if constants.get(target.id) != value:
                        constants[target.id] = value
                        changed = True
        if not changed:
            break
    return constants


def _parse_source(path: Path) -> ParsedSource:
    raw = path.read_bytes()
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError(f"Sorgente troppo grande: {path.name} ({len(raw)} byte)")
    source = raw.decode("utf-8-sig", "replace")
    try:
        tree = ast.parse(source, filename=path.name)
    except SyntaxError as exc:
        raise ValueError(f"SyntaxError in {path.name}:{exc.lineno}: {exc.msg}") from exc
    visitor = _FactsVisitor()
    visitor.visit(tree)
    constants = _extract_constants(tree)
    parsed = ParsedSource(str(path), tree, source, constants, visitor.imports,
                          visitor.calls, visitor.functions)
    return parsed


def _find_asserted_seed_length(tree: ast.Module) -> tuple[str | None, int | None]:
    """Link a short asserted seed length to random.seed(seed) or Random(seed).

    This is syntax-only: constructors and PRNG calls are inspected but never run.
    """
    seed_names: set[str] = set()
    seed_calls = {"random.seed", "seed", "random.Random", "Random"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _dotted_name(node.func) in seed_calls and node.args:
            if isinstance(node.args[0], ast.Name):
                seed_names.add(node.args[0].id)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert) or not isinstance(node.test, ast.Compare):
            continue
        test = node.test
        operands = [test.left, *test.comparators]
        for index, operator in enumerate(test.ops):
            if not isinstance(operator, (ast.Eq, ast.Is)):
                continue
            left, right = operands[index], operands[index + 1]
            for length_expr, literal_expr in ((left, right), (right, left)):
                if not (isinstance(length_expr, ast.Call)
                        and _dotted_name(length_expr.func) == "len"
                        and length_expr.args
                        and isinstance(length_expr.args[0], ast.Name)):
                    continue
                seed_arg = length_expr.args[0]
                if seed_arg.id not in seed_names:
                    continue
                if isinstance(literal_expr, ast.Constant) and isinstance(literal_expr.value, int):
                    if 1 <= literal_expr.value <= 16:
                        return seed_arg.id, literal_expr.value
    return None, None


def _get_default_name(function: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for default in function.args.defaults:
        if isinstance(default, ast.Name):
            return default.id
    return None


def _classify_transform_functions(parsed: ParsedSource) -> dict[str, str]:
    """Infer common byte transforms from names and simple AST shapes."""
    roles: dict[str, str] = {}
    for name, function in parsed.functions.items():
        lower = name.lower()
        nodes = list(ast.walk(function))
        if any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor) for n in nodes) or "xor" in lower:
            roles[name] = "xor"
            continue
        if "substitution" in lower or "sbox" in lower:
            roles[name] = "substitution"
            continue
        if "permutation" in lower or "pbox" in lower:
            roles[name] = "permutation"
            continue
        first_parameter = function.args.args[0].arg if function.args.args else None
        for node in nodes:
            if not isinstance(node, ast.ListComp) or not isinstance(node.elt, ast.Subscript):
                continue
            table_or_block = node.elt.value
            generator_names = [gen.iter.id for gen in node.generators if isinstance(gen.iter, ast.Name)]
            if not isinstance(table_or_block, ast.Name) or not generator_names:
                continue
            # [table[value] for value in block] is a substitution;
            # [block[index] for index in permutation] is a positional permutation.
            if first_parameter and first_parameter in generator_names:
                roles[name] = "substitution"
                break
            if first_parameter and table_or_block.id == first_parameter:
                roles[name] = "permutation"
                break
    return roles


def _extract_pipeline(parsed: ParsedSource, roles: dict[str, str]) -> list[str]:
    """Recover the order of simple transform calls assigned to one state variable."""
    main = parsed.functions.get("main")
    if not main:
        return []

    class AssignmentCollector(ast.NodeVisitor):
        def __init__(self) -> None:
            self.items: list[tuple[int, int, str, str]] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            # Do not accidentally mix a nested helper's implementation into main().
            return

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Assign(self, node: ast.Assign) -> None:
            if isinstance(node.value, ast.Call):
                role = roles.get(_dotted_name(node.value.func))
                if role:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            self.items.append((node.lineno, node.col_offset, target.id, role))
            self.generic_visit(node)

        def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
            if isinstance(node.value, ast.Call) and isinstance(node.target, ast.Name):
                role = roles.get(_dotted_name(node.value.func))
                if role:
                    self.items.append((node.lineno, node.col_offset, node.target.id, role))
            self.generic_visit(node)

    collector = AssignmentCollector()
    for statement in main.body:
        collector.visit(statement)
    if not collector.items:
        return []

    # Prefer the conventional state name when present; otherwise select the variable
    # with the largest transform chain. Source line/column order preserves composition.
    counts: dict[str, int] = {}
    for _, _, variable, _ in collector.items:
        counts[variable] = counts.get(variable, 0) + 1
    selected = "block" if counts.get("block") else max(counts, key=counts.get)
    ordered = sorted((item for item in collector.items if item[2] == selected), key=lambda x: (x[0], x[1]))
    return [role for _, _, _, role in ordered]


def _extract_table(parsed: ParsedSource, function_name: str, constants: dict[str, Any]) -> tuple[int, ...] | None:
    function = parsed.functions.get(function_name)
    if not function:
        return None
    table_name = _get_default_name(function)
    value = constants.get(table_name) if table_name else None
    if isinstance(value, (tuple, list)) and all(isinstance(x, int) for x in value):
        return tuple(value)
    return None


def _source_findings(parsed: ParsedSource) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    imports = parsed.imports
    calls = parsed.calls
    source_lower = parsed.source.lower()

    uses_aes = any(name.startswith(("Crypto.Cipher.AES", "Cryptodome.Cipher.AES")) for name in imports) or "aes.new" in source_lower
    if uses_aes:
        findings.append({"severity": "info", "title": "Primitive AES rilevata", "detail": "Il sorgente importa o usa AES; verificare modalità, lunghezza chiave, IV/nonce e gestione del padding."})
        for node in ast.walk(parsed.tree):
            if isinstance(node, ast.Call) and _dotted_name(node.func).endswith("AES.new") and node.args:
                key_arg = node.args[0]
                key_value = _safe_eval(key_arg, parsed.constants)
                if isinstance(key_value, (bytes, str)) and len(key_value) not in {16, 24, 32}:
                    findings.append({"severity": "high", "title": "Lunghezza chiave AES non valida", "detail": f"AES.new riceve una chiave di {len(key_value)} byte/caratteri; AES accetta chiavi da 16, 24 o 32 byte. Il sorgente può fallire prima di esporre l'oracle previsto."})
                elif isinstance(key_arg, ast.Name):
                    value = parsed.constants.get(key_arg.id)
                    if isinstance(value, (bytes, str)) and len(value) not in {16, 24, 32}:
                        findings.append({"severity": "high", "title": "Lunghezza chiave AES non valida", "detail": f"La variabile {key_arg.id} contiene una chiave di {len(value)} byte/caratteri; AES accetta chiavi da 16, 24 o 32 byte."})
                break
    if "MODE_ECB" in parsed.source:
        findings.append({"severity": "warning", "title": "Modalità ECB", "detail": "ECB rivela l'uguaglianza dei blocchi e può abilitare attacchi a pattern/oracle in base al contesto."})
    prng_call_names = {"random.seed", "seed", "random.getrandbits", "getrandbits",
                       "random.randint", "randint", "random.Random", "Random"}
    uses_noncrypto_prng = any(
        name in prng_call_names or name.startswith("random.")
        for name in calls
    )
    if uses_noncrypto_prng:
        findings.append({"severity": "high", "title": "PRNG non crittografico", "detail": "Il modulo random è deterministico e non è adatto a generare chiavi o nonce segreti. Cercare seed prevedibili o con spazio limitato."})
    if "secrets." in source_lower or "os.urandom" in source_lower:
        findings.append({"severity": "info", "title": "Fonte casuale crittografica", "detail": "È presente una API di casualità crittografica; resta da verificare la corretta gestione dei parametri."})
    if any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor) for n in ast.walk(parsed.tree)):
        findings.append({"severity": "info", "title": "Operazioni XOR", "detail": "Rilevate operazioni XOR: verificare riuso della chiave, lunghezza, ordine delle trasformazioni e possibilità di inversione."})
    for name, value in parsed.constants.items():
        lower_name = name.lower()
        if ("s_box" in lower_name or "sbox" in lower_name) and isinstance(value, (tuple, list)):
            valid_sbox = len(value) == 256 and sorted(value) == list(range(256))
            findings.append({
                "severity": "info" if valid_sbox else "warning",
                "title": "S-Box invertibile" if valid_sbox else "S-Box non verificata/non invertibile",
                "detail": f"{name}: {len(value)} elementi; " + ("permutazione completa di 0..255, quindi invertibile." if valid_sbox else "la tabella non è una permutazione completa di 0..255."),
            })
        if ("p_box" in lower_name or "pbox" in lower_name) and isinstance(value, (tuple, list)):
            valid_pbox = sorted(value) == list(range(len(value)))
            findings.append({
                "severity": "info" if valid_pbox else "warning",
                "title": "P-Box valida" if valid_pbox else "P-Box non valida",
                "detail": f"{name}: {len(value)} posizioni; " + ("permutazione senza duplicati, invertibile." if valid_pbox else "contiene indici duplicati o fuori intervallo."),
            })

    # Common key-length validation patterns.
    for node in ast.walk(parsed.tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
            left = node.test.left
            if isinstance(left, ast.Call) and _dotted_name(left.func) == "len" and node.test.comparators:
                rhs = node.test.comparators[0]
                if isinstance(rhs, ast.Constant) and isinstance(rhs.value, int) and rhs.value <= 3:
                    findings.append({"severity": "warning", "title": "Spazio chiave potenzialmente piccolo", "detail": f"Il sorgente impone una lunghezza di {rhs.value} byte/caratteri a una variabile tramite assert: verificare se è possibile enumerarla."})
                    break
    if "input(" in source_lower and "encrypt" in source_lower and "MODE_ECB" in parsed.source:
        findings.append({"severity": "warning", "title": "Possibile oracle ECB", "detail": "Il programma combina input controllato dall'utente, cifratura e ECB: valutare un oracle chosen-plaintext e la presenza di dati segreti concatenati."})
    if "hashlib.md5" in source_lower or "sha1" in source_lower:
        findings.append({"severity": "warning", "title": "Hash legacy o non adatto a password", "detail": "Valutare collisioni o assenza di password hashing lento con salt, secondo il contesto."})
    if not findings:
        findings.append({"severity": "info", "title": "Analisi statica completata", "detail": "Il sorgente è stato parsato senza eseguirlo. Nessun pattern crittografico prioritario riconosciuto."})
    return findings


def _candidate_ciphertexts(evidence_paths: Iterable[Path]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    total = 0
    for path in evidence_paths:
        if not path.is_file():
            continue
        size = path.stat().st_size
        if size > MAX_EVIDENCE_BYTES:
            continue
        total += size
        if total > MAX_TOTAL_BYTES:
            break
        raw = path.read_bytes()
        compact = raw.strip()
        # Prefer Base64-decoded payload when the complete file looks like Base64.
        try:
            text = compact.decode("ascii")
            if len(text) >= 16 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text):
                decoded = base64.b64decode(text + "=" * ((-len(text)) % 4), validate=True)
                if decoded:
                    candidates.append({"source": path.name, "encoding": "base64", "data": decoded})
                    continue
        except (UnicodeDecodeError, binascii.Error, ValueError):
            pass
        if raw:
            candidates.append({"source": path.name, "encoding": "raw", "data": raw})
    return candidates


def _pkcs7_unpad(data: bytes, block_size: int) -> bytes | None:
    if not data:
        return None
    amount = data[-1]
    if amount < 1 or amount > block_size or amount > len(data):
        return None
    if data[-amount:] != bytes([amount]) * amount:
        return None
    return data[:-amount]


def _decrypt_custom_block_cipher(ciphertext: bytes, key: bytes, sbox: tuple[int, ...],
                                 pbox: tuple[int, ...], pipeline: list[str], block_size: int) -> bytes | None:
    if block_size <= 0 or len(ciphertext) == 0 or len(ciphertext) % block_size:
        return None
    if len(sbox) != 256 or len(set(sbox)) != 256:
        return None
    if len(pbox) != block_size or sorted(pbox) != list(range(block_size)):
        return None
    inverse_sbox = [0] * 256
    for index, value in enumerate(sbox):
        inverse_sbox[value] = index
    result = bytearray()
    for offset in range(0, len(ciphertext), block_size):
        block = list(ciphertext[offset:offset + block_size])
        for role in reversed(pipeline):
            if role == "xor":
                block = [value ^ key[index] for index, value in enumerate(block)]
            elif role == "substitution":
                block = [inverse_sbox[value] for value in block]
            elif role == "permutation":
                restored = [0] * block_size
                for output_index, input_index in enumerate(pbox):
                    restored[input_index] = block[output_index]
                block = restored
            else:
                return None
        result.extend(block)
    return _pkcs7_unpad(bytes(result), block_size)


def _encrypt_custom_block_cipher(plaintext: bytes, key: bytes, sbox: tuple[int, ...],
                                 pbox: tuple[int, ...], pipeline: list[str], block_size: int) -> bytes | None:
    """Forward counterpart used only to verify a recovered plaintext/key pair."""
    if block_size <= 0 or len(key) < block_size or not pipeline:
        return None
    if len(sbox) != 256 or len(pbox) != block_size or sorted(pbox) != list(range(block_size)):
        return None
    amount = block_size - (len(plaintext) % block_size)
    padded = plaintext + bytes([amount]) * amount
    result = bytearray()
    for offset in range(0, len(padded), block_size):
        block = list(padded[offset:offset + block_size])
        for role in pipeline:
            if role == "xor":
                block = [value ^ key[index] for index, value in enumerate(block)]
            elif role == "substitution":
                block = [sbox[value] for value in block]
            elif role == "permutation":
                block = [block[index] for index in pbox]
            else:
                return None
        result.extend(block)
    return bytes(result)


def _recover_seeded_random_cipher(parsed: ParsedSource, evidence_paths: list[Path],
                                  *, max_seed_bytes: int, max_seeds: int) -> dict[str, Any] | None:
    roles = _classify_transform_functions(parsed)
    pipeline = _extract_pipeline(parsed, roles)
    if not pipeline or "xor" not in pipeline or "substitution" not in pipeline or "permutation" not in pipeline:
        return None
    substitution_name = next((name for name, role in roles.items() if role == "substitution"), None)
    permutation_name = next((name for name, role in roles.items() if role == "permutation"), None)
    if not substitution_name or not permutation_name:
        return None
    sbox = _extract_table(parsed, substitution_name, parsed.constants)
    pbox = _extract_table(parsed, permutation_name, parsed.constants)
    if not sbox or not pbox:
        return None
    has_seeded_prng = any(
        call in {"random.seed", "seed", "random.Random", "Random"}
        or call.endswith(".getrandbits")
        for call in parsed.calls
    )
    if not has_seeded_prng:
        return None

    seed_variable, seed_bytes = _find_asserted_seed_length(parsed.tree)
    if seed_bytes is None or seed_bytes < 1 or seed_bytes > max_seed_bytes:
        return {"status": "not_run", "reason": f"Non è stato possibile collegare una chiamata di seed PRNG a un assert len(seed) supportato, oppure la dimensione ({seed_bytes!r}) supera il limite configurato di {max_seed_bytes} byte.", "pipeline": pipeline}
    seed_count = 256 ** seed_bytes
    if seed_count > max_seeds:
        return {"status": "not_run", "reason": f"Spazio chiavi {seed_count:,} supera il limite di {max_seeds:,} seed.", "pipeline": pipeline, "seed_bytes": seed_bytes, "keyspace": seed_count}

    block_size = parsed.constants.get("BLOCK_LENGTH", len(pbox))
    if not isinstance(block_size, int) or block_size != len(pbox):
        block_size = len(pbox)
    bits = block_size * 8
    byteorder = "big"
    # Infer byte order from the key-expansion to_bytes(..., 'big'/'little').
    for node in ast.walk(parsed.tree):
        if isinstance(node, ast.Call) and _dotted_name(node.func).endswith("to_bytes") and len(node.args) >= 2:
            order = _safe_eval(node.args[1], parsed.constants)
            if order in {"big", "little"}:
                byteorder = order
                break
    # Prefer the literal size passed to getrandbits when statically resolvable.
    for node in ast.walk(parsed.tree):
        if isinstance(node, ast.Call) and _dotted_name(node.func).endswith("getrandbits") and node.args:
            maybe_bits = _safe_eval(node.args[0], parsed.constants)
            if isinstance(maybe_bits, int) and 8 <= maybe_bits <= 4096:
                bits = maybe_bits
                break

    inputs = _candidate_ciphertexts(evidence_paths)
    if not inputs:
        return {"status": "not_run", "reason": "Nessun file ciphertext o output Base64/raw disponibile nel gruppo di evidenze.", "pipeline": pipeline, "seed_bytes": seed_bytes, "keyspace": seed_count}

    start_time = time.perf_counter()
    tested = 0
    solutions: list[dict[str, Any]] = []
    for evidence in inputs:
        ciphertext = evidence["data"]
        for values in itertools.product(range(256), repeat=seed_bytes):
            seed = bytes(values)
            rng_seed = seed
            import random
            rng = random.Random(rng_seed)
            expanded_key = rng.getrandbits(bits).to_bytes((bits + 7) // 8, byteorder)
            if len(expanded_key) < block_size:
                continue
            block_key = expanded_key[:block_size]
            plaintext = _decrypt_custom_block_cipher(ciphertext, block_key, sbox, pbox, pipeline, block_size)
            tested += 1
            if plaintext is None:
                continue
            printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in plaintext) / max(1, len(plaintext))
            matches = [match.decode("utf-8", "replace") for match in FLAG_PATTERN.findall(plaintext)]
            reencryption = _encrypt_custom_block_cipher(plaintext, block_key, sbox, pbox, pipeline, block_size)
            if (reencryption == ciphertext and printable >= 0.90
                    and (matches or (b"{" in plaintext and b"}" in plaintext))):
                solutions.append({
                    "evidence": evidence["source"], "input_encoding": evidence["encoding"],
                    "seed_hex": seed.hex(), "seed_repr": repr(seed),
                    "expanded_key_hex": expanded_key.hex(),
                    "plaintext": plaintext.decode("utf-8", "replace"),
                    "flags": matches, "pipeline": [f"invert {step}" for step in reversed(pipeline)],
                    "verification": "Ricifratura identica al ciphertext originale; padding PKCS#7 valido; testo stampabile e struttura flag/braces coerente",
                    "reencryption_verified": True,
                    "confidence": "high" if matches else "candidate",
                })
                # Avoid reporting the same plaintext from duplicate representations.
                if len(solutions) >= 8:
                    break
        if len(solutions) >= 8:
            break

    return {
        "status": "completed", "attack": "seeded-random custom block cipher key enumeration",
        "seed_variable": seed_variable, "seed_bytes": seed_bytes, "keyspace": seed_count, "seeds_tested": tested,
        "block_size": block_size, "random_bits": bits, "key_byteorder": byteorder, "pipeline_forward": pipeline,
        "transform_functions": roles, "evidence_count": len(inputs),
        "python_runtime": platform.python_version(),
        "elapsed_seconds": round(time.perf_counter() - start_time, 4),
        "solutions": solutions,
        "limitations": ["Richiede che l'implementazione rilevata usi random.Random/seed Python compatibile con il runtime corrente.",
                        "Il solver supporta questa composizione nota di XOR, S-Box, P-Box e padding PKCS#7; non è un decompilatore generale di cifrari arbitrari."],
    }


def _solve_rotating_alphabet(parsed: ParsedSource, evidence_paths: list[Path]) -> dict[str, Any] | None:
    source = parsed.source.lower()
    if "random.randint(1,25)" not in re.sub(r"\s+", "", source) and not re.search(r"random\.randint\(\s*1\s*,\s*25\s*\)", source):
        return None
    if "alphabet[start:]" not in source or "key[len(key)-1:]" not in source:
        return None
    inputs = _candidate_ciphertexts(evidence_paths)
    solutions = []
    tested = 0
    textual_inputs = 0
    for item in inputs:
        try:
            text = item["data"].decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if not text or not all(char.isprintable() or char in "\r\n\t" for char in text):
            continue
        textual_inputs += 1
        for start in range(1, 26):
            out: list[str] = []
            letter_position = 0
            for char in text:
                if "a" <= char <= "z":
                    out.append(chr((ord(char) - 97 - start + letter_position) % 26 + 97))
                    letter_position += 1
                elif "A" <= char <= "Z":
                    out.append(chr((ord(char) - 65 - start + letter_position) % 26 + 65))
                    letter_position += 1
                else:
                    out.append(char)
            plaintext = "".join(out)
            tested += 1
            match = FLAG_PATTERN.search(plaintext.encode("utf-8"))
            if match:
                solutions.append({"evidence": item["source"], "start": start,
                                  "plaintext": plaintext, "flags": [match.group().decode()],
                                  "confidence": "high", "pipeline": ["invert rotating alphabet substitution"]})
    return {"status": "completed" if textual_inputs else "not_run", "attack": "rotating alphabet substitution enumeration",
            "keys_tested": tested, "keyspace": 25, "solutions": solutions,
            "reason": None if textual_inputs else "Nessun ciphertext testuale compatibile disponibile: il sorgente contiene il placeholder, ma manca l'output cifrato di questa challenge."}


def analyze_source_bundle(paths: Iterable[str | Path], *, max_seed_bytes: int = 2,
                          max_seeds: int = 1_000_000) -> dict[str, Any]:
    """Analyze multiple source and output files as one CTF evidence bundle.

    Source code is parsed statically. Non-source files are treated as possible
    ciphertext/output artifacts. The function never imports or executes them.
    """
    resolved = [Path(p).expanduser().resolve(strict=True) for p in paths]
    if not resolved:
        raise ValueError("Specificare almeno un file sorgente o di output")
    parsed_sources: list[ParsedSource] = []
    evidence_paths: list[Path] = []
    errors: list[dict[str, str]] = []
    for path in resolved:
        if not path.is_file():
            errors.append({"file": str(path), "error": "non è un file regolare"})
            continue
        if path.suffix.lower() in {".py", ".pyw", ".pyi"}:
            try:
                parsed = _parse_source(path)
                parsed.findings = _source_findings(parsed)
                parsed_sources.append(parsed)
            except (OSError, ValueError) as exc:
                errors.append({"file": str(path), "error": str(exc)})
        else:
            evidence_paths.append(path)
    all_findings: list[dict[str, str]] = []
    for parsed in parsed_sources:
        all_findings.extend({**finding, "source": Path(parsed.path).name} for finding in parsed.findings)
    source_reports = []
    attacks = []
    for parsed in parsed_sources:
        roles = _classify_transform_functions(parsed)
        source_reports.append({
            "file": Path(parsed.path).name,
            "imports": sorted(parsed.imports),
            "function_names": sorted(parsed.functions),
            "constants": {key: (value.hex() if isinstance(value, bytes) else value)
                          for key, value in parsed.constants.items()
                          if isinstance(value, (str, bytes, int, float, bool)) or
                          (isinstance(value, (tuple, list)) and len(value) <= 64)},
            "constant_shapes": {key: {"type": type(value).__name__, "length": len(value)}
                                for key, value in parsed.constants.items()
                                if isinstance(value, (tuple, list, bytes, str)) and len(value) > 64},
            "calls": sorted(parsed.calls),
            "transform_functions": roles,
            "findings": parsed.findings,
        })
        seeded = _recover_seeded_random_cipher(parsed, evidence_paths,
                                               max_seed_bytes=max_seed_bytes, max_seeds=max_seeds)
        if seeded:
            attacks.append({"source": Path(parsed.path).name, **seeded})
        rotating = _solve_rotating_alphabet(parsed, evidence_paths)
        if rotating:
            attacks.append({"source": Path(parsed.path).name, **rotating})

    solutions = []
    for attack in attacks:
        solutions.extend(attack.get("solutions", []))
    return {
        "application": "CTF Arsenal", "mode": "static-source-assisted-cryptanalysis",
        "llm_used": False, "network_calls": False, "source_execution": False,
        "python_runtime": platform.python_version(),
        "files_analyzed": len(resolved), "source_files": source_reports,
        "evidence_files": [path.name for path in evidence_paths],
        "findings": all_findings, "attacks": attacks, "solutions": solutions,
        "errors": errors,
        "summary": {"sources": len(source_reports), "evidence_files": len(evidence_paths),
                    "findings": len(all_findings), "attacks_attempted": len(attacks),
                    "solutions": len(solutions)},
        "limits": {"max_seed_bytes": max_seed_bytes, "max_seeds": max_seeds,
                   "source_file_bytes": MAX_SOURCE_BYTES, "evidence_file_bytes": MAX_EVIDENCE_BYTES},
    }
