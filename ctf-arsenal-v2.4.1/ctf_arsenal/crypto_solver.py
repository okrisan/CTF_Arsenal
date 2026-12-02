"""Deterministic classical-cipher and encoding solver with bounded composition search.

No LLM, network access, third-party crypto dependencies, or shell commands are used.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Iterator

MAX_INPUT_BYTES = 4096
FLAG_RE = re.compile(
    rb"(?i)(?<![A-Z0-9_])(?:flag|ctf|htb|picoctf|inctf|ductf|corctf|uiuctf|hackthebox|tryhackme)"
    rb"\{[A-Za-z0-9_!@#$%&*()+.,:=?\-]{3,160}\}"
)
COMMON_WORDS = {
    "the", "and", "you", "that", "this", "with", "from", "have", "not", "are", "for",
    "flag", "ctf", "secret", "key", "crypto", "hello", "world", "password", "message",
    "ave", "caesar", "morituri", "salutant", "et", "les", "une", "est", "che", "per",
    "non", "una", "del", "della", "ciao", "questo", "questa", "con", "sono", "alla",
}
COMMON_KEYS = (
    "key", "secret", "crypto", "cipher", "password", "flag", "ctf", "hack", "challenge",
    "vigenere", "caesar", "matrix", "security", "hello", "world", "admin", "letmein",
    "abc", "xyz", "foo", "bar", "test", "1337", "kali", "pico", "htb",
)


@dataclass(frozen=True)
class State:
    data: bytes
    steps: tuple[str, ...]
    used: frozenset[str]


def _ascii_text(data: bytes) -> str | None:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not text or any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in text):
        return None
    return text


def _letter_text(data: bytes, minimum: int = 4) -> str | None:
    text = _ascii_text(data)
    if text is None:
        return None
    letters = sum(ch.isalpha() for ch in text)
    if letters < minimum or letters / max(1, len(text)) < 0.45:
        return None
    return text


def _caesar(text: str, shift: int) -> bytes:
    output = []
    for char in text:
        base = ord("A") if "A" <= char <= "Z" else ord("a") if "a" <= char <= "z" else None
        output.append(chr((ord(char) - base + shift) % 26 + base) if base is not None else char)
    return "".join(output).encode("ascii")


def _atbash(text: str) -> bytes:
    out = []
    for char in text:
        if "a" <= char <= "z":
            out.append(chr(ord("z") - (ord(char) - ord("a"))))
        elif "A" <= char <= "Z":
            out.append(chr(ord("Z") - (ord(char) - ord("A"))))
        else:
            out.append(char)
    return "".join(out).encode("ascii")


def _affine(text: str) -> Iterator[tuple[str, bytes]]:
    for a in range(1, 26):
        if _gcd(a, 26) != 1:
            continue
        inverse = pow(a, -1, 26)
        for b in range(26):
            out = []
            for char in text:
                base = ord("A") if "A" <= char <= "Z" else ord("a") if "a" <= char <= "z" else None
                if base is None:
                    out.append(char)
                else:
                    value = (inverse * ((ord(char) - base) - b)) % 26
                    out.append(chr(base + value))
            yield f"Affine a={a}, b={b}", "".join(out).encode("ascii")


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _rail_fence_decode(text: str, rails: int) -> str:
    if rails < 2 or rails >= len(text):
        return text
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    rail_for_pos = [pattern[i % len(pattern)] for i in range(len(text))]
    counts = Counter(rail_for_pos)
    rail_chars: list[list[str]] = []
    cursor = 0
    for rail in range(rails):
        amount = counts[rail]
        rail_chars.append(list(text[cursor:cursor + amount]))
        cursor += amount
    positions = [0] * rails
    output = []
    for rail in rail_for_pos:
        output.append(rail_chars[rail][positions[rail]])
        positions[rail] += 1
    return "".join(output)


def _vigenere_decode(text: str, key: str) -> bytes:
    key_values = [ord(c.lower()) - 97 for c in key if c.isalpha()]
    if not key_values:
        return text.encode("ascii")
    index = 0
    output = []
    for char in text:
        base = ord("A") if "A" <= char <= "Z" else ord("a") if "a" <= char <= "z" else None
        if base is None:
            output.append(char)
        else:
            output.append(chr(base + ((ord(char) - base - key_values[index % len(key_values)]) % 26)))
            index += 1
    return "".join(output).encode("ascii")


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def _decode_base58(text: str) -> bytes | None:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if not text or any(ch not in alphabet for ch in text):
        return None
    number = 0
    for char in text:
        number = number * 58 + alphabet.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading + raw


def _base_decoders(data: bytes) -> Iterator[tuple[str, bytes]]:
    text = _ascii_text(data)
    if text is None:
        return
    compact = "".join(text.split())
    if len(compact) >= 8:
        # Base64 and URL-safe Base64, including omitted padding.
        if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", compact):
            try:
                padded = compact + "=" * ((-len(compact)) % 4)
                result = base64.b64decode(padded, validate=True)
                if result and result != data:
                    yield "Base64 decode", result
            except (binascii.Error, ValueError):
                pass
        if re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", compact):
            try:
                padded = compact + "=" * ((-len(compact)) % 4)
                result = base64.urlsafe_b64decode(padded.encode("ascii"))
                if result and result != data:
                    yield "Base64url decode", result
            except (binascii.Error, ValueError):
                pass
        if re.fullmatch(r"[A-Z2-7]+=*", compact.upper()):
            try:
                padded = compact.upper() + "=" * ((-len(compact)) % 8)
                result = base64.b32decode(padded, casefold=True)
                if result and result != data:
                    yield "Base32 decode", result
            except (binascii.Error, ValueError):
                pass
        if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
            try:
                result = bytes.fromhex(compact)
                if result and result != data:
                    yield "Hex decode", result
            except ValueError:
                pass
        if re.fullmatch(r"[!-u]+", compact):
            try:
                result = base64.b85decode(compact.encode("ascii"))
                if result and result != data:
                    yield "Base85 decode", result
            except (ValueError, binascii.Error):
                pass
        if re.fullmatch(r"[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+", compact):
            result = _decode_base58(compact)
            if result and result != data:
                yield "Base58 decode", result

    if "%" in text:
        try:
            result = urllib.parse.unquote_to_bytes(text)
            if result and result != data:
                yield "URL percent-decode", result
        except Exception:
            pass
    if "&#" in text or "&amp;" in text:
        result_text = html.unescape(text)
        result = result_text.encode("utf-8")
        if result and result != data:
            yield "HTML entity decode", result


def _xor_candidates(data: bytes) -> list[tuple[str, bytes]]:
    results = []
    for key in range(1, 256):
        decoded = bytes(byte ^ key for byte in data)
        if not decoded:
            continue
        printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in decoded) / len(decoded)
        if printable >= 0.78:
            results.append((f"Single-byte XOR 0x{key:02x}", decoded))
    return results


def _known_prefix_xor(data: bytes) -> Iterator[tuple[str, bytes]]:
    prefixes = (b"flag{", b"ctf{", b"picoCTF{", b"HTB{", b"FLAG{", b"FLAG_")
    for prefix in prefixes:
        if len(data) < len(prefix):
            continue
        for key_len in range(1, min(13, len(prefix) + 1)):
            key = [None] * key_len
            consistent = True
            for index, plain in enumerate(prefix):
                value = data[index] ^ plain
                slot = index % key_len
                if key[slot] is not None and key[slot] != value:
                    consistent = False
                    break
                key[slot] = value
            if consistent and all(value is not None for value in key):
                key_bytes = bytes(key)
                decoded = _xor(data, key_bytes)
                if decoded != data:
                    yield f"Repeating-key XOR inferred from {prefix.decode('ascii')} (key length {key_len})", decoded


def _flag_matches(data: bytes) -> list[bytes]:
    text = data.decode("utf-8", "replace")
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text) / max(1, len(text))
    if printable < 0.98:
        return []
    matches = FLAG_RE.findall(data)
    # Reject nested braces and whitespace/control characters inside flag bodies.
    return [match for match in matches if b"{" not in match[match.find(b"{") + 1:-1]]


def _score(data: bytes) -> float:
    if not data:
        return -1000.0
    flag_matches = _flag_matches(data)
    text = data.decode("utf-8", "replace")
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text) / max(1, len(text))
    if printable < 0.45:
        return -80.0 + printable * 20
    lowered = text.lower()
    letters = [ch for ch in lowered if "a" <= ch <= "z"]
    letter_ratio = len(letters) / max(1, len(text))
    words = re.findall(r"[a-z]{2,}", lowered)
    word_hits = sum(1 for word in words if word in COMMON_WORDS)
    # Character bigram score provides a language-independent-ish ranking hint;
    # flag-format evidence remains overwhelmingly stronger than the heuristic.
    common_bigrams = {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te",
        "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou",
        "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce",
        "li", "ch", "ll", "be", "ma", "si", "om", "ur", "la", "di", "qu", "ta", "no",
    }
    bigrams = [a + b for a, b in zip(lowered, lowered[1:]) if a.isalpha() and b.isalpha()]
    bigram_ratio = sum(bg in common_bigrams for bg in bigrams) / max(1, len(bigrams))
    score = 22 * printable + 10 * letter_ratio + 32 * min(1.0, word_hits / 3) + 18 * bigram_ratio
    if flag_matches:
        score += 1000 + min(len(flag_matches), 5)
    if re.search(r"(?i)\b(flag|ctf|htb|picoctf)\{", text):
        score += 100
    return score


def _transforms(data: bytes, *, max_xor_results: int = 8) -> list[tuple[str, str, bytes]]:
    """Return (group, description, output) candidate decodings for one state."""
    out: list[tuple[str, str, bytes]] = []
    for description, decoded in _base_decoders(data):
        group = description.split()[0].lower()
        out.append((group, description, decoded))

    text = _letter_text(data)
    if text is not None:
        for shift in range(1, 26):
            out.append(("caesar", f"Caesar shift {shift if shift <= 13 else shift - 26:+d}", _caesar(text, shift)))
        out.append(("atbash", "Atbash", _atbash(text)))
        out.append(("reverse", "Reverse text", text[::-1].encode("ascii")))
        if sum(ch.isalpha() for ch in text) >= 12:
            for rails in range(2, min(9, len(text))):
                decoded = _rail_fence_decode(text, rails).encode("ascii")
                out.append(("rail-fence", f"Rail Fence decode ({rails} rails)", decoded))
            # Affine is a larger keyspace; it is only attempted on letter-dense text.
            if sum(ch.isalpha() for ch in text) / len(text) >= 0.65 and len(text) <= 512:
                out.extend(("affine", description, decoded) for description, decoded in _affine(text))
            for key in COMMON_KEYS:
                out.append(("vigenere", f"Vigenere decode (key={key})", _vigenere_decode(text, key)))

    # ROT47 can act on mixed punctuation as well as letters.
    if all(33 <= byte <= 126 for byte in data):
        rot47 = bytes((byte + 14 if 33 <= byte <= 79 else byte - 14 if 80 <= byte <= 126 else byte) for byte in data)
        if rot47 != data:
            out.append(("rot47", "ROT47", rot47))

    # Repeating XOR with a small deterministic key dictionary.
    if 1 < len(data) <= 2048:
        for key in COMMON_KEYS:
            key_bytes = key.encode("ascii")
            decoded = _xor(data, key_bytes)
            printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in decoded) / len(decoded)
            if printable >= 0.72:
                out.append(("xor-dictionary", f"Repeating-key XOR (key={key})", decoded))
        out.extend(("xor-known-prefix", description, decoded) for description, decoded in _known_prefix_xor(data))

    if 1 <= len(data) <= 512:
        xor_items = _xor_candidates(data)
        xor_items.sort(key=lambda item: _score(item[1]), reverse=True)
        out.extend(("xor-byte", description, decoded) for description, decoded in xor_items[:max_xor_results])

    return out


def solve_bytes(data: bytes, *, max_depth: int = 4, beam_width: int = 48,
                max_states: int = 6000, max_results: int = 12) -> dict:
    """Search individual decodings and bounded multi-cipher compositions.

    `max_depth` counts sequential decoding operations, e.g. Base64 -> Caesar ->
    Atbash. Encoding decoders may repeat to support nested layers.
    """
    data = bytes(data[:MAX_INPUT_BYTES])
    if not data:
        return {"input_length": 0, "states_explored": 0, "max_depth": max_depth,
                "compositions_tested": 0, "solutions": [], "candidates": []}

    initial = State(data, (), frozenset())
    beam = [initial]
    seen: dict[bytes, tuple[int, float]] = {data: (0, _score(data))}
    solutions: dict[bytes, dict] = {}
    hypotheses: dict[bytes, dict] = {}
    best: dict[bytes, dict] = {}
    states_explored = 0
    compositions_tested = 0
    truncated = False

    for depth in range(1, max_depth + 1):
        generated: dict[bytes, tuple[float, State, str]] = {}
        for state in beam:
            if states_explored >= max_states:
                truncated = True
                break
            states_explored += 1
            for group, description, decoded in _transforms(state.data):
                compositions_tested += 1
                if not decoded or decoded == state.data or len(decoded) > MAX_INPUT_BYTES:
                    continue
                # Avoid redundant repeated classical substitutions; permit nested
                # encodings (e.g. Base64 -> Base64 -> plaintext).
                repeatable = group in {"base64", "base64url", "base32", "hex", "base85", "base58", "url", "html"}
                if group in state.used and not repeatable:
                    continue
                score = _score(decoded)
                previous = seen.get(decoded)
                if previous is not None and previous[0] <= depth:
                    continue
                next_state = State(decoded, state.steps + (description,), state.used | {group})
                seen[decoded] = (depth, score)
                item = {
                    "text": decoded.decode("utf-8", "replace"),
                    "hex": decoded[:128].hex(),
                    "score": round(score, 3),
                    "depth": depth,
                    "pipeline": list(next_state.steps),
                    "flag_matches": [match.decode("utf-8", "replace") for match in _flag_matches(decoded)],
                }
                best[decoded] = item
                if item["flag_matches"]:
                    # Prefix-derived XOR deliberately assumes a known flag header.
                    # Keep such results as hypotheses instead of independent solutions.
                    prefix_assumed = any("inferred from" in step for step in next_state.steps)
                    if prefix_assumed:
                        hypotheses[decoded] = item
                    else:
                        solutions[decoded] = item
                old = generated.get(decoded)
                if old is None or score > old[0]:
                    generated[decoded] = (score, next_state, group)
            if truncated:
                break
        if not generated or truncated:
            break
        ranked = sorted(generated.values(), key=lambda item: item[0], reverse=True)
        # Reserve at least one path for each transform family. Pure encodings
        # often look random before the next layer is decoded, so score-only beam
        # pruning would otherwise discard Base64/hex paths too early.
        mandatory: dict[str, tuple[float, State, str]] = {}
        for entry in ranked:
            mandatory.setdefault(entry[2], entry)
        selected = {entry[1].data: entry for entry in mandatory.values()}
        for entry in ranked:
            if len(selected) >= max(beam_width, len(mandatory)):
                break
            selected.setdefault(entry[1].data, entry)
        chosen = sorted(selected.values(), key=lambda item: item[0], reverse=True)
        beam = [state for _, state, _ in chosen]

    solution_items = sorted(solutions.values(), key=lambda item: (item["score"], -item["depth"]), reverse=True)[:max_results]
    hypothesis_items = sorted(hypotheses.values(), key=lambda item: (item["score"], -item["depth"]), reverse=True)[:max_results]
    candidate_items = sorted(best.values(), key=lambda item: (item["score"], -item["depth"]), reverse=True)[:max_results]
    return {
        "input_length": len(data),
        "max_depth": max_depth,
        "beam_width": beam_width,
        "max_states": max_states,
        "states_explored": states_explored,
        "compositions_tested": compositions_tested,
        "search_truncated": truncated,
        "solutions": solution_items,
        "flag_hypotheses": hypothesis_items,
        "candidates": candidate_items,
    }


def solve_text(text: str, **kwargs) -> dict:
    return solve_bytes(text.encode("utf-8", "replace"), **kwargs)


def solve_text_candidates(items: Iterable[tuple[str, str]], *, max_inputs: int = 20,
                          max_depth: int = 4, beam_width: int = 48,
                          max_states: int = 6000) -> dict:
    """Run the bounded solver over strings extracted from a challenge artifact."""
    results = []
    seen_inputs = set()
    total_states = 0
    total_compositions = 0
    processed_count = 0
    for label, text in items:
        cleaned = text.strip().encode("utf-8", "replace")
        if len(cleaned) < 6 or len(cleaned) > MAX_INPUT_BYTES or cleaned in seen_inputs:
            continue
        printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in cleaned) / len(cleaned)
        if printable < 0.8:
            continue
        seen_inputs.add(cleaned)
        processed_count += 1
        result = solve_bytes(cleaned, max_depth=max_depth, beam_width=beam_width,
                             max_states=max(100, max_states // max(1, max_inputs)))
        total_states += result["states_explored"]
        total_compositions += result["compositions_tested"]
        if result["solutions"] or result["candidates"]:
            results.append({"source": label, **result})
        if processed_count >= max_inputs:
            break
    solutions = []
    hypotheses = []
    seen_flags = set()
    seen_hypotheses = set()
    for result in results:
        for solution in result["solutions"]:
            for flag in solution["flag_matches"]:
                if flag not in seen_flags:
                    seen_flags.add(flag)
                    solutions.append({"flag": flag, "source": result["source"],
                                      "pipeline": solution["pipeline"], "score": solution["score"]})
        for hypothesis in result.get("flag_hypotheses", []):
            for flag in hypothesis["flag_matches"]:
                if flag not in seen_hypotheses:
                    seen_hypotheses.add(flag)
                    hypotheses.append({"flag": flag, "source": result["source"],
                                       "pipeline": hypothesis["pipeline"], "score": hypothesis["score"],
                                       "verification": "prefisso flag assunto come known-plaintext"})
    return {
        "engine": "deterministic-composition-search",
        "llm_used": False,
        "max_depth": max_depth,
        "inputs_examined": processed_count,
        "states_explored": total_states,
        "compositions_tested": total_compositions,
        "solutions": solutions,
        "flag_hypotheses": hypotheses,
        "inputs": results,
    }
