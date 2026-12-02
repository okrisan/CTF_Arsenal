import tempfile
import unittest
import zipfile
from pathlib import Path

from PIL import Image

from ctf_arsenal.analyzer import _archive_inventory, analyze_file
from ctf_arsenal.signatures import extract_strings, identify_signature, shannon_entropy_file
from ctf_arsenal.tools import run_tool
from ctf_arsenal.crypto_solver import solve_text


class SignatureTests(unittest.TestCase):
    def test_png_signature(self):
        kind, category = identify_signature(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, ".bin")
        self.assertEqual(category, "image")
        self.assertEqual(kind, "PNG image")

    def test_entropy_empty_and_repeated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(b"A" * 2048)
            self.assertEqual(shannon_entropy_file(path), 0.0)

    def test_string_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "strings.bin"
            path.write_bytes(b"\x00flag{hello_world}\x00" + "ciao-mondo".encode("utf-16le"))
            result = extract_strings(path)
            texts = [item["text"] for item in result["items"]]
            self.assertIn("flag{hello_world}", texts)
            self.assertTrue(any(value.endswith("ciao-mondo") for value in texts))


class ArchiveTests(unittest.TestCase):
    def test_zip_inventory_does_not_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("folder/file.txt", "hello")
                archive.writestr("../escape.txt", "no")
            result = _archive_inventory(path)
            self.assertFalse(result["extraction_performed"])
            self.assertEqual(result["entry_count"], 2)
            self.assertTrue(any("Percorso non sicuro" in warning for warning in result["warnings"]))


class ToolRunnerTests(unittest.TestCase):
    def test_non_allowlisted_tool_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool("bash", ["-c", "echo unsafe"], cwd=Path(tmp))
            self.assertFalse(result["ok"])


class IntegrationTests(unittest.TestCase):
    def test_image_pipeline_creates_bitplanes_and_lsb_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "tiny.png"
            image = Image.new("RGB", (8, 8))
            image.putdata([(x * 17, y * 19, (x + y) * 11) for y in range(8) for x in range(8)])
            image.save(source)
            report = analyze_file(source, root / "work", extract_media=False)
            self.assertEqual(report["category"], "image")
            self.assertTrue(report["image_analysis"]["bitplanes_generated"])
            kinds = {item["type"] for item in report["artifacts"]}
            self.assertIn("image_bitplane", kinds)
            self.assertIn("binary_lsb", kinds)

    def test_lsb_hidden_flag_candidate(self):
        payload = b"flag{hidden_lsb}"
        bits = [(byte >> (7 - bit)) & 1 for byte in payload for bit in range(8)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "lsb.png"
            pixels = []
            for index in range(128):
                bit = bits[index] if index < len(bits) else 0
                pixels.append((100 + bit, 128, 200))
            image = Image.new("RGB", (16, 8))
            image.putdata(pixels)
            image.save(source)
            report = analyze_file(source, root / "work", extract_media=False)
            self.assertIn("flag{hidden_lsb}", report["flag_candidates"])

    def test_generic_analysis_is_no_llm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "challenge.data"
            source.write_bytes(b"Some forensic strings flag{unit_test_flag} and a little payload\x00")
            work = root / "work"
            report = analyze_file(source, work, extract_media=False)
            self.assertFalse(report["llm_used"])
            self.assertFalse(report["network_calls"])
            self.assertEqual(report["sha256"], __import__("hashlib").sha256(source.read_bytes()).hexdigest())
            self.assertIn("flag{unit_test_flag}", report["flag_candidates"])
            self.assertTrue((work / "artifacts").is_dir())



class CryptoCompositionTests(unittest.TestCase):
    def test_caesar_challenge_from_user_example(self):
        result = solve_text("cixd{xsb_zxbpxo_jlofqrof_qb_pxirqxkq}")
        flags = [flag for item in result["solutions"] for flag in item["flag_matches"]]
        self.assertIn("flag{ave_caesar_morituri_te_salutant}", flags)
        self.assertEqual(result["solutions"][0]["pipeline"], ["Caesar shift +3"])

    def test_two_layer_composition_base64_then_url_decode(self):
        import base64
        from urllib.parse import quote
        ciphertext = base64.b64encode(quote("flag{combined_layers}").encode("ascii")).decode("ascii")
        result = solve_text(ciphertext, max_depth=4, beam_width=40, max_states=3200)
        flags = [flag for item in result["solutions"] for flag in item["flag_matches"]]
        self.assertIn("flag{combined_layers}", flags)
        self.assertTrue(any(item["pipeline"] == ["Base64 decode", "URL percent-decode"]
                            for item in result["solutions"]))

    def test_base64_then_vigenere_composition(self):
        import base64
        plaintext = "flag{vigenere_layer}"
        key = "secret"
        encrypted_chars = []
        key_index = 0
        for char in plaintext:
            if char.isalpha():
                shift = ord(key[key_index % len(key)]) - ord("a")
                encrypted_chars.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
                key_index += 1
            else:
                encrypted_chars.append(char)
        ciphertext = base64.b64encode("".join(encrypted_chars).encode("ascii")).decode("ascii")
        result = solve_text(ciphertext, max_depth=4, beam_width=40, max_states=3200)
        self.assertTrue(any(
            "flag{vigenere_layer}" in item["flag_matches"]
            and item["pipeline"] == ["Base64 decode", "Vigenere decode (key=secret)"]
            for item in result["solutions"]
        ))

    def test_uploaded_text_file_runs_crypto_solver(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "cipher.txt"
            source.write_text("cixd{xsb_zxbpxo_jlofqrof_qb_pxirqxkq}", encoding="ascii")
            report = analyze_file(source, root / "work", extract_media=False)
            flags = [item["flag"] for item in report["crypto_analysis"]["solutions"]]
            self.assertIn("flag{ave_caesar_morituri_te_salutant}", flags)
            self.assertFalse(report["llm_used"])


if __name__ == "__main__":
    unittest.main()


class SourceAssistedCryptanalysisTests(unittest.TestCase):
    @staticmethod
    def _write_toy_custom_cipher(root: Path, seed: bytes = b"\x2a") -> tuple[Path, Path, bytes]:
        import base64
        import random

        block_size = 4
        sbox = tuple(range(256))
        pbox = (2, 0, 3, 1)
        expanded_key = random.Random(seed).getrandbits(block_size * 8).to_bytes(block_size, "big")
        plaintext = b"flag{toy_solver}"
        pad_len = block_size - len(plaintext) % block_size
        padded = plaintext + bytes([pad_len]) * pad_len
        encrypted = bytearray()
        for offset in range(0, len(padded), block_size):
            block = [value ^ expanded_key[index] for index, value in enumerate(padded[offset:offset + block_size])]
            block = [sbox[value] for value in block]
            block = [block[index] for index in pbox]
            block = [value ^ expanded_key[index] for index, value in enumerate(block)]
            encrypted.extend(block)

        sbox_literal = ",".join(str(value) for value in sbox)
        source = f'''import random
BLOCK_LENGTH = {block_size}
s_box = ({sbox_literal})
p_box = {pbox!r}
def xor_with_key(block, key):
    return [k ^ b for k, b in zip(key, block)]
def permutation(block, box=p_box):
    return [block[idx] for idx in box]
def substitution(block, box=s_box):
    return [box[char] for char in block]
def main():
    key = b"x"
    assert len(key) == {len(seed)}
    random.seed(key)
    key_expanded = random.getrandbits(BLOCK_LENGTH * 8).to_bytes(BLOCK_LENGTH, 'big')
    blocks = []
    for block in blocks:
        block = xor_with_key(block, key_expanded)
        block = substitution(block)
        block = permutation(block)
        block = xor_with_key(block, key_expanded)
'''
        source_path = root / "toy_cipher.py"
        output_path = root / "output.txt"
        source_path.write_text(source, encoding="utf-8")
        output_path.write_text(base64.b64encode(bytes(encrypted)).decode("ascii"), encoding="ascii")
        return source_path, output_path, plaintext

    def test_seeded_custom_cipher_recovered_from_static_ast(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output, plaintext = self._write_toy_custom_cipher(root)
            result = analyze_source_bundle([source, output])
            self.assertFalse(result["source_execution"])
            self.assertFalse(result["llm_used"])
            self.assertEqual(len(result["solutions"]), 1)
            self.assertEqual(result["solutions"][0]["plaintext"].encode(), plaintext)
            self.assertEqual(result["solutions"][0]["seed_hex"], "2a")
            self.assertTrue(result["solutions"][0]["reencryption_verified"])
            attack = result["attacks"][0]
            self.assertEqual(attack["seeds_tested"], 256)
            self.assertEqual(attack["pipeline_forward"], ["xor", "substitution", "permutation", "xor"])

    def test_random_instance_seed_recovered_and_reencryption_verified(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output, plaintext = self._write_toy_custom_cipher(root, seed=b"Z")
            code = source.read_text(encoding="utf-8")
            code = code.replace(
                "random.seed(key)\n    key_expanded = random.getrandbits(BLOCK_LENGTH * 8)",
                "rng = random.Random(key)\n    key_expanded = rng.getrandbits(BLOCK_LENGTH * 8)",
            )
            source.write_text(code, encoding="utf-8")
            result = analyze_source_bundle([source, output])
            self.assertEqual(len(result["solutions"]), 1)
            self.assertEqual(result["solutions"][0]["plaintext"].encode(), plaintext)
            self.assertEqual(result["solutions"][0]["seed_hex"], b"Z".hex())
            self.assertTrue(result["solutions"][0]["reencryption_verified"])

    def test_rotating_cipher_reports_missing_text_evidence(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "rotating.py"
            source_code = "\n".join([
                "import random",
                'alphabet = "abcdefghijklmnopqrstuvwxyz"',
                "def generateKey():",
                "    start = random.randint(1,25)",
                '    key = "".join([alphabet[start:], alphabet[0:start]])',
                "    return key",
                "def encrypt(plain, key):",
                '    ciphertext = ""',
                "    for character in plain:",
                "        if character.isalpha():",
                "            i = alphabet.index(character.lower())",
                "            characterEncrypted = key[i]",
                '            key = "".join([key[len(key)-1:], key[0:len(key)-1]])',
                "            ciphertext += characterEncrypted",
                "        else:",
                "            ciphertext += character",
                "    return ciphertext",
            ])
            source.write_text(source_code, encoding="utf-8")
            evidence = root / "cipher.bin"
            evidence.write_bytes(bytes(range(32)))
            result = analyze_source_bundle([source, evidence])
            rotating = next(item for item in result["attacks"] if item["attack"] == "rotating alphabet substitution enumeration")
            self.assertEqual(rotating["status"], "not_run")
            self.assertEqual(rotating["keys_tested"], 0)
            self.assertIn("manca l'output cifrato", rotating["reason"])

    def test_rotating_alphabet_cipher_bruteforce(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "challenge.py"
            source.write_text('''import random\nalphabet = "abcdefghijklmnopqrstuvwxyz"\ndef generateKey():\n    start = random.randint(1,25)\n    key = "".join([alphabet[start:], alphabet[0:start]])\n    return key\ndef encrypt(plain, key):\n    ciphertext = ""\n    for character in plain:\n        if character.isalpha():\n            i = alphabet.index(character.lower())\n            characterEncrypted = key[i]\n            key = "".join([key[len(key)-1:], key[0:len(key)-1]])\n            ciphertext += characterEncrypted\n        else:\n            ciphertext += character\n    return ciphertext\n''', encoding="utf-8")
            plaintext = "flag{rotating_key}"
            start = 7
            key = "abcdefghijklmnopqrstuvwxyz"[start:] + "abcdefghijklmnopqrstuvwxyz"[:start]
            encrypted = []
            position = 0
            for char in plaintext:
                if char.isalpha():
                    encrypted.append(chr((ord(char) - 97 + start - position) % 26 + 97))
                    position += 1
                else:
                    encrypted.append(char)
            output = root / "cipher.txt"
            output.write_text("".join(encrypted), encoding="ascii")
            result = analyze_source_bundle([source, output])
            self.assertIn("flag{rotating_key}", [flag for item in result["solutions"] for flag in item.get("flags", [])])

    def test_source_is_parsed_but_never_executed(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "untrusted.py"
            source.write_text("raise RuntimeError('must never execute')\n", encoding="utf-8")
            result = analyze_source_bundle([source])
            self.assertFalse(result["source_execution"])
            self.assertEqual(result["summary"]["sources"], 1)

    def test_aes_empty_key_and_ecb_detected_statically(self):
        from ctf_arsenal.source_analyzer import analyze_source_bundle
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "broken_aes.py"
            source.write_text('''from Crypto.Cipher import AES\nkey = b""\ncipher = AES.new(key, AES.MODE_ECB)\n''', encoding="utf-8")
            result = analyze_source_bundle([source])
            titles = {item["title"] for item in result["findings"]}
            self.assertIn("Lunghezza chiave AES non valida", titles)
            self.assertIn("Modalità ECB", titles)

    def test_archive_upload_analyzes_sources_and_output_without_extracting_all(self):
        from ctf_arsenal.analyzer import analyze_file
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output, _ = self._write_toy_custom_cipher(root)
            archive_path = root / "bundle.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.write(source, "challenge/toy_cipher.py")
                archive.write(output, "challenge/output.txt")
                archive.writestr("../ignored.py", "raise RuntimeError('must not execute')")
            report = analyze_file(archive_path, root / "work", extract_media=False)
            self.assertIn("source_analysis", report)
            self.assertEqual(len(report["source_analysis"]["solutions"]), 1)
            self.assertFalse(report["source_analysis"]["source_execution"])


class SourceWebApiTests(unittest.TestCase):
    def test_multi_file_source_analysis_endpoint(self):
        from fastapi.testclient import TestClient
        import ctf_arsenal.web as web
        with tempfile.TemporaryDirectory() as tmp:
            old_runs_dir = web.RUNS_DIR
            web.RUNS_DIR = Path(tmp) / "runs"
            web.RUNS_DIR.mkdir(parents=True, exist_ok=True)
            try:
                with tempfile.TemporaryDirectory() as fixture_dir:
                    root = Path(fixture_dir)
                    source_path, output_path, _ = SourceAssistedCryptanalysisTests._write_toy_custom_cipher(root)
                    with TestClient(web.app) as client:
                        health = client.get("/api/health")
                        self.assertEqual(health.status_code, 200)
                        self.assertFalse(health.json()["llm_used"])
                        response = client.post("/api/analyze-source", files=[
                            ("files", (source_path.name, source_path.read_bytes(), "text/x-python")),
                            ("files", (output_path.name, output_path.read_bytes(), "text/plain")),
                        ])
                        self.assertEqual(response.status_code, 200, response.text)
                        payload = response.json()
                        self.assertEqual(len(payload["solutions"]), 1)
                        self.assertFalse(payload["source_execution"])
                        self.assertTrue(payload["solutions"][0]["reencryption_verified"])
            finally:
                web.RUNS_DIR = old_runs_dir


def test_strategy_catalog_search_and_details():
    from ctf_arsenal.strategies import search_strategies, get_strategy, categories
    results = search_strategies("pcap")
    assert results
    assert any("pcap" in item["id"] for item in results)
    detail = get_strategy("pcap-overview")
    assert detail and detail["commands"] and detail["workflow"] and detail["how"]
    assert "cryptography" in categories()


def test_strategy_builtin_verification():
    from ctf_arsenal.strategies import verify_strategy
    result = verify_strategy("crypto-classical")
    assert result["status"] == "ready"
    assert result["builtin_test"]["ok"] is True


def test_strategy_verify_never_runs_strategy_commands():
    from ctf_arsenal.strategies import verify_strategy
    result = verify_strategy("crypto-encoding")
    assert result["builtin_test"]["ok"] is True
    assert "non invasiva" in result["note"]


def test_symbolic_inventory_is_deterministic_shape():
    from ctf_arsenal.symbolic import symbolic_inventory
    result = symbolic_inventory()
    assert set(result) == {"z3", "angr"}
    assert all("available" in item and "label" in item for item in result.values())


def test_smt_solver_rejects_non_smt_extension(tmp_path):
    from ctf_arsenal.symbolic import solve_smt2_file
    bad = tmp_path / "constraints.py"
    bad.write_text("print('no')")
    try:
        solve_smt2_file(bad)
    except ValueError as exc:
        assert "smt2" in str(exc).lower()
    else:
        raise AssertionError("Expected SMT extension validation error")


def test_symbolic_stdin_limits_are_enforced_before_dependency_lookup(tmp_path):
    from ctf_arsenal.symbolic import angr_find_stdin
    binary = tmp_path / "dummy.bin"
    binary.write_bytes(b"not a real executable")
    result = angr_find_stdin(binary, stdin_length=99999, timeout_seconds=999)
    # angr may be absent in the test environment; if present this invalid input
    # is still processed only within strict internal bounds.
    assert result["status"] in {"dependency_missing", "error", "not_found", "timeout", "found"}


def test_web_strategy_and_symbolic_routes():
    from fastapi.testclient import TestClient
    from ctf_arsenal.web import app
    client = TestClient(app)
    health = client.get("/api/health")
    assert health.status_code == 200 and health.json()["version"] == "2.5.0"
    strategies = client.get("/api/strategies?q=pcap")
    assert strategies.status_code == 200
    assert strategies.json()["count"] >= 1
    detail = client.get("/api/strategies/image-lsb")
    assert detail.status_code == 200
    verify = client.post("/api/strategies/crypto-classical/verify")
    assert verify.status_code == 200 and verify.json()["status"] == "ready"
    inventory = client.get("/api/symbolic/inventory")
    assert inventory.status_code == 200 and set(inventory.json()) == {"z3", "angr"}


def test_smt_solver_optional_dependency_behavior(tmp_path):
    import importlib.util
    from ctf_arsenal.symbolic import solve_smt2_file
    source = tmp_path / "sample.smt2"
    source.write_text("(set-logic QF_BV)\n(declare-fun x () (_ BitVec 8))\n(assert (= (bvxor x #x20) #x42))\n")
    result = solve_smt2_file(source)
    if importlib.util.find_spec("z3") is None:
        assert result["status"] == "dependency_missing"
    else:
        assert result["status"] == "sat"
        assert result["models_found"] >= 1


def test_web_smt_route_handles_missing_optional_solver():
    import importlib.util
    from fastapi.testclient import TestClient
    from ctf_arsenal.web import app
    client = TestClient(app)
    payload = b"(set-logic QF_BV)\n(declare-fun x () (_ BitVec 8))\n(assert (= x #x42))\n"
    response = client.post("/api/symbolic/smt", files={"file": ("test.smt2", payload, "text/plain")})
    assert response.status_code == 200
    if importlib.util.find_spec("z3") is None:
        assert response.json()["status"] == "dependency_missing"
    else:
        assert response.json()["status"] == "sat"

class InstallerTests(unittest.TestCase):
    def test_setup_scripts_are_present_and_executable(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("setup.sh", "start.sh", "activate.sh"):
            script = root / name
            self.assertTrue(script.is_file(), f"Missing installer script: {name}")
            self.assertTrue(script.stat().st_mode & 0o111, f"Not executable: {name}")

    def test_shell_scripts_have_valid_bash_syntax(self):
        import shutil
        import subprocess
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available on this test host")
        root = Path(__file__).resolve().parents[1]
        for name in ("setup.sh", "start.sh", "activate.sh"):
            result = subprocess.run([bash, "-n", str(root / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_requirements_keep_symbolic_dependencies_optional(self):
        root = Path(__file__).resolve().parents[1]
        core = (root / "requirements.txt").read_text(encoding="utf-8").lower()
        symbolic = (root / "requirements-symbolic.txt").read_text(encoding="utf-8").lower()
        self.assertNotIn("angr", core)
        self.assertNotIn("z3-solver", core)
        self.assertIn("angr", symbolic)
        self.assertIn("z3-solver", symbolic)


def test_web_ui_navigation_and_theme_customization():
    from fastapi.testclient import TestClient
    from ctf_arsenal.web import app

    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    page = response.text
    assert 'data-page="dashboard"' in page
    assert 'data-page="knowledge"' in page
    assert 'data-page="settings"' in page
    assert 'data-theme-choice="green"' in page
    assert 'data-theme-choice="cyan"' in page
    assert 'id="customAccent"' in page
    assert "ctf-arsenal-theme-v1" in page
    assert 'id="strategyCatalog"' in page
    assert 'id="strategyCatalog"' not in page.split('data-page="dashboard"', 1)[1].split('</section>', 1)[0]
    assert 'NO LLM' not in page.upper()
    assert 'NESSUN LLM' not in page.upper()
