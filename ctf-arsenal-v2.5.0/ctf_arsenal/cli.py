"""Command-line interface and lightweight interactive terminal menu."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import uuid
from pathlib import Path

from .analyzer import analyze_file
from .crypto_solver import solve_text
from .source_analyzer import analyze_source_bundle
from .tools import tool_inventory
from .strategies import search_strategies, get_strategy, verify_strategy, categories
from .symbolic import symbolic_inventory, solve_smt2_file, angr_find_stdin


def _print_tools() -> None:
    inventory = tool_inventory()
    print("\nCTF Arsenal · strumenti locali\n")
    groups = {
        "Core": ["file", "exiftool", "binwalk", "strings", "xxd"],
        "Image / media": ["identify", "pngcheck", "zsteg", "steghide", "ffprobe", "ffmpeg", "tesseract", "mediainfo"],
        "Network": ["tshark", "tcpdump"],
        "Document / archive": ["7z", "pdfinfo", "pdftotext", "pdftoppm", "pdfdetach", "qpdf", "mutool", "oleid", "olevba"],
        "Disk / memory": ["mmls", "fls", "fsstat", "ewfinfo", "volatility"],
        "Binary / database": ["readelf", "objdump", "sqlite3"],
    }
    for label, names in groups.items():
        print(f"[{label}]")
        for name in names:
            item = inventory[name]
            marker = "[OK]" if item["available"] else "[--]"
            print(f"  {marker:5} {name:12} {item['path'] or 'non installato'}")
    print("\nNessun LLM, nessuna API, nessuna telemetria.\n")


def _run_analysis(input_path: Path, output_root: Path, *, extract_media: bool = True) -> Path:
    source = input_path.expanduser().resolve(strict=True)
    if not source.is_file():
        raise ValueError("Il percorso indicato non è un file regolare")
    job_id = uuid.uuid4().hex
    job_dir = output_root.expanduser().resolve() / job_id
    job_dir.mkdir(parents=True, exist_ok=False)
    # Preserve the evidence byte-for-byte in the job workspace.
    destination = job_dir / source.name
    shutil.copyfile(source, destination)
    report = analyze_file(destination, job_dir, profile="auto", extract_media=extract_media)
    report["run_id"] = job_id
    report_path = job_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[+] Analisi completata: {report['filename']}")
    print(f"    Categoria : {report['category']} ({report['signature_type']})")
    print(f"    SHA-256   : {report['sha256']}")
    print(f"    Entropia  : {report['entropy']} / 8")
    print(f"    Comandi   : {report['summary']['tools_run']}")
    print(f"    Findings  : {report['summary']['findings']}")
    if report.get("flag_candidates"):
        print("\n[!] Flag candidate (da verificare):")
        for flag in report["flag_candidates"]:
            print(f"    {flag}")
    print(f"\n[+] Report JSON: {report_path}")
    print(f"[+] Workspace  : {job_dir}\n")
    return report_path


def _interactive_tui(output_root: Path) -> int:
    print("\n╔══════════════════════════════════════╗")
    print("║        CTF Arsenal · Terminale       ║")
    print("║   Forensics + Crypto + Symbolic 2.5.0   ║")
    print("╚══════════════════════════════════════╝")
    while True:
        print("\n  1) Analizza un artefatto")
        print("  2) Verifica strumenti installati")
        print("  3) Apri dashboard Web (localhost)")
        print("  4) Risolvi testo/cifrario (solver composto)")
        print("  5) Analizza bundle di sorgenti + ciphertext (statico, senza esecuzione)")
        print("  6) Cerca strategie nel playbook")
        print("  7) Verifica disponibilità angr / Z3")
        print("  0) Esci")
        choice = input("\nctf-arsenal> ").strip()
        if choice == "1":
            value = input("Percorso del file: ").strip().strip('"').strip("'")
            if not value:
                continue
            try:
                _run_analysis(Path(value), output_root)
            except Exception as exc:
                print(f"[!] Analisi non riuscita: {exc}")
        elif choice == "2":
            _print_tools()
        elif choice == "3":
            try:
                import uvicorn
                print("Dashboard disponibile su http://127.0.0.1:8000")
                uvicorn.run("ctf_arsenal.web:app", host="127.0.0.1", port=8000, log_level="warning")
            except ImportError:
                print("[!] Installa le dipendenze Web: pip install -e .")
        elif choice == "4":
            value = input("Testo cifrato: ").strip()
            if value:
                result = solve_text(value, max_depth=4, beam_width=40, max_states=3200)
                print(json.dumps(result, indent=2, ensure_ascii=False))
        elif choice == "5":
            value = input("Percorsi separati da virgola (es. AES.py, output.txt): ").strip()
            paths = [Path(item.strip().strip('"').strip("'")) for item in value.split(",") if item.strip()]
            if paths:
                try:
                    result = analyze_source_bundle(paths)
                    print(json.dumps(result, indent=2, ensure_ascii=False))
                except Exception as exc:
                    print(f"[!] Analisi sorgente non riuscita: {exc}")
        elif choice == "6":
            query = input("Cerca (es. pcap, rsa, lsb, z3): ").strip()
            for item in search_strategies(query):
                print(f"\n[{item['id']}] {item['title']} ({item['category']})")
                print(f"  {item['summary']}")
                detail = input("Aprire la scheda? [s/N] ").strip().lower()
                if detail == "s":
                    full = get_strategy(item["id"])
                    print("\nCOME FUNZIONA: " + full["how"])
                    print("\nCOMANDI:\n  " + "\n  ".join(full["commands"]))
                    print("\nPROCEDURA:\n  " + "\n  ".join(full["workflow"]))
                    print("\nCOME VALIDARE IL RISULTATO:\n  " + "\n  ".join(full.get("validation", [])))
                    print("\nVERIFICA LOCALE:")
                    print(json.dumps(verify_strategy(item["id"]), indent=2, ensure_ascii=False))
        elif choice == "7":
            print(json.dumps(symbolic_inventory(), indent=2, ensure_ascii=False))
        elif choice == "0":
            print("A presto.")
            return 0
        else:
            print("Scelta non valida.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctf-arsenal",
        description="CTF Arsenal 2.5.0 - deterministic cryptanalysis, symbolic solving and CTF strategy playbook for Kali Linux",
    )
    parser.add_argument("--version", action="version", version="CTF Arsenal 2.5.0")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", help="Apri il menu interattivo testuale")
    sub.add_parser("doctor", help="Mostra gli strumenti locali disponibili")

    analyze = sub.add_parser("analyze", help="Analizza automaticamente un file")
    analyze.add_argument("file", type=Path, help="Artefatto CTF da analizzare")
    analyze.add_argument("--output-dir", type=Path, default=Path("runs"), help="Directory dei job (default: ./runs)")
    analyze.add_argument("--no-media-extraction", action="store_true", help="Non estrarre frame/audio da video e audio")

    crypto = sub.add_parser("crypto", help="Prova cifrari singoli e combinazioni deterministiche")
    crypto.add_argument("text", help="Testo/ciphertext da analizzare")
    crypto.add_argument("--max-depth", type=int, default=4, choices=range(1, 7), metavar="1..6",
                        help="Numero massimo di passaggi nella pipeline (default: 4)")
    crypto.add_argument("--beam-width", type=int, default=40, help="Ampiezza della ricerca (default: 40)")
    crypto.add_argument("--max-states", type=int, default=3200, help="Massimo numero di stati espansi (default: 3200)")

    source = sub.add_parser("source", help="Analizza sorgenti Python e output come unico bundle, senza eseguire il codice")
    source.add_argument("files", nargs="+", type=Path, help="Uno o più sorgenti e file ciphertext/output")
    source.add_argument("--max-seed-bytes", type=int, default=2, choices=(1, 2, 3), help="Massima lunghezza del seed enumerato (default: 2)")
    source.add_argument("--max-seeds", type=int, default=1_000_000, help="Limite massimo di seed da provare (default: 1.000.000)")
    source.add_argument("--output", type=Path, help="Salva anche il report JSON in questo percorso")


    strategies = sub.add_parser("strategies", help="Cerca e verifica le strategie CTF comuni")
    strategy_sub = strategies.add_subparsers(dest="strategy_command")
    strategy_search = strategy_sub.add_parser("search", help="Cerca nel catalogo")
    strategy_search.add_argument("query", nargs="?", default="", help="Testo da cercare")
    strategy_search.add_argument("--category", default="", help="Filtra per categoria")
    strategy_show = strategy_sub.add_parser("show", help="Mostra spiegazione, workflow e comandi")
    strategy_show.add_argument("strategy_id", help="ID strategia")
    strategy_verify = strategy_sub.add_parser("verify", help="Verifica localmente prerequisiti e test non invasivi")
    strategy_verify.add_argument("strategy_id", help="ID strategia")

    symbolic = sub.add_parser("symbolic", help="Symbolic execution di un binario CTF con angr")
    symbolic.add_argument("binary", type=Path, help="Binario locale autorizzato da analizzare")
    symbolic.add_argument("--stdin-length", type=int, default=32, help="Numero di byte simbolici su stdin (1..256)")
    symbolic.add_argument("--find-text", default="Correct", help="Testo di successo da individuare su stdout")
    symbolic.add_argument("--find-address", type=lambda value: int(value, 0), help="Indirizzo di successo, es. 0x401234")
    symbolic.add_argument("--avoid", action="append", default=[], type=lambda value: int(value, 0), help="Indirizzo da evitare; ripetibile")
    symbolic.add_argument("--timeout", type=int, default=30, help="Timeout in secondi (1..300)")
    symbolic.add_argument("--max-steps", type=int, default=2000, help="Massimo numero di passi simbolici")
    symbolic.add_argument("--max-active", type=int, default=256, help="Massimo numero di stati attivi")

    smt = sub.add_parser("solve-smt", help="Risolvi un file SMT-LIB2 con Z3")
    smt.add_argument("file", type=Path, help="File .smt2/.smt")
    smt.add_argument("--timeout-ms", type=int, default=10000, help="Timeout solver in millisecondi")
    smt.add_argument("--models", type=int, default=1, help="Numero massimo di modelli da enumerare (1..20)")

    symbolic_doctor = sub.add_parser("symbolic-doctor", help="Verifica la presenza di Z3 e angr")

    serve = sub.add_parser("serve", help="Avvia la dashboard Web locale")
    serve.add_argument("--host", default="127.0.0.1", help="Host di bind (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8000, help="Porta HTTP (default: 8000)")
    serve.add_argument("--reload", action="store_true", help="Abilita reload per sviluppo")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "tui"
    if command == "doctor":
        _print_tools()
        return 0
    if command == "tui":
        return _interactive_tui(Path("runs"))
    if command == "analyze":
        try:
            _run_analysis(args.file, args.output_dir, extract_media=not args.no_media_extraction)
            return 0
        except Exception as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
    if command == "crypto":
        result = solve_text(args.text, max_depth=args.max_depth,
                            beam_width=max(8, min(args.beam_width, 160)),
                            max_states=max(100, min(args.max_states, 20000)))
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    if command == "source":
        try:
            result = analyze_source_bundle(args.files, max_seed_bytes=args.max_seed_bytes,
                                           max_seeds=max(1, args.max_seeds))
            rendered = json.dumps(result, indent=2, ensure_ascii=False)
            print(rendered)
            if args.output:
                args.output.expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
                args.output.expanduser().resolve().write_text(rendered, encoding="utf-8")
                print(f"\n[+] Report JSON: {args.output}")
            return 0 if not result.get("errors") else 1
        except Exception as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
    if command == "strategies":
        strategy_command = args.strategy_command or "search"
        if strategy_command == "search":
            items = search_strategies(getattr(args, "query", ""), getattr(args, "category", ""))
            print(json.dumps({"count": len(items), "items": items}, indent=2, ensure_ascii=False))
            return 0
        if strategy_command == "show":
            item = get_strategy(args.strategy_id)
            if item is None:
                print(f"Strategia non trovata: {args.strategy_id}", file=sys.stderr)
                return 2
            print(json.dumps(item, indent=2, ensure_ascii=False))
            return 0
        if strategy_command == "verify":
            try:
                result = verify_strategy(args.strategy_id)
            except KeyError:
                print(f"Strategia non trovata: {args.strategy_id}", file=sys.stderr)
                return 2
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "ready" else 1
    if command == "symbolic-doctor":
        inventory = symbolic_inventory()
        print(json.dumps(inventory, indent=2, ensure_ascii=False))
        return 0 if all(value["available"] for value in inventory.values()) else 1
    if command == "solve-smt":
        try:
            result = solve_smt2_file(args.file, timeout_ms=args.timeout_ms, max_models=args.models)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result.get("status") in ("sat", "unsat") else 1
        except Exception as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
    if command == "symbolic":
        try:
            result = angr_find_stdin(args.binary, stdin_length=args.stdin_length,
                                     find_text=args.find_text, find_address=args.find_address,
                                     avoid_addresses=args.avoid, timeout_seconds=args.timeout,
                                     max_steps=args.max_steps, max_active=args.max_active)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result.get("status") == "found" else 1
        except Exception as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
    if command == "serve":
        try:
            import uvicorn
        except ImportError:
            print("Installa le dipendenze Web con: pip install -e .", file=sys.stderr)
            return 2
        uvicorn.run("ctf_arsenal.web:app", host=args.host, port=args.port,
                    reload=args.reload, log_level="info")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
