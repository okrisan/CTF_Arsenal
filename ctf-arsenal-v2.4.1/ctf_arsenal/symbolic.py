"""Optional deterministic symbolic analysis integrations (angr and Z3).

No uploaded source file is imported or executed. angr analyzes native binaries
inside its own VEX-based emulation engine; the optional job runs in a child
process with a hard wall-clock timeout. SMT-LIB files are parsed by Z3.
"""
from __future__ import annotations

import multiprocessing as mp
import importlib.util
from importlib.metadata import PackageNotFoundError, version as package_version
import time
from pathlib import Path
from typing import Any

MAX_SMT_BYTES = 2 * 1024 * 1024


def symbolic_inventory() -> dict[str, dict[str, Any]]:
    """Check optional packages without importing their heavy runtime modules."""
    inventory: dict[str, dict[str, Any]] = {}
    distributions = {"z3": "z3-solver", "angr": "angr"}
    for module, label in (("z3", "Z3 constraint solver"), ("angr", "angr symbolic execution")):
        try:
            spec = importlib.util.find_spec(module)
            if spec is None:
                raise ModuleNotFoundError(f"No module named {module!r}")
            try:
                version_value = package_version(distributions[module])
            except PackageNotFoundError:
                version_value = "installed (version unknown)"
            inventory[module] = {"available": True, "version": str(version_value), "label": label}
        except (ImportError, ModuleNotFoundError, ValueError) as exc:
            inventory[module] = {"available": False, "version": None, "label": label,
                                 "install_hint": "pip install -e '.[symbolic]'", "reason": str(exc)[:240]}
    return inventory


def solve_smt2_file(path: str | Path, *, timeout_ms: int = 10_000,
                    max_models: int = 1) -> dict[str, Any]:
    """Solve a bounded SMT-LIB2 file and optionally enumerate a few models."""
    source = Path(path).expanduser().resolve(strict=True)
    if not source.is_file() or source.suffix.lower() not in {".smt2", ".smt"}:
        raise ValueError("Il file deve essere un file regolare .smt2/.smt")
    size = source.stat().st_size
    if size > MAX_SMT_BYTES:
        raise ValueError(f"SMT-LIB troppo grande: limite {MAX_SMT_BYTES} byte")
    timeout_ms = max(100, min(int(timeout_ms), 120_000))
    max_models = max(1, min(int(max_models), 20))
    try:
        import z3  # type: ignore
    except ImportError as exc:
        return {"status": "dependency_missing", "solver": "z3", "install_hint": "pip install -e '.[symbolic]'"}

    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    try:
        solver.from_file(str(source))
    except Exception as exc:
        raise ValueError(f"SMT-LIB non valido: {exc}") from exc

    models: list[dict[str, str]] = []
    status = "unknown"
    reason_unknown = None
    for _ in range(max_models):
        result = solver.check()
        status = str(result)
        if result == z3.unsat:
            status = "unsat"
            break
        if result == z3.unknown:
            status = "unknown"
            reason_unknown = solver.reason_unknown()
            break
        model = solver.model()
        rendered = {str(decl): str(model[decl]) for decl in model.decls()}
        models.append(rendered)
        declarations = list(model.decls())
        if not declarations:
            break
        differences = []
        for declaration in declarations:
            if declaration.arity() != 0:
                continue
            variable = declaration()
            value = model[declaration]
            differences.append(variable != value)
        solver.add(z3.Or(differences))
    return {
        "status": status,
        "solver": "Z3",
        "file": source.name,
        "size_bytes": size,
        "models_found": len(models),
        "models": models,
        "reason_unknown": reason_unknown,
        "timeout_ms": timeout_ms,
        "llm_used": False,
    }


def _angr_worker(conn: Any, binary_path: str, stdin_length: int, find_text: str | None,
                 find_address: int | None, avoid_addresses: list[int], max_steps: int,
                 max_active: int) -> None:
    """Child-process worker. It never invokes the binary as a host executable."""
    try:
        import angr  # type: ignore
        import claripy  # type: ignore

        path = Path(binary_path)
        project = angr.Project(str(path), auto_load_libs=False, main_opts={"auto_load_libs": False})
        symbolic_stdin = claripy.BVS("ctf_arsenal_stdin", stdin_length * 8)
        # A fixed-size symbolic SimFile is appropriate for common stdin crackmes.
        stdin_file = angr.SimFile("/dev/stdin", content=symbolic_stdin)
        state = project.factory.full_init_state(args=[str(path)], stdin=stdin_file)
        # Printable input is the useful default for common password/flag checkers.
        for index in range(stdin_length):
            byte = symbolic_stdin.get_byte(index)
            state.solver.add(byte >= 0x20, byte <= 0x7e)

        simgr = project.factory.simgr(state)
        avoid_set = set(avoid_addresses)
        steps = 0
        pruned_states = 0

        def is_found(candidate: Any) -> bool:
            if find_address is not None:
                return candidate.addr == find_address
            if find_text:
                try:
                    return find_text.encode("utf-8") in candidate.posix.dumps(1)
                except Exception:
                    return False
            return False

        def is_avoided(candidate: Any) -> bool:
            return candidate.addr in avoid_set

        while simgr.active and steps < max_steps and not simgr.found:
            simgr.move(from_stash="active", to_stash="found", filter_func=is_found)
            if simgr.found:
                break
            simgr.move(from_stash="active", to_stash="avoid", filter_func=is_avoided)
            if not simgr.active:
                break
            if len(simgr.active) > max_active:
                # Keep the first states in deterministic manager order and report pruning.
                pruned_states += len(simgr.active) - max_active
                simgr.stashes["active"] = simgr.active[:max_active]
            simgr.step()
            steps += 1

        if simgr.found:
            found = simgr.found[0]
            recovered = found.solver.eval(symbolic_stdin, cast_to=bytes)
            stdout = found.posix.dumps(1)
            conn.send({"status": "found", "binary": path.name,
                       "stdin_candidate": recovered.decode("ascii", "replace").rstrip("\x00"),
                       "stdin_hex": recovered.hex(), "stdout": stdout.decode("utf-8", "replace")[:4000],
                       "address": hex(found.addr), "steps": steps, "pruned_states": pruned_states,
                       "angr_version": getattr(angr, "__version__", "unknown"),
                       "execution_model": "angr VEX symbolic emulation; native binary not launched"})
        else:
            conn.send({"status": "not_found", "binary": path.name, "steps": steps,
                       "active_states": len(simgr.active), "deadended_states": len(simgr.deadended),
                       "avoided_states": len(simgr.avoid), "pruned_states": pruned_states,
                       "limit_reached": bool(simgr.active and steps >= max_steps),
                       "reason": "Nessuno stato ha raggiunto il criterio di successo entro i limiti impostati."})
    except BaseException as exc:
        try:
            conn.send({"status": "error", "error": f"{type(exc).__name__}: {exc}"[:1200]})
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def angr_find_stdin(binary: str | Path, *, stdin_length: int = 32,
                    find_text: str | None = "Correct", find_address: int | None = None,
                    avoid_addresses: list[int] | None = None, timeout_seconds: int = 30,
                    max_steps: int = 2_000, max_active: int = 256) -> dict[str, Any]:
    """Use angr to search a bounded symbolic stdin for a success state/output.

    The native target is not launched. Work is isolated in a child process and
    terminated after timeout_seconds. Only local, authorized CTF binaries should
    be analyzed. This is symbolic analysis, not a general malware sandbox.
    """
    path = Path(binary).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("Il target deve essere un file regolare")
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Il binario supera il limite di 128 MiB")
    stdin_length = max(1, min(int(stdin_length), 256))
    timeout_seconds = max(1, min(int(timeout_seconds), 300))
    max_steps = max(1, min(int(max_steps), 100_000))
    max_active = max(8, min(int(max_active), 4096))
    avoid = [int(value) for value in (avoid_addresses or [])][:32]
    if find_address is not None and find_address < 0:
        raise ValueError("find_address non può essere negativo")
    if find_text is not None and len(find_text) > 256:
        raise ValueError("find_text non può superare 256 caratteri")

    inventory = symbolic_inventory()
    if not inventory.get("angr", {}).get("available"):
        return {"status": "dependency_missing", "solver": "angr",
                "install_hint": "pip install -e '.[symbolic]'", "inventory": inventory}

    # Spawn a clean child rather than forking a potentially multi-threaded Web server.
    context = mp.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    process = context.Process(target=_angr_worker, args=(
        child, str(path), stdin_length, find_text, find_address, avoid,
        max_steps, max_active
    ), daemon=True)
    start = time.monotonic()
    process.start()
    child.close()
    try:
        if parent.poll(timeout_seconds):
            try:
                result = parent.recv()
            except EOFError:
                result = {"status": "error", "binary": path.name,
                          "reason": "Il worker angr è terminato senza restituire un report."}
        else:
            process.terminate()
            result = {"status": "timeout", "binary": path.name,
                      "timeout_seconds": timeout_seconds,
                      "reason": "Tempo massimo raggiunto; aumenta il limite solo per challenge fidate."}
    finally:
        process.join(timeout=2)
        if process.is_alive():
            process.kill()
            process.join(timeout=1)
        parent.close()
    result["elapsed_seconds"] = round(time.monotonic() - start, 3)
    result["llm_used"] = False
    return result
