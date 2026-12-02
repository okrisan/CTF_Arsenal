"""Deterministic, local-only digital-forensics analysis pipelines."""
from __future__ import annotations

import hashlib
import json
import math
import mimetypes
import re
import sqlite3
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .signatures import chunk_entropy, extract_strings, identify_signature, shannon_entropy_file
from .crypto_solver import solve_text_candidates
from .tools import display_command, run_tool, tool_inventory
from .source_analyzer import analyze_source_bundle

MAX_ANALYSIS_BYTES = 512 * 1024 * 1024
FLAG_RE = re.compile(
    r"(?i)(?<![A-Z0-9_])(?:flag|ctf|htb|picoctf|inctf|ductf|corctf|uiuctf|hackthebox|tryhackme)"
    r"\{[^}\r\n]{3,160}\}"
)


def _hash_file(path: Path) -> dict[str, str]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def _read_header(path: Path, amount: int = 8192) -> bytes:
    with path.open("rb") as handle:
        return handle.read(amount)


def _safe_archive_path(name: str) -> bool:
    candidate = PurePosixPath(name.replace("\\", "/"))
    return not candidate.is_absolute() and ".." not in candidate.parts


def _archive_inventory(path: Path, max_entries: int = 500) -> dict[str, Any]:
    """List archive metadata only. Never extract archive members."""
    suffix = path.suffix.lower()
    if zipfile.is_zipfile(path):
        entries = []
        warnings = []
        with zipfile.ZipFile(path, "r") as archive:
            for info in archive.infolist()[:max_entries]:
                safe = _safe_archive_path(info.filename)
                ratio = (info.file_size / max(1, info.compress_size)) if info.file_size else 1.0
                item = {
                    "name": info.filename,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "compression_ratio": round(ratio, 2),
                    "safe_relative_path": safe,
                }
                entries.append(item)
                if not safe:
                    warnings.append(f"Percorso non sicuro nell'archivio: {info.filename}")
                if ratio > 1000 and info.file_size > 10 * 1024 * 1024:
                    warnings.append(f"Possibile archivio bomb: {info.filename}")
        return {"format": "zip", "entries": entries, "entry_count": len(entries),
                "truncated": len(entries) >= max_entries, "warnings": warnings,
                "extraction_performed": False}

    if suffix in {".tar", ".tgz", ".tbz", ".tbz2", ".txz", ".tar.gz", ".tar.xz"}:
        entries, warnings = [], []
        try:
            with tarfile.open(path, "r:*") as archive:
                for member in archive:
                    if len(entries) >= max_entries:
                        break
                    safe = _safe_archive_path(member.name)
                    entries.append({"name": member.name, "size": member.size,
                                    "type": "dir" if member.isdir() else "file",
                                    "safe_relative_path": safe})
                    if not safe:
                        warnings.append(f"Percorso non sicuro nell'archivio: {member.name}")
                    if member.issym() or member.islnk():
                        warnings.append(f"Link presente nell'archivio: {member.name}")
        except (tarfile.TarError, OSError) as exc:
            warnings.append(f"Inventario TAR non riuscito: {exc}")
        return {"format": "tar", "entries": entries, "entry_count": len(entries),
                "truncated": len(entries) >= max_entries, "warnings": warnings,
                "extraction_performed": False}
    return {"format": suffix.lstrip(".") or "unknown", "entries": [],
            "entry_count": 0, "warnings": [], "extraction_performed": False}


def _scan_sqlite(path: Path) -> dict[str, Any]:
    # SQLite immutable + read-only URI: schema listing only, no user SQL.
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=3)
        try:
            rows = connection.execute(
                "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view') ORDER BY name LIMIT 300"
            ).fetchall()
            return {"tables": [{"name": r[0], "type": r[1], "schema": r[2]} for r in rows]}
        finally:
            connection.close()
    except sqlite3.Error as exc:
        return {"error": str(exc)}


def _save_text(artifacts_dir: Path, name: str, content: str) -> str:
    target = artifacts_dir / name
    target.write_text(content, encoding="utf-8", errors="replace")
    return str(target)


def _analyze_source_bundle_from_archive(path: Path, report: dict, workdir: Path) -> None:
    """Statically analyze Python sources and small output files inside a ZIP.

    Only safe relative regular files are copied to a generated workspace. No
    archive member is executed and no arbitrary archive path is written.
    """
    if path.suffix.lower() != ".zip":
        return
    bundle_dir = workdir / "artifacts" / "source_bundle"
    try:
        with zipfile.ZipFile(path, "r") as archive:
            members = [info for info in archive.infolist() if not info.is_dir()]
            selected = []
            total = 0
            for info in members[:500]:
                member_path = PurePosixPath(info.filename)
                if not _safe_archive_path(info.filename):
                    continue
                suffix = member_path.suffix.lower()
                if suffix not in {".py", ".pyw", ".pyi", ".txt", ".out", ".enc", ".cipher", ".bin", ".dat"}:
                    continue
                member_limit = 2 * 1024 * 1024 if suffix in {".py", ".pyw", ".pyi"} else 32 * 1024 * 1024
                if info.file_size < 1 or info.file_size > member_limit:
                    continue
                total += info.file_size
                if total > (64 * 1024 * 1024):
                    break
                selected.append(info)
            if not any(PurePosixPath(item.filename).suffix.lower() in {".py", ".pyw", ".pyi"} for item in selected):
                return
            bundle_dir.mkdir(parents=True, exist_ok=True)
            local_paths = []
            for index, info in enumerate(selected):
                suffix = PurePosixPath(info.filename).suffix.lower()
                target = bundle_dir / f"item_{index:03d}{suffix}"
                with archive.open(info, "r") as source, target.open("wb") as destination:
                    destination.write(source.read(32 * 1024 * 1024 + 1))
                local_paths.append(target)
        source_report = analyze_source_bundle(local_paths)
        source_report["archive"] = path.name
        report["source_analysis"] = source_report
        for finding in source_report.get("findings", []):
            report["findings"].append({
                "severity": finding.get("severity", "info"),
                "title": f"Source: {finding.get('title', 'Indicatore')} ({finding.get('source', 'sorgente')})",
                "detail": finding.get("detail", ""),
            })
        if source_report.get("solutions"):
            report["findings"].append({
                "severity": "high", "title": "Soluzione recuperata dal codice sorgente",
                "detail": f"Source-assisted cryptanalysis ha recuperato {len(source_report['solutions'])} soluzione/i. Consultare source_analysis per seed, chiave e pipeline inversa.",
            })
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        report.setdefault("findings", []).append({
            "severity": "warning", "title": "Source bundle non analizzato", "detail": str(exc)[:500]
        })


def _analyze_python_source(path: Path, report: dict) -> None:
    if path.suffix.lower() not in {".py", ".pyw", ".pyi"}:
        return
    try:
        source_report = analyze_source_bundle([path])
        report["source_analysis"] = source_report
        for finding in source_report.get("findings", []):
            report["findings"].append({
                "severity": finding.get("severity", "info"),
                "title": f"Source: {finding.get('title', 'Indicatore')}",
                "detail": finding.get("detail", ""),
            })
    except (OSError, ValueError) as exc:
        report.setdefault("findings", []).append({
            "severity": "warning", "title": "Analisi statica sorgente non riuscita", "detail": str(exc)[:500]
        })


def analyze_file(path: Path, workdir: Path, *, profile: str = "auto",
                 extract_media: bool = True, max_file_bytes: int = MAX_ANALYSIS_BYTES) -> dict[str, Any]:
    """Analyze one local challenge artifact and persist evidence/derived artifacts."""
    path = path.resolve(strict=True)
    workdir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = workdir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    size = path.stat().st_size
    if size > max_file_bytes:
        raise ValueError(f"File oltre il limite configurato: {size} byte > {max_file_bytes} byte")

    header = _read_header(path)
    signature_type, category = identify_signature(header, path.suffix)
    hashes = _hash_file(path)
    strings_result = extract_strings(path)
    entropy = shannon_entropy_file(path)

    report: dict[str, Any] = {
        "application": "CTF Arsenal",
        "version": "2.5.0",
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "deterministic-local-forensics",
        "llm_used": False,
        "network_calls": False,
        "profile": profile,
        "filename": path.name,
        "input_path": str(path),
        "size_bytes": size,
        "mime_guess": mimetypes.guess_type(path.name)[0] or "unknown",
        "signature_type": signature_type,
        "category": category,
        **hashes,
        "entropy": entropy,
        "chunk_entropy": chunk_entropy(path),
        "strings": strings_result,
        "tools": tool_inventory(),
        "commands_run": [],
        "suggested_commands": [],
        "findings": [],
        "artifacts": [],
        "next_steps": [],
    }

    if size == 0:
        report["findings"].append({"severity": "warning", "title": "File vuoto",
                                   "detail": "Il campione non contiene byte da analizzare."})

    # Generic read-only triage.
    file_result = _run(report, "file", ["-b", "--", path], workdir, timeout=10)
    if file_result and file_result.get("output"):
        report["file_utility_type"] = file_result["output"].strip()
    _run(report, "exiftool", ["-a", "-u", "-g1", path], workdir, timeout=20)
    _suggest_missing(report, "exiftool", ["-a", "-u", "-g1", path], "Installare ExifTool per ispezionare metadata e tag non standard.")
    _run(report, "binwalk", [path], workdir, timeout=35)
    _suggest_missing(report, "binwalk", [path], "Installare Binwalk per cercare firme e dati incorporati.")
    _suggest_missing(report, "file", ["-b", "--", path], "Installare file(1) per il riconoscimento del formato tramite magic database.")

    # Common trailing-data checks for known image formats.
    _check_trailing_data(path, category, report)

    if category == "image":
        _analyze_image(path, report, workdir, artifacts_dir, extract_media)
    elif category == "video":
        _analyze_video(path, report, workdir, artifacts_dir, extract_media)
    elif category in {"audio", "audio_video"}:
        _analyze_audio(path, report, workdir, artifacts_dir, extract_media)
    elif category == "pcap":
        _analyze_pcap(path, report, workdir)
    elif category == "archive":
        report["archive_inventory"] = _archive_inventory(path)
        for warning in report["archive_inventory"].get("warnings", []):
            report["findings"].append({"severity": "warning", "title": "Archivio da verificare", "detail": warning})
        entry_names = {item.get("name", "") for item in report["archive_inventory"].get("entries", [])}
        if "[Content_Types].xml" in entry_names and any(
            name.startswith(("word/", "xl/", "ppt/")) for name in entry_names
        ):
            report["office_container"] = True
            report["findings"].append({"severity": "info", "title": "Contenitore Office OOXML",
                                       "detail": "Il contenitore ZIP include componenti Word/Excel/PowerPoint; avvio analisi statica oletools se installati."})
            _analyze_office(path, report, workdir)
        _suggest(report, "7z", ["l", "-slt", path], "Elencare i metadati senza estrarre i contenuti.")
        _run(report, "7z", ["l", "-slt", path], workdir, timeout=25)
        _analyze_source_bundle_from_archive(path, report, workdir)
    elif category == "document" and signature_type.startswith("PDF"):
        _analyze_pdf(path, report, workdir, artifacts_dir)
    elif category == "office":
        _analyze_office(path, report, workdir)
    elif category == "database":
        report["database_inventory"] = _scan_sqlite(path)
        if report["database_inventory"].get("error"):
            report["findings"].append({"severity": "warning", "title": "Database non leggibile",
                                       "detail": report["database_inventory"]["error"]})
    elif category == "disk":
        _analyze_disk(path, report, workdir)
    elif category == "memory":
        _analyze_memory(path, report)
    elif category == "binary":
        _analyze_binary(path, report, workdir)
    else:
        _analyze_generic(path, report, workdir, artifacts_dir)

    _analyze_python_source(path, report)
    _analyze_crypto_candidates(path, report)
    _scan_flag_candidates(report)
    _add_entropy_finding(report)
    _build_next_steps(report)
    report["summary"] = {
        "category": category,
        "tools_run": len(report["commands_run"]),
        "findings": len(report["findings"]),
        "flag_candidates": len(report.get("flag_candidates", [])),
        "artifacts": len(report["artifacts"]),
        "crypto_solutions": len(report.get("crypto_analysis", {}).get("solutions", [])),
        "source_solutions": len(report.get("source_analysis", {}).get("solutions", [])),
    }
    return report


def _run(report: dict, tool: str, args: list, cwd: Path, *, timeout: int = 20) -> dict | None:
    if not report["tools"].get(tool, {}).get("available"):
        return None
    result = run_tool(tool, args, cwd=cwd, timeout=timeout)
    result["command"] = display_command(tool, args)
    report["commands_run"].append(result)
    if result.get("timed_out"):
        report["findings"].append({"severity": "warning", "title": f"Timeout: {tool}",
                                   "detail": result.get("error", "Tempo limite superato")})
    return result


def _suggest(report: dict, tool: str, args: list, reason: str) -> None:
    report["suggested_commands"].append({
        "tool": tool,
        "command": display_command(tool, args),
        "reason": reason,
        "available": report["tools"].get(tool, {}).get("available", False),
    })


def _suggest_missing(report: dict, tool: str, args: list, reason: str) -> None:
    if not report["tools"].get(tool, {}).get("available"):
        _suggest(report, tool, args, reason)


def _check_trailing_data(path: Path, category: str, report: dict) -> None:
    if category not in {"image", "video", "audio"}:
        return
    size = path.stat().st_size
    signature = report.get("signature_type", "")
    marker = None

    if signature.startswith("PNG"):
        # Walk PNG chunk headers without loading chunk data into memory.
        try:
            with path.open("rb") as handle:
                handle.seek(8)
                offset = 8
                chunks = 0
                while offset + 12 <= size and chunks < 100_000:
                    handle.seek(offset)
                    header = handle.read(8)
                    if len(header) != 8:
                        break
                    length = int.from_bytes(header[:4], "big")
                    chunk_type = header[4:8]
                    end = offset + 12 + length
                    if end > size:
                        break
                    if chunk_type == b"IEND":
                        marker = (end, "PNG IEND")
                        break
                    offset = end
                    chunks += 1
        except OSError:
            marker = None
    elif signature.startswith("JPEG"):
        # Scan in bounded blocks and keep the last EOI marker offset.
        last = -1
        overlap = b""
        position = 0
        with path.open("rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                combined = overlap + block
                search_from = 0
                while True:
                    found = combined.find(b"\xff\xd9", search_from)
                    if found < 0:
                        break
                    last = position - len(overlap) + found
                    search_from = found + 2
                overlap = combined[-1:]
                position += len(block)
        if last >= 0:
            marker = (last + 2, "JPEG EOI")

    if marker:
        offset, label = marker
        if offset < size:
            report["findings"].append({
                "severity": "high", "title": "Dati dopo la fine del formato",
                "detail": f"Rilevati {size - offset} byte dopo il marker {label} (offset {offset}). Possibile payload concatenato o dato nascosto.",
            })
            report["suggested_commands"].append({
                "tool": "dd", "available": True,
                "command": f"dd if={_quote(str(path))} of=trailing_data.bin bs=1 skip={offset} status=none",
                "reason": "Estrarre la coda in un file separato per analizzarla; il comando è solo suggerito, non eseguito automaticamente.",
            })


def _quote(value: str) -> str:
    import shlex
    return shlex.quote(value)


def _analyze_image(path: Path, report: dict, cwd: Path, artifacts: Path, extract: bool) -> None:
    report["findings"].append({"severity": "info", "title": "Pipeline immagini",
                               "detail": "Analisi statica di dimensioni e canali, estrazione LSB per canale, bit-plane 0/1, metadati, chunk e steganografia disponibile."})
    _run(report, "identify", ["-format", "%m %wx%h %[channels] %[colorspace] %[mean]\\n", path], cwd, timeout=15)
    signature = report.get("signature_type", "")
    _analyze_image_pixels(path, report, artifacts)
    if signature.startswith("PNG"):
        _run(report, "pngcheck", ["-vt", path], cwd, timeout=20)
        _suggest_missing(report, "pngcheck", ["-vt", path], "Installare pngcheck per verificare chunk e CRC PNG.")
        _run(report, "zsteg", ["-a", path], cwd, timeout=40)
        _suggest_missing(report, "zsteg", ["-a", path], "Installare zsteg per testare pattern LSB comuni in PNG/BMP.")
    if signature.startswith("JPEG") or signature.startswith("BMP"):
        # A blank passphrase prevents an interactive prompt; this does not brute-force passwords.
        _run(report, "steghide", ["info", "-sf", path, "-p", ""], cwd, timeout=12)
        _suggest_missing(report, "steghide", ["info", "-sf", path, "-p", ""], "Installare steghide per verificare la presenza di payload compatibili.")
    if report.get("image_analysis", {}).get("channels"):
        report["findings"].append({"severity": "info", "title": "Bit-plane e LSB generati",
                                   "detail": "Creati piani dei bit 0/1 e stream dei bit meno significativi per i canali; verificare i file derivati nel bundle."})
    _suggest_missing(report, "identify", ["-format", "%m %wx%h %[channels]", path], "Installare ImageMagick per leggere dettagli tecnici dell'immagine.")
    _suggest_missing(report, "tesseract", [path, "stdout", "--psm", "6"], "Installare Tesseract per OCR locale.")
    if extract and report["tools"].get("tesseract", {}).get("available"):
        result = _run(report, "tesseract", [path, "stdout", "--psm", "6"], cwd, timeout=30)
        if result and result.get("output", "").strip():
            target = _save_text(artifacts, "image_ocr.txt", result["output"])
            report["artifacts"].append({"type": "ocr_text", "path": target, "name": "image_ocr.txt"})


def _probe_media(path: Path, report: dict, cwd: Path) -> dict | None:
    result = _run(report, "ffprobe", ["-v", "error", "-show_format", "-show_streams", "-of", "json", path], cwd, timeout=30)
    if result and result.get("output"):
        try:
            parsed = json.loads(result["output"])
            report["media_probe"] = parsed
            return parsed
        except json.JSONDecodeError:
            report["media_probe_raw"] = result["output"]
    return None


def _analyze_video(path: Path, report: dict, cwd: Path, artifacts: Path, extract: bool) -> None:
    report["findings"].append({"severity": "info", "title": "Pipeline video",
                               "detail": "Probe dei flussi, estrazione limitata di frame e traccia audio; nessun contenuto viene riprodotto."})
    _probe_media(path, report, cwd)
    _suggest_missing(report, "ffprobe", ["-v", "error", "-show_format", "-show_streams", path], "Installare FFmpeg/FFprobe per identificare stream e codec.")
    _suggest_missing(report, "ffmpeg", ["-i", path, "-vf", "fps=1/10", "frames/frame_%03d.png"], "Installare FFmpeg per estrarre frame campionati.")
    _suggest_missing(report, "tesseract", ["frame.png", "stdout"], "Installare Tesseract per leggere testo nei frame estratti.")
    if not extract or not report["tools"].get("ffmpeg", {}).get("available"):
        return
    frames_dir = artifacts / "frames"
    frames_dir.mkdir(exist_ok=True)
    pattern = frames_dir / "frame_%03d.png"
    duration = None
    try:
        duration = float(report.get("media_probe", {}).get("format", {}).get("duration"))
    except (TypeError, ValueError):
        pass
    sample_window = min(duration, 120.0) if duration and duration > 0 else 120.0
    interval = max(1, min(10, math.ceil(sample_window / 12)))
    args = ["-nostdin", "-y", "-hide_banner", "-loglevel", "error", "-i", path,
            "-t", "120", "-vf", f"fps=1/{interval},scale=1280:-1", "-frames:v", "12", pattern]
    result = _run(report, "ffmpeg", args, cwd, timeout=90)
    frame_paths = sorted(frames_dir.glob("frame_*.png"))
    for frame in frame_paths:
        report["artifacts"].append({"type": "video_frame", "path": str(frame), "name": frame.name})
    _make_video_contact_sheet(frame_paths, report, artifacts)
    _extract_audio(path, report, cwd, artifacts)
    _ocr_frames(frame_paths[:8], report, cwd, artifacts)
    if result and result.get("ok") and frame_paths:
        report["findings"].append({"severity": "info", "title": "Frame estratti",
                                   "detail": f"Creati {len(frame_paths)} frame campionati (1 ogni 10 secondi, massimo 12) nei file di output."})


def _extract_audio(path: Path, report: dict, cwd: Path, artifacts: Path) -> None:
    if not report["tools"].get("ffmpeg", {}).get("available"):
        return
    audio_path = artifacts / "audio_track.wav"
    args = ["-nostdin", "-y", "-hide_banner", "-loglevel", "error", "-i", path,
            "-t", "120", "-vn", "-ac", "1", "-ar", "22050", "-c:a", "pcm_s16le", audio_path]
    result = _run(report, "ffmpeg", args, cwd, timeout=90)
    if result and result.get("ok") and audio_path.exists() and audio_path.stat().st_size:
        report["artifacts"].append({"type": "audio_track", "path": str(audio_path), "name": audio_path.name})
        _make_audio_spectrogram(audio_path, report, cwd, artifacts)


def _analyze_audio(path: Path, report: dict, cwd: Path, artifacts: Path, extract: bool) -> None:
    report["findings"].append({"severity": "info", "title": "Pipeline audio",
                               "detail": "Analisi dei metadati e conversione limitata in WAV per successive analisi offline."})
    _probe_media(path, report, cwd)
    _suggest_missing(report, "ffprobe", ["-v", "error", "-show_format", "-show_streams", path], "Installare FFprobe per ispezionare codec, stream e metadata.")
    _suggest_missing(report, "ffmpeg", ["-i", path, "-lavfi", "showspectrumpic=s=1600x900", "-frames:v", "1", "spectrogram.png"], "Installare FFmpeg per generare uno spettrogramma.")
    if extract:
        _extract_audio(path, report, cwd, artifacts)
    _suggest(report, "ffmpeg", ["-i", path, "-lavfi", "showspectrumpic=s=1600x900", "-frames:v", "1", "spectrogram.png"],
             "Generare uno spettrogramma da ispezionare per Morse, SSTV, DTMF o pattern visivi; non viene eseguito automaticamente.")



def _make_audio_spectrogram(audio_path: Path, report: dict, cwd: Path, artifacts: Path) -> None:
    if not report["tools"].get("ffmpeg", {}).get("available"):
        return
    image_path = artifacts / "audio_spectrogram.png"
    args = ["-nostdin", "-y", "-hide_banner", "-loglevel", "error", "-i", audio_path,
            "-lavfi", "showspectrumpic=s=1600x900:legend=disabled", "-frames:v", "1", image_path]
    result = _run(report, "ffmpeg", args, cwd, timeout=90)
    if result and result.get("ok") and image_path.exists():
        report["artifacts"].append({"type": "audio_spectrogram", "path": str(image_path), "name": image_path.name})


def _make_video_contact_sheet(frames: list[Path], report: dict, artifacts: Path) -> None:
    if not frames:
        return
    try:
        from PIL import Image, ImageChops, ImageDraw, ImageStat
        thumbs = []
        difference_scores = []
        previous = None
        for frame in frames:
            with Image.open(frame) as source:
                current = source.convert("RGB")
                current.thumbnail((320, 180))
                thumbs.append((frame.name, current.copy()))
                if previous is not None:
                    common_w = min(previous.width, current.width)
                    common_h = min(previous.height, current.height)
                    left = previous.resize((common_w, common_h))
                    right = current.resize((common_w, common_h))
                    diff = ImageChops.difference(left, right)
                    score = sum(ImageStat.Stat(diff).mean) / 3
                    difference_scores.append({"from": frames[len(difference_scores)].name,
                                              "to": frame.name, "mean_absolute_difference": round(score, 3)})
                previous = current.copy()
        columns = 3
        cell_w, cell_h, label_h = 320, 210, 25
        rows = (len(thumbs) + columns - 1) // columns
        sheet = Image.new("RGB", (columns * cell_w, rows * cell_h), (18, 26, 42))
        draw = ImageDraw.Draw(sheet)
        for index, (name, thumb) in enumerate(thumbs):
            x = (index % columns) * cell_w
            y = (index // columns) * cell_h
            sheet.paste(thumb, (x, y + label_h))
            draw.text((x + 5, y + 5), name, fill=(230, 238, 250))
        target = artifacts / "video_contact_sheet.jpg"
        sheet.save(target, quality=88)
        report["artifacts"].append({"type": "video_contact_sheet", "path": str(target), "name": target.name})
        report["frame_differences"] = difference_scores
        if difference_scores:
            report["frame_differences_top"] = sorted(difference_scores,
                key=lambda item: item["mean_absolute_difference"], reverse=True)[:5]
    except Exception as exc:
        report["findings"].append({"severity": "warning", "title": "Contact sheet non generato",
                                   "detail": f"Analisi dei frame saltata: {exc}"})


def _analyze_image_pixels(path: Path, report: dict, artifacts: Path) -> None:
    try:
        from PIL import Image, ImageStat
        Image.MAX_IMAGE_PIXELS = 10_000_000
        with Image.open(path) as source:
            width, height = source.size
            pixels = width * height
            if pixels > 10_000_000:
                report["findings"].append({"severity": "warning", "title": "Immagine troppo grande per bit-plane",
                                           "detail": f"{pixels} pixel: limite del modulo pixel impostato a 10 milioni. Metadata e tool esterni restano disponibili."})
                report["image_analysis"] = {"width": width, "height": height, "mode": source.mode,
                                             "pixel_count": pixels, "bitplanes_generated": False}
                return
            source.load()
            has_alpha = "A" in source.getbands() or "transparency" in source.info
            image = source.convert("RGBA" if has_alpha else "RGB")
            bands = image.getbands()
            analysis = {"width": width, "height": height, "mode": source.mode,
                        "normalized_mode": image.mode, "pixel_count": pixels,
                        "channels": {}, "bitplanes_generated": True}
            channel_labels = {"R": "red", "G": "green", "B": "blue", "A": "alpha"}
            for channel in bands:
                raw = image.getchannel(channel).tobytes()
                ones = sum(value & 1 for value in raw)
                total = len(raw)
                analysis["channels"][channel_labels.get(channel, channel)] = {
                    "lsb_zero_count": total - ones,
                    "lsb_one_count": ones,
                    "lsb_one_ratio": round(ones / max(1, total), 6),
                }
                # Visualize bit 0 and bit 1. Pixel values are expanded to 0/255.
                for bit in (0, 1):
                    plane_data = bytes(255 if ((value >> bit) & 1) else 0 for value in raw)
                    plane = Image.frombytes("L", image.size, plane_data)
                    plane_name = f"bitplane_{channel}_bit{bit}.png"
                    plane_path = artifacts / plane_name
                    plane.save(plane_path)
                    report["artifacts"].append({"type": "image_bitplane", "path": str(plane_path), "name": plane_name})
                # Pack channel LSBs MSB-first into bytes for strings/flag scanning.
                packed = bytearray((total + 7) // 8)
                for index, value in enumerate(raw):
                    if value & 1:
                        packed[index >> 3] |= 1 << (7 - (index & 7))
                stream_name = f"lsb_{channel.lower()}.bin"
                stream_path = artifacts / stream_name
                stream_path.write_bytes(packed)
                report["artifacts"].append({"type": "binary_lsb", "path": str(stream_path), "name": stream_name})
            report["image_analysis"] = analysis
    except Exception as exc:
        report["findings"].append({"severity": "warning", "title": "Analisi pixel non disponibile",
                                   "detail": f"Pillow non ha completato l'analisi: {exc}"})

def _ocr_frames(frames: list[Path], report: dict, cwd: Path, artifacts: Path) -> None:
    if not frames or not report["tools"].get("tesseract", {}).get("available"):
        return
    outputs = []
    for index, frame in enumerate(frames):
        result = _run(report, "tesseract", [frame, "stdout", "--psm", "6"], cwd, timeout=15)
        text = (result or {}).get("output", "").strip()
        if text:
            outputs.append(f"[{frame.name}]\n{text}")
    if outputs:
        target = _save_text(artifacts, "video_ocr.txt", "\n\n".join(outputs))
        report["artifacts"].append({"type": "ocr_text", "path": target, "name": "video_ocr.txt"})


def _analyze_pcap(path: Path, report: dict, cwd: Path) -> None:
    report["findings"].append({"severity": "info", "title": "Pipeline PCAP",
                               "detail": "Analisi offline del capture; risoluzione nomi e traffico di rete sono disabilitati."})
    _run(report, "tshark", ["-n", "-r", path, "-q", "-z", "io,phs"], cwd, timeout=45)
    _run(report, "tshark", ["-n", "-r", path, "-q", "-z", "conv,ip"], cwd, timeout=45)
    _run(report, "tshark", ["-n", "-r", path, "-T", "fields", "-e", "frame.number", "-e", "frame.time_relative",
                            "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "udp.dstport", "-c", "300"], cwd, timeout=45)
    _suggest(report, "tshark", ["-n", "-r", path, "-Y", "http", "-T", "fields", "-e", "http.host", "-e", "http.request.uri"],
             "Filtrare richieste HTTP nel capture, senza inviare pacchetti.")
    _suggest(report, "tshark", ["-n", "-r", path, "-Y", "dns", "-T", "fields", "-e", "dns.qry.name"],
             "Estrarre i nomi DNS osservati nel capture.")
    _suggest(report, "tshark", ["-n", "-r", path, "-Y", "tcp contains \"flag\""],
             "Cercare marker testuali nei segmenti TCP; adattare il filtro al contesto.")


def _analyze_pdf(path: Path, report: dict, cwd: Path, artifacts: Path) -> None:
    _run(report, "pdfinfo", [path], cwd, timeout=15)
    _suggest_missing(report, "pdfinfo", [path], "Installare Poppler per leggere metadati e struttura del PDF.")
    _run(report, "qpdf", ["--check", path], cwd, timeout=25)
    _suggest_missing(report, "qpdf", ["--check", path], "Installare qpdf per verificare la struttura del PDF.")
    _run(report, "pdfdetach", ["-list", path], cwd, timeout=20)
    _suggest_missing(report, "pdfdetach", ["-list", path], "Installare Poppler per inventariare gli allegati incorporati.")
    result = _run(report, "pdftotext", ["-layout", path, "-"], cwd, timeout=30)
    _suggest_missing(report, "pdftotext", ["-layout", path, "-"], "Installare Poppler per estrarre il testo del PDF.")
    if result and result.get("output"):
        target = _save_text(artifacts, "document_text.txt", result["output"])
        report["artifacts"].append({"type": "extracted_text", "path": target, "name": "document_text.txt"})
    if not report["tools"].get("pdftoppm", {}).get("available"):
        _suggest_missing(report, "pdftoppm", ["-f", "1", "-l", "4", "-png", "-scale-to", "1600", path, artifacts / "pdfpage"],
                         "Installare Poppler per renderizzare pagine PDF e sottoporle a OCR.")
    if report["tools"].get("pdftoppm", {}).get("available"):
        prefix = artifacts / "pdfpage"
        rendered = _run(report, "pdftoppm", ["-f", "1", "-l", "4", "-png", "-scale-to", "1600", path, prefix], cwd, timeout=60)
        page_paths = sorted(artifacts.glob("pdfpage-*.png"))[:4]
        for page in page_paths:
            report["artifacts"].append({"type": "pdf_page_image", "path": str(page), "name": page.name})
        if report["tools"].get("tesseract", {}).get("available") and page_paths:
            texts = []
            for page in page_paths:
                ocr = _run(report, "tesseract", [page, "stdout", "--psm", "6"], cwd, timeout=20)
                if ocr and ocr.get("output", "").strip():
                    texts.append(f"[{page.name}]\n{ocr['output']}")
            if texts:
                target = _save_text(artifacts, "pdf_ocr.txt", "\n\n".join(texts))
                report["artifacts"].append({"type": "ocr_text", "path": target, "name": "pdf_ocr.txt"})
    _suggest(report, "mutool", ["show", path, "trailer"], "Ispezionare trailer e struttura interna del PDF.")


def _analyze_office(path: Path, report: dict, cwd: Path) -> None:
    report["findings"].append({"severity": "info", "title": "Documento Office",
                               "detail": "Ispezione statica dei contenitori OLE/OOXML; macro e script non vengono eseguiti."})
    _run(report, "oleid", [path], cwd, timeout=25)
    _suggest_missing(report, "oleid", [path], "Installare oletools per identificare macro, indicatori e caratteristiche OLE.")
    _run(report, "olevba", [path], cwd, timeout=35)
    _suggest_missing(report, "olevba", [path], "Installare oletools per ispezionare il codice VBA senza eseguirlo.")
    _suggest(report, "7z", ["l", "-slt", path], "Elencare i componenti OOXML senza estrarli.")


def _analyze_disk(path: Path, report: dict, cwd: Path) -> None:
    report["findings"].append({"severity": "warning", "title": "Immagine disco",
                               "detail": "Eseguita solo enumerazione strutturale; nessun mount o modifica del filesystem."})
    _run(report, "ewfinfo", [path], cwd, timeout=25)
    _suggest_missing(report, "ewfinfo", [path], "Installare ewf-tools per leggere i metadati dei file E01/EWF.")
    _run(report, "mmls", [path], cwd, timeout=30)
    _suggest_missing(report, "mmls", [path], "Installare Sleuth Kit per identificare le partizioni.")
    _run(report, "fsstat", [path], cwd, timeout=30)
    _suggest_missing(report, "fsstat", [path], "Installare Sleuth Kit per identificare il filesystem.")
    _suggest(report, "fls", ["-r", "-p", path], "Elencare file e directory con Sleuth Kit dopo aver identificato la partizione corretta.")


def _analyze_memory(path: Path, report: dict) -> None:
    report["findings"].append({"severity": "info", "title": "Memory dump",
                               "detail": "Volatility non viene avviato automaticamente: alcune configurazioni tentano di scaricare symbol tables. Scegliere una symbol table locale per mantenere l'analisi offline."})
    tool_path = report["tools"].get("volatility", {}).get("path") or "vol"
    available = report["tools"].get("volatility", {}).get("available", False)
    report["suggested_commands"].append({
        "tool": "volatility", "available": available,
        "command": f"{_quote(str(tool_path))} -f {_quote(str(path))} windows.info",
        "reason": "Eseguire dopo aver configurato symbol tables locali e disabilitato ogni download.",
    })
    report["suggested_commands"].append({
        "tool": "volatility", "available": available,
        "command": f"{_quote(str(tool_path))} -f {_quote(str(path))} linux.banner",
        "reason": "Alternativa per dump Linux, sempre con simboli locali preconfigurati.",
    })


def _analyze_binary(path: Path, report: dict, cwd: Path) -> None:
    _run(report, "readelf", ["-h", "-l", "-S", path], cwd, timeout=20)
    _suggest_missing(report, "readelf", ["-h", "-l", "-S", path], "Installare binutils per analizzare header, segmenti e sezioni ELF.")
    _run(report, "objdump", ["-x", path], cwd, timeout=25)
    _suggest_missing(report, "objdump", ["-x", path], "Installare binutils per esaminare le informazioni statiche del binario.")
    report["findings"].append({"severity": "warning", "title": "File eseguibile o oggetto",
                               "detail": "Analisi statica soltanto; il file non viene mai lanciato."})


def _analyze_generic(path: Path, report: dict, cwd: Path, artifacts: Path) -> None:
    _run(report, "strings", ["-a", "-n", "5", "-t", "x", path], cwd, timeout=20, )
    _run(report, "xxd", ["-g", "1", "-l", "512", path], cwd, timeout=10)
    report["findings"].append({"severity": "info", "title": "Analisi generica",
                               "detail": "Tipo non classificato con certezza. Usare header, entropy, strings e risultati binwalk come indizi, non come prova."})
    _suggest(report, "foremost", ["-i", path, "-o", artifacts / "carved"],
             "Carving di file incorporati. Non eseguito automaticamente: usare una directory dedicata e controllare il contenuto prodotto.")


def _analyze_crypto_candidates(path: Path, report: dict) -> None:
    """Try deterministic single ciphers and bounded multi-stage compositions."""
    sources: list[tuple[str, str]] = []
    # Plain text input is useful even when strings(1) split it into many runs.
    try:
        if path.stat().st_size <= 4096:
            raw = path.read_bytes()
            decoded = raw.decode("utf-8-sig", "strict")
            if decoded.strip() and sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) / max(1, len(decoded)) >= 0.8:
                sources.append(("contenuto_file", decoded))
    except (OSError, UnicodeDecodeError):
        pass

    for item in report.get("strings", {}).get("items", []):
        text = item.get("text", "")
        if len(text.strip()) >= 8:
            sources.append((f"stringa_offset_0x{item.get('offset', 0):x}", text))

    if not sources:
        return
    result = solve_text_candidates(
        sources,
        max_inputs=8,
        max_depth=4,
        beam_width=40,
        max_states=3200,
    )
    report["crypto_analysis"] = result
    if result.get("solutions"):
        report["findings"].append({
            "severity": "high",
            "title": "Possibile soluzione crypto trovata",
            "detail": (
                f"Il solver deterministico ha trovato {len(result['solutions'])} flag candidate "
                f"tramite combinazioni di cifrari/encoding. Consultare crypto_analysis per la "
                "sequenza completa e verificare la flag con la challenge."
            ),
        })
    elif result.get("flag_hypotheses"):
        report["findings"].append({
            "severity": "warning",
            "title": "Ipotesi crypto basate su prefisso noto",
            "detail": (
                f"Generate {len(result['flag_hypotheses'])} ipotesi assumendo un prefisso noto "
                "(known-plaintext). Non sono flag risolte: richiedono riscontro indipendente."
            ),
        })
    elif result.get("inputs_examined"):
        report["findings"].append({
            "severity": "info",
            "title": "Ricerca crypto composta eseguita",
            "detail": (
                f"Provate {result['compositions_tested']} trasformazioni su "
                f"{result['inputs_examined']} input testuali, includendo sequenze fino a "
                f"{result['max_depth']} passaggi. Nessuna flag candidata verificabile trovata."
            ),
        })

def _scan_flag_candidates(report: dict) -> None:
    corpus = []
    for item in report.get("strings", {}).get("items", []):
        corpus.append(item.get("text", ""))
    for run in report.get("commands_run", []):
        corpus.append(run.get("output", ""))
    for solution in report.get("crypto_analysis", {}).get("solutions", []):
        corpus.append(solution.get("flag", ""))
    for solution in report.get("source_analysis", {}).get("solutions", []):
        corpus.extend(solution.get("flags", []))
        corpus.append(solution.get("plaintext", ""))
    for artifact in report.get("artifacts", []):
        if artifact.get("type") in {"ocr_text", "extracted_text"}:
            try:
                corpus.append(Path(artifact["path"]).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
        elif artifact.get("type") == "binary_lsb":
            try:
                binary_strings = extract_strings(Path(artifact["path"]), minimum=4, max_items=100, max_scan_mb=16)
                corpus.extend(item.get("text", "") for item in binary_strings["items"])
            except OSError:
                pass
    candidates = []
    seen = set()
    for text in corpus:
        for candidate in FLAG_RE.findall(text or ""):
            if candidate not in seen:
                seen.add(candidate)
                candidates.append(candidate)
    report["flag_candidates"] = candidates
    if candidates:
        report["findings"].append({"severity": "high", "title": "Possibili flag rilevate",
                                   "detail": f"Trovati {len(candidates)} candidati. Verificarli nel contesto della challenge: un match regex non dimostra che siano validi."})


def _add_entropy_finding(report: dict) -> None:
    value = report["entropy"]
    if value >= 7.5 and report["size_bytes"] >= 128:
        report["findings"].append({"severity": "info", "title": "Entropia globale elevata",
                                   "detail": f"Entropia {value}/8: compatibile con compressione, cifratura o dati casuali; da sola non identifica la causa."})
    elif value <= 1.0 and report["size_bytes"] >= 128:
        report["findings"].append({"severity": "info", "title": "Entropia globale bassa",
                                   "detail": f"Entropia {value}/8: file molto ripetitivo o sparso; valutare padding, aree vuote e dati strutturati."})


def _build_next_steps(report: dict) -> None:
    category = report["category"]
    steps = {
        "image": ["Confrontare dimensioni, palette, alpha e metadati con la traccia della challenge.",
                  "Ispezionare il risultato zsteg/steghide e verificare eventuali dati dopo il marker finale.",
                  "Provare bit-plane/channel analysis su una copia se gli indizi suggeriscono LSB."],
        "video": ["Ispezionare i frame generati e l'OCR; aumentare la frequenza solo se necessario.",
                  "Analizzare la traccia audio estratta con spettrogramma e strumenti audio offline.",
                  "Confrontare keyframe, frame consecutivi e metadati dei flussi."],
        "audio": ["Esaminare audio_track.wav e generare uno spettrogramma.",
                  "Verificare Morse, DTMF, SSTV, spettro invertito o canali separati se coerente con gli indizi."],
        "pcap": ["Esaminare protocolli, conversazioni, DNS e richieste HTTP nel report tshark.",
                 "Seguire stream selezionati e ricostruire oggetti solo in un workspace dedicato."],
        "archive": ["Valutare entry sospette, percorsi relativi, rapporti di compressione e file annidati.",
                    "Estrarre solo copie verificate in una directory isolata; non eseguire contenuti."],
        "document": ["Esaminare testo, metadata, allegati e oggetti incorporati.",
                     "Per PDF, confrontare struttura, trailer, oggetti e revisioni incrementali."],
        "office": ["Esaminare output olevba/oleid per macro, URL, indicatori e stream incorporati.",
                   "Non abilitare macro e non aprire il documento con applicazioni che eseguono contenuti."],
        "disk": ["Identificare le partizioni con mmls prima di puntare fls/fsstat a offset specifici.",
                 "Lavorare su copia forense e non montare l'immagine in scrittura."],
        "memory": ["Determinare OS/architettura e configurare symbol tables locali per Volatility.",
                   "Eseguire plugin mirati (processi, moduli, connessioni, file handle) dopo la fase di identificazione."],
        "binary": ["Esaminare header, sezioni, import, simboli e stringhe senza eseguire il binario.",
                   "Confrontare timestamp e metadati con gli indizi della challenge."],
        "database": ["Esaminare schema, nomi delle tabelle, viste e metadati; interrogare una copia read-only."],
        "unknown": ["Verificare file type e firma iniziale; non fidarsi dell'estensione.",
                    "Valutare carving e strumenti specifici soltanto dopo aver ristretto il formato."],
    }
    report["next_steps"] = steps.get(category, steps["unknown"])
    report["next_steps"].append("Verificare ogni candidato con un riscontro indipendente e conservare hash e comandi per la riproducibilità.")
