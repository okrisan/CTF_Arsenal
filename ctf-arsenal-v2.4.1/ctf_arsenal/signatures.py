"""Deterministic file signatures and small static helpers."""
from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image"),
    (b"\xff\xd8\xff", "JPEG image", "image"),
    (b"GIF87a", "GIF image", "image"),
    (b"GIF89a", "GIF image", "image"),
    (b"BM", "BMP image", "image"),
    (b"II*\x00", "TIFF image (little endian)", "image"),
    (b"MM\x00*", "TIFF image (big endian)", "image"),
    (b"%PDF-", "PDF document", "document"),
    (b"PK\x03\x04", "ZIP archive", "archive"),
    (b"PK\x05\x06", "ZIP archive (empty)", "archive"),
    (b"\x1f\x8b", "GZIP archive", "archive"),
    (b"Rar!\x1a\x07\x01\x00", "RAR5 archive", "archive"),
    (b"Rar!\x1a\x07", "RAR archive", "archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive"),
    (b"BZh", "BZIP2 archive", "archive"),
    (b"\xfd7zXZ\x00", "XZ archive", "archive"),
    (b"(\xb5/\xfd", "Zstandard data", "archive"),
    (b"SQLite format 3\x00", "SQLite database", "database"),
    (b"\x7fELF", "ELF executable/object", "binary"),
    (b"MZ", "DOS/Windows PE candidate", "binary"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (little endian, microsecond)", "pcap"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (big endian, microsecond)", "pcap"),
    (b"\x4d\x3c\xb2\xa1", "PCAP capture (little endian, nanosecond)", "pcap"),
    (b"\xa1\xb2\x3c\x4d", "PCAP capture (big endian, nanosecond)", "pcap"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture", "pcap"),
    (b"\x1a\x45\xdf\xa3", "Matroska/WebM video", "video"),
    (b"fLaC", "FLAC audio", "audio"),
    (b"OggS", "Ogg media container", "audio_video"),
    (b"RIFF", "RIFF container (WAV/AVI/WebP)", "audio_video"),
    (b"\x00\x00\x01\xba", "MPEG program stream candidate", "video"),
    (b"\x00\x00\x01\xb3", "MPEG video candidate", "video"),
)


def identify_signature(header: bytes, suffix: str = "") -> tuple[str, str]:
    for signature, description, category in SIGNATURES:
        if header.startswith(signature):
            if description.startswith("RIFF"):
                if header[8:12] == b"WAVE":
                    return "WAV audio", "audio"
                if header[8:12] == b"AVI ":
                    return "AVI video", "video"
                if header[8:12] == b"WEBP":
                    return "WebP image", "image"
            return description, category
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return "ISO Base Media (MP4/MOV) video", "video"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return "TAR archive", "archive"
    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OLE compound document", "office"
    suffix_map = {
        ".png": ("PNG image (extension fallback)", "image"),
        ".jpg": ("JPEG image (extension fallback)", "image"),
        ".jpeg": ("JPEG image (extension fallback)", "image"),
        ".bmp": ("BMP image (extension fallback)", "image"),
        ".gif": ("GIF image (extension fallback)", "image"),
        ".webp": ("WebP image (extension fallback)", "image"),
        ".tif": ("TIFF image (extension fallback)", "image"),
        ".tiff": ("TIFF image (extension fallback)", "image"),
        ".mp4": ("MP4 video (extension fallback)", "video"),
        ".mov": ("MOV video (extension fallback)", "video"),
        ".mkv": ("Matroska video (extension fallback)", "video"),
        ".avi": ("AVI video (extension fallback)", "video"),
        ".wav": ("WAV audio (extension fallback)", "audio"),
        ".mp3": ("MP3 audio (extension fallback)", "audio"),
        ".flac": ("FLAC audio (extension fallback)", "audio"),
        ".pdf": ("PDF document (extension fallback)", "document"),
        ".pcap": ("PCAP capture (extension fallback)", "pcap"),
        ".pcapng": ("PCAPNG capture (extension fallback)", "pcap"),
        ".dd": ("Raw disk image (extension fallback)", "disk"),
        ".img": ("Disk image candidate (extension fallback)", "disk"),
        ".raw": ("Raw forensic image candidate", "disk"),
        ".e01": ("Expert Witness forensic image", "disk"),
        ".mem": ("Memory dump candidate", "memory"),
        ".dmp": ("Memory dump candidate", "memory"),
        ".dump": ("Memory dump candidate", "memory"),
        ".sqlite": ("SQLite database candidate", "database"),
        ".db": ("Database candidate", "database"),
        ".doc": ("OLE compound document candidate", "office"),
        ".xls": ("OLE compound document candidate", "office"),
        ".ppt": ("OLE compound document candidate", "office"),
        ".docx": ("OOXML ZIP document", "office"),
        ".xlsx": ("OOXML ZIP spreadsheet", "office"),
        ".pptx": ("OOXML ZIP presentation", "office"),
    }
    return suffix_map.get(suffix.lower(), ("Unknown / raw data", "unknown"))


def shannon_entropy_file(path: Path, chunk_size: int = 1024 * 1024) -> float:
    counts = Counter()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 5)


def chunk_entropy(path: Path, block_size: int = 64 * 1024, limit: int = 256) -> list[dict]:
    result = []
    with path.open("rb") as handle:
        index = 0
        while index < limit:
            chunk = handle.read(block_size)
            if not chunk:
                break
            counts = Counter(chunk)
            n = len(chunk)
            value = -sum((c / n) * math.log2(c / n) for c in counts.values()) if n else 0
            result.append({"offset": index * block_size, "length": n, "entropy": round(value, 4)})
            index += 1
    return result


def extract_strings(path: Path, minimum: int = 5, max_items: int = 250, max_scan_mb: int = 128) -> dict:
    """Extract common ASCII and UTF-16LE printable runs from a bounded prefix."""
    import re
    max_bytes = max_scan_mb * 1024 * 1024
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated_scan = len(data) > max_bytes
    data = data[:max_bytes]
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(minimum).encode() + rb",}")
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(minimum).encode() + rb",}")
    found = []
    for match in ascii_re.finditer(data):
        found.append({"encoding": "ascii", "offset": match.start(), "text": match.group().decode("ascii", "replace")})
        if len(found) >= max_items:
            break
    if len(found) < max_items:
        for match in utf16_re.finditer(data):
            found.append({"encoding": "utf-16le", "offset": match.start(), "text": match.group().decode("utf-16le", "replace")})
            if len(found) >= max_items:
                break
    found.sort(key=lambda item: item["offset"])
    return {"items": found[:max_items], "truncated_scan": truncated_scan, "scanned_bytes": len(data)}
