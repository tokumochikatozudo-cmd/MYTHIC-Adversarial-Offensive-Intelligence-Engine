"""Bounded deterministic analysis of common offline CTF text encodings.

This module only transforms bytes already preserved by MYTHIC intake. It does
not access the network, execute supplied data, write decoded files, or infer a
verified challenge result. Every output is a source-bound decoding hypothesis
that the enclosing static-analysis report independently reproduces.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import string
from collections import deque
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote_to_bytes

MAX_SOURCE_BYTES = 64 * 1024
MAX_LINE_BYTES = 8 * 1024
MAX_LINES = 96
MAX_SEGMENTS = 160
MAX_DECODE_OPERATIONS = 320
MAX_PIPELINE_DEPTH = 2
MAX_HYPOTHESES = 16
MAX_OUTPUT_BYTES = 8 * 1024
MIN_ENCODED_CHARS = 8
ENCODING_ENGINE_VERSION = 1

_BASE64_TOKEN = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8,8192}={0,2}(?![A-Za-z0-9+/=])")
_HEX_TOKEN = re.compile(rb"(?<![A-Fa-f0-9])[A-Fa-f0-9]{8,8192}(?![A-Fa-f0-9])")
_PERCENT_TOKEN = re.compile(rb"(?:%[0-9A-Fa-f]{2}){2,2730}")
_BINARY_TOKEN = re.compile(rb"(?<![01])[01]{8}(?:[\s,|]+[01]{8}){0,511}(?![01])")
_MORSE_LINE = re.compile(r"^[.\-/\s|]{8,8192}$")
_FLAG_LIKE = re.compile(rb"(?i)(?:HTB|FLAG|CTF)\{[^}\r\n\x00]{1,160}\}")
_FLAG_LIKE_TEXT = re.compile(r"(?i)(?:HTB|FLAG|CTF)\{[^}\r\n\x00]{1,160}\}")
_SECRET_NAME = (
    r"api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passwd|secret"
)
_SECRET_TEXT_QUOTED = re.compile(
    rf"(?i)\b({_SECRET_NAME})\b(\s*[:=]\s*)(['\"])(.*?)\3"
)
_SECRET_TEXT_UNQUOTED = re.compile(
    rf"(?i)\b({_SECRET_NAME})\b(\s*[:=]\s*)(?!['\"])([^\s,;]{{1,160}})"
)
_WORD_RE = re.compile(r"[a-z]{2,}", re.IGNORECASE)
_ENGLISH_MARKERS = frozenset(
    {
        "the", "and", "you", "your", "this", "that", "with", "from", "have",
        "hello", "world", "message", "text", "key", "flag", "secret", "password",
        "admin", "user", "decode", "encoded", "cipher", "ciphertext", "plaintext",
        "challenge", "input", "output", "answer", "correct", "wrong", "try", "again",
        "found", "look", "read", "open", "door", "success", "failed", "welcome",
    }
)
_MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".",
    "--..--": ",", "..--..": "?", "-.-.--": "!", "-..-.": "/",
    "-.--.": "(", "-.--.-": ")", ".-...": "&", "---...": ":",
    "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-",
    "..--.-": "_", ".-..-.": '"', "...-..-": "$", ".--.-.": "@",
}


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _redact(value: str) -> str:
    value = _SECRET_TEXT_QUOTED.sub(r"\1\2\3[REDACTED]\3", value)
    value = _SECRET_TEXT_UNQUOTED.sub(r"\1\2[REDACTED]", value)
    return _FLAG_LIKE_TEXT.sub(
        "[flag-like decoded text omitted; no remote challenge verification]", value
    )


def _candidate_quality(raw: bytes) -> tuple[bool, int, str, str | None]:
    if not raw or len(raw) > MAX_OUTPUT_BYTES:
        return False, 0, "binary_or_out_of_bounds", None
    if _FLAG_LIKE.search(raw):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", "replace")
        return True, 100, "flag_like_text_redacted", _redact(text)[:200]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, 0, "not_utf8_text", None
    if not text or "\x00" in text:
        return False, 0, "binary_or_empty", None
    printable = sum(
        character in string.printable or character in "\u00a0\u2000\u2001\u2002\u2003\u2009\u202f\u3000"
        for character in text
    )
    ratio = printable / max(1, len(text))
    words = {word.casefold() for word in _WORD_RE.findall(text)}
    markers = words & _ENGLISH_MARKERS
    if ratio < 0.94 or len(words) < 2 or len(markers) < 1:
        return False, 0, "readability_threshold_not_met", None
    score = int(ratio * 40) + min(8, len(markers)) * 8 + min(6, len(words))
    confidence = "high" if len(markers) >= 3 or score >= 90 else "medium"
    return True, score, f"readable_text_{confidence}_confidence", _redact(text)[:200]


def _decode_base64(raw: bytes) -> bytes | None:
    value = re.sub(rb"\s+", b"", raw)
    if len(value) < MIN_ENCODED_CHARS or not re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", value):
        return None
    if len(value.rstrip(b"=")) % 4 == 1:
        return None
    padded = value + b"=" * ((-len(value)) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return decoded if base64.b64encode(decoded).rstrip(b"=") == value.rstrip(b"=") else None


def _decode_base32(raw: bytes) -> bytes | None:
    value = re.sub(rb"\s+", b"", raw).upper()
    if len(value) < MIN_ENCODED_CHARS or not re.fullmatch(rb"[A-Z2-7]+=*", value):
        return None
    if len(value.rstrip(b"=")) % 8 in {1, 3, 6}:
        return None
    padded = value + b"=" * ((-len(value)) % 8)
    try:
        return base64.b32decode(padded, casefold=False)
    except (binascii.Error, ValueError):
        return None


def _decode_hex(raw: bytes) -> bytes | None:
    value = re.sub(rb"\s+", b"", raw)
    if len(value) < MIN_ENCODED_CHARS or len(value) % 2 or not re.fullmatch(rb"[A-Fa-f0-9]+", value):
        return None
    try:
        return bytes.fromhex(value.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None


def _decode_url(raw: bytes) -> bytes | None:
    match = _PERCENT_TOKEN.search(raw)
    if match is None:
        return None
    try:
        return unquote_to_bytes(match.group(0).decode("ascii"))
    except UnicodeDecodeError:
        return None


def _decode_binary(raw: bytes) -> bytes | None:
    match = _BINARY_TOKEN.fullmatch(raw.strip()) or _BINARY_TOKEN.search(raw)
    if match is None:
        return None
    groups = re.findall(rb"[01]{8}", match.group(0))
    if len(groups) < 1:
        return None
    try:
        return bytes(int(group, 2) for group in groups)
    except ValueError:
        return None


def _decode_morse(raw: bytes) -> bytes | None:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if not _MORSE_LINE.fullmatch(text):
        return None
    tokens = re.split(r"[\s|]+", text)
    output: list[str] = []
    for token in tokens:
        if not token:
            continue
        if token == "/":
            output.append(" ")
        elif token in _MORSE:
            output.append(_MORSE[token])
        else:
            return None
    decoded = "".join(output).encode("ascii")
    return decoded if len(decoded) >= 2 else None


def _decode_caesar(raw: bytes, *, shift: int) -> bytes | None:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if len(text) < MIN_ENCODED_CHARS or not any(character.isalpha() for character in text):
        return None
    output = []
    for character in text:
        if "a" <= character <= "z":
            output.append(chr((ord(character) - 97 + shift) % 26 + 97))
        elif "A" <= character <= "Z":
            output.append(chr((ord(character) - 65 + shift) % 26 + 65))
        else:
            output.append(character)
    return "".join(output).encode("ascii")


def _initial_segments(raw: bytes) -> list[tuple[bytes, int, int]]:
    segments: list[tuple[bytes, int, int]] = []
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return segments
    offset = 0
    for line_number, line in enumerate(raw.splitlines(keepends=True), 1):
        if line_number > MAX_LINES:
            break
        segment = line.strip()
        line_offset = offset + len(line) - len(line.lstrip())
        if MIN_ENCODED_CHARS <= len(segment) <= MAX_LINE_BYTES:
            segments.append((segment, line_offset, line_number))
        for pattern in (_BASE64_TOKEN, _HEX_TOKEN, _PERCENT_TOKEN, _BINARY_TOKEN):
            for match in pattern.finditer(line):
                token = match.group(0)
                if len(token) >= MIN_ENCODED_CHARS:
                    segments.append((token, offset + match.start(), line_number))
        offset += len(line)
        if len(segments) >= MAX_SEGMENTS:
            break
    deduplicated: list[tuple[bytes, int, int]] = []
    seen: set[tuple[str, int]] = set()
    for segment, segment_offset, line_number in segments:
        key = (_sha(segment), segment_offset)
        if key not in seen:
            seen.add(key)
            deduplicated.append((segment, segment_offset, line_number))
        if len(deduplicated) >= MAX_SEGMENTS:
            break
    return deduplicated


def _transforms(raw: bytes) -> Iterator[tuple[str, bytes | None]]:
    for name, decoder in (
        ("base64", _decode_base64),
        ("base32", _decode_base32),
        ("hex", _decode_hex),
        ("url_percent", _decode_url),
        ("binary_ascii", _decode_binary),
        ("morse", _decode_morse),
    ):
        yield name, decoder(raw)
    # Caesar shifts are hypotheses only. The total number of attempted
    # transforms, including failed decoders, is bounded by the caller.
    for shift in range(1, 26):
        yield ("rot13" if shift == 13 else f"caesar_shift_{shift}"), _decode_caesar(raw, shift=shift)


def analyze_text_encodings(
    raw: bytes,
    *,
    source_path: str,
    source_sha256: str,
) -> dict[str, Any]:
    """Return deterministic, bounded, redacted source-linked text-transform hypotheses."""
    if not isinstance(raw, bytes) or not isinstance(source_path, str) or not source_path:
        raise ValueError("encoding analysis requires source bytes and a source path")
    if not re.fullmatch(r"[0-9a-f]{64}", source_sha256):
        raise ValueError("encoding analysis source SHA-256 is malformed")
    if len(raw) <= MAX_SOURCE_BYTES and _sha(raw) != source_sha256:
        raise ValueError("encoding analysis source SHA-256 does not match the supplied bytes")
    if len(raw) > MAX_SOURCE_BYTES:
        raw = raw[:MAX_SOURCE_BYTES]
        truncated = True
    else:
        truncated = False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "engine_version": ENCODING_ENGINE_VERSION,
            "status": "skipped_non_utf8_source",
            "source_path": source_path,
            "source_sha256": source_sha256,
            "source_bytes_analyzed": len(raw),
            "source_truncated": truncated,
            "hypotheses": [],
            "hypothesis_count": 0,
            "decoded_content_stored": False,
            "flag_values_disclosed": False,
            "independent_replay_required": True,
            "network_access": False,
            "code_execution": False,
            "source_mutation": False,
        }

    queue = deque(
        (segment, offset, line, [], frozenset({_sha(segment)}), _sha(segment))
        for segment, offset, line in _initial_segments(raw)
    )
    hypotheses: dict[str, dict[str, Any]] = {}
    operations = 0
    while queue and operations < MAX_DECODE_OPERATIONS and len(hypotheses) < MAX_HYPOTHESES:
        current, source_offset, line_number, pipeline, seen_hashes, source_segment_sha256 = queue.popleft()
        if len(pipeline) >= MAX_PIPELINE_DEPTH:
            continue
        for transform_name, decoded in _transforms(current):
            if operations >= MAX_DECODE_OPERATIONS:
                break
            operations += 1
            if not decoded or decoded == current:
                continue
            decoded_hash = _sha(decoded)
            if decoded_hash in seen_hashes:
                continue
            next_pipeline = [*pipeline, transform_name]
            accepted, score, classification, preview = _candidate_quality(decoded)
            if accepted:
                candidate_key = decoded_hash
                candidate = {
                    "source_path": source_path,
                    "source_sha256": source_sha256,
                    "source_offset": source_offset,
                    "source_line": line_number,
                    "source_segment_sha256": source_segment_sha256,
                    "pipeline": next_pipeline,
                    "decoded_sha256": decoded_hash,
                    "decoded_size_bytes": len(decoded),
                    "classification": classification,
                    "score": score,
                    "decoded_preview": preview,
                    "decoded_content_stored": False,
                    "flag_value_disclosed": False,
                    "independent_replay_required": True,
                }
                previous = hypotheses.get(candidate_key)
                if previous is None or len(next_pipeline) < len(previous["pipeline"]):
                    hypotheses[candidate_key] = candidate
            if len(next_pipeline) < MAX_PIPELINE_DEPTH and len(decoded) <= MAX_LINE_BYTES:
                try:
                    decoded.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                queue.append(
                    (
                        decoded,
                        source_offset,
                        line_number,
                        next_pipeline,
                        seen_hashes | {decoded_hash},
                        source_segment_sha256,
                    )
                )

    ordered = sorted(
        hypotheses.values(),
        key=lambda item: (-item["score"], len(item["pipeline"]), item["source_offset"], item["pipeline"], item["decoded_sha256"]),
    )[:MAX_HYPOTHESES]
    return {
        "engine_version": ENCODING_ENGINE_VERSION,
        "status": "analyzed",
        "source_path": source_path,
        "source_sha256": source_sha256,
        "source_bytes_analyzed": len(raw),
        "source_truncated": truncated,
        "decode_operations": operations,
        "max_pipeline_depth": MAX_PIPELINE_DEPTH,
        "hypotheses": ordered,
        "hypothesis_count": len(ordered),
        "network_access": False,
        "code_execution": False,
        "source_mutation": False,
    }
