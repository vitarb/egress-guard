#!/usr/bin/env python3
"""Optional CPU-only offline GLiNER2-PII advisory prose reviewer.

Design constraints:
  - Forces CUDA_VISIBLE_DEVICES="" before importing torch (zero GPU contention).
  - Loads weights strictly offline from a local directory (local_files_only=True).
  - Extracts prose paragraphs (accurately handling nested 4-backtick and unclosed
    Markdown fences) and runs overlapping chunk windows against empirically
    calibrated PII labels from fastino/gliner2-privacy-filter-PII-multi.
  - Noisy labels (`person`, `tax_id`) are disabled by default for technical prose.
  - Emits strictly redacted advisory findings (never echoes raw PII spans).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

# Hard CPU isolation BEFORE importing torch/transformers/gliner2.
os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
for _env_k in (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "BLIS_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "NUMEXPR_NUM_THREADS",
):
    os.environ.setdefault(_env_k, "4")

# Empirically calibrated thresholds on synthetic PII prose + clean technical prose
# (zero false positives across 36 technical docs/benchmarks/RFCs/CVEs; `tax_id` retired
# due to 40% precision on technical identifiers).
DEFAULT_LABELS: dict[str, float] = {
    "street_address": 0.75,
    "phone_number": 0.75,
    "email": 0.75,
    "date_of_birth": 0.75,
    "passport_number": 0.80,
    "drivers_license": 0.80,
    "national_id_number": 0.75,
    "payment_card": 0.65,
    "bank_account": 0.60,
}

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")


def extract_prose_chunks(text: str, max_chars: int = 1200, overlap: int = 160) -> list[tuple[int, str]]:
    """Return (start_line, chunk_text) pairs of non-code prose.

    Properly tracks fence character and length (e.g. 4-backtick carousels wrapping
    3-backtick blocks) and handles unclosed fences safely without inverting prose.
    """
    lines_all = text.splitlines()
    # First pass: locate matched fenced code ranges (start_idx, end_idx inclusive).
    skip_lines: set[int] = set()
    i = 0
    while i < len(lines_all):
        m = _FENCE_OPEN_RE.match(lines_all[i])
        if m:
            marker = m.group(1)
            ch = marker[0]
            mlen = len(marker)
            close_re = re.compile(rf"^[ \t]{{0,3}}{re.escape(ch)}{{{mlen},}}[ \t]*$")
            j = i + 1
            closed = False
            while j < len(lines_all):
                if close_re.match(lines_all[j]):
                    closed = True
                    break
                j += 1
            if closed:
                # Only skip matched code blocks; unclosed fences fall back to prose scan.
                for k in range(i, j + 1):
                    skip_lines.add(k)
                i = j + 1
                continue
        i += 1

    paragraphs: list[tuple[int, list[str]]] = []
    cur_start = 1
    cur_lines: list[str] = []

    for idx, line in enumerate(lines_all):
        lineno = idx + 1
        if idx in skip_lines:
            if cur_lines:
                paragraphs.append((cur_start, cur_lines))
                cur_lines = []
            continue
        if not line.strip():
            if cur_lines:
                paragraphs.append((cur_start, cur_lines))
                cur_lines = []
            continue
        if not cur_lines:
            cur_start = lineno
        cur_lines.append(line)

    if cur_lines:
        paragraphs.append((cur_start, cur_lines))

    chunks: list[tuple[int, str]] = []
    for start_line, lines in paragraphs:
        joined = "\n".join(lines).strip()
        if len(joined) < 6:
            continue
        if len(joined) <= max_chars:
            chunks.append((start_line, joined))
            continue
        pos = 0
        while pos < len(joined):
            end = min(len(joined), pos + max_chars)
            sub = joined[pos:end]
            line_off = joined[:pos].count("\n")
            chunks.append((start_line + line_off, sub))
            if end >= len(joined):
                break
            pos = max(pos + 1, end - overlap)
    return chunks


def fingerprint(label: str, raw: str) -> str:
    h = hashlib.sha256()
    h.update(f"advisory.gliner2.{label}".encode("utf-8"))
    h.update(b"\x00")
    h.update(raw.encode("utf-8", errors="ignore"))
    return h.hexdigest()[:16]


def load_model(model_dir: Path) -> Any:
    import torch
    from transformers.utils import logging as hf_logging

    hf_logging.set_verbosity_error()
    torch.set_num_threads(int(os.environ.get("OMP_NUM_THREADS", "4")))
    from gliner2 import GLiNER2

    model = GLiNER2.from_pretrained(str(model_dir), local_files_only=True)
    if hasattr(model, "to"):
        model = model.to("cpu")
    if hasattr(model, "eval"):
        model.eval()
    return model


def extract_entities(model: Any, text: str, labels: list[str], min_threshold: float) -> list[dict[str, Any]]:
    """Run GLiNER2 extraction requiring real confidence scores (no silent score=1.0 fallback)."""
    raw = model.extract_entities(text, labels, threshold=min_threshold, include_confidence=True)
    entities = raw.get("entities", raw) if isinstance(raw, dict) else raw
    results: list[dict[str, Any]] = []
    if isinstance(entities, dict):
        for lbl, vals in entities.items():
            if not isinstance(vals, list):
                continue
            for v in vals:
                if not isinstance(v, dict):
                    continue
                span = str(v.get("text") or v.get("value") or "")
                score_raw = v.get("confidence", v.get("score"))
                if span.strip() and score_raw is not None:
                    results.append({"label": str(lbl), "text": span, "score": float(score_raw)})
    elif isinstance(entities, list):
        for v in entities:
            if not isinstance(v, dict):
                continue
            span = str(v.get("text") or v.get("value") or "")
            lbl = str(v.get("label") or v.get("entity") or "pii")
            score_raw = v.get("confidence", v.get("score"))
            if span.strip() and score_raw is not None:
                results.append({"label": lbl, "text": span, "score": float(score_raw)})
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="CPU-only offline GLiNER2-PII advisory prose scanner.")
    ap.add_argument("--model", required=True, help="Local directory containing GLiNER2 safetensors weights.")
    ap.add_argument("--stdin-json", action="store_true", help="Read {items:[{location,text}]} JSON from stdin.")
    ap.add_argument("--include-person", action="store_true", help="Also run advisory person detection.")
    args = ap.parse_args()

    model_dir = Path(args.model).resolve()
    if not model_dir.is_dir():
        print(json.dumps({"error": f"model directory not found: {model_dir}"}))
        return 1

    try:
        req = json.loads(sys.stdin.read()) if args.stdin_json else {"items": [{"location": "stdin", "text": sys.stdin.read()}]}
    except Exception as exc:
        print(json.dumps({"error": f"invalid input JSON: {exc}"}))
        return 1

    thresholds = dict(DEFAULT_LABELS)
    if args.include_person:
        thresholds["person"] = 0.85
    labels = sorted(thresholds.keys())
    min_thr = min(thresholds.values())

    try:
        model = load_model(model_dir)
    except Exception as exc:
        print(json.dumps({"error": f"failed to load offline GLiNER2 model: {exc}"}))
        return 1

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()
    for item in req.get("items") or []:
        loc = str(item.get("location") or "stdin")
        text = str(item.get("text") or "")
        for start_line, chunk in extract_prose_chunks(text):
            try:
                ents = extract_entities(model, chunk, labels, min_thr)
            except Exception as exc:
                print(json.dumps({"error": f"inference failed: {exc}"}))
                return 1
            for ent in ents:
                lbl = ent["label"]
                score = float(ent["score"])
                if score < thresholds.get(lbl, 0.75):
                    continue
                span = ent["text"]
                fp = fingerprint(lbl, span)
                key = (loc, start_line, lbl, fp)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "label": lbl,
                    "score": round(score, 3),
                    "location": loc,
                    "line": start_line,
                    "fingerprint": fp,
                    "length": len(span),
                })

    print(json.dumps({"findings": findings}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
