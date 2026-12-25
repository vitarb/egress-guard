#!/usr/bin/env python3
"""Offline CPU-only media OCR + barcode (QR / PDF417 / Aztec / DataMatrix) helper for egress-guard.

Security & runtime invariants:
  - Forces CUDA_VISIBLE_DEVICES="" before importing ONNX Runtime (zero GPU contention).
  - Never accepts filesystem paths from clients; Go owns all file I/O and sends bounded bytes.
  - Runtime inference is 100% offline: loads only SHA-256 verified local ONNX + dictionary files.
  - Enforces Pillow decompression-bomb caps, bounded pixel dimensions, bounded multi-frame count,
    bounded barcode count, and explicit ONNX intra-op/inter-op thread limits.
  - Never logs extracted OCR text or decoded barcode payloads.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import queue
import select
import shutil
import signal
import socket
import sys
import tarfile
import threading
import time
import urllib.request
import warnings
from pathlib import Path
from typing import Any

# Hard CPU, offline, and thread-pool isolation BEFORE importing heavy libraries
# (prevents OpenBLAS/OpenMP/OpenCV from spawning nproc threads on high-core hosts).
os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["MODELSCOPE_OFFLINE"] = "1"
_NATIVE_THREAD_ENV_VARS = (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "BLIS_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "OPENCV_FOR_THREADS_NUM",
)
for _env_k in _NATIVE_THREAD_ENV_VARS:
    os.environ.setdefault(_env_k, "2")

PROTOCOL_VERSION = 1
HELPER_VERSION = "0.3.1"
MAX_REQUEST_BYTES = 24 * 1024 * 1024   # accommodates 16 MiB raw image base64-encoded
MAX_RAW_IMAGE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGE_DIM = 16384
RESIZE_MAX_SIDE = 2048
MAX_FRAMES = 4
MAX_BARCODES = 32
MAX_OCR_LINES = 2000
MAX_QUEUE_DEPTH = 12
MAX_WORKERS = 4


def configure_runtime_threads(threads: int) -> int:
    """Bound native BLAS/OpenMP/OpenCV thread pools before heavy imports."""
    cap = max(1, min(2, int(threads)))
    for k in _NATIVE_THREAD_ENV_VARS:
        cur = os.environ.get(k, "").strip()
        try:
            if not cur or int(cur) <= 0 or int(cur) > cap:
                os.environ[k] = str(cap)
        except ValueError:
            os.environ[k] = str(cap)
    return cap

ARTIFACTS: dict[str, dict[str, str]] = {
    "PP-OCRv6_det_tiny.onnx": {
        "url": "https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/v3.10.0/onnx/PP-OCRv6/det/PP-OCRv6_det_tiny.onnx",
        "sha256": "f42c0fbd294d95eac1a550e131b277dac97462c8025fa4b6c3cec1b7894bd3d5",
    },
    "ch_ppocr_mobile_v2.0_cls_mobile.onnx": {
        "url": "https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/v3.10.0/onnx/PP-OCRv4/cls/ch_ppocr_mobile_v2.0_cls_mobile.onnx",
        "sha256": "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c",
    },
    "PP-OCRv6_rec_tiny.onnx": {
        "url": "https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/v3.10.0/onnx/PP-OCRv6/rec/PP-OCRv6_rec_tiny.onnx",
        "sha256": "e16e242de5937ad92609223f19bc2aff3727ee40b095f996907c24749bad251b",
    },
    "ppocrv6_tiny_dict.txt": {
        "url": "https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/v3.10.0/paddle/PP-OCRv6/rec/PP-OCRv6_rec_tiny/ppocrv6_tiny_dict.txt",
        "sha256": "c5cbe34ef40c29c4df07ed012bf96569cb69a2d2a01a07027e9f13cb832bd9cd",
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_extractor_id(model_dir: Path, threads: int) -> str:
    h = hashlib.sha256()
    h.update(f"helper={HELPER_VERSION}|proto={PROTOCOL_VERSION}|threads={threads}|cls=1".encode("utf-8"))
    for name in sorted(ARTIFACTS):
        h.update(f"|{name}={ARTIFACTS[name]['sha256']}".encode("utf-8"))
    return h.hexdigest()[:16]


def verify_local_artifacts(model_dir: Path) -> tuple[bool, str]:
    if not model_dir.is_dir():
        return False, f"model directory not found: {model_dir} (run `egress-guard setup-media`)"
    for name, spec in ARTIFACTS.items():
        p = model_dir / name
        if not p.is_file():
            return False, f"missing required model artifact {name} in {model_dir} (run `egress-guard setup-media`)"
        actual = sha256_file(p)
        if actual != spec["sha256"]:
            return False, f"SHA-256 mismatch for {name}: expected {spec['sha256']}, got {actual}"
    return True, ""


def write_manifest(model_dir: Path, threads: int) -> dict[str, Any]:
    manifest = {
        "helper_version": HELPER_VERSION,
        "protocol_version": PROTOCOL_VERSION,
        "extractor_id": compute_extractor_id(model_dir, threads),
        "artifacts": {k: v["sha256"] for k, v in ARTIFACTS.items()},
    }
    tmp = model_dir / f".manifest.json.tmp.{os.getpid()}"
    tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, model_dir / "manifest.json")
    return manifest


def prefetch_models(model_dir: Path, bundle_path: str, threads: int) -> int:
    model_dir.mkdir(parents=True, exist_ok=True)
    if bundle_path:
        bp = Path(bundle_path).expanduser().resolve()
        if bp.is_dir():
            for name in ARTIFACTS:
                src = bp / name
                if not src.is_file():
                    print(f"ERROR: bundle directory missing {name}", file=sys.stderr)
                    return 1
                shutil.copy2(src, model_dir / name)
        elif bp.is_file():
            with tarfile.open(bp, "r:*") as tf:
                wanted = set(ARTIFACTS.keys())
                for m in tf.getmembers():
                    base = Path(m.name).name
                    if base in wanted and m.isfile():
                        data = tf.extractfile(m)
                        if data is None:
                            continue
                        tmp = model_dir / f".{base}.tmp.{os.getpid()}"
                        with tmp.open("wb") as out:
                            shutil.copyfileobj(data, out)
                        os.replace(tmp, model_dir / base)
        else:
            print(f"ERROR: model bundle not found: {bp}", file=sys.stderr)
            return 1
    else:
        for name, spec in ARTIFACTS.items():
            dst = model_dir / name
            if dst.is_file() and sha256_file(dst) == spec["sha256"]:
                print(f"OK (cached): {name}")
                continue
            print(f"Downloading {name} ...")
            tmp = model_dir / f".{name}.tmp.{os.getpid()}"
            req = urllib.request.Request(spec["url"], headers={"User-Agent": f"egress-guard/{HELPER_VERSION}"})
            with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as out:
                shutil.copyfileobj(resp, out)
            got = sha256_file(tmp)
            if got != spec["sha256"]:
                tmp.unlink(missing_ok=True)
                print(f"ERROR: SHA-256 mismatch for {name}: got {got}, want {spec['sha256']}", file=sys.stderr)
                return 1
            os.replace(tmp, dst)
            print(f"OK (verified): {name}")

    ok, err = verify_local_artifacts(model_dir)
    if not ok:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
    manifest = write_manifest(model_dir, threads)
    print(f"READY: {model_dir} (extractor_id={manifest['extractor_id']})")
    return 0


class MediaExtractor:
    def __init__(self, model_dir: Path, threads: int = 4) -> None:
        ok, err = verify_local_artifacts(model_dir)
        if not ok:
            raise RuntimeError(err)

        self.threads = max(1, min(16, int(threads)))
        native_cap = configure_runtime_threads(self.threads)

        import numpy as np  # noqa: F401
        from PIL import Image
        import zxingcpp  # noqa: F401
        from rapidocr import RapidOCR, OCRVersion, ModelType

        try:
            import cv2
            cv2.setNumThreads(native_cap)
        except Exception:
            pass

        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        warnings.simplefilter("error", Image.DecompressionBombWarning)

        self.model_dir = model_dir
        self.extractor_id = compute_extractor_id(model_dir, self.threads)

        det_path = str(model_dir / "PP-OCRv6_det_tiny.onnx")
        cls_path = str(model_dir / "ch_ppocr_mobile_v2.0_cls_mobile.onnx")
        rec_path = str(model_dir / "PP-OCRv6_rec_tiny.onnx")
        dict_path = str(model_dir / "ppocrv6_tiny_dict.txt")

        self.ocr = RapidOCR(params={
            "Global.use_det": True,
            "Global.use_cls": True,
            "Global.use_rec": True,
            "Global.log_level": "error",
            "Det.ocr_version": OCRVersion.PPOCRV6,
            "Det.model_type": ModelType.TINY,
            "Det.model_path": det_path,
            "Cls.model_path": cls_path,
            "Rec.ocr_version": OCRVersion.PPOCRV6,
            "Rec.model_type": ModelType.TINY,
            "Rec.model_path": rec_path,
            "Rec.rec_keys_path": dict_path,
            "EngineConfig.onnxruntime.intra_op_num_threads": self.threads,
            "EngineConfig.onnxruntime.inter_op_num_threads": 1,
        })

    def extract_bytes(self, raw: bytes) -> dict[str, Any]:
        import numpy as np
        from PIL import Image, ImageSequence
        import zxingcpp

        t0 = time.perf_counter()
        if len(raw) == 0:
            return {"protocol": PROTOCOL_VERSION, "error": "empty image payload"}
        if len(raw) > MAX_RAW_IMAGE_BYTES:
            return {"protocol": PROTOCOL_VERSION, "error": "image exceeds 16 MiB cap", "incomplete": True}

        try:
            img = Image.open(io.BytesIO(raw))
            w, h = img.size
            if w <= 0 or h <= 0 or w > MAX_IMAGE_DIM or h > MAX_IMAGE_DIM or (w * h) > MAX_IMAGE_PIXELS:
                return {
                    "protocol": PROTOCOL_VERSION,
                    "extractor_id": self.extractor_id,
                    "incomplete": True,
                    "error": f"image dimensions ({w}x{h}) exceed safety cap",
                }
        except Exception as exc:
            return {
                "protocol": PROTOCOL_VERSION,
                "extractor_id": self.extractor_id,
                "incomplete": True,
                "error": f"image decode failed: {type(exc).__name__}",
            }

        frames: list[Image.Image] = []
        truncated_frames = False
        try:
            n_frames = getattr(img, "n_frames", 1) or 1
            if n_frames > MAX_FRAMES:
                truncated_frames = True
            for idx, frame in enumerate(ImageSequence.Iterator(img)):
                if idx >= MAX_FRAMES:
                    truncated_frames = True
                    break
                rgb = frame.convert("RGB")
                frames.append(rgb)
        except Exception as exc:
            return {
                "protocol": PROTOCOL_VERSION,
                "extractor_id": self.extractor_id,
                "incomplete": True,
                "error": f"frame decode failed: {type(exc).__name__}",
            }

        lines_out: list[str] = []
        barcodes_out: list[dict[str, str]] = []
        seen_barcodes: set[tuple[str, str]] = set()
        truncated_barcodes = False
        truncated_ocr = False

        for frame in frames:
            fw, fh = frame.size
            work = frame
            if max(fw, fh) > RESIZE_MAX_SIDE:
                scale = RESIZE_MAX_SIDE / float(max(fw, fh))
                work = frame.resize((max(1, int(fw * scale)), max(1, int(fh * scale))), Image.Resampling.BILINEAR)
            arr = np.asarray(work)

            # 1. Barcode / QR / PDF417 decoding via zxing-cpp
            try:
                bc_list = zxingcpp.read_barcodes(arr)
                for bc in bc_list:
                    txt = (bc.text or "").strip()
                    if not txt:
                        continue
                    fmt = str(bc.format).replace("BarcodeFormat.", "")
                    key = (fmt, txt)
                    if key in seen_barcodes:
                        continue
                    if len(barcodes_out) >= MAX_BARCODES:
                        truncated_barcodes = True
                        break
                    seen_barcodes.add(key)
                    barcodes_out.append({"format": fmt, "text": txt})
            except Exception:
                pass

            # 2. OCR via RapidOCR PP-OCRv6-tiny (BGR numpy array)
            try:
                bgr = arr[:, :, ::-1].copy()
                res = self.ocr(bgr)
                if res and res.txts:
                    for t in res.txts:
                        s = str(t).strip()
                        if not s:
                            continue
                        if len(lines_out) >= MAX_OCR_LINES:
                            truncated_ocr = True
                            break
                        lines_out.append(s)
            except Exception as exc:
                return {
                    "protocol": PROTOCOL_VERSION,
                    "extractor_id": self.extractor_id,
                    "incomplete": True,
                    "error": f"ocr failed: {type(exc).__name__}",
                }

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        resp: dict[str, Any] = {
            "protocol": PROTOCOL_VERSION,
            "extractor_id": self.extractor_id,
            "lines": lines_out,
            "barcodes": barcodes_out,
            "width": w,
            "height": h,
            "frames_scanned": len(frames),
            "truncated_frames": truncated_frames,
            "incomplete": truncated_frames or truncated_barcodes or truncated_ocr,
            "elapsed_ms": elapsed_ms,
        }
        # Bound serialized response size cleanly.
        encoded = json.dumps(resp).encode("utf-8")
        if len(encoded) > MAX_RESPONSE_BYTES:
            resp["lines"] = resp["lines"][:500]
            resp["barcodes"] = resp["barcodes"][:16]
            resp["incomplete"] = True
        return resp


def handle_request_obj(extractor: MediaExtractor, req: dict[str, Any]) -> dict[str, Any]:
    proto = req.get("protocol", PROTOCOL_VERSION)
    if proto != PROTOCOL_VERSION:
        return {"protocol": PROTOCOL_VERSION, "error": f"unsupported protocol version {proto}"}
    kind = str(req.get("kind") or "").strip().lower()
    if kind == "health":
        return {
            "protocol": PROTOCOL_VERSION,
            "ok": True,
            "helper_version": HELPER_VERSION,
            "extractor_id": extractor.extractor_id,
        }
    if kind == "extract":
        if "path" in req:
            return {"protocol": PROTOCOL_VERSION, "error": "filesystem path requests are forbidden; send image_b64"}
        b64 = req.get("image_b64")
        if not isinstance(b64, str) or not b64:
            return {"protocol": PROTOCOL_VERSION, "error": "missing image_b64"}
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            return {"protocol": PROTOCOL_VERSION, "error": "invalid base64 image_b64"}
        return extractor.extract_bytes(raw)
    return {"protocol": PROTOCOL_VERSION, "error": f"unknown request kind: {kind}"}


def _client_disconnected(conn: socket.socket) -> bool:
    """Return True when the UDS peer has already closed its end of the connection."""
    try:
        readable, _, _ = select.select([conn], [], [], 0.0)
        if not readable:
            return False
        peek = conn.recv(1, socket.MSG_PEEK)
        return peek == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


def serve_uds(socket_path: Path, model_dir: Path, threads: int = 4, workers: int = 2) -> int:
    worker_count = max(1, min(MAX_WORKERS, int(workers)))
    per_worker_threads = max(1, min(16, int(threads) // worker_count))
    extractors = [MediaExtractor(model_dir, threads=per_worker_threads) for _ in range(worker_count)]
    primary_extractor = extractors[0]

    socket_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(socket_path.parent, 0o700)
    except OSError:
        pass
    if socket_path.exists():
        socket_path.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
    finally:
        os.umask(old_umask)
    srv.listen(32)

    stop_event = threading.Event()
    work_q: queue.Queue[tuple[socket.socket, dict[str, Any], float | None]] = queue.Queue(maxsize=MAX_QUEUE_DEPTH)

    def _sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    def worker(extractor: MediaExtractor) -> None:
        while not stop_event.is_set():
            try:
                conn, req, expires_at = work_q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                if (expires_at is not None and time.monotonic() >= expires_at) or _client_disconnected(conn):
                    continue
                resp = handle_request_obj(extractor, req)
                if _client_disconnected(conn):
                    continue
                payload = (json.dumps(resp) + "\n").encode("utf-8")
                conn.sendall(payload)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
                work_q.task_done()

    for idx, ext in enumerate(extractors):
        wt = threading.Thread(target=worker, args=(ext,), name=f"media-worker-{idx+1}", daemon=True)
        wt.start()

    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        conn.settimeout(2.0)
        try:
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = conn.recv(65536)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_REQUEST_BYTES:
                    conn.sendall(b'{"protocol":1,"error":"request exceeds size limit","incomplete":true}\n')
                    conn.close()
                    chunks = []
                    break
                if b"\n" in buf:
                    before, _ = buf.split(b"\n", 1)
                    chunks.append(before)
                    break
                chunks.append(buf)
            if not chunks:
                continue
            req = json.loads(b"".join(chunks).decode("utf-8"))
            if not isinstance(req, dict):
                conn.sendall(b'{"protocol":1,"error":"request must be a JSON object"}\n')
                conn.close()
                continue
            # Fast-path health checks without waiting behind OCR work.
            if req.get("kind") == "health":
                resp = handle_request_obj(primary_extractor, req)
                resp["workers"] = worker_count
                resp["threads"] = per_worker_threads * worker_count
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                conn.close()
                continue
            dl_ms = req.get("deadline_ms")
            expires_at: float | None = None
            if isinstance(dl_ms, (int, float)) and dl_ms > 0:
                expires_at = time.monotonic() + (float(dl_ms) / 1000.0)
            try:
                work_q.put_nowait((conn, req, expires_at))
            except queue.Full:
                conn.sendall(b'{"protocol":1,"error":"media worker queue full","incomplete":true}\n')
                conn.close()
        except Exception:
            try:
                conn.sendall(b'{"protocol":1,"error":"invalid JSON request"}\n')
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

    try:
        socket_path.unlink(missing_ok=True)
    except OSError:
        pass
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline CPU media OCR + barcode helper for egress-guard.")
    ap.add_argument("--model-dir", required=True, help="Directory holding verified ONNX models and dictionary.")
    ap.add_argument("--threads", type=int, default=4, help="Total ONNX Runtime intra-op CPU thread budget (default: 4).")
    ap.add_argument("--workers", type=int, default=2, help="Concurrent OCR workers in --serve-uds mode (1-4, default: 2).")
    ap.add_argument("--prefetch", action="store_true", help="Download and SHA-256 verify models, then exit.")
    ap.add_argument("--model-bundle", default="", help="Optional local dir or tarball for offline --prefetch.")
    ap.add_argument("--serve-uds", default="", help="Serve persistent warm daemon on UNIX domain socket path.")
    ap.add_argument("--stdin-json", action="store_true", help="Process one JSON request from stdin and exit.")
    args = ap.parse_args()

    model_dir = Path(args.model_dir).expanduser().resolve()
    if args.prefetch:
        return prefetch_models(model_dir, args.model_bundle, args.threads)

    if args.serve_uds:
        try:
            return serve_uds(Path(args.serve_uds).expanduser(), model_dir, threads=args.threads, workers=args.workers)
        except Exception as exc:
            err_payload = {"protocol": PROTOCOL_VERSION, "error": str(exc), "incomplete": True}
            print(json.dumps(err_payload))
            return 1

    if args.stdin_json:
        try:
            extractor = MediaExtractor(model_dir, threads=args.threads)
        except Exception as exc:
            err_payload = {"protocol": PROTOCOL_VERSION, "error": str(exc), "incomplete": True}
            print(json.dumps(err_payload))
            return 1
        raw_in = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw_in) > MAX_REQUEST_BYTES:
            print(json.dumps({"protocol": PROTOCOL_VERSION, "error": "stdin request exceeds size limit", "incomplete": True}))
            return 1
        try:
            req = json.loads(raw_in.decode("utf-8"))
        except Exception as exc:
            print(json.dumps({"protocol": PROTOCOL_VERSION, "error": f"invalid JSON: {exc}"}))
            return 1
        resp = handle_request_obj(extractor, req if isinstance(req, dict) else {})
        print(json.dumps(resp))
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
