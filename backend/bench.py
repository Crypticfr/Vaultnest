"""Lightweight CPU, memory, throughput, and contention benchmark for VaultNest.

Runs completely independently of unit tests, uses only temporary directories,
and requires no extra dependencies beyond the backend venv (plus compiled
dist/ + Node.js for optional client-side encryption measurements).

Usage (from backend/ with .venv activated):
    python3 bench.py
    python3 bench.py --max-upload-mib 100 --runs 3
    python3 bench.py --skip-client-crypto
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import platform
import secrets
import socket
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from vaultnest_storage import (  # noqa: E402
    CHUNK_SIZE,
    CIPHER_NAME,
    FORMAT_VERSION,
    add_file_stream,
    db,
)
from vaultnest_storage.validation import CONTAINER_HEADER_BYTES  # noqa: E402

OVERHEAD_PER_CHUNK = 5 + 24 + 16  # 45 bytes per 4 MiB chunk


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _read_proc_cpu_seconds(pid: int) -> float:
    stat_line = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    # Field 14 (utime) and 15 (stime) after the closing ')' of comm.
    after_comm = stat_line.rsplit(")", 1)[1].split()
    ticks = int(after_comm[11]) + int(after_comm[12])
    return ticks / os.sysconf("SC_CLK_TCK")


def _read_system_cpu_ticks() -> tuple[int, int]:
    """Return (busy_ticks, total_ticks) from /proc/stat for total system CPU%."""
    first = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0]
    parts = [int(v) for v in first.split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    total = sum(parts)
    return total - idle, total


def _format_cpu_pair(cpu_delta: float, wall_s: float, n_cores: int) -> str:
    """Format process CPU% (100% = 1 core) and normalized system CPU% honestly."""
    min_reliable_s = 0.05  # 5 clock ticks at 100 Hz SC_CLK_TCK
    if wall_s < min_reliable_s or cpu_delta < 0:
        return "N/A (too short)"
    if cpu_delta == 0.0:
        return "<res (0 ticks)"
    proc_pct = (cpu_delta / wall_s) * 100.0
    sys_pct = proc_pct / max(1, n_cores)
    return f"proc {proc_pct:5.1f}% / sys {sys_pct:4.1f}%"


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1)))))
    return ordered[idx]


def _fmt_lat(values: list[float], unit: str = "ms") -> str:
    med = statistics.median(values)
    if len(values) >= 5:
        return f"median {med:.3f} {unit}, p95 {_p95(values):.3f} {unit} (n={len(values)})"
    return f"median {med:.3f} {unit} (n={len(values)})"


def _read_proc_rss_mib(pid: int) -> tuple[float, float]:
    rss_kb = 0.0
    hwm_kb = 0.0
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            rss_kb = float(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm_kb = float(line.split()[1])
    return rss_kb / 1024.0, hwm_kb / 1024.0


def _hardware_summary() -> str:
    cpu_model = "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    mem_gib = 0.0
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                mem_gib = float(line.split()[1]) / (1024.0 * 1024.0)
                break
    return (
        f"OS: {platform.platform()}\n"
        f"CPU: {cpu_model} ({os.cpu_count()} logical cores)\n"
        f"RAM: {mem_gib:.2f} GiB\n"
        f"Python: {platform.python_version()} | SQLite: {sqlite3.sqlite_version}"
    )


def _make_enc_bytes(file_id: str, payload_size: int) -> bytes:
    header = (
        b"VNST"
        + bytes([FORMAT_VERSION])
        + bytes.fromhex(file_id)
        + struct.pack(">I", CHUNK_SIZE)
    )
    return header + (b"\x5a" * payload_size)


def _make_meta_bytes(file_id: str) -> bytes:
    return json.dumps(
        {
            "version": FORMAT_VERSION,
            "fileId": file_id,
            "cipher": CIPHER_NAME,
            "chunkSize": CHUNK_SIZE,
            "createdAt": "2026-12-29T00:00:00.000Z",
            "encryptedFileKey": {
                "nonce": base64.b64encode(b"k" * 24).decode("ascii"),
                "ciphertext": base64.b64encode(b"c" * 48).decode("ascii"),
            },
            "encryptedFilename": {
                "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
                "ciphertext": base64.b64encode(b"f" * 80).decode("ascii"),
            },
        }
    ).encode("utf-8")


def _make_register_body(username: str) -> tuple[dict[str, object], str, str]:
    aid = secrets.token_hex(16)
    ak = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    wrapped = {
        "nonce": base64.b64encode(b"w" * 24).decode("ascii"),
        "ciphertext": base64.b64encode(b"m" * 48).decode("ascii"),
    }
    return (
        {
            "username": username,
            "accountId": aid,
            "kdf": {
                "algorithm": "argon2id13",
                "opslimit": 2,
                "memlimit": 67108864,
                "salt": base64.b64encode(secrets.token_bytes(16)).decode("ascii"),
            },
            "authKey": ak,
            "passwordWrappedMasterKey": wrapped,
            "recoveryWrappedMasterKey": wrapped,
        },
        aid,
        ak,
    )


def _http_json(port: int, method: str, path: str, body: dict[str, object] | None = None, cookie: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        headers: dict[str, str] = {}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if cookie is not None:
            headers["Cookie"] = cookie
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        set_cookie = resp.getheader("set-cookie")
        token = set_cookie.split(";", 1)[0] if set_cookie else None
        return resp.status, json.loads(data.decode("utf-8")), token
    finally:
        conn.close()


def _http_upload_streaming(port: int, cookie: str, file_id: str, payload_size: int) -> tuple[int, int]:
    """Stream a multipart upload using bounded 1 MiB writes (minimal client overhead)."""
    boundary = "vaultnest-bench-boundary"
    meta = _make_meta_bytes(file_id)
    header = (
        b"VNST"
        + bytes([FORMAT_VERSION])
        + bytes.fromhex(file_id)
        + struct.pack(">I", CHUNK_SIZE)
    )
    part1_head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="meta"; filename="{file_id}.meta.json"\r\n'
        "Content-Type: application/json\r\n\r\n"
    ).encode("ascii")
    part2_head = (
        f"\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="enc"; filename="{file_id}.enc"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("ascii")
    tail = f"\r\n--{boundary}--\r\n".encode("ascii")

    enc_total = len(header) + payload_size
    total_len = len(part1_head) + len(meta) + len(part2_head) + enc_total + len(tail)

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.putrequest("POST", "/files")
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_len))
        conn.putheader("Cookie", cookie)
        conn.endheaders()
        conn.send(part1_head)
        conn.send(meta)
        conn.send(part2_head)
        conn.send(header)
        block = b"\x5a" * (1024 * 1024)
        remaining = payload_size
        while remaining > 0:
            take = min(remaining, len(block))
            conn.send(block if take == len(block) else block[:take])
            remaining -= take
        conn.send(tail)
        resp = conn.getresponse()
        resp.read()
        return resp.status, enc_total
    finally:
        conn.close()


def _http_download_streaming(port: int, cookie: str, file_id: str) -> tuple[int, int]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.request("GET", f"/files/{file_id}", headers={"Cookie": cookie})
        resp = conn.getresponse()
        total = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
        return resp.status, total
    finally:
        conn.close()


def _wait_for_server(proc: subprocess.Popen[str], port: int) -> None:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Uvicorn exited early:\n{proc.stderr.read() if proc.stderr else ''}")
        try:
            status, _, _ = _http_json(port, "GET", "/auth/me")
            if status == 401:
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("Uvicorn did not become ready within 10s.")


def _bench_client_crypto(sizes_mib: list[int], tmp_root: Path) -> None:
    dist_crypto = REPO_ROOT / "dist" / "src" / "crypto" / "index.js"
    if not dist_crypto.exists():
        print("\n[Client-side TypeScript crypto] Skipped (run `npm run build` first).")
        return
    js = f"""
import fsp from "node:fs/promises";
import path from "node:path";
import {{ performance }} from "node:perf_hooks";
import {{ initCrypto, initializeVaultRecord, unlockMasterKeyWithPassword, zeroize }} from {json.dumps(str(dist_crypto))};
import {{ getVaultPaths, encryptFileToVault, decryptFileFromVault }} from {json.dumps(str(REPO_ROOT / "dist" / "src" / "storage" / "index.js"))};

await initCrypto();
const t0 = performance.now();
const {{ vault }} = initializeVaultRecord("bench password 12345");
const initMs = performance.now() - t0;
const mk = unlockMasterKeyWithPassword(vault, "bench password 12345");
const root = {json.dumps(str(tmp_root / "ts_bench"))};
const vaultPaths = getVaultPaths(path.join(root, "vault"));
const outDir = path.join(root, "out");
await fsp.mkdir(outDir, {{ recursive: true }});
console.log(`  initVault (Argon2id + wrap): ${{initMs.toFixed(1)}} ms`);

for (const mib of {json.dumps(sizes_mib)}) {{
  const size = mib * 1024 * 1024;
  const src = path.join(root, `sample-${{mib}}.bin`);
  await fsp.writeFile(src, Buffer.alloc(size, 0x33));
  const te0 = performance.now();
  const enc = await encryptFileToVault(src, vaultPaths, mk);
  const encSec = (performance.now() - te0) / 1000;
  const td0 = performance.now();
  const dec = await decryptFileFromVault(enc.fileId, vaultPaths, mk, outDir);
  const decSec = (performance.now() - td0) / 1000;
  console.log(`  ${{mib}} MiB: encrypt ${{(mib/encSec).toFixed(1)}} MiB/s (${{(encSec*1000).toFixed(1)}} ms) | decrypt ${{(mib/decSec).toFixed(1)}} MiB/s (${{(decSec*1000).toFixed(1)}} ms)`);
  await fsp.unlink(src);
  await fsp.unlink(dec.outputPath);
  await fsp.unlink(path.join(vaultPaths.filesDir, `${{enc.fileId}}.enc`));
  await fsp.unlink(path.join(vaultPaths.filesDir, `${{enc.fileId}}.meta.json`));
}}
zeroize(mk);
"""
    print("\n[Client-side TypeScript crypto (libsodium WASM)]")
    res = subprocess.run(["node", "--input-type=module", "-e", js], text=True, capture_output=True)
    if res.returncode != 0:
        print(f"  Failed: {res.stderr.strip()}")
    else:
        print(res.stdout.rstrip())


def _bench_sqlite(tmp_root: Path) -> None:
    print("\n[SQLite operation latency (WAL + FULL sync)]")
    sdir = tmp_root / "sqlite_bench"
    t0 = time.perf_counter()
    db.init_db(sdir)
    print(f"  init_db() cold:            {(time.perf_counter() - t0)*1000:.2f} ms")

    owner = secrets.token_hex(16)
    wrapped = json.dumps({"nonce": base64.b64encode(b"n" * 24).decode(), "ciphertext": base64.b64encode(b"c" * 48).decode()})
    with closing(db.connect(sdir)) as conn:
        db.create_user(
            conn,
            user_id=owner,
            username="sqlitebench",
            auth_verifier="$argon2id$v=19$m=65536,t=3,p=4$fake$fake",
            kdf_algorithm="argon2id13",
            kdf_opslimit=2,
            kdf_memlimit=67108864,
            kdf_salt=base64.b64encode(b"s" * 16).decode(),
            pw_wrapped_master_key=wrapped,
            rec_wrapped_master_key=wrapped,
            quota_bytes=10 * 1024 * 1024 * 1024,
            created_at="2026-12-29T00:00:00Z",
            updated_at="2026-12-29T00:00:00Z",
        )

    connect_ms = []
    for _ in range(50):
        ts = time.perf_counter()
        with closing(db.connect(sdir)):
            pass
        connect_ms.append((time.perf_counter() - ts) * 1000)

    # Seed 200 files for query timing
    with closing(db.connect(sdir)) as conn:
        for i in range(200):
            fid = f"{i:032x}"
            db.insert_file(conn, fid, owner, 4096, "a" * 64, 300, "b" * 64, f"2026-12-29T00:00:{i%60:02d}Z")
        list_ms = []
        find_ms = []
        sum_ms = []
        for _ in range(50):
            ts = time.perf_counter()
            db.list_files(conn, owner_id=owner)
            list_ms.append((time.perf_counter() - ts) * 1000)

            ts = time.perf_counter()
            db.find_file(conn, f"{100:032x}", owner_id=owner)
            find_ms.append((time.perf_counter() - ts) * 1000)

            ts = time.perf_counter()
            db.get_user_used_bytes(conn, owner)
            sum_ms.append((time.perf_counter() - ts) * 1000)

    print(f"  connect() latency:         {_fmt_lat(connect_ms)}")
    print(f"  list_files(200) latency:   {_fmt_lat(list_ms)}")
    print(f"  find_file() latency:       {_fmt_lat(find_ms)}")
    print(f"  SUM(used_bytes) latency:   {_fmt_lat(sum_ms)}")

    # Measure commit_staged_enc() hold time under single & 4-user concurrent commits
    import io

    contention_dir = tmp_root / "contention_bench"
    db.init_db(contention_dir)
    owners = []
    with closing(db.connect(contention_dir)) as conn:
        for u in range(4):
            uid = secrets.token_hex(16)
            owners.append(uid)
            db.create_user(
                conn,
                user_id=uid,
                username=f"cuser{u}",
                auth_verifier="$argon2id$v=19$m=65536,t=3,p=4$fake$fake",
                kdf_algorithm="argon2id13",
                kdf_opslimit=2,
                kdf_memlimit=67108864,
                kdf_salt=base64.b64encode(b"s" * 16).decode(),
                pw_wrapped_master_key=wrapped,
                rec_wrapped_master_key=wrapped,
                quota_bytes=10 * 1024 * 1024 * 1024,
                created_at="2026-12-29T00:00:00Z",
                updated_at="2026-12-29T00:00:00Z",
            )

    def _one_add(owner_id: str) -> float:
        fid = secrets.token_hex(16)
        enc = _make_enc_bytes(fid, 4096)
        meta = _make_meta_bytes(fid)
        ts = time.perf_counter()
        add_file_stream(io.BytesIO(enc), meta, storage_dir=contention_dir, owner_id=owner_id)
        return (time.perf_counter() - ts) * 1000

    seq_ms = [_one_add(owners[0]) for _ in range(10)]
    barrier = threading.Barrier(4)
    conc_ms: list[float] = []
    lock = threading.Lock()

    def _worker(uid: str) -> None:
        barrier.wait()
        for _ in range(5):
            elapsed = _one_add(uid)
            with lock:
                conc_ms.append(elapsed)

    t_wall = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_worker, uid) for uid in owners]
        for f in futs:
            f.result()
    wall_ms = (time.perf_counter() - t_wall) * 1000
    conc_rps = len(conc_ms) / (wall_ms / 1000.0)
    print(f"  add_file_stream seq:       {_fmt_lat(seq_ms)}")
    print(f"  add_file_stream 4-user:    {_fmt_lat(conc_ms)} | throughput {conc_rps:.1f} commits/s | wall {wall_ms:.1f} ms")


def main() -> int:
    parser = argparse.ArgumentParser(description="VaultNest local performance benchmark")
    parser.add_argument("--max-upload-mib", type=int, default=60, help="Configured upload limit in MiB (default: 60)")
    parser.add_argument("--runs", type=int, default=2, help="Iterations per transfer size (default: 2)")
    parser.add_argument("--skip-client-crypto", action="store_true", help="Skip TypeScript WASM crypto benchmark")
    args = parser.parse_args()

    max_upload_bytes = args.max_upload_mib * 1024 * 1024
    print("=== VaultNest Performance Benchmark (Development Machine) ===")
    print(_hardware_summary())
    print(f"Upload limit: {args.max_upload_mib} MiB | Runs per size: {args.runs}")

    with tempfile.TemporaryDirectory(prefix="vaultnest-bench-") as tmp:
        tmp_root = Path(tmp)
        storage_dir = tmp_root / "storage"
        port = _free_port()
        env = dict(os.environ)
        env.update(
            {
                "VAULTNEST_STORAGE_DIR": str(storage_dir),
                "VAULTNEST_PORT": str(port),
                "VAULTNEST_MAX_UPLOAD_BYTES": str(max_upload_bytes),
                "VAULTNEST_ALLOW_SIGNUP": "true",
                "VAULTNEST_DEFAULT_QUOTA_BYTES": str(2 * 1024 * 1024 * 1024),
            }
        )
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "vaultnest_api"],
            cwd=BACKEND_DIR,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for_server(proc, port)
            pid = proc.pid

            n_cores = os.cpu_count() or 1
            # Idle CPU over 1.0 s (process CPU vs total system CPU)
            cpu0 = _read_proc_cpu_seconds(pid)
            sys_busy0, sys_total0 = _read_system_cpu_ticks()
            t_idle0 = time.monotonic()
            time.sleep(1.0)
            dt_idle = time.monotonic() - t_idle0
            cpu1 = _read_proc_cpu_seconds(pid)
            sys_busy1, sys_total1 = _read_system_cpu_ticks()
            sys_total_pct = (
                ((sys_busy1 - sys_busy0) / (sys_total1 - sys_total0)) * 100.0
                if sys_total1 > sys_total0
                else 0.0
            )
            rss0, hwm0 = _read_proc_rss_mib(pid)
            print("\n[Server idle (1.0s window)]")
            print(
                f"  Process CPU: {_format_cpu_pair(cpu1 - cpu0, dt_idle, n_cores)} | "
                f"Total system CPU: {sys_total_pct:.1f}% | "
                f"Current RSS: {rss0:.1f} MiB | Lifetime peak RSS (VmHWM): {hwm0:.1f} MiB"
            )

            # Auth latency
            reg_body, _, ak = _make_register_body("bench_alice")
            t0 = time.perf_counter()
            st, _, cookie = _http_json(port, "POST", "/auth/register", reg_body)
            reg_ms = (time.perf_counter() - t0) * 1000
            assert st == 201 and cookie is not None

            params_ms = []
            login_ms = []
            me_ms = []
            for _ in range(3):
                ts = time.perf_counter()
                st, _, _ = _http_json(port, "POST", "/auth/login/params", {"username": "bench_alice"})
                params_ms.append((time.perf_counter() - ts) * 1000)
                assert st == 200

                ts = time.perf_counter()
                st, _, new_cookie = _http_json(port, "POST", "/auth/login", {"username": "bench_alice", "authKey": ak})
                login_ms.append((time.perf_counter() - ts) * 1000)
                assert st == 200 and new_cookie is not None
                cookie = new_cookie

                ts = time.perf_counter()
                st, _, _ = _http_json(port, "GET", "/auth/me", cookie=cookie)
                me_ms.append((time.perf_counter() - ts) * 1000)
                assert st == 200

            print("\n[Authentication latency]")
            print(f"  POST /auth/register:        {reg_ms:.1f} ms")
            print(f"  POST /auth/login/params:    {statistics.median(params_ms):.1f} ms (median of 3)")
            print(f"  POST /auth/login (Argon2):  {statistics.median(login_ms):.1f} ms (median of 3)")
            print(f"  GET  /auth/me:              {statistics.median(me_ms):.2f} ms (median of 3)")

            # Upload / download throughput + server CPU & RSS
            near_limit_bytes = max_upload_bytes - (
                CONTAINER_HEADER_BYTES
                + ((max_upload_bytes + CHUNK_SIZE - 1) // CHUNK_SIZE) * OVERHEAD_PER_CHUNK
            )
            sizes = [
                (label, sz)
                for label, sz in [
                    ("1 MiB", 1 * 1024 * 1024),
                    ("10 MiB", 10 * 1024 * 1024),
                    ("50 MiB", 50 * 1024 * 1024),
                ]
                if sz + CONTAINER_HEADER_BYTES <= max_upload_bytes
            ]
            sizes.append((f"Near {args.max_upload_mib} MiB limit", near_limit_bytes))
            print("\n[Server streaming upload / download (proc = 1 core=100%, sys = all cores=100%)]")
            for label, payload_size in sizes:
                up_rates = []
                up_cpu_notes = []
                dl_rates = []
                dl_cpu_notes = []
                for _ in range(args.runs):
                    fid = secrets.token_hex(16)
                    c0 = _read_proc_cpu_seconds(pid)
                    t0 = time.perf_counter()
                    st, enc_total = _http_upload_streaming(port, cookie, fid, payload_size)
                    dt = time.perf_counter() - t0
                    c1 = _read_proc_cpu_seconds(pid)
                    assert st == 201, f"Upload failed: {st}"
                    mib = enc_total / (1024 * 1024)
                    up_rates.append(mib / dt)
                    up_cpu_notes.append(_format_cpu_pair(c1 - c0, dt, n_cores))

                    c0 = _read_proc_cpu_seconds(pid)
                    t0 = time.perf_counter()
                    st, dl_total = _http_download_streaming(port, cookie, fid)
                    dt = time.perf_counter() - t0
                    c1 = _read_proc_cpu_seconds(pid)
                    assert st == 200 and dl_total == enc_total
                    dl_rates.append((dl_total / (1024 * 1024)) / dt)
                    dl_cpu_notes.append(_format_cpu_pair(c1 - c0, dt, n_cores))

                    st, _, _ = _http_json(port, "DELETE", f"/files/{fid}", cookie=cookie)
                    assert st == 200

                rss, hwm = _read_proc_rss_mib(pid)
                print(
                    f"  {label:<20} | UP {statistics.median(up_rates):6.1f} MiB/s "
                    f"({up_cpu_notes[-1]}) | "
                    f"DL {statistics.median(dl_rates):6.1f} MiB/s "
                    f"({dl_cpu_notes[-1]}) | "
                    f"RSS {rss:.1f} MiB / Lifetime peak RSS {hwm:.1f} MiB"
                )

            # Concurrent multi-user HTTP uploads
            cookies = []
            for i in range(4):
                rb, _, _ = _make_register_body(f"conc_user_{i}")
                st, _, c = _http_json(port, "POST", "/auth/register", rb)
                assert st == 201 and c is not None
                cookies.append(c)

            barrier = threading.Barrier(4)
            def _conc_http_upload(ck: str) -> tuple[int, float]:
                fid = secrets.token_hex(16)
                barrier.wait()
                ts = time.perf_counter()
                st, _ = _http_upload_streaming(port, ck, fid, 1024 * 1024)
                return st, (time.perf_counter() - ts) * 1000

            t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(_conc_http_upload, cookies))
            conc_wall = (time.perf_counter() - t0) * 1000
            assert all(st == 201 for st, _ in results)
            latencies = [ms for _, ms in results]
            rss_end, hwm_end = _read_proc_rss_mib(pid)
            conc_mib_s = (len(results) * 1.0) / (conc_wall / 1000.0)
            conc_rps = len(results) / (conc_wall / 1000.0)
            print("\n[Concurrent HTTP uploads (4 users x 1 MiB simultaneously)]")
            print(
                f"  Throughput: {conc_mib_s:.1f} MiB/s ({conc_rps:.1f} req/s) | "
                f"Latency: {_fmt_lat(latencies)} | Wall: {conc_wall:.1f} ms"
            )
            print(
                f"  Current RSS: {rss_end:.1f} MiB | Lifetime peak RSS (VmHWM): {hwm_end:.1f} MiB"
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

        _bench_sqlite(tmp_root)
        if not args.skip_client_crypto:
            _bench_client_crypto([1, 10, 50], tmp_root)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
