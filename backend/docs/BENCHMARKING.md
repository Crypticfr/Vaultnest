# VaultNest Benchmarking Guide (Lenovo G580 Target Server)

This guide covers running optional, lightweight benchmarks on the target home server without disturbing existing homelab services.

**Target hardware:**
- CPU: Intel Core i3-3120M (2 physical cores / 4 logical threads)
- RAM: 10 GB
- Storage: Internal SSD
- OS: Zorin OS 18.1 (Ubuntu-based)
- Co-hosted services: Jellyfin, Samba, Radarr, Sonarr, qBittorrent, etc.

> **Important:** `bench.py` uses **only temporary directories and temporary SQLite databases**, cleans up automatically, and never touches real vaults, personal files, or production databases. Do **not** stop existing homelab services if you want realistic co-hosted numbers.

---

## 1. Requirements & Setup

- **Python:** `3.11+` (with `python3-venv` installed)
- **Node.js:** `>= 20` (optional — only needed for client-side TypeScript WASM crypto timings; pass `--skip-client-crypto` if benchmarking server-only)

From the repository root:

```bash
# Python backend environment (isolated, does not touch system Python)
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd ..

# Optional: build TypeScript modules for client-side crypto benchmark
npm ci
npm run build
```

---

## 2. Measuring Idle System Baseline First

Before running VaultNest benchmarks, record the server's normal background usage while Jellyfin, Samba, Radarr, Sonarr, and qBittorrent are idle/running normally:

```bash
# Overall CPU, load average, and RAM headroom
uptime
free -h
vmstat 1 5

# Quick disk free space check for temporary files (ensure >= 2 GiB free in /tmp)
df -h /tmp
```

Save that output alongside your benchmark output so you can compare VaultNest overhead against the existing baseline.

---

## 3. Running the VaultNest Benchmark

Standard run (tests `1 MiB`, `10 MiB`, `50 MiB`, and near the `100 MiB` upload limit, plus 4-user concurrent uploads, SQLite latencies, and client-side TypeScript crypto):

```bash
backend/.venv/bin/python3 -B backend/bench.py --max-upload-mib 100 --runs 3
```

Server-only run (skipping TypeScript crypto timings):

```bash
backend/.venv/bin/python3 -B backend/bench.py --max-upload-mib 100 --runs 3 --skip-client-crypto
```

Quick smoke run (smaller upload cap):

```bash
backend/.venv/bin/python3 -B backend/bench.py --max-upload-mib 60 --runs 2
```

To inspect VaultNest's CPU and memory independently alongside system load, run `iostat -x 1` (if `sysstat` is installed) or `top -p $(pgrep -f vaultnest_api)` in a second terminal during the run.

---

## 4. How to Read the Output

### CPU percentages on a 4-thread CPU (i3-3120M)
`bench.py` reports **two** CPU numbers per measurement:
- **`proc` (process CPU):** From `/proc/<pid>/stat` (`utime + stime`). `100%` = **1 full logical thread**. On the 4-thread i3-3120M, maximum possible process CPU is `400%`.
- **`sys` (normalized system share):** `proc / logical_cores`. `100%` = **all 4 logical threads fully saturated**. For example, `proc 100% / sys 25%` means VaultNest used 1 thread (25% of total CPU capacity), leaving 3 threads free for Jellyfin/Samba/etc.
- **`Total system CPU`** (reported during idle): From `/proc/stat` across the entire OS (includes all homelab services).
- **`N/A (too short)` / `<res (0 ticks)`:** Printed when a transfer finished faster than ~50 ms (Linux clock-tick resolution is usually 10 ms / 100 Hz) so short runs are never misread as "zero CPU".

### Memory numbers
- **`Current RSS (VmRSS)`:** RAM resident at that moment (expected ~55–65 MiB idle).
- **`Lifetime peak RSS (VmHWM)`:** Highest RAM the server process has **ever** used since startup (monotonic high-water mark). On startup, `PasswordHasher` precomputes a dummy Argon2id hash (~64 MiB), so seeing `Lifetime peak RSS` around `110–130 MiB` from the start is normal and does **not** grow with file size during streaming uploads/downloads.

### Single-user vs concurrent uploads & contention
- Compare `add_file_stream seq` vs `add_file_stream 4-user` (`median` and `p95` latency, plus `commits/s` throughput).
- For HTTP concurrency, `bench.py` separates **throughput** (`MiB/s`, `req/s`) from **per-request latency** (`median`, `p95`).

### Identifying the bottleneck
| Symptom | Likely bottleneck |
| --- | --- |
| High `proc` CPU (`> 100%`), low disk wait | **CPU** (SHA-256 hashing or Argon2id logins; expected on i3-3120M during Argon2id) |
| High `iowait` in `vmstat` / slow `add_file_stream` (`> 20 ms`) | **Disk / `fsync`** (SSD queue shared with qBittorrent/Jellyfin/Radarr/Sonarr) |
| Low `proc` CPU and low `iowait` on LAN tests | **Network** (Fast Ethernet/Wi-Fi; loopback benchmark skips physical NIC) |
| `POST /auth/login` slow under bursts | **Argon2id concurrency cap** (`max_concurrent_auth=2` protects RAM at ~128 MiB) |

---

## 5. Development-Machine Reference (Not Lenovo Hardware)

For comparison **only** — measured on a WSL2 development machine (`AMD Ryzen 5 5600H`, 12 logical cores, `7.43 GiB` RAM, Python `3.14.4`, SQLite `3.46.1`) with `--max-upload-mib 100 --runs 2`:

| Metric | WSL2 Ryzen 5 5600H snapshot | Lenovo i3-3120M |
| --- | --- | --- |
| Server idle RSS | `56.2 MiB` | *(not yet measured)* |
| Server lifetime peak RSS (`VmHWM`) | `113.8–120.4 MiB` | *(not yet measured)* |
| `POST /auth/login` (Argon2id) | `60.3 ms` | *(not yet measured)* |
| `GET /auth/me` | `3.97 ms` | *(not yet measured)* |
| Upload near `100 MiB` | `460.2 MiB/s` | *(not yet measured)* |
| Download near `100 MiB` | `796.5 MiB/s` | *(not yet measured)* |
| `add_file_stream` seq / 4-user median | `5.73 ms` / `5.78 ms` | *(not yet measured)* |
| Client TS `50 MiB` encrypt / decrypt | `205.6` / `207.5 MiB/s` | *(not yet measured)* |

Expect lower raw throughput and higher Argon2id latency on the 2012 i3-3120M (no AVX2/SHA extensions), which is completely fine for a personal homelab server. Record your actual Lenovo numbers here after running `bench.py`.
