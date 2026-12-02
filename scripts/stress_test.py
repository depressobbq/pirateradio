#!/usr/bin/env python3
"""
Pirate Radio Automated Multi-Node Stress & Integration Test Suite
=================================================================
Spawns a live 3-node Pirate Radio release cluster in an isolated temporary
directory (never touching your repo DB or identity key), then verifies:
  1. Automatic LAN/local UDP multicast peer discovery (zero manual flags)
  2. All 12 compiled-in peer-hosted app UIs & catalog endpoints return 200 OK
  3. Concurrent multi-worker HTTP load across all 3 nodes (writes + reads)
  4. Live cross-node P2P replication (records created on Node 1 appear on Nodes 2 & 3)
  5. Cross-node BLAKE3 binary file fetch via TreasureStash (uploaded to Node 1, downloaded from Node 3)

Usage:
  python3 scripts/stress_test.py [--binary target/release/pirate-radio] [--workers 20] [--rounds 8]
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def find_free_tcp_port(start: int) -> int:
    port = start
    while port < 65000:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                port += 1
    raise RuntimeError("No free TCP port found")


def find_free_udp_port(start: int) -> int:
    port = start
    while port < 65000:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.bind(("0.0.0.0", port))
                return port
            except OSError:
                port += 1
    raise RuntimeError("No free UDP port found")


def http_json(base_url: str, method: str, path: str, payload=None, timeout: float = 10.0):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, json.loads(raw.decode("utf-8")), elapsed_ms


def http_get_raw(base_url: str, path: str, timeout: float = 10.0):
    req = urllib.request.Request(f"{base_url}{path}", method="GET")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, raw, elapsed_ms


def http_multipart_upload(base_url: str, path: str, fields: dict, file_field: str, filename: str, file_bytes: bytes):
    boundary = "----PirateStressBoundary987654321"
    chunks = []
    for k, v in fields.items():
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        chunks.append(f"{v}\r\n".encode())
    chunks.append(f"--{boundary}\r\n".encode())
    chunks.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(chunks)

    req = urllib.request.Request(
        f"{base_url}{path}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        raw = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, json.loads(raw.decode("utf-8")), elapsed_ms


def wait_for_ready(base_url: str, timeout_s: float = 15.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            st, _, _ = http_json(base_url, "GET", "/api/apps", timeout=2.0)
            if st == 200:
                return True
        except Exception:
            time.sleep(0.15)
    return False


def main():
    parser = argparse.ArgumentParser(description="Pirate Radio automated multi-node stress test")
    parser.add_argument("--binary", default="target/release/pirate-radio", help="Path to pirate-radio binary")
    parser.add_argument("--nodes", type=int, default=3, help="Number of live nodes to launch (default: 3)")
    parser.add_argument("--workers", type=int, default=18, help="Concurrent HTTP workers (default: 18)")
    parser.add_argument("--rounds", type=int, default=6, help="Operations per worker (default: 6)")
    args = parser.parse_args()

    binary = os.path.abspath(args.binary)
    if not os.path.exists(binary):
        print(f"ERROR: binary not found at {binary}. Run `cargo build --release` first.", file=sys.stderr)
        sys.exit(1)

    tmpdir = tempfile.mkdtemp(prefix="pirate_radio_stress_")
    procs = []
    node_urls = []
    node_tcp_ports = []

    try:
        udp_port = find_free_udp_port(29900)
        next_http = 28080
        next_tcp = 29000
        next_stun = 23478

        print(f"=== Launching {args.nodes} live Pirate Radio nodes (UDP discovery port {udp_port}) ===")
        for idx in range(args.nodes):
            ndir = os.path.join(tmpdir, f"node_{idx}")
            os.makedirs(ndir, exist_ok=True)
            http_port = find_free_tcp_port(next_http)
            next_http = http_port + 1
            tcp_port = find_free_tcp_port(next_tcp)
            next_tcp = tcp_port + 1
            stun_port = find_free_udp_port(next_stun)
            next_stun = stun_port + 1

            cmd = [
                binary,
                "--port", str(http_port),
                "--tcp-port", str(tcp_port),
                "--udp-port", str(udp_port),
                "--stun-port", str(stun_port),
                "--db", os.path.join(ndir, "vault.db"),
                "--identity", os.path.join(ndir, "identity.key"),
            ]
            log_file = open(os.path.join(ndir, "node.log"), "w")
            proc = subprocess.Popen(
                cmd,
                cwd=ndir,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            procs.append((proc, log_file, ndir))
            node_urls.append(f"http://127.0.0.1:{http_port}")
            node_tcp_ports.append(tcp_port)
            print(f"  Node {idx + 1}: HTTP={http_port}, TCP={tcp_port}, STUN={stun_port}, PID={proc.pid}")

        for idx, url in enumerate(node_urls):
            if not wait_for_ready(url, timeout_s=20.0):
                raise RuntimeError(f"Node {idx + 1} failed to become ready at {url}")
        print("[PASS] All nodes booted and HTTP gateways are responsive.\n")

        # 1. Verify automatic UDP LAN/local discovery (zero --bootstrap flags!)
        print("=== 1. Verifying Automatic UDP Peer Discovery ===")
        discovered = False
        deadline = time.time() + 15.0
        peer_counts = []
        while time.time() < deadline:
            peer_counts = []
            for url in node_urls:
                _, data, _ = http_json(url, "GET", "/api/network/peers")
                peer_counts.append(len(data.get("peers", [])))
            if all(c >= args.nodes - 1 for c in peer_counts):
                discovered = True
                break
            time.sleep(0.4)
        if not discovered:
            raise RuntimeError(f"Auto-discovery incomplete: peer counts = {peer_counts}")
        print(f"[PASS] Full mesh auto-discovered via UDP beacons! Peer counts per node: {peer_counts}\n")

        # 2. Smoke-check all compiled-in app UIs & catalog
        print("=== 2. Verifying All App UIs & Gateway Endpoints ===")
        ui_paths = [
            "/", "/portal", "/spaces",
            "/apps/forge", "/apps/tube", "/apps/live", "/apps/tomatoes",
            "/apps/stash", "/apps/cove", "/apps/wiki", "/apps/sound", "/apps/paste",
            "/apps/curation",
        ]
        _, catalog_data, _ = http_json(node_urls[0], "GET", "/api/apps")
        catalog_count = len(catalog_data.get("apps", []))
        assert catalog_count >= 13, f"Expected at least 13 apps in catalog, got {catalog_count}"
        for path in ui_paths:
            st, raw, _ = http_get_raw(node_urls[0], path)
            assert st == 200, f"GET {path} returned {st}"
            assert len(raw) > 200, f"GET {path} returned unexpectedly small body"
            assert b"__PIRATE_HANDLE__" not in raw, f"GET {path} leaked template placeholder"
        print(f"[PASS] Catalog reports {catalog_count} apps; all {len(ui_paths)} UI routes returned 200 OK cleanly.\n")

        # 3. High-concurrency HTTP stress burst across all nodes and apps
        print(f"=== 3. Running Concurrent Stress Load ({args.workers} workers x {args.rounds} rounds across {args.nodes} nodes) ===")
        latencies = []
        errors = []
        created_paste_ids = []
        t_start = time.perf_counter()

        def worker_fn(worker_id: int):
            local_lat = []
            local_errs = []
            local_pastes = []
            for r in range(args.rounds):
                url = node_urls[(worker_id + r) % len(node_urls)]
                tag = f"w{worker_id}_r{r}"
                try:
                    # Paste create
                    st, res, ms = http_json(url, "POST", "/api/paste/create", {
                        "title": f"Stress Drop {tag}",
                        "language": "rust",
                        "content": f"// {tag}\nfn main() {{ println!(\"ahoy {tag}\"); }}\n",
                        "unlisted": False,
                    })
                    assert st == 201
                    local_lat.append(ms)
                    local_pastes.append(res["id"])

                    # Cove post
                    st, _, ms = http_json(url, "POST", "/api/cove/posts/create", {
                        "community": "stress",
                        "title": f"Thread {tag}",
                        "body": f"Body from {tag}",
                    })
                    assert st == 201
                    local_lat.append(ms)

                    # Wiki edit
                    st, _, ms = http_json(url, "POST", f"/api/wiki/article/page_{tag}/edit", {
                        "title": f"Page {tag}",
                        "category": "Stress",
                        "summary": "Automated stress write",
                        "markdown": f"# Page {tag}\n\nLinked to [[Page_w0_r0]].",
                    })
                    assert st == 201
                    local_lat.append(ms)

                    # Read sweep
                    for ep in ("/api/paste/list", "/api/cove/posts", "/api/wiki/articles", "/api/forge/repos"):
                        st, _, ms = http_json(url, "GET", ep)
                        assert st == 200
                        local_lat.append(ms)
                except Exception as exc:
                    local_errs.append(f"{tag} @ {url}: {exc}")
            return local_lat, local_errs, local_pastes

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(worker_fn, i) for i in range(args.workers)]
            for f in concurrent.futures.as_completed(futures):
                l_lat, l_err, l_pastes = f.result()
                latencies.extend(l_lat)
                errors.extend(l_err)
                created_paste_ids.extend(l_pastes)

        wall_s = time.perf_counter() - t_start
        if errors:
            raise RuntimeError(f"Stress burst had {len(errors)} errors; first 5: {errors[:5]}")
        latencies.sort()
        p50 = statistics.median(latencies)
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[int(len(latencies) * 0.99)]
        rps = len(latencies) / wall_s
        print(
            f"[PASS] {len(latencies)} concurrent HTTP requests succeeded (0 errors) in {wall_s:.2f}s "
            f"({rps:.1f} req/s) | p50={p50:.1f}ms p95={p95:.1f}ms p99={p99:.1f}ms max={latencies[-1]:.1f}ms\n"
        )

        # 4. Verify live cross-node P2P AppRecord replication
        print("=== 4. Verifying Cross-Node P2P Replication ===")
        sentinel_title = f"CrossNodeSentinel_{int(time.time())}"
        st, created, _ = http_json(node_urls[0], "POST", "/api/paste/create", {
            "title": sentinel_title,
            "language": "text",
            "content": "Replicated across live Pirate Radio TCP mesh!",
            "unlisted": False,
        })
        assert st == 201
        sentinel_id = created["id"]

        replicated = False
        deadline = time.time() + 12.0
        while time.time() < deadline:
            ok_all = True
            for url in node_urls[1:]:
                try:
                    st, body, _ = http_json(url, "GET", f"/api/paste/{sentinel_id}")
                    if st != 200 or body.get("title") != sentinel_title:
                        ok_all = False
                except Exception:
                    ok_all = False
            if ok_all:
                replicated = True
                break
            time.sleep(0.25)
        if not replicated:
            raise RuntimeError("Sentinel paste did not replicate to all peer nodes in time")
        print(f"[PASS] Signed DeadDrop record created on Node 1 replicated to all {args.nodes - 1} peer nodes!\n")

        # 5. Cross-node BLAKE3 binary file transfer via TreasureStash
        print("=== 5. Verifying Cross-Node BLAKE3 File Transfer (TreasureStash) ===")
        payload_bytes = os.urandom(256 * 1024)  # 256 KiB random binary payload
        expected_sha = hashlib.sha256(payload_bytes).hexdigest()
        st, up_res, up_ms = http_multipart_upload(
            node_urls[0],
            "/api/stash/upload",
            {"title": "Stress Binary Drop", "category": "Archives", "tags": "stress,binary"},
            "file",
            "payload_256k.bin",
            payload_bytes,
        )
        assert st == 201, f"Stash upload failed: {st}"
        download_url = up_res["download_url"]
        print(f"  Uploaded 256 KiB binary to Node 1 ({up_ms:.1f}ms) -> {download_url}")

        # Download it from the LAST node (on-demand P2P BlockRequest fetch!)
        fetched_bytes = None
        deadline = time.time() + 12.0
        while time.time() < deadline:
            try:
                st, raw, dl_ms = http_get_raw(node_urls[-1], download_url)
                if st == 200 and len(raw) == len(payload_bytes):
                    fetched_bytes = raw
                    print(f"  Fetched 256 KiB binary on-demand from Node {args.nodes} ({dl_ms:.1f}ms)")
                    break
            except Exception:
                time.sleep(0.3)
        if fetched_bytes is None:
            raise RuntimeError("Cross-node binary fetch via TreasureStash failed")
        actual_sha = hashlib.sha256(fetched_bytes).hexdigest()
        assert actual_sha == expected_sha, f"SHA-256 mismatch! {actual_sha} != {expected_sha}"
        print(f"[PASS] Byte-exact 256 KiB cross-node BLAKE3 block fetch verified (sha256={actual_sha[:16]}...)\n")

        # 6. Check all processes are still healthy (no crashes/panics)
        for idx, (proc, _, _) in enumerate(procs):
            if proc.poll() is not None:
                raise RuntimeError(f"Node {idx + 1} exited prematurely with code {proc.returncode}")

        print("===========================================================")
        print(" ALL AUTOMATED MULTI-NODE STRESS TESTS PASSED!")
        print("===========================================================")

    finally:
        for proc, log_file, _ in procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            log_file.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
