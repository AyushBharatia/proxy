"""HTTP/HTTPS proxy server with request logging and response caching."""

import os
import select
import socket
import sys
import threading
import time
from urllib.parse import urlparse

HOST = "127.0.0.1"
PORT = 8080
BUFFER_SIZE = 8192
CACHE_TTL = 60
CONNECT_TIMEOUT = 10
CLIENT_TIMEOUT = 30


class C:
    RESET = "\033[0m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    MAGENTA = "\033[35m"


cache = {}
cache_lock = threading.Lock()
stats = {"requests": 0, "hits": 0, "bytes": 0}
stats_lock = threading.Lock()


def cache_get(key):
    with cache_lock:
        entry = cache.get(key)
        if not entry:
            return None
        ts, data = entry
        if time.time() - ts >= CACHE_TTL:
            del cache[key]
            return None
        return data


def cache_put(key, data):
    with cache_lock:
        cache[key] = (time.time(), data)


def record(size, hit):
    with stats_lock:
        stats["requests"] += 1
        stats["bytes"] += size
        if hit:
            stats["hits"] += 1


def log(method, url, status, size, ms, tag):
    ts = time.strftime("%H:%M:%S")
    if status >= 500:
        sc = C.RED
    elif status >= 400:
        sc = C.YELLOW
    elif status >= 300:
        sc = C.CYAN
    else:
        sc = C.GREEN
    if tag == "HIT":
        tc = C.MAGENTA
    elif tag == "TUNNEL":
        tc = C.CYAN
    elif tag == "ERROR":
        tc = C.RED
    else:
        tc = C.DIM
    print(
        f"{C.DIM}[{ts}]{C.RESET} {C.BOLD}{method:<7}{C.RESET} "
        f"{sc}{status:<3}{C.RESET} "
        f"{size:>7}b {ms:>4}ms {tc}{tag:<12}{C.RESET} {url}",
        flush=True,
    )


def parse_request_head(data):
    try:
        header_end = data.index(b"\r\n\r\n")
    except ValueError:
        return None
    head = data[:header_end].decode("iso-8859-1", errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) != 3:
        return None
    method, target, version = parts
    host = None
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    return method, target, version, host


def resolve_target(method, target, host):
    """Return (server_host, server_port, path, cache_key)."""
    if target.startswith("http://"):
        u = urlparse(target)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        return u.hostname, u.port or 80, path, target
    if not host:
        return None
    if ":" in host:
        h, p = host.rsplit(":", 1)
        port = int(p)
    else:
        h, port = host, 80
    return h, port, target, f"http://{host}{target}"


def rewrite_request(data, method, path):
    try:
        header_end = data.index(b"\r\n\r\n")
    except ValueError:
        header_end = len(data)
    head = data[:header_end].decode("iso-8859-1", errors="replace")
    body = data[header_end:]
    lines = head.split("\r\n")
    kept = [f"{method} {path} HTTP/1.1"]
    for line in lines[1:]:
        lower = line.lower()
        if lower.startswith("connection:") or lower.startswith("proxy-connection:"):
            continue
        kept.append(line)
    kept.append("Connection: close")
    return ("\r\n".join(kept)).encode("iso-8859-1") + body


def parse_status(response):
    try:
        status_line = response.split(b"\r\n", 1)[0].decode("iso-8859-1")
        return int(status_line.split(" ")[1])
    except Exception:
        return 0


def handle_http(client, data, method, target, host):
    start = time.time()
    resolved = resolve_target(method, target, host)
    if not resolved:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        log(method, target, 400, 0, 0, "BAD")
        return
    server_host, server_port, path, cache_key = resolved

    if method == "GET":
        cached = cache_get(cache_key)
        if cached is not None:
            client.sendall(cached)
            ms = int((time.time() - start) * 1000)
            record(len(cached), True)
            log(method, cache_key, parse_status(cached), len(cached), ms, "HIT")
            return

    forwarded = rewrite_request(data, method, path)

    try:
        with socket.create_connection(
            (server_host, server_port), timeout=CONNECT_TIMEOUT
        ) as server:
            server.sendall(forwarded)
            response = bytearray()
            while True:
                chunk = server.recv(BUFFER_SIZE)
                if not chunk:
                    break
                response.extend(chunk)
                client.sendall(chunk)
    except (socket.gaierror, socket.timeout, ConnectionError, OSError):
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        ms = int((time.time() - start) * 1000)
        log(method, cache_key, 502, 0, ms, "ERROR")
        return

    status = parse_status(bytes(response))
    ms = int((time.time() - start) * 1000)
    tag = "MISS"
    if method == "GET" and 200 <= status < 300:
        cache_put(cache_key, bytes(response))
        tag = "CACHED"
    record(len(response), False)
    log(method, cache_key, status, len(response), ms, tag)


def handle_connect(client, target):
    start = time.time()
    if ":" not in target:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        return
    host, port_s = target.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        return

    try:
        server = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except (socket.gaierror, socket.timeout, ConnectionError, OSError):
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        log("CONNECT", target, 502, 0, 0, "ERROR")
        return

    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    ms = int((time.time() - start) * 1000)
    log("CONNECT", target, 200, 0, ms, "TUNNEL")

    total = 0
    try:
        client.setblocking(False)
        server.setblocking(False)
        while True:
            readable, _, _ = select.select([client, server], [], [], 60)
            if not readable:
                break
            done = False
            for s in readable:
                try:
                    chunk = s.recv(BUFFER_SIZE)
                except BlockingIOError:
                    continue
                if not chunk:
                    done = True
                    break
                total += len(chunk)
                other = server if s is client else client
                other.sendall(chunk)
            if done:
                break
    except (ConnectionError, OSError):
        pass
    finally:
        record(total, False)
        try:
            server.close()
        except OSError:
            pass


def handle_client(client, addr):
    try:
        client.settimeout(CLIENT_TIMEOUT)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(BUFFER_SIZE)
            if not chunk:
                return
            data += chunk
            if len(data) > 65536:
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                return

        parsed = parse_request_head(data)
        if not parsed:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        method, target, _version, host = parsed

        if method == "CONNECT":
            handle_connect(client, target)
        else:
            handle_http(client, data, method, target, host)
    except (socket.timeout, ConnectionError, OSError):
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def banner():
    print(f"{C.BOLD}{C.CYAN}HTTP Proxy Server{C.RESET}")
    print(f"  listening  {C.BOLD}{HOST}:{PORT}{C.RESET}")
    print(f"  cache TTL  {CACHE_TTL}s")
    print()
    print(f"{C.DIM}Point your browser/curl at http://{HOST}:{PORT}{C.RESET}")
    print(f"{C.DIM}  curl -x http://{HOST}:{PORT} http://example.com{C.RESET}")
    print(f"{C.DIM}  curl -x http://{HOST}:{PORT} https://example.com{C.RESET}")
    print(f"{C.DIM}Ctrl+C to stop{C.RESET}")
    print("-" * 60)


def main():
    if sys.platform == "win32":
        os.system("")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((HOST, PORT))
    except OSError as e:
        print(f"{C.RED}Cannot bind {HOST}:{PORT} — {e}{C.RESET}")
        return 1
    srv.listen(128)
    srv.settimeout(0.5)

    banner()

    try:
        while True:
            try:
                client, addr = srv.accept()
            except socket.timeout:
                continue
            t = threading.Thread(
                target=handle_client, args=(client, addr), daemon=True
            )
            t.start()
    except KeyboardInterrupt:
        print()
        print("-" * 60)
        with stats_lock:
            r, h, b = stats["requests"], stats["hits"], stats["bytes"]
        rate = (h / r * 100) if r else 0
        print(
            f"{C.BOLD}Summary:{C.RESET} {r} requests, "
            f"{h} cache hits ({rate:.1f}%), "
            f"{b:,} bytes relayed, "
            f"{len(cache)} cached entries"
        )
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
