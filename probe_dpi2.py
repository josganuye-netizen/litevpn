import base64
import os
import socket
import ssl
import time

IP = "104.18.213.235"
BUG = "ava.game.naver.com"
REAL = "sg4-1forcr.zivpn.site"
PATH = "/vless"
CRLF = b"\r\n"

def code(h):
    if not h:
        return "EMPTY"
    p = h.split(CRLF, 1)[0].split()
    return p[1].decode("latin1", "replace") if len(p) > 1 else p[0].decode("latin1", "replace")

def read_resp(sock, buf=b""):
    while b"\r\n\r\n" not in buf:
        d = sock.recv(4096)
        if not d:
            return buf, b""
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    hl = head.lower()
    if code(head) in ("101", "204", "304"):
        return head, rest
    if b"transfer-encoding: chunked" in hl:
        while b"\r\n0\r\n\r\n" not in rest and not rest.startswith(b"0\r\n\r\n"):
            d = sock.recv(4096)
            if not d:
                break
            rest += d
        idx = rest.find(b"\r\n0\r\n\r\n")
        if idx != -1:
            return head, rest[idx + 7:]
        if rest.startswith(b"0\r\n\r\n"):
            return head, rest[5:]
        return head, b""
    cl = 0
    for line in hl.split(CRLF)[1:]:
        if line.startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
    while len(rest) < cl:
        d = sock.recv(4096)
        if not d:
            break
        rest += d
    return head, rest[cl:]

def build_ws(path, host):
    k = base64.b64encode(os.urandom(16)).decode()
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {k}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()

def ms(t0):
    return int((time.monotonic() - t0) * 1000)

def peek_rst(s, t0, log, wait=0.25):
    s.settimeout(wait)
    try:
        d = s.recv(64)
        if not d:
            log.append(f"EOF@{ms(t0)}")
            return False
        log.append(f"rx={len(d)}:{d[:6].hex()}@{ms(t0)}")
        return True
    except socket.timeout:
        return True

def wait_rx(s, t0, log, timeout=1.5):
    s.settimeout(timeout)
    try:
        d = s.recv(256)
        if not d:
            log.append(f"EOF@{ms(t0)}")
        else:
            log.append(f"rx={len(d)}:{d[:6].hex()}@{ms(t0)}")
    except socket.timeout:
        log.append(f"ALIVE@{ms(t0)}")

def run_p80(label, mode):
    p1 = f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: keep-alive\r\n\r\n".encode()
    bin16 = b"\x82\x90" + os.urandom(14)
    s = None
    src = "-"
    log = []
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 80), timeout=5)
        src = s.getsockname()[0]
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(4.0)

        s.sendall(p1)
        h1, _ = read_resp(s)
        log.append(f"{code(h1)}@{ms(t0)}")

        if mode in ("post_bin_1pkt", "post_bin_2pkt"):
            hdr = (
                f"POST / HTTP/1.1\r\nHost: {BUG}\r\n"
                f"Content-Length: 16\r\nConnection: keep-alive\r\n\r\n"
            ).encode()
            if mode == "post_bin_1pkt":
                s.sendall(hdr + bin16)
                log.append(f"tx@{ms(t0)}")
            else:
                s.sendall(hdr)
                log.append(f"th@{ms(t0)}")
                if peek_rst(s, t0, log, 0.2):
                    s.sendall(bin16)
                    log.append(f"tb@{ms(t0)}")
            s.settimeout(4.0)
            h2, _ = read_resp(s)
            log.append(f"{code(h2)}@{ms(t0)}")
        else:
            s.sendall(build_ws(PATH, REAL))
            h2, _ = read_resp(s)
            st2 = code(h2)
            log.append(f"{st2}@{ms(t0)}")
            if st2 == "101":
                if mode == "a101_ascii_g":
                    s.sendall(b"G")
                    log.append(f"t1@{ms(t0)}")
                    if peek_rst(s, t0, log, 0.25):
                        wait_rx(s, t0, log, 1.0)
                elif mode == "a101_get_4b":
                    s.sendall(b"GET ")
                    log.append(f"t1@{ms(t0)}")
                    if peek_rst(s, t0, log, 0.25):
                        wait_rx(s, t0, log, 1.0)
                elif mode == "a101_get_1pkt":
                    s.sendall(b"GET /" + bin16)
                    log.append(f"tx@{ms(t0)}")
                    wait_rx(s, t0, log, 1.5)
                elif mode == "a101_get_2pkt":
                    s.sendall(b"GET / HTTP/1.1\r\n")
                    log.append(f"t1@{ms(t0)}")
                    if peek_rst(s, t0, log, 0.25):
                        s.sendall(bin16)
                        log.append(f"t2@{ms(t0)}")
                        wait_rx(s, t0, log, 1.5)
                elif mode == "a101_post_bin":
                    hdr = (
                        f"POST / HTTP/1.1\r\nHost: {REAL}\r\n"
                        f"Content-Length: 16\r\n\r\n"
                    ).encode()
                    s.sendall(hdr + bin16)
                    log.append(f"tx@{ms(t0)}")
                    wait_rx(s, t0, log, 1.5)

        print(f"{label:15} p=80   {' '.join(log)} (src={src})")
    except Exception as e:
        print(f"{label:15} p=80   {' '.join(log)} ERR {type(e).__name__}@{ms(t0)} (src={src})")
    finally:
        if s:
            s.close()

def run_443(label, sni, tcp_only=False):
    raw = None
    s = None
    src = "-"
    log = []
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((IP, 443), timeout=5)
        src = raw.getsockname()[0]
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log.append(f"tcp@{ms(t0)}")
        if tcp_only:
            if peek_rst(raw, t0, log, 0.5):
                log.append(f"ALIVE@{ms(t0)}")
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            raw.settimeout(4.0)
            s = ctx.wrap_socket(raw, server_hostname=sni) if sni else ctx.wrap_socket(raw)
            log.append(f"tls@{ms(t0)}")
            s.sendall(f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: close\r\n\r\n".encode())
            h, _ = read_resp(s)
            log.append(f"{code(h)}@{ms(t0)}")
        print(f"{label:15} p=443  {' '.join(log)} (src={src})")
    except Exception as e:
        print(f"{label:15} p=443  {' '.join(log)} ERR {type(e).__name__}@{ms(t0)} (src={src})")
    finally:
        if s:
            s.close()
        elif raw:
            raw.close()

run_p80("a101_ascii_g",  "a101_ascii_g")
run_p80("a101_get_4b",   "a101_get_4b")
run_p80("a101_get_1pkt", "a101_get_1pkt")
run_p80("a101_get_2pkt", "a101_get_2pkt")
run_p80("a101_post_bin", "a101_post_bin")
run_p80("post_bin_1pkt", "post_bin_1pkt")
run_p80("post_bin_2pkt", "post_bin_2pkt")
run_443("tcp_443_only",  None, tcp_only=True)
run_443("tls_443_bug",   BUG)
run_443("tls_443_real",  REAL)
run_443("tls_443_cf",    "www.cloudflare.com")
run_443("tls_443_nosni", None)
