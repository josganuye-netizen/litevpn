import base64
import os
import socket
import ssl
import time

IP = "104.18.213.235"  # sesuaikan kalau beda dari skrip awal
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

def ws_frame(op, payload, fin=1, mask=True):
    b0 = (0x80 if fin else 0x00) | op
    n = len(payload)
    mbit = 0x80 if mask else 0x00
    if n < 126:
        hdr = bytes([b0, mbit | n])
    else:
        hdr = bytes([b0, mbit | 126]) + n.to_bytes(2, "big")
    if not mask:
        return hdr + payload
    m = os.urandom(4)
    return hdr + m + bytes(b ^ m[i % 4] for i, b in enumerate(payload))

def build_ws(path, host, with_key=True):
    extra = ""
    if with_key:
        k = base64.b64encode(os.urandom(16)).decode()
        extra = f"Sec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n"
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"{extra}\r\n"
    ).encode()

def ms(t0):
    return int((time.monotonic() - t0) * 1000)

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

def run(label, port, mode, use_tls=False):
    p1 = f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: keep-alive\r\n\r\n".encode()
    raw = None
    s = None
    src = "-"
    log = []
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((IP, port), timeout=5)
        src = raw.getsockname()[0]
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            s = ctx.wrap_socket(raw, server_hostname=BUG)
            log.append(f"tls@{ms(t0)}")
        else:
            s = raw
        s.settimeout(4.0)

        s.sendall(p1)
        h1, _ = read_resp(s)
        log.append(f"{code(h1)}@{ms(t0)}")

        if mode == "raw_ws_no_upg":
            s.sendall(ws_frame(0x02, b"X" * 16))
            log.append(f"tx@{ms(t0)}")
            wait_rx(s, t0, log, 1.5)
        else:
            p2 = build_ws(PATH, REAL, with_key=(mode != "httpupg_no_key"))
            s.sendall(p2)
            h2, _ = read_resp(s)
            st2 = code(h2)
            log.append(f"{st2}@{ms(t0)}")

            if st2 == "101":
                if mode == "ws_split_1b":
                    f = ws_frame(0x02, b"X" * 16)
                    s.sendall(f[:1]); log.append(f"t1@{ms(t0)}")
                    time.sleep(0.25)
                    s.sendall(f[1:]); log.append(f"t2@{ms(t0)}")
                elif mode == "ws_split_byte":
                    f = ws_frame(0x02, b"X" * 16)
                    for i in range(6):
                        s.sendall(f[i:i+1])
                        time.sleep(0.08)
                    s.sendall(f[6:]); log.append(f"tx@{ms(t0)}")
                elif mode == "ws_ext_140":
                    s.sendall(ws_frame(0x02, b"X" * 140))
                    log.append(f"tx@{ms(t0)}")
                elif mode == "ws_ext_split1b":
                    f = ws_frame(0x02, b"X" * 140)
                    s.sendall(f[:1]); log.append(f"t1@{ms(t0)}")
                    time.sleep(0.25)
                    s.sendall(f[1:]); log.append(f"t2@{ms(t0)}")
                elif mode == "ws_unmasked_16":
                    s.sendall(ws_frame(0x02, b"X" * 16, mask=False))
                    log.append(f"tx@{ms(t0)}")
                elif mode == "ws_fin0_16":
                    s.sendall(ws_frame(0x02, b"X" * 16, fin=0))
                    log.append(f"tx@{ms(t0)}")
                elif mode == "ws_raw_bytes":
                    s.sendall(b"\x00\x01" + os.urandom(14))
                    log.append(f"tx@{ms(t0)}")
                elif mode == "httpupg_no_key":
                    s.sendall(f"GET / HTTP/1.1\r\nHost: {REAL}\r\n\r\n".encode())
                    log.append(f"tx@{ms(t0)}")
                elif mode == "wss_bin_16":
                    s.sendall(ws_frame(0x02, b"X" * 16))
                    log.append(f"tx@{ms(t0)}")
                wait_rx(s, t0, log, 1.5)

        print(f"{label:16} p={port:<4} {' '.join(log)} (src={src})")
    except Exception as e:
        print(f"{label:16} p={port:<4} {' '.join(log)} ERR {type(e).__name__}@{ms(t0)} (src={src})")
    finally:
        if s:
            s.close()
        elif raw:
            raw.close()

run("ws_split_1b",    80,  "ws_split_1b")
run("ws_split_byte",  80,  "ws_split_byte")
run("ws_ext_140",     80,  "ws_ext_140")
run("ws_ext_split1b", 80,  "ws_ext_split1b")
run("ws_unmasked_16", 80,  "ws_unmasked_16")
run("ws_fin0_16",     80,  "ws_fin0_16")
run("ws_raw_bytes",   80,  "ws_raw_bytes")
run("raw_ws_no_upg",  80,  "raw_ws_no_upg")
run("httpupg_no_key", 80,  "httpupg_no_key")
run("wss_443_bug",    443, "wss_bin_16", use_tls=True)
