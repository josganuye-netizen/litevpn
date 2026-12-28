import base64
import os
import socket
import ssl
import struct
import time

IP = "104.18.213.235"
BUG = "ava.game.naver.com"
REAL = "sg4-1forcr.zivpn.site"
PATH = "/vless"
CRLF = b"\r\n"

print("OpenSSL:", ssl.OPENSSL_VERSION)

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

def ws_frame(op, payload):
    m = os.urandom(4)
    hdr = bytes([0x80 | op, 0x80 | len(payload)])
    return hdr + m + bytes(b ^ m[i % 4] for i, b in enumerate(payload))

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

def dump_post_direct():
    s = None
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 80), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3.0)
        hdr = (
            f"POST {PATH} HTTP/1.1\r\nHost: {REAL}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: 16\r\nConnection: close\r\n\r\n"
        ).encode()
        s.sendall(hdr)
        d = s.recv(512)
        txt = d.decode("latin1", "replace").replace("\r\n", " | ")[:260]
        print(f"{'post_direct_dump':18} p=80 rx@{ms(t0)} [{len(d)}]: {txt}")
    except Exception as e:
        print(f"{'post_direct_dump':18} p=80 ERR {type(e).__name__}@{ms(t0)}")
    finally:
        if s:
            s.close()

def run_post_16k(label, host, path):
    p1 = f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: keep-alive\r\n\r\n".encode()
    s = None
    log = []
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 80), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(4.0)
        s.sendall(p1)
        h1, _ = read_resp(s)
        log.append(f"{code(h1)}@{ms(t0)}")
        total = 16384
        hdr = (
            f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {total}\r\nConnection: keep-alive\r\n\r\n"
        ).encode()
        s.sendall(hdr)
        for _ in range(16):
            s.sendall(b"\x82\x90" + os.urandom(1022))
            time.sleep(0.015)
        log.append(f"sent16k@{ms(t0)}")
        h2, _ = read_resp(s)
        log.append(f"{code(h2)}@{ms(t0)}")
        print(f"{label:18} p=80 {' '.join(log)}")
    except Exception as e:
        print(f"{label:18} p=80 {' '.join(log)} ERR {type(e).__name__}@{ms(t0)}")
    finally:
        if s:
            s.close()

def build_ch12(sni, pad_len=0, rec_split_at=None):
    ciphers = bytes.fromhex("c02bc02fcca9cca8")
    exts = b""
    if sni:
        sb = sni.encode()
        sni_list = b"\x00" + struct.pack("!H", len(sb)) + sb
        sni_body = struct.pack("!H", len(sni_list)) + sni_list
        exts += b"\x00\x00" + struct.pack("!H", len(sni_body)) + sni_body
    sg = b"\x00\x04\x00\x1d\x00\x17"
    exts += b"\x00\x0a" + struct.pack("!H", len(sg)) + sg
    exts += b"\x00\x0b\x00\x02\x01\x00"
    sa = b"\x00\x06\x08\x04\x04\x03\x04\x01"
    exts += b"\x00\x0d" + struct.pack("!H", len(sa)) + sa
    alpn = b"\x08http/1.1"
    alpn_list = struct.pack("!H", len(alpn)) + alpn
    exts += b"\x00\x10" + struct.pack("!H", len(alpn_list)) + alpn_list
    if pad_len > 0:
        exts += b"\x00\x15" + struct.pack("!H", pad_len) + b"\x00" * pad_len
    body = (
        b"\x03\x03" + os.urandom(32) + b"\x00"
        + struct.pack("!H", len(ciphers)) + ciphers
        + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    if rec_split_at and 0 < rec_split_at < len(hs):
        p1, p2 = hs[:rec_split_at], hs[rec_split_at:]
        return [
            b"\x16\x03\x01" + struct.pack("!H", len(p1)) + p1,
            b"\x16\x03\x01" + struct.pack("!H", len(p2)) + p2,
        ]
    return [b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs]

def run_ch12(label, sni, pad_len=0, mode="single"):
    s = None
    log = []
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 443), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3.0)
        log.append(f"tcp@{ms(t0)}")
        if mode == "rec_frag":
            recs = build_ch12(sni, pad_len=pad_len, rec_split_at=68)
            log.append(f"sz={len(recs[0])}+{len(recs[1])}")
            s.sendall(recs[0]); time.sleep(0.05)
            s.sendall(recs[1]); log.append(f"tx@{ms(t0)}")
        elif mode == "tcp_frag":
            rec = build_ch12(sni, pad_len=pad_len)[0]
            log.append(f"sz={len(rec)}")
            s.sendall(rec[:73]); time.sleep(0.05)
            s.sendall(rec[73:]); log.append(f"tx@{ms(t0)}")
        else:
            rec = build_ch12(sni, pad_len=pad_len)[0]
            log.append(f"sz={len(rec)}")
            s.sendall(rec); log.append(f"tx@{ms(t0)}")
        d = s.recv(128)
        if not d:
            log.append(f"EOF@{ms(t0)}")
        else:
            tag = "SH" if d[0] == 0x16 else ("ALERT" if d[0] == 0x15 else "OTHER")
            log.append(f"{tag}:{d[:7].hex()}@{ms(t0)}")
        print(f"{label:18} p=443 {' '.join(log)}")
    except Exception as e:
        print(f"{label:18} p=443 {' '.join(log)} ERR {type(e).__name__}@{ms(t0)}")
    finally:
        if s:
            s.close()

def run_ssl_ws(label, sni, max_v=None, test_ws=False):
    raw = None
    s = None
    log = []
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((IP, 443), timeout=5)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.settimeout(4.0)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        if max_v is not None:
            ctx.maximum_version = max_v
        s = ctx.wrap_socket(raw, server_hostname=sni)
        log.append(f"{s.version()}@{ms(t0)}")
        s.sendall(f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: keep-alive\r\n\r\n".encode())
        h1, _ = read_resp(s)
        log.append(f"{code(h1)}@{ms(t0)}")
        if test_ws:
            s.sendall(build_ws(PATH, REAL))
            h2, _ = read_resp(s)
            st2 = code(h2)
            log.append(f"{st2}@{ms(t0)}")
            if st2 == "101":
                s.sendall(ws_frame(0x02, b"X" * 16))
                log.append(f"tx@{ms(t0)}")
                s.settimeout(1.2)
                try:
                    d = s.recv(128)
                    log.append(f"rx={len(d)}:{d[:6].hex()}@{ms(t0)}" if d else f"EOF@{ms(t0)}")
                except socket.timeout:
                    log.append(f"ALIVE@{ms(t0)}")
        print(f"{label:18} p=443 {' '.join(log)}")
    except Exception as e:
        print(f"{label:18} p=443 {' '.join(log)} ERR {type(e).__name__}@{ms(t0)}: {e}")
    finally:
        if s:
            s.close()
        elif raw:
            raw.close()

dump_post_direct()
run_post_16k("post_bug_16k",  BUG,  "/")
run_post_16k("post_real_16k", REAL, PATH)

run_ch12("ch12_bug",          BUG)
run_ch12("ch12_real",         REAL)
run_ch12("ch12_cf",           "www.cloudflare.com")
run_ch12("ch12_bug_p500",     BUG, pad_len=500)
run_ch12("ch12_bug_p1450",    BUG, pad_len=1450)
run_ch12("ch12_bug_tcpfrag",  BUG, mode="tcp_frag")
run_ch12("ch12_bug_recfrag",  BUG, mode="rec_frag")

run_ssl_ws("ssl12_bug_ws",    BUG,  ssl.TLSVersion.TLSv1_2, test_ws=True)
run_ssl_ws("ssl12_real",      REAL, ssl.TLSVersion.TLSv1_2)
run_ssl_ws("ssl12_cf",        "www.cloudflare.com", ssl.TLSVersion.TLSv1_2)
run_ssl_ws("ssl13_bug",       BUG,  None)
