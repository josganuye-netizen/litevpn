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

def peek_rst(s, t0, log, wait=0.2):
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

def run_p80(label, mode):
    p1 = f"GET / HTTP/1.1\r\nHost: {BUG}\r\nConnection: keep-alive\r\n\r\n".encode()
    s = None
    log = []
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 80), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3.5)

        if mode != "post_direct_real":
            s.sendall(p1)
            h1, _ = read_resp(s)
            log.append(f"{code(h1)}@{ms(t0)}")

        if mode == "a101_get_1pkt_dump":
            s.sendall(build_ws(PATH, REAL))
            h2, _ = read_resp(s)
            log.append(f"{code(h2)}@{ms(t0)}")
            s.sendall(b"GET /\x82\x90" + os.urandom(14))
            d = s.recv(512)
            txt = d.decode("latin1", "replace").replace("\r\n", " | ")[:220]
            print(f"{label:18} p=80 {' '.join(log)} RESP[{len(d)}]: {txt}")
            return

        if mode == "a101_get_split":
            s.sendall(build_ws(PATH, REAL))
            h2, _ = read_resp(s)
            log.append(f"{code(h2)}@{ms(t0)}")
            for ch in (b"G", b"E", b"T", b" "):
                s.sendall(ch)
                log.append(f"tx({ch.decode()})@{ms(t0)}")
                if not peek_rst(s, t0, log, 0.25):
                    break
            print(f"{label:18} p=80 {' '.join(log)}")
            return

        if mode in ("post_real_bin", "post_direct_real"):
            body = b"\x82\x90" + os.urandom(254)
            hdr = (
                f"POST {PATH} HTTP/1.1\r\nHost: {REAL}\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n"
            ).encode()
            s.sendall(hdr)
            log.append(f"th@{ms(t0)}")
            if peek_rst(s, t0, log, 0.2):
                s.sendall(body)
                log.append(f"tb@{ms(t0)}")
                s.settimeout(3.5)
                h2, _ = read_resp(s)
                log.append(f"{code(h2)}@{ms(t0)}")

        elif mode == "post_bug_2k":
            part = b"\x82\x90" + os.urandom(1022)
            hdr = (
                f"POST / HTTP/1.1\r\nHost: {BUG}\r\n"
                f"Content-Length: {len(part)*2}\r\nConnection: keep-alive\r\n\r\n"
            ).encode()
            s.sendall(hdr)
            log.append(f"th@{ms(t0)}")
            if peek_rst(s, t0, log, 0.2):
                s.sendall(part); log.append(f"t1@{ms(t0)}")
                if peek_rst(s, t0, log, 0.2):
                    s.sendall(part); log.append(f"t2@{ms(t0)}")
                    s.settimeout(3.5)
                    h2, _ = read_resp(s)
                    log.append(f"{code(h2)}@{ms(t0)}")

        elif mode == "post_chunked_2p":
            hdr = (
                f"POST {PATH} HTTP/1.1\r\nHost: {REAL}\r\n"
                f"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            ).encode()
            c1 = b"\x82\x90" + os.urandom(30)
            c2 = b"\x00\x01" + os.urandom(30)
            s.sendall(hdr)
            log.append(f"th@{ms(t0)}")
            if peek_rst(s, t0, log, 0.2):
                s.sendall(f"{len(c1):x}\r\n".encode() + c1 + CRLF)
                log.append(f"c1@{ms(t0)}")
                if peek_rst(s, t0, log, 0.25):
                    s.sendall(f"{len(c2):x}\r\n".encode() + c2 + CRLF + b"0\r\n\r\n")
                    log.append(f"c2@{ms(t0)}")
                    s.settimeout(3.5)
                    h2, _ = read_resp(s)
                    log.append(f"{code(h2)}@{ms(t0)}")

        print(f"{label:18} p=80 {' '.join(log)}")
    except Exception as e:
        print(f"{label:18} p=80 {' '.join(log)} ERR {type(e).__name__}@{ms(t0)}")
    finally:
        if s:
            s.close()

def build_ch(sni=None, rec_split_at=None):
    ciphers = bytes.fromhex("130113021303c02bc02fcca9cca8")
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
    sv = b"\x04\x03\x04\x03\x03"
    exts += b"\x00\x2b" + struct.pack("!H", len(sv)) + sv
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

def run_443_nosni_msg():
    raw = None
    s = None
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((IP, 443), timeout=5)
        raw.settimeout(3.0)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw)
        print(f"{'tls_nosni_msg':18} p=443 OK@{ms(t0)}")
    except Exception as e:
        print(f"{'tls_nosni_msg':18} p=443 {type(e).__name__}@{ms(t0)}: {e}")
    finally:
        if s:
            s.close()
        elif raw:
            raw.close()

def run_443_raw(label, sni, mode="single"):
    s = None
    log = []
    t0 = time.monotonic()
    try:
        s = socket.create_connection((IP, 443), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3.0)
        log.append(f"tcp@{ms(t0)}")
        if mode == "rec_frag":
            recs = build_ch(sni, rec_split_at=73)
            s.sendall(recs[0]); log.append(f"r1@{ms(t0)}")
            time.sleep(0.05)
            s.sendall(recs[1]); log.append(f"r2@{ms(t0)}")
        elif mode == "tcp_frag":
            rec = build_ch(sni)[0]
            s.sendall(rec[:78]); log.append(f"s1@{ms(t0)}")
            time.sleep(0.05)
            s.sendall(rec[78:]); log.append(f"s2@{ms(t0)}")
        else:
            s.sendall(build_ch(sni)[0]); log.append(f"tx@{ms(t0)}")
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

run_p80("a101_get_1pkt_dump", "a101_get_1pkt_dump")
run_p80("a101_get_split",     "a101_get_split")
run_p80("post_real_bin",      "post_real_bin")
run_p80("post_direct_real",   "post_direct_real")
run_p80("post_bug_2k",        "post_bug_2k")
run_p80("post_chunked_2p",    "post_chunked_2p")
run_443_nosni_msg()
run_443_raw("ch_nosni",       None, "single")
run_443_raw("ch_bug_single",  BUG,  "single")
run_443_raw("ch_bug_tcpfrag", BUG,  "tcp_frag")
run_443_raw("ch_bug_recfrag", BUG,  "rec_frag")
run_443_raw("ch_real_recfrag", REAL, "rec_frag")
run_443_raw("ch_cf_recfrag",  "www.cloudflare.com", "rec_frag")
