import base64, os, socket, ssl

IP = "104.18.213.235"
BUG = "ava.game.naver.com"
REAL = "sg4-1forcr.zivpn.site"
PATH = "/vless"

def ws_req(host):
    k = base64.b64encode(os.urandom(16)).decode()
    return (
        f"GET {PATH} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {k}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()

def cek(label, sni, host):
    try:
        raw = socket.create_connection((IP, 443), 5)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=sni)
        s.sendall(ws_req(host))
        d = s.recv(512).decode("latin1", "replace")
        s.close()
        baris1 = d.split("\r\n", 1)[0]
        print(f"{label:12} -> {baris1}")
        if "403" in baris1:
            print("  ", d.replace("\r\n", " | ")[:160])
    except Exception as e:
        print(f"{label:12} -> ERR {e}")

cek("sni=REAL", REAL, REAL)
cek("sni=BUG",  BUG,  REAL)
