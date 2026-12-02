"""Test-owned traffic endpoints for the batch B proof, run in the root or the
peer namespace. Payloads are random test bytes; replies are counts only.

  serve <tcp-port,...> <udp-port,...>  echo servers on 0.0.0.0; prints READY
  tcp <address> <port> <timeout>       one echo round trip: prints 1 or 0
  udp <address> <port> <count> <window>  a burst; prints distinct replies
  resolve <name>                        IPv4 answers as JSON, or a fixed status
"""
import json
import os
import selectors
import socket
import sys
import threading
import time


def serve(tcp_ports, udp_ports):
    sockets = []
    for port in tcp_ports:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(16)
        sockets.append(server)
    for port in udp_ports:
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("0.0.0.0", port))
        sockets.append(server)

    def echo(connection):
        with connection:
            connection.settimeout(10)
            try:
                while data := connection.recv(4096):
                    connection.sendall(data)
            except OSError:
                pass

    selector = selectors.DefaultSelector()
    for server in sockets:
        selector.register(server, selectors.EVENT_READ)
    print("READY", flush=True)
    # The parent closes stdin to stop the servers.
    threading.Thread(target=lambda: (sys.stdin.read(), os._exit(0)), daemon=True).start()
    while True:
        for key, _ in selector.select():
            server = key.fileobj
            if server.type == socket.SOCK_STREAM:
                connection, _ = server.accept()
                threading.Thread(target=echo, args=(connection,), daemon=True).start()
            else:
                data, peer = server.recvfrom(2048)
                server.sendto(data, peer)


def tcp(address, port, timeout):
    payload = os.urandom(16)
    try:
        with socket.create_connection((address, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(payload)
            received = b""
            while len(received) < len(payload):
                chunk = connection.recv(64)
                if not chunk:
                    break
                received += chunk
        return int(received == payload)
    except OSError:
        return 0


def udp(address, port, count, window):
    replies = set()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        nonce = os.urandom(8)
        for index in range(count):
            sender.sendto(nonce + index.to_bytes(4, "big"), (address, port))
        end = time.monotonic() + window
        while (left := end - time.monotonic()) > 0:
            sender.settimeout(left)
            try:
                data = sender.recv(64)
            except OSError:
                break
            if data[:8] == nonce and len(data) == 12:
                replies.add(int.from_bytes(data[8:], "big"))
    return len(replies)


def resolve(name):
    try:
        answers = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as error:
        status = {socket.EAI_NONAME: "nxdomain",
                  getattr(socket, "EAI_NODATA", -5): "nodata"}.get(error.errno, "error")
        return {"status": status, "addresses": []}
    return {"status": "ok", "addresses": sorted({answer[4][0] for answer in answers})}


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    if mode == "serve":
        ports = [[int(p) for p in group.split(",") if p] for group in args]
        serve(*ports)
    elif mode == "tcp":
        print(tcp(args[0], int(args[1]), float(args[2])), flush=True)
    elif mode == "udp":
        print(udp(args[0], int(args[1]), int(args[2]), float(args[3])), flush=True)
    elif mode == "resolve":
        print(json.dumps(resolve(args[0])), flush=True)
    else:
        raise SystemExit("unknown traffic mode")
