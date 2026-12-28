"""syslog 수신기 시험(test_collector.sh)의 api 대역과 보내는 쪽 — 표준 라이브러리만.

serve                    /api/ingest 를 받아 레코드를 RECORDS 에 한 줄씩 적는다. DOWN 파일이 있으면 503 (서버 장애)
run lines                한 줄·여러 줄·빈 줄이 섞인 전송, UDP, RFC5424 — 보낸 줄마다 정확히 한 번
run conns <수> [<초>]    입력마다 연결을 <수>개 열어 둔 채 한 줄씩, <초> 쉬고 같은 연결로 또 한 줄씩
run down | run up        서버 장애 중에 보내기 | 장애가 끝난 뒤 그 줄이 정확히 한 번 왔는지
"""

import gzip
import json
import os
import re
import socket
import sys
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RECORDS = "/tmp/records.jsonl"
DOWN = "/tmp/down"
HOST = "collector"
RFC3164, RFC5424 = 5140, 5141


class Ingest(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        ok = self.path == "/api/ingest" and self.headers.get("X-API-Key") and not os.path.exists(DOWN)
        if ok:
            # 묶음 하나를 write 한 번으로 — 동시에 온 요청의 줄이 섞이지 않게
            text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in json.loads(body))
            with open(RECORDS, "a", encoding="utf-8") as f:
                f.write(text)
        self.send_response(200 if ok else 503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def line3164(key: str, text: str = "") -> bytes:
    return f"<14>Dec 28 10:00:00 fw1 app[7]: id={key} {text}".encode()


def line5424(key: str) -> bytes:
    return f"<14>1 2026-12-28T10:00:00+09:00 fw1 app 7 ID1 - id={key} end".encode()


def tcp(port: int, data: bytes) -> None:
    with socket.create_connection((HOST, port), timeout=10) as s:
        s.sendall(data)
        time.sleep(0.2)


def udp(data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(data, (HOST, RFC3164))


def received() -> list[dict]:
    if not os.path.exists(RECORDS):
        return []
    with open(RECORDS, encoding="utf-8") as f:
        return [json.loads(line) for line in f.read().split("\n")[:-1]]


def counts() -> Counter:
    return Counter(m.group(1) for r in received() if (m := re.search(r"id=(\S+)", r.get("message") or r.get("raw_message") or "")))


def expect(keys: list[str], wait: float) -> None:
    """keys 가 모두 온 뒤 3초 더 기다려(겹쳐 오는 것까지) 한 번씩인지 본다."""
    end = time.monotonic() + wait
    while time.monotonic() < end and any(counts()[k] == 0 for k in keys):
        time.sleep(0.5)
    time.sleep(3)
    got = counts()
    lost = [k for k in keys if got[k] == 0]
    more = {k: got[k] for k in keys if got[k] > 1}
    if lost or more:
        sys.exit(f"FAIL: 보낸 {len(keys)}줄 중 빠짐 {len(lost)} {lost[:3]}, 겹침 {len(more)} {dict(list(more.items())[:3])}")
    print(f"  {len(keys)}줄이 한 번씩")


def lines() -> None:
    tcp(RFC3164, line3164("one") + b"\n")
    tcp(RFC3164, b"".join(line3164(f"many-{i}") + b"\n" for i in range(200)))
    # 빈 줄: Fluent Bit 4.0 은 여기서 버퍼를 한 글자씩 밀며 처음부터 다시 읽어, 둘째 줄을 첫 줄의 글자 수만큼 또 냈다 (B-84)
    tcp(RFC3164, line3164("long", "b" * 2900) + b"\n" + line3164("before-blank") + b"\n\n" + line3164("after-blank") + b"\n")
    tcp(RFC3164, b"\n" * 40 + line3164("blanks-first") + b"\n" * 40)
    tcp(RFC5424, line5424("rfc5424") + b"\n\n" + line5424("rfc5424-after-blank") + b"\n")
    udp(line3164("udp"))
    expect(
        ["one", *(f"many-{i}" for i in range(200)), "long", "before-blank", "after-blank", "blanks-first", "rfc5424", "rfc5424-after-blank", "udp"],
        20,
    )
    record = next(r for r in received() if "id=one" in r["message"])
    want = {"pri": "14", "host": "fw1", "ident": "app", "pid": "7", "log_source": "syslog"}
    if any(record.get(k) != v for k, v in want.items()) or not record.get("source_ip") or not record.get("date"):
        sys.exit(f"FAIL: 레코드 모양이 다릅니다: {record}")


def conns(count: int, idle: float) -> None:
    makers = {RFC3164: line3164, RFC5424: line5424}
    opened = [(port, i, socket.create_connection((HOST, port), timeout=10)) for port in makers for i in range(count)]
    time.sleep(1)
    keys = []
    for turn in range(2):
        for port, i, s in opened:
            keys.append(f"conn-{count}-{port}-{i}-{turn}")
            try:
                s.sendall(makers[port](keys[-1]) + b"\n")
            except OSError:   # 수신기가 끊은 연결 — 아래에서 '빠짐'으로 센다
                pass
        if turn == 0:
            time.sleep(idle)
    expect(keys, 20)


def main() -> None:
    match sys.argv[1:]:
        case ["serve"]:
            ThreadingHTTPServer(("0.0.0.0", 8003), Ingest).serve_forever()
        case ["run", "lines"]:
            lines()
        case ["run", "conns", count, *idle]:
            conns(int(count), float(idle[0]) if idle else 1)
        case ["run", "down"]:
            open(DOWN, "w").close()
            tcp(RFC3164, b"".join(line3164(f"down-{i}") + b"\n" for i in range(50)))
            time.sleep(3)
        case ["run", "up"]:
            os.remove(DOWN)
            expect([f"down-{i}" for i in range(50)], 30)
        case _:
            sys.exit(__doc__)


main()
