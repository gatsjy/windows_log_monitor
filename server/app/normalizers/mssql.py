"""SQL Server ERRORLOG 파일 (선택 수집).

  C:\\Program Files\\Microsoft SQL Server\\MSSQL<버전>.<인스턴스>\\MSSQL\\Log\\ERRORLOG  (UTF-16LE)

SQL Server 는 중요한 오류·로그인 실패를 Windows '응용 프로그램' 이벤트 로그에도 남기므로(공급자 MSSQLSERVER),
에이전트를 설치하면 별도 설정 없이 분류 'mssql' 로 수집된다. ERRORLOG 는 더 자세한 내용이 필요할 때만 켠다.

한 줄 예:
  2026-10-04 10:15:22.53 Logon       Error: 18456, Severity: 14, State: 8.
  2026-10-04 10:15:22.53 Logon       Login failed for user 'sa'. Reason: Password did not match ... [CLIENT: 10.0.0.5]

오류는 항상 두 줄이다: 'Error: 번호, Severity, State' 머리줄 + 같은 시각·프로세스의 본문 줄.
머리줄까지 같은 번호로 세면 로그인 실패 등이 2배로 집계되므로, 머리줄은 '상세'(5)·번호 없음으로 두고
번호·심각도는 바로 다음 본문 줄에 붙인다. 머리줄 기억(_pending)은 프로세스 메모리라 워커 1개 전제(ADR-006).
키는 (PC, 파일, 프로세스) — 한 PC 의 여러 인스턴스가 섞이지 않게. 서버 재시작이 짝 사이에 끼면 놓친다(B-20).

여러 줄 레코드 (ADR-037): 에이전트 0.4.0 부터 시각으로 시작하지 않는 줄(시작 배너, Registry startup parameters 의
이어지는 줄, 여러 줄 메시지)은 앞 레코드에 붙어 온다(Fluent Bit multiline). 시각·프로세스·오류 번호는 첫 줄로 읽고
나머지 줄은 message 에 붙인다(raw.mssql.lines = 줄 수). 줄마다 오는 0.3.0 이하와 같은 방식으로 센다.

한국어 SQL Server 는 같은 줄을 한국어로 쓴다 ('오류: 18456, 심각도: 14, 상태: 8.' · '[클라이언트: 10.0.0.5]'). 문구는 판마다 달라
(문서에서 확인한 것만 두 세대) 문장 전체를 맞추지 않고, 번호 → 따옴표 뒤의 로그인 못함·함 → 맨 끝의 접속 주소 순서로 읽는다.

ERRORLOG 시각에는 시간대가 없다 → 서버의 WLM_DISPLAY_TZ(기본 Asia/Seoul)로 해석한다.
해석한 값은 raw.mssql.* 에 덧붙인다 (원본 log 는 그대로).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from itertools import pairwise

from ..config import display_zone
from .base import (
    CRITICAL,
    ERROR,
    INFO,
    VERBOSE,
    WARNING,
    Event,
    clean_ip,
    clean_text,
    clean_user,
    level_from_text,
    pick_host,
)

SOURCE = "mssql"

_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\S+)\s+(.*)$")
# 머리줄. 쉼표 없이 본문까지 한 줄에 쓰는 모양도 있다 ('Error: 50000 Severity: 16 State: 1 본문') — 뒤에 글이 있으면 그 줄로 끝난 것이다
_ERROR = re.compile(r"(?:Error|오류)\s*:\s*(\d{1,9}),?\s*(?:Severity|심각도)\s*:\s*(\d{1,4}),?\s*(?:State|상태)\s*:\s*(\d{1,9})\b\.?\s*")

# ---------------------------------------------------------------- 로그인 성공·실패
# 이름(최대 128자, 따옴표·괄호·아래 문구도 쓸 수 있음)과 실패 이유에 나오는 DB 이름은 접속하는 쪽이 정한다. 그래서
#   - 문장의 종류는 맨 앞에서 정한다(이름 안의 'Login succeeded for user' 는 보지 않는다)
#   - 한국어는 성공·실패가 이름 뒤에 온다: 실패 문구가 하나라도 있으면 실패, 성공은 마지막 따옴표 바로 뒤일 때만
#   - 접속 주소는 SQL Server 가 맨 끝에 붙인 것만 — 이름에 든 것은 뒤에 닫는 따옴표가 남는다
# 정규식은 길이를 묶어 두어 아주 긴 이름에도 한 번 훑는 만큼만 걸린다.
FAILED_NUMBERS = frozenset({18451, 18452, 18456, 18461, 18470, 18486, 18487, 18488})
SUCCEEDED_NUMBERS = frozenset({18453, 18454, 18455})
UNTRUSTED_DOMAIN = 18452   # 이 번호만 사용자 이름이 없다
CLIENT = re.compile(r"\[(?:CLIENT|클라이언트)[ \t]{0,3}:[ \t]{0,3}([^\[\]\n]{1,100})\]")
_EN_LOGIN = re.compile(r"Login (failed|succeeded) for user '")
_EN_NAME_END = re.compile(r"'(?=[.\s])")
_KO_LOGIN = re.compile(r"[^'\n]{0,40}사용자 ?'")   # '사용자 ' … ' / '계정이 현재 잠겨 있으므로 사용자 ' … '
_KO_FAILED = re.compile(r"'[^'.\n]{0,30}로그인(?:하지 못|할 수 없|[이에을를]? ?실패)")
_KO_SUCCEEDED = re.compile(r"'[^'.\n]{0,30}로그인(?:했|하였|되었|[이에을를]? ?성공)")
_NO_USER = re.compile(r"Login failed\.|로그인(?:하지 못했습니다|[이에]? ?실패했습니다)\.")   # 18452 등: 이름 없이 주소만


@dataclass(frozen=True)
class Login:
    failed: bool
    user: str | None
    client: str | None
    number: int | None   # 머리줄이 없을 때 쓸 번호 (Microsoft 오류표) — 모르면 None


def client_address(text: str) -> str | None:
    """SQL Server 가 맨 끝에 붙인 [CLIENT: …]. 뒤에 따옴표가 남으면 이름에 든 가짜다 (진짜가 빠진 문장)."""
    last = None
    for last in CLIENT.finditer(text):
        pass
    if last is None or "'" in text[last.end():].partition("\n")[0]:
        return None
    return last.group(1).strip()


def parse_login(text: str, number: int | None = None) -> Login | None:
    """로그인 성공·실패 문장이면 그 값. number = 이미 아는 오류 번호(머리줄, Windows 이벤트 ID) — 문구를 몰라도 실패인지 안다."""
    text = text.lstrip()
    if en := _EN_LOGIN.match(text):
        end = _EN_NAME_END.search(text, en.end())
        stop = end.start() if end else text.find("'", en.end())
        if stop < 0:
            return None
        return _login(en.group(1) == "failed", text, en.end(), stop)
    if ko := _KO_LOGIN.match(text):
        if failed := _KO_FAILED.search(text, ko.end()):
            return _login(True, text, ko.end(), failed.start())
        last = text.rfind("'")
        if last >= ko.end() and _KO_SUCCEEDED.match(text, last):
            return _login(False, text, ko.end(), last)
        stop = text.find("'", ko.end())
        return _login(True, text, ko.end(), stop) if number in FAILED_NUMBERS and stop >= 0 else None
    if number in FAILED_NUMBERS or _NO_USER.match(text):
        untrusted = "untrusted domain" in text or "신뢰할 수 없는 도메인" in text
        return Login(True, None, client_address(text), UNTRUSTED_DOMAIN if untrusted else None)
    return None


def _login(failed: bool, text: str, start: int, stop: int) -> Login:
    tail = text[stop:]
    if failed:
        return Login(True, text[start:stop], client_address(tail), 18456)
    # 성공 번호는 인증 방식마다 다르다(Microsoft 오류표 18453·18454·18455) — Application 로그로 온 같은 로그인과 같은 번호가
    # 되게(모두 18453 이면 SQL 인증 성공이 응용 프로그램 로그에서는 18454, ERRORLOG 에서는 18453 으로 갈렸다, B-45 검토)
    if "SQL Server authentication" in tail or "SQL Server 인증" in tail:
        auth = 18454
    elif any(x in tail for x in ("Windows authentication", "Integrated authentication", "Windows 인증", "통합 인증")):
        auth = 18453
    else:
        auth = 18455
    return Login(False, text[start:stop], client_address(tail), auth)


def find_login(message: str) -> Login | None:
    """업무 프로그램이 옮겨 적은 SQL Server 의 문장 — 앞뒤에 다른 글이 있어도 찾는다. 접속 주소까지 있을 때만(영어 문장만).
    SQL Server 가 쓴 줄의 규칙(맨 끝의 주소, 그 뒤에 따옴표가 없음)은 쓰지 않는다: 뒤에 다른 글이 붙고, 한 글에 여럿을 옮겨 적기도 한다.
    그때 뒤 문장의 주소를 앞 계정의 것으로 읽지 않게 다음 문장 앞까지만 본다."""
    for m, after in pairwise([*_EN_LOGIN.finditer(message), None]):
        end = after.start() if after else len(message)
        stop = message.find("'", m.end(), end)
        if stop >= 0 and (client := CLIENT.search(message, stop, end)):
            return Login(m.group(1) == "failed", message[m.end():stop], client.group(1).strip(), None)
    return None


# 한국어 줄의 수준 (번호·심각도를 모를 때). level_from_text 는 영어 낱말만 안다. 뚜렷한 실패만 경고로 —
# '오류를 발견하지 못했습니다'·'0개의 오류'·'오류 없이'(CHECKDB 의 정상 결과)는 먼저 지운다
_KO_FINE = re.compile(r"(?<![\d,.])0개(?:의)? ?(?:오류|실패)|(?:오류|실패|문제)(?:가|는|를|은|을)? ?"
                      r"(?::? ?0(?:개|건)?(?![\dx])|없\w{0,4}|(?:발생|발견|검색)?(?:하지|되지) (?:않|못)\w{0,5}|찾지 못\w{0,5}|찾을 수 없\w{0,4})")
_KO_TROUBLE = re.compile(r"(?:오류(?:가|는|이)? ?발생|실패)(?:(?:했|하였|되었)(?!을|는)|함|됨|하여|:)|못(?:했습니다|했음|하였습니다)")


def _text_level(text: str) -> int:
    level = level_from_text(text)
    if level == INFO and _KO_TROUBLE.search(_KO_FINE.sub("", text[:200])):
        return WARNING
    return level


# (host, file, process) → (시각 문자열, 머리줄 해석값). 본문 줄이 오면 꺼내서 합친다.
_pending: dict[tuple[str, str, str], tuple[str, dict]] = {}
_PENDING_MAX = 1000


def severity_level(severity: int) -> int:
    """SQL Server 심각도 → 공통 수준. 20 이상은 연결이 끊기는 치명적 오류."""
    if severity >= 20:
        return CRITICAL
    if severity >= 17:
        return ERROR
    if severity >= 11:
        return WARNING
    return INFO


def normalize(record: dict, now: datetime) -> Event | None:
    whole = str(record.get("log") or record.get("message") or "").replace("\r", "").strip("\ufeff\n ")
    lines = [ln for ln in whole.split("\n") if ln.strip()]
    if not lines:
        return None
    host = pick_host(record, "host", "hostname")
    first, rest = lines[0], lines[1:]
    m = _LINE.match(first)
    if not m:  # 앞이 끊긴 이어지는 줄 (0.3.0 이하는 줄마다 온다) — 그대로 저장
        text = "\n".join(lines)
        return Event(ts=now, host=host, source=SOURCE, level=_text_level(text), message=clean_text(text),
                     raw=record, channel="MSSQL/ERRORLOG", provider=None)
    stamp, process, text = m.groups()
    try:
        fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in stamp else "%Y-%m-%d %H:%M:%S"
        ts = datetime.strptime(stamp[:23], fmt).replace(tzinfo=display_zone())
    except ValueError:
        ts = now

    message = "\n".join([text, *rest])
    parsed: dict[str, object] = {"process": process, "text": text}
    if rest:
        parsed["lines"] = len(lines)
    level, event_id, user, ip = _text_level(message), None, None, None
    key = (host, str(record.get("file") or ""), process)
    body = message
    err = _ERROR.match(text)
    if err:
        parsed.update(error=int(err.group(1)), severity=int(err.group(2)), state=int(err.group(3)))
    if err and err.end() == len(text):  # 머리줄: 기억만 하고 '상세'로 저장
        parsed["header"] = True
        if len(_pending) >= _PENDING_MAX:
            _pending.pop(next(iter(_pending)))
        _pending[key] = (stamp, parsed)
        return Event(ts=ts, host=host, source=SOURCE, channel="MSSQL/ERRORLOG", provider=process,
                     level=VERBOSE, message=clean_text(message), raw={**record, "mssql": parsed})
    head = _pending.pop(key, None)
    if err:   # 본문까지 한 줄 — 번호가 이미 이 줄에 있다 (다음 줄을 기다리지 않는다)
        event_id, level, body = parsed["error"], severity_level(parsed["severity"]), message[err.end():]
    elif head and head[0] == stamp:
        event_id, severity = head[1]["error"], head[1]["severity"]
        parsed.update(error=event_id, severity=severity, state=head[1]["state"])
        level = severity_level(severity)
    if login := parse_login(body, event_id):
        user, ip = clean_user(login.user), clean_ip(login.client)
        parsed["login"] = "failed" if login.failed else "succeeded"
        parsed.update({k: v for k, v in (("user", login.user), ("client", login.client)) if v is not None})
        # 짝지은 머리줄 번호(18486 잠김·18470 꺼진 계정 …)가 있으면 그대로 — Application 로그의 같은 실패도 그 번호다(B-45 검토)
        event_id = (event_id or login.number) if login.failed else login.number
        level = WARNING if login.failed else INFO
    return Event(
        ts=ts,
        host=host,
        source=SOURCE,
        channel="MSSQL/ERRORLOG",
        provider=process,  # Logon(한국어판 로그온), spid51, Server, Backup …
        event_id=event_id,
        level=level,
        message=clean_text(message),
        raw={**record, "mssql": parsed},
        username=user,
        src_ip=ip,
    )
