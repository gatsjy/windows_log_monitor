"""환경설정의 알림 대상 (DB): 수신자, 수신 그룹, 외부 연동(웹훅·Oracle), 메일 서버(SMTP).

알림 규칙(config/alerts.yaml)의 notify 에는 '수신 그룹 이름' 또는 '외부 연동 이름'을 쓴다.
두 종류의 이름은 서로 겹칠 수 없다. 모든 변경은 audit_log 에 남는다 (비밀값 자체는 남기지 않음).

저장된 비밀값은 넣을 때의 보내는 곳으로만 간다: 주소·계정이 바뀌면 다시 입력해야 한다(422). 아니면 환경설정 권한만 있는 사람이
주소를 자기 PC 로 바꾸고 시험을 눌러 메일 비밀번호·인증 헤더를 받을 수 있었다(점검에서 재현).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import db, oracle, secrets
from ..config import settings
from .messenger import FORMATS
from .notifiers import (
    ORACLE_DEFAULT_SQL,
    ORACLE_DEFAULT_TABLE,
    EmailNotifier,
    Notifier,
    NotifierError,
    OracleNotifier,
    SmtpConfig,
    WebhookNotifier,
)

CHANNEL_TYPES = ("webhook", "oracle")
SEVERITIES = ("info", "warning", "error", "critical")


def _min_severity(value: Any) -> str:
    return value if value in SEVERITIES else "info"


class TargetError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not name or len(name) > 64 or "," in name:
        raise TargetError("이름은 1~64자, 쉼표 없이")
    return name


def check_email(email: str) -> str:
    """메일 주소 한 개. 줄바꿈·제어 문자가 섞이면 받는 사람 머리글을 만들지 못해 그 그룹의 메일이 모두 실패한다."""
    email = email.strip()
    if "@" not in email or len(email) > 254 or any(c.isspace() or not c.isprintable() for c in email):
        raise TargetError("이메일 형식이 올바르지 않습니다")
    return email


async def _name_taken(name: str, *, group_id: int | None = None, channel_id: int | None = None) -> bool:
    row = await db.fetch_one(
        "SELECT (SELECT count(*) FROM contact_groups WHERE name = %s AND id <> %s)"
        "     + (SELECT count(*) FROM channels WHERE name = %s AND id <> %s) AS n",
        (name, group_id or 0, name, channel_id or 0),
    )
    return row["n"] > 0


def _jsonb(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


# ---------------------------------------------------------------- 메일 서버

def _env_smtp() -> SmtpConfig:
    return SmtpConfig(host=settings.smtp_host, port=settings.smtp_port, security=settings.smtp_security,
                      user=settings.smtp_user, password=settings.smtp_password, sender=settings.smtp_from)


async def smtp_config() -> tuple[SmtpConfig, str]:
    """화면에서 설정했으면 그 값, 아니면 .env (WLM_SMTP_*)."""
    row = await db.fetch_one("SELECT value, secret_enc FROM app_settings WHERE key = 'smtp'")
    if row and row["value"].get("host"):
        v, password, error = row["value"], "", ""
        try:
            password = secrets.decrypt(row["secret_enc"]).get("password", "")
        except secrets.SecretError as exc:   # 키가 바뀌었다 — 여기서 멈추면 웹훅까지 모든 알림이 멈추고, 화면에서 다시 넣는 저장도 막힌다
            error = f"메일 서버 비밀번호: {exc}" if v.get("user") else ""
        return SmtpConfig(host=v["host"], port=int(v.get("port") or 587), security=v.get("security", "starttls"),
                          user=v.get("user", ""), password=password, sender=v.get("sender") or settings.smtp_from, error=error), "db"
    return _env_smtp(), "env"


async def smtp_settings() -> dict[str, Any]:
    row = await db.fetch_one("SELECT value, secret_enc, updated_at, updated_by FROM app_settings WHERE key = 'smtp'")
    env = _env_smtp()
    current, source = await smtp_config()
    return {
        "value": row["value"] if row else {},
        "has_password": bool(row and row["secret_enc"]),
        "updated_at": row["updated_at"] if row else None,
        "updated_by": row["updated_by"] if row else None,
        "source": source,
        "effective": {"host": current.host, "port": current.port, "security": current.security,
                      "user": current.user, "sender": current.sender},
        "env": {"host": env.host, "port": env.port, "security": env.security, "user": env.user, "sender": env.sender},
    }


async def save_smtp(value: dict[str, Any], password: str | None, actor: str, ip: str | None) -> None:
    clean = {
        "host": str(value.get("host", "")).strip(),
        "port": int(value.get("port") or 587),
        "security": value.get("security", "starttls") if value.get("security") in ("none", "starttls", "ssl")
        else "starttls",
        "user": str(value.get("user", "")).strip(),
        "sender": str(value.get("sender", "")).strip(),
    }
    if not clean["sender"].isprintable():   # 줄바꿈이 섞이면 '보내는 사람' 머리글을 만들지 못해 모든 메일이 실패한다
        raise TargetError("보내는 사람에 줄바꿈 같은 제어 문자를 넣을 수 없습니다")
    row = await db.fetch_one("SELECT value, secret_enc FROM app_settings WHERE key = 'smtp'")
    try:
        # 호스트를 비우면 .env 로 돌아가고 계정을 비우면 로그인하지 않아 비밀번호가 나가지 않는다 — 다시 넣을 때 '바뀜'으로 걸린다
        if (row and password == "" and clean["host"] and clean["user"] and secrets.decrypt(row["secret_enc"]).get("password")
                and _smtp_moved(row["value"], clean)):
            raise TargetError("메일 서버의 주소·포트·계정이 바뀌었거나 보안 연결을 껐습니다 — 저장된 비밀번호를 새로 정한 곳에 그대로"
                              " 보내지 않습니다. '비밀번호'를 다시 입력하세요", 422)
        secret = secrets.merge(row["secret_enc"] if row else None, {"password": password})
    except secrets.SecretError as exc:
        raise TargetError(str(exc)) from exc
    await db.fetch_one(
        "INSERT INTO app_settings (key, value, secret_enc, updated_at, updated_by) VALUES ('smtp', %s::jsonb, %s, now(), %s)"
        " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, secret_enc = EXCLUDED.secret_enc,"
        " updated_at = now(), updated_by = EXCLUDED.updated_by RETURNING key",
        (_jsonb(clean), secret, actor),
    )
    await db.audit(actor, "settings.smtp.save", "smtp", {**clean, "password_changed": password not in (None, "")},
                   actor_ip=ip)


def _smtp_moved(old: dict[str, Any], new: dict[str, Any]) -> bool:
    where = ("host", str(old.get("host", ""))), ("port", int(old.get("port") or 587)), ("user", str(old.get("user", "")))
    return any(new[k] != v for k, v in where) or (new["security"] == "none" and old.get("security", "starttls") != "none")


# ------------------------------------------------------------------ 수신자

async def list_contacts() -> list[dict]:
    return await db.fetch_all(
        "SELECT c.*, COALESCE(array_agg(g.name ORDER BY g.name) FILTER (WHERE g.id IS NOT NULL), '{}') AS groups,"
        "       COALESCE(array_agg(g.id) FILTER (WHERE g.id IS NOT NULL), '{}') AS group_ids"
        "  FROM contacts c"
        "  LEFT JOIN contact_group_members m ON m.contact_id = c.id"
        "  LEFT JOIN contact_groups g ON g.id = m.group_id"
        " GROUP BY c.id ORDER BY c.department, c.name"
    )


async def save_contact(contact_id: int | None, data: dict[str, Any], actor: str, ip: str | None) -> int:
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip() or None
    if not name:
        raise TargetError("이름을 입력하세요")
    if email:
        email = check_email(email)
    values = (name[:100], email, (data.get("phone") or "").strip()[:40] or None, (data.get("department") or "").strip()[:100],
              (data.get("memo") or "").strip()[:500], bool(data.get("is_active", True)))
    if contact_id:
        row = await db.fetch_one(
            "UPDATE contacts SET name = %s, email = %s, phone = %s, department = %s, memo = %s, is_active = %s,"
            " updated_at = now() WHERE id = %s RETURNING id", (*values, contact_id))
        if row is None:
            raise TargetError("수신자가 없습니다", 404)
    else:
        row = await db.fetch_one(
            "INSERT INTO contacts (name, email, phone, department, memo, is_active) VALUES (%s, %s, %s, %s, %s, %s)"
            " RETURNING id", values)
    cid = row["id"]
    if "group_ids" in data:
        await _set_contact_groups(cid, [int(g) for g in data.get("group_ids") or []])
    await db.audit(actor, "settings.contact.save", name, {"id": cid, "email": email, "active": values[5],
                                                         "groups": data.get("group_ids")}, actor_ip=ip)
    return cid


async def _set_contact_groups(contact_id: int, group_ids: list[int]) -> None:
    async with db.pool().connection() as conn:
        await conn.execute("DELETE FROM contact_group_members WHERE contact_id = %s", (contact_id,))
        for gid in sorted(set(group_ids)):
            await conn.execute(
                "INSERT INTO contact_group_members (group_id, contact_id) SELECT id, %s FROM contact_groups WHERE id = %s",
                (contact_id, gid))


async def delete_contact(contact_id: int, actor: str, ip: str | None) -> None:
    row = await db.fetch_one("DELETE FROM contacts WHERE id = %s RETURNING name, email", (contact_id,))
    if row is None:
        raise TargetError("수신자가 없습니다", 404)
    await db.audit(actor, "settings.contact.delete", row["name"], {"id": contact_id, "email": row["email"]}, actor_ip=ip)


# ------------------------------------------------------------- 수신 그룹

async def list_groups() -> list[dict]:
    return await db.fetch_all(
        "SELECT g.*, COALESCE(array_agg(c.id ORDER BY c.name) FILTER (WHERE c.id IS NOT NULL), '{}') AS member_ids,"
        "       count(c.id) AS members,"
        "       count(c.id) FILTER (WHERE c.is_active AND c.email IS NOT NULL) AS deliverable"
        "  FROM contact_groups g"
        "  LEFT JOIN contact_group_members m ON m.group_id = g.id"
        "  LEFT JOIN contacts c ON c.id = m.contact_id"
        " GROUP BY g.id ORDER BY g.name"
    )


# 대상 이름 → 쓰는 곳 목록에서 '점검 보고서의 받는 곳'을 나타내는 표시 (routers/settings._used_all).
# 보고서 설정도 이름으로 대상을 가리키므로, 이름을 바꾸거나 지우면 보고서가 조용히 안 가게 된다 → 규칙처럼 막는다
REPORT_USE = "@report"


def _in_use(names: list[str]) -> str:
    rules = [n for n in names if n != REPORT_USE]
    shown = ", ".join(rules[:3]) + (f" 외 {len(rules) - 3}개" if len(rules) > 3 else "")
    parts = ([f"알림 규칙 {shown}"] if rules else []) + (["점검 보고서(받는 곳)"] if REPORT_USE in names else [])
    return " · ".join(parts)


async def save_group(group_id: int | None, data: dict[str, Any], used_by_rules: dict[str, list[str]],
                     actor: str, ip: str | None) -> int:
    name = _check_name(data.get("name", ""))
    if await _name_taken(name, group_id=group_id):
        raise TargetError(f"'{name}' 은(는) 이미 그룹 또는 외부 연동 이름으로 쓰고 있습니다")
    description = (data.get("description") or "").strip()[:200]
    min_severity = _min_severity(data.get("min_severity"))
    if group_id:
        old = await db.fetch_one("SELECT name FROM contact_groups WHERE id = %s", (group_id,))
        if old is None:
            raise TargetError("그룹이 없습니다", 404)
        if old["name"] != name and used_by_rules.get(old["name"]):
            raise TargetError(f"{_in_use(used_by_rules[old['name']])} 에서 '{old['name']}' 을(를) 쓰고 있어 이름을 바꿀 수 없습니다."
                              " 그 설정을 먼저 고치세요")
        await db.fetch_one(
            "UPDATE contact_groups SET name = %s, description = %s, min_severity = %s WHERE id = %s RETURNING id",
            (name, description, min_severity, group_id))
    else:
        group_id = (await db.fetch_one(
            "INSERT INTO contact_groups (name, description, min_severity) VALUES (%s, %s, %s) RETURNING id",
            (name, description, min_severity)))["id"]
    if "member_ids" in data:
        async with db.pool().connection() as conn:
            await conn.execute("DELETE FROM contact_group_members WHERE group_id = %s", (group_id,))
            for cid in sorted({int(c) for c in data.get("member_ids") or []}):
                await conn.execute(
                    "INSERT INTO contact_group_members (group_id, contact_id) SELECT %s, id FROM contacts WHERE id = %s",
                    (group_id, cid))
    await db.audit(actor, "settings.group.save", name,
                   {"id": group_id, "members": data.get("member_ids"), "min_severity": min_severity}, actor_ip=ip)
    return group_id


async def delete_group(group_id: int, used_by_rules: dict[str, list[str]], actor: str, ip: str | None) -> None:
    row = await db.fetch_one("SELECT name FROM contact_groups WHERE id = %s", (group_id,))
    if row is None:
        raise TargetError("그룹이 없습니다", 404)
    if used_by_rules.get(row["name"]):
        raise TargetError(f"{_in_use(used_by_rules[row['name']])} 에서 사용 중이라 지울 수 없습니다")
    await db.fetch_one("DELETE FROM contact_groups WHERE id = %s RETURNING id", (group_id,))
    await db.audit(actor, "settings.group.delete", row["name"], {"id": group_id}, actor_ip=ip)


# ------------------------------------------------------------- 외부 연동

def _public_channel(row: dict) -> dict:
    data = {k: row[k] for k in ("id", "name", "type", "description", "is_active", "config", "min_severity",
                                 "created_at", "updated_at", "updated_by")}
    data["has_secret"] = bool(row.get("secret_enc"))
    data["has_headers"] = False   # 웹훅에 저장된 추가 헤더가 있나 — 화면이 주소를 바꿀 때 다시 입력하라고 알린다
    try:
        notifier = build_channel(row)
        data["target"], data["error"] = notifier.target(), None
        data["has_headers"] = bool(getattr(notifier, "headers", None))
    except (NotifierError, oracle.OracleError, secrets.SecretError) as exc:
        data["target"], data["error"] = "", str(exc)
    return data


async def list_channels() -> list[dict]:
    rows = await db.fetch_all("SELECT * FROM channels ORDER BY name")
    return [_public_channel(r) for r in rows]


async def get_channel(channel_id: int) -> dict:
    row = await db.fetch_one("SELECT * FROM channels WHERE id = %s", (channel_id,))
    if row is None:
        raise TargetError("외부 연동이 없습니다", 404)
    return row


def _clean_channel_config(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    if kind == "webhook":
        fmt = config.get("format", "json")
        if fmt not in FORMATS:
            raise TargetError(f"보내는 형식은 {', '.join(FORMATS)} 중 하나")
        return {"format": fmt,
                "timeout_sec": min(max(float(config.get("timeout_sec") or 10), 1), 60)}
    mode = config.get("mode", "service")
    if mode not in oracle.MODES:
        raise TargetError(f"접속 방식은 {', '.join(oracle.MODES)} 중 하나")
    sql = (config.get("sql") or "").strip() or ORACLE_DEFAULT_SQL.format(table=ORACLE_DEFAULT_TABLE)
    return {
        "mode": mode, "user": str(config.get("user", "")).strip(), "tns_alias": str(config.get("tns_alias", "")).strip(),
        "host": str(config.get("host", "")).strip(), "port": int(config.get("port") or 1521),
        "sid": str(config.get("sid", "")).strip(), "service_name": str(config.get("service_name", "")).strip(),
        "dsn": str(config.get("dsn", "")).strip(), "sql": sql,
        # 생존 신호 SQL (B-34, 선택) — 비우면 쓰지 않는다
        "heartbeat_sql": str(config.get("heartbeat_sql") or "").strip(),
    }


def _origin(url: str) -> tuple[str, str]:
    """웹훅 주소의 서버 (방식 + 호스트:포트)."""
    parts = urlsplit(url)
    return parts.scheme, parts.netloc.lower().removesuffix(":443" if parts.scheme == "https" else ":80")


def _oracle_destination(config: dict[str, Any]) -> tuple[Any, ...] | None:
    try:
        return oracle.OracleConn.from_config(config, "").destination()
    except oracle.OracleError:   # 웹훅 연동·깨진 설정 — 어떤 접속처와도 같지 않다
        return None


def _check_secret_stays(kind: str, old: dict, config: dict[str, Any], updates: dict[str, Any]) -> None:
    """보내는 곳이 바뀌는데 저장된 비밀값을 그대로 쓰려는 저장을 거절한다 (비밀값을 다시 넣거나 지우면 통과)."""
    try:
        stored = secrets.decrypt(old["secret_enc"])
    except secrets.SecretError:   # 키가 바뀌어 풀 수 없다 — 새 곳으로 갈 값도 없다 (merge 가 새로 넣은 값만 남겼다)
        return
    if kind == "webhook":
        url = updates.get("url")
        if (url and stored.get("url") and stored.get("headers") and "headers" not in updates
                and _origin(url) != _origin(stored["url"])):
            raise TargetError("웹훅 주소의 서버가 바뀌었습니다 — 저장된 추가 헤더(인증 토큰 등)를 새 서버로 보내지 않습니다."
                              " '추가 헤더'를 다시 입력하세요 (필요 없으면 - 한 글자)", 422)
    elif stored.get("password") and "password" not in updates and _oracle_destination(old["config"]) != _oracle_destination(config):
        raise TargetError(ORACLE_MOVED, 422)


ORACLE_MOVED = ("Oracle 접속 정보(접속 방식·주소·계정)가 저장된 것과 다릅니다 — 저장된 비밀번호를 새 접속처로 보내지 않습니다."
                " '비밀번호'를 다시 입력하세요")


async def save_channel(channel_id: int | None, data: dict[str, Any], secret_updates: dict[str, Any],
                       used_by_rules: dict[str, list[str]], actor: str, ip: str | None) -> int:
    name = _check_name(data.get("name", ""))
    kind = data.get("type")
    old = await get_channel(channel_id) if channel_id else None
    if old:
        kind = old["type"]
    if kind not in CHANNEL_TYPES:
        raise TargetError(f"종류는 {', '.join(CHANNEL_TYPES)} 중 하나")
    if await _name_taken(name, channel_id=channel_id):
        raise TargetError(f"'{name}' 은(는) 이미 그룹 또는 외부 연동 이름으로 쓰고 있습니다")
    if old and old["name"] != name and used_by_rules.get(old["name"]):
        raise TargetError(f"{_in_use(used_by_rules[old['name']])} 에서 '{old['name']}' 을(를) 쓰고 있어 이름을 바꿀 수 없습니다."
                          " 그 설정을 먼저 고치세요")
    config = _clean_channel_config(kind, data.get("config") or {})
    try:
        secret = secrets.merge(old["secret_enc"] if old else None, secret_updates)
    except secrets.SecretError as exc:
        raise TargetError(str(exc)) from exc
    candidate = {"id": channel_id, "name": name, "type": kind, "config": config, "secret_enc": secret}
    try:
        build_channel(candidate)  # 저장 전에 설정이 말이 되는지 확인
    except (NotifierError, oracle.OracleError) as exc:
        # 비밀번호·주소가 지워져 이미 못 쓰는 연동도 끌 수는 있게 — 다시 켤 때 확인한다
        if not old or data.get("is_active", True) or secret_updates:
            raise TargetError(str(exc)) from exc
    if old:
        _check_secret_stays(kind, old, config, secret_updates)
    values = (name, (data.get("description") or "").strip()[:200], bool(data.get("is_active", True)),
              _jsonb(config), secret, actor, _min_severity(data.get("min_severity")))
    if old:
        await db.fetch_one(
            "UPDATE channels SET name = %s, description = %s, is_active = %s, config = %s::jsonb, secret_enc = %s,"
            " updated_by = %s, min_severity = %s, updated_at = now() WHERE id = %s RETURNING id", (*values, channel_id))
    else:
        channel_id = (await db.fetch_one(
            "INSERT INTO channels (name, description, is_active, config, secret_enc, updated_by, min_severity, type)"
            " VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s) RETURNING id", (*values, kind)))["id"]
    await db.audit(actor, "settings.channel.save", name,
                   {"id": channel_id, "type": kind,
                    "config": {k: v for k, v in config.items() if k not in ("sql", "heartbeat_sql")},
                    "min_severity": values[6],
                    "sql_changed": bool(old) and old["config"].get("sql") != config.get("sql") if kind == "oracle" else None,
                    "heartbeat_sql_changed": ((old["config"].get("heartbeat_sql") or "") if old else "") != config.get("heartbeat_sql", "")
                    if kind == "oracle" else None,
                    "secret_changed": sorted(k for k, v in secret_updates.items() if v not in ("",))},
                   actor_ip=ip)
    return channel_id


async def delete_channel(channel_id: int, used_by_rules: dict[str, list[str]], actor: str, ip: str | None) -> None:
    row = await get_channel(channel_id)
    if used_by_rules.get(row["name"]):
        raise TargetError(f"{_in_use(used_by_rules[row['name']])} 에서 사용 중이라 지울 수 없습니다")
    await db.fetch_one("DELETE FROM channels WHERE id = %s RETURNING id", (channel_id,))
    await db.audit(actor, "settings.channel.delete", row["name"], {"id": channel_id, "type": row["type"]}, actor_ip=ip)


def oracle_conn(config: dict[str, Any], secret_enc: str | None) -> oracle.OracleConn:
    return oracle.OracleConn.from_config(config, secrets.decrypt(secret_enc).get("password", ""))


def probe_conn(row: dict, config: dict[str, Any]) -> oracle.OracleConn:
    """저장하기 전의 연결 시험에 저장된 비밀번호를 쓸 때 — 접속처·계정이 저장된 연동과 같을 때만."""
    conn = oracle_conn(config, row["secret_enc"])
    if conn.password and conn.destination() != _oracle_destination(row["config"]):
        raise TargetError(ORACLE_MOVED, 422)
    return conn


async def moved_by_tnsnames(old_dir: Path, new_dir: Path) -> list[dict]:
    """tnsnames.ora 를 바꾸면 접속처가 달라지는, 비밀번호가 저장된 연동들. 연동 설정은 그대로인데 별칭이 가리키는 곳만 바뀌므로
    주소를 직접 바꾼 것과 같게 다룬다."""
    rows = await db.fetch_all("SELECT * FROM channels WHERE type = 'oracle' AND config->>'mode' = 'tns' AND secret_enc IS NOT NULL"
                              " ORDER BY name")
    return [r for r in rows if oracle.resolve_alias(r["config"].get("tns_alias") or "", old_dir)
            != oracle.resolve_alias(r["config"].get("tns_alias") or "", new_dir)]


async def drop_passwords(channel_ids: list[int], actor: str) -> None:
    """Oracle 연동의 저장된 비밀번호를 지운다 (Oracle 연동의 비밀값은 비밀번호 하나)."""
    await db.fetch_all("UPDATE channels SET secret_enc = NULL, updated_by = %s, updated_at = now() WHERE id = ANY(%s) RETURNING id",
                       (actor, channel_ids))


def build_channel(row: dict) -> Notifier:
    config = row["config"]
    if row["type"] == "webhook":
        secret = secrets.decrypt(row.get("secret_enc"))
        if not secret.get("url"):
            raise NotifierError("웹훅 주소가 저장되어 있지 않습니다")
        return WebhookNotifier(row["name"], secret["url"], config.get("format", "json"), secret.get("headers") or {},
                               config.get("timeout_sec", 10))
    conn = oracle_conn(config, row.get("secret_enc"))
    if not conn.password:   # 받는 곳 문제로 알린다 — 보낼 때마다 알림 하나씩 실패로 세지 않게
        raise NotifierError("저장된 비밀번호가 없습니다 — 비밀번호를 입력하세요")
    return OracleNotifier(row["name"], conn, config.get("sql") or "", config.get("heartbeat_sql") or "")


# --------------------------------------------------------- 엔진이 쓰는 부분

async def load_notifiers() -> tuple[dict[str, Notifier], dict[str, str]]:
    """notify 이름 → 전송기. 만들 수 없는 것은 (이름 → 오류) 로."""
    notifiers: dict[str, Notifier] = {}
    errors: dict[str, str] = {}
    smtp, _ = await smtp_config()
    groups = await db.fetch_all(
        "SELECT g.name, g.min_severity, COALESCE(array_agg(c.email ORDER BY c.email)"
        "   FILTER (WHERE c.is_active AND c.email IS NOT NULL), '{}') AS emails"
        "  FROM contact_groups g LEFT JOIN contact_group_members m ON m.group_id = g.id"
        "  LEFT JOIN contacts c ON c.id = m.contact_id GROUP BY g.name, g.min_severity"
    )
    for g in groups:
        if smtp.error:
            errors[g["name"]] = smtp.error
            continue
        notifier = EmailNotifier(g["name"], list(g["emails"]), smtp)
        notifier.min_severity = g["min_severity"]
        notifiers[g["name"]] = notifier
    for row in await db.fetch_all("SELECT * FROM channels"):
        if not row["is_active"]:
            errors[row["name"]] = "사용 안 함으로 설정된 외부 연동입니다"
            continue
        try:
            notifier = build_channel(row)
            notifier.min_severity = row["min_severity"]
            notifiers[row["name"]] = notifier
        except (NotifierError, oracle.OracleError, secrets.SecretError) as exc:
            errors[row["name"]] = str(exc)
    return notifiers, errors


async def target_names() -> set[str]:
    rows = await db.fetch_all("SELECT name FROM contact_groups UNION SELECT name FROM channels")
    return {r["name"] for r in rows}
