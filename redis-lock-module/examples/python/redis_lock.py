# -*- coding: utf-8 -*-
"""
Hardened Python Redis Lua Distributed Lock Module (Fail-Closed, Deterministic Sharding).
Library wrapper for redis-py.
"""
import os
import re
import secrets
import logging
from typing import Optional, Dict, Any
import redis

logger = logging.getLogger("redis_lock")


class RedisUnavailableError(RuntimeError):
    """Raised when Redis is unconfigured or unreachable (fail-closed)."""


EVAL_SCRIPTS = {
    "acquire": """
        local key = KEYS[1]
        local owner = ARGV[1]
        local ttl = tonumber(ARGV[2])
        local current_owner = redis.call('GET', key)
        if not current_owner then
            redis.call('SET', key, owner, 'PX', ttl)
            return 1
        elseif current_owner == owner then
            redis.call('PEXPIRE', key, ttl)
            return 1
        else
            return 0
        end
    """,
    "renew": """
        local key = KEYS[1]
        local owner = ARGV[1]
        local ttl = tonumber(ARGV[2])
        local current_owner = redis.call('GET', key)
        if current_owner == owner then
            redis.call('PEXPIRE', key, ttl)
            return 1
        else
            return 0
        end
    """,
    "release": """
        local key = KEYS[1]
        local owner = ARGV[1]
        local current_owner = redis.call('GET', key)
        if current_owner == owner then
            return redis.call('DEL', key)
        else
            return 0
        end
    """,
    "status": """
        local key = KEYS[1]
        local owner = redis.call('GET', key)
        if owner then
            return { owner, redis.call('PTTL', key) }
        else
            return { false, -2 }
        end
    """,
}


def normalize_resource_id(resource_id: str) -> str:
    cleaned = resource_id.strip()
    cleaned = re.sub(r"^lock:", "", cleaned)
    cleaned = re.sub(r":b\d+$", "", cleaned)
    return cleaned


def fnv1a_32(value: str) -> int:
    h = 0x811C9DC5
    for b in value.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def deterministic_shard_key(resource_id: str, shard_count: int = 4) -> str:
    norm = normalize_resource_id(resource_id)
    count = max(1, int(shard_count))
    shard_idx = 0 if count <= 1 else (fnv1a_32(norm) % count)
    return f"lock:{norm}:b{shard_idx}"


def generate_client_token(actor: str = "py_fastapi") -> str:
    safe_actor = re.sub(r"[^a-zA-Z0-9_-]", "_", actor)[:24] or "worker"
    return f"client:{safe_actor}:{secrets.token_hex(16)}"


class RedisLockManager:
    """Deterministic sharded distributed locking via Redis Lua scripts."""

    def __init__(self, redis_url: Optional[str] = None):
        resolved_url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
        if not resolved_url:
            raise RedisUnavailableError("REDIS_URL is required (fail-closed).")
        if not (resolved_url.startswith("redis://") or resolved_url.startswith("rediss://")):
            raise RedisUnavailableError("REDIS_URL must start with redis:// or rediss://.")

        self.client = redis.Redis.from_url(
            resolved_url,
            decode_responses=True,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
        )
        self.register_lua_scripts()

    def register_lua_scripts(self) -> None:
        self._lua_acquire = self.client.register_script(EVAL_SCRIPTS["acquire"])
        self._lua_renew = self.client.register_script(EVAL_SCRIPTS["renew"])
        self._lua_release = self.client.register_script(EVAL_SCRIPTS["release"])
        self._lua_status = self.client.register_script(EVAL_SCRIPTS["status"])

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except Exception:
            return False

    def acquire_lock(self, key: str, owner: str, ttl_ms: int) -> bool:
        try:
            res = self._lua_acquire(keys=[key], args=[owner, ttl_ms])
            return int(res) == 1
        except Exception as err:
            logger.error(f"[RedisLockManager] Failed in acquire_lock for {key}: {err}")
            raise RedisUnavailableError(f"acquire_lock failed: {err}") from err

    def renew_lock(self, key: str, owner: str, ttl_ms: int) -> bool:
        try:
            res = self._lua_renew(keys=[key], args=[owner, ttl_ms])
            return int(res) == 1
        except Exception as err:
            logger.error(f"[RedisLockManager] Failed in renew_lock for {key}: {err}")
            raise RedisUnavailableError(f"renew_lock failed: {err}") from err

    def release_lock(self, key: str, owner: str) -> bool:
        try:
            res = self._lua_release(keys=[key], args=[owner])
            return int(res) == 1
        except Exception as err:
            logger.error(f"[RedisLockManager] Failed in release_lock for {key}: {err}")
            raise RedisUnavailableError(f"release_lock failed: {err}") from err

    def get_lock_status(self, key: str) -> Dict[str, Any]:
        try:
            res = self._lua_status(keys=[key])
            owner, ttl = res[0], res[1]
            is_locked = bool(owner)
            return {
                "is_locked": is_locked,
                "owner": owner if is_locked else None,
                "ttl_remaining_ms": ttl,
            }
        except Exception as err:
            logger.error(f"[RedisLockManager] Failed in get_lock_status for {key}: {err}")
            raise RedisUnavailableError(f"get_lock_status failed: {err}") from err

    def disconnect(self) -> None:
        self.client.close()
