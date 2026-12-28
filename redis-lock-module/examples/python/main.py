# -*- coding: utf-8 -*-
"""
Hardened FastAPI backend server demonstrating fail-closed sharded Redis locks
with CSPRNG client ownership tokens and Bearer-authenticated telemetry.
"""
import os
import hmac
import time
import uvicorn
import requests
from fastapi import FastAPI, HTTPException, BackgroundTasks, Header, Query
from pydantic import BaseModel
from redis_lock import (
    RedisLockManager,
    RedisUnavailableError,
    deterministic_shard_key,
    generate_client_token,
)

app = FastAPI(
    title="Veklom Redis Distributed Lock Python Example",
    description="Fail-closed FastAPI service protecting concurrency via deterministic sharded Redis Lua scripts.",
    version="2.0.0",
)

REDIS_URL = os.getenv("REDIS_URL", "").strip()
TELEMETRY_URL = os.getenv("TELEMETRY_URL", "http://127.0.0.1:3000/api/logs")
TRIAD_API_TOKEN = os.getenv("TRIAD_API_TOKEN", "").strip()
EXAMPLE_AUTH_TOKEN = os.getenv("EXAMPLE_AUTH_TOKEN", TRIAD_API_TOKEN).strip()

lock_manager = None
if REDIS_URL:
    try:
        lock_manager = RedisLockManager(REDIS_URL)
    except Exception as exc:
        print(f"[FastAPI Error] Redis initialization failed (fail-closed): {exc}")
        lock_manager = None
else:
    print("[FastAPI Error] REDIS_URL is unset. Endpoints will fail closed with HTTP 503.")


class ReservationRequest(BaseModel):
    item_id: str
    user_id: str
    quantity: int = 1
    shard_count: int = 4


def verify_bearer(authorization: str | None) -> str:
    if not EXAMPLE_AUTH_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="EXAMPLE_AUTH_TOKEN / TRIAD_API_TOKEN not configured (fail-closed).",
        )
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer authentication required.")
    candidate = authorization[7:].strip()
    if not candidate or not hmac.compare_digest(candidate, EXAMPLE_AUTH_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid Bearer token.")
    return candidate


def send_telemetry(
    key: str,
    status_type: str,
    latency_ms: float,
    client_token: str,
    message: str,
    bearer_token: str,
) -> None:
    token = TRIAD_API_TOKEN or bearer_token
    if not token:
        return
    payload = {
        "key": key,
        "operation": "EVALSHA",
        "type": status_type,
        "latency": round(latency_ms, 2),
        "clientId": client_token,
        "message": f"[Python/FastAPI Module] {message}",
    }
    try:
        requests.post(
            TELEMETRY_URL,
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
            timeout=0.5,
        )
    except Exception:
        pass


@app.post("/api/reserve")
async def reserve_item(
    request: ReservationRequest,
    background_tasks: BackgroundTasks,
    authorization: str | None = Header(default=None),
):
    caller_bearer = verify_bearer(authorization)

    if not lock_manager or not lock_manager.ping():
        raise HTTPException(
            status_code=503,
            detail="Redis lock backend unavailable (fail-closed). Configure REDIS_URL.",
        )

    start_time = time.perf_counter()
    lock_key = deterministic_shard_key(f"inventory_sku_993:{request.item_id}", request.shard_count)
    client_token = generate_client_token("py_fastapi")
    ttl_ms = 10000

    try:
        acquired = lock_manager.acquire_lock(lock_key, client_token, ttl_ms)
    except RedisUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    if not acquired:
        fail_msg = f"Inventory lock collision on {lock_key}."
        background_tasks.add_task(
            send_telemetry, lock_key, "failed", elapsed_ms, client_token, fail_msg, caller_bearer
        )
        raise HTTPException(
            status_code=409,
            detail={
                "error": "Resource is currently locked.",
                "clash_key": lock_key,
            },
        )

    ok_msg = f"Exclusive inventory lock held by '{client_token}'."
    background_tasks.add_task(
        send_telemetry, lock_key, "success", elapsed_ms, client_token, ok_msg, caller_bearer
    )

    try:
        renew_ok = lock_manager.renew_lock(lock_key, client_token, 8000)
        return {
            "status": "success",
            "sku": request.item_id,
            "user_id": request.user_id,
            "quantity": request.quantity,
            "lock_key": lock_key,
            "security_lock_owner": client_token,
            "renewed": renew_ok,
        }
    except RedisUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    finally:
        total_trip_ms = (time.perf_counter() - start_time) * 1000.0
        try:
            released = lock_manager.release_lock(lock_key, client_token)
            if released:
                background_tasks.add_task(
                    send_telemetry,
                    lock_key,
                    "expired",
                    total_trip_ms,
                    client_token,
                    f"Lock token '{client_token}' released cleanly.",
                    caller_bearer,
                )
        except RedisUnavailableError:
            pass


@app.get("/api/lock-status")
def view_lock(key: str = Query(..., description="The Redis lock key to query")):
    if not lock_manager or not lock_manager.ping():
        raise HTTPException(status_code=503, detail="Redis lock backend unavailable (fail-closed).")
    try:
        return lock_manager.get_lock_status(key)
    except RedisUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=3006)
