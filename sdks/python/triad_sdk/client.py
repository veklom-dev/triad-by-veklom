"""Zero-dependency HTTP & MCP JSON-RPC 2.0 client for Triad by Veklom."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class TriadApiError(RuntimeError):
    """Raised when the Triad API returns a non-2xx HTTP status."""

    def __init__(self, status: int, body: Any, message: str | None = None) -> None:
        super().__init__(message or f"Triad API request failed with HTTP {status}")
        self.status = status
        self.body = body


class TriadClient:
    """Synchronous zero-dependency client for Triad (`triadd` and Node server)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7000",
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra_headers:
            headers.update(extra_headers)

        data: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(
            url=f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed: Any = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            raise TriadApiError(exc.code, parsed) from exc

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health")

    def preflight(self) -> dict[str, Any]:
        return self._request("GET", "/api/onboard/preflight")

    def auth_status(self) -> dict[str, Any]:
        return self._request("GET", "/api/auth/status")

    def auth_setup(self, operator_id: str, passcode: str) -> dict[str, Any]:
        res = self._request("POST", "/api/auth/setup", {"operatorId": operator_id, "passcode": passcode})
        if isinstance(res, dict) and isinstance(res.get("token"), str):
            self.token = res["token"]
        return res

    def auth_login(self, operator_id: str, passcode: str) -> dict[str, Any]:
        res = self._request("POST", "/api/auth/login", {"operatorId": operator_id, "passcode": passcode})
        if isinstance(res, dict) and isinstance(res.get("token"), str):
            self.token = res["token"]
        return res

    def auth_logout(self) -> dict[str, Any]:
        res = self._request("POST", "/api/auth/logout")
        self.token = None
        return res

    def telemetry_step(self, nodes: list[dict[str, Any]], dt_sec: float = 0.016) -> dict[str, Any]:
        return self._request("POST", "/api/telemetry/step", {"dtSec": dt_sec, "nodes": nodes})

    def acquire_lock(
        self, resource_id: str, ttl_ms: int = 3000, strategy: str = "SHARDED_TRIAD"
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/locks/acquire",
            {"resourceId": resource_id, "ttlMs": ttl_ms, "strategy": strategy},
        )

    def renew_lock(self, key: str, owner_token: str, ttl_ms: int = 3000) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/locks/renew",
            {"key": key, "ownerToken": owner_token, "ttlMs": ttl_ms},
            extra_headers={"X-Lock-Owner": owner_token},
        )

    def release_lock(self, key: str, owner_token: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"key": key}
        headers = {"X-Lock-Owner": owner_token} if owner_token else None
        if owner_token:
            body["ownerToken"] = owner_token
        return self._request("POST", "/api/locks/release", body, extra_headers=headers)

    def lock_status(self, lock_key: str) -> dict[str, Any]:
        return self._request("GET", f"/api/locks/status/{urllib.parse.quote(lock_key, safe='')}")

    def run_audit(
        self,
        target_resource: str,
        ism_profile: str = "ISM_SECRET",
        force_anomaly: bool = False,
        simulate_injection: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/audit",
            {
                "targetResource": target_resource,
                "ismProfile": ism_profile,
                "forceAnomaly": force_anomaly,
                "simulateInjection": simulate_injection,
            },
        )

    def authorize_audit(
        self,
        audit_id: str,
        decision: str,
        justification: str,
        confirm_resource_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"decision": decision, "justification": justification}
        if confirm_resource_id:
            body["confirmResourceId"] = confirm_resource_id
        return self._request(
            "POST",
            f"/api/audit/{urllib.parse.quote(audit_id, safe='')}/authorize",
            body,
        )

    def verify_audit_chain(self) -> dict[str, Any]:
        return self._request("GET", "/api/audit/verify-chain")

    def seked_evaluate(
        self,
        e: int,
        r: int,
        c: int,
        d: int,
        s: int,
        profile: str = "triad_runtime",
        face: str = "swarm",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/seked/evaluate",
            {"e": e, "r": r, "c": c, "d": d, "s": s, "profile": profile, "face": face},
        )

    def seked_verify_100k(self, profile: str = "triad_runtime") -> dict[str, Any]:
        return self._request("POST", "/api/seked/verify-100k", {"profile": profile})

    def mcp_call(
        self, tool_name: str, arguments: dict[str, Any] | None = None, req_id: int | str = 1
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/mcp",
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments or {}},
            },
        )
