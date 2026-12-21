"""DFIR-IRIS v2 REST API client with graceful degradation when API key is unset."""
import os
from typing import Dict, Any, Optional

import httpx


class IrisClient:
    def __init__(self) -> None:
        self.base_url = os.environ.get("IRIS_URL", "").rstrip("/")
        self.api_key = os.environ.get("IRIS_API_KEY", "").strip()
        self.verify_ssl = os.environ.get("IRIS_VERIFY_SSL", "false").lower() == "true"

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def list_cases(self) -> Dict[str, Any]:
        if not self.configured:
            return {"status": "skipped", "reason": "IRIS_API_KEY not configured", "cases": []}
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=10) as client:
                r = client.get(f"{self.base_url}/manage/cases/list", headers=self._headers())
                r.raise_for_status()
                return r.json()
        except Exception as e:
            return {"status": "error", "error": str(e), "cases": []}

    def create_case(
        self,
        title: str,
        description: str,
        soc_id: str,
        severity: str = "High",
        asset_hostname: str = "",
        policy_ref: str = "",
        classification_id: int = 14,
        case_tags: str = "",
        state_id: int = 3,
        raw_description: bool = False,
    ) -> Dict[str, Any]:
        if not self.configured:
            return {
                "status": "skipped",
                "case_id": "",
                "case_url": "",
                "message": "IRIS_API_KEY not configured yet",
            }
        case_desc = (
            description
            if raw_description
            else (
                f"**Severity:** {severity}\n"
                f"**Asset:** `{asset_hostname}`\n"
                f"**Policy Ref:** `{policy_ref}`\n\n"
                f"{description}"
            )
        )
        payload: Dict[str, Any] = {
            "case_name": title[:180],
            "case_description": case_desc,
            "case_customer": 1,
            "case_soc_id": soc_id[:64],
            "classification_id": int(classification_id),
            "state_id": int(state_id),
        }
        if case_tags:
            payload["case_tags"] = case_tags[:160]
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=15) as client:
                r = client.post(
                    f"{self.base_url}/manage/cases/add",
                    headers=self._headers(),
                    json=payload,
                )
                r.raise_for_status()
                body = r.json()
                data = body.get("data") or {}
                cid = str(data.get("case_id", ""))
                case_url = f"{self.base_url}/case?cid={cid}" if cid else ""
                return {"status": "created", "case_id": cid, "case_url": case_url, "raw": body}
        except Exception as e:
            return {"status": "error", "case_id": "", "case_url": "", "error": str(e)}

    def add_case_task(
        self,
        case_id: str,
        title: str,
        description: str,
        tags: str = "",
        status_id: int = 1,
    ) -> Dict[str, Any]:
        if not self.configured:
            return {"status": "skipped", "message": "IRIS_API_KEY not configured yet"}
        payload: Dict[str, Any] = {
            "task_title": title[:180],
            "task_description": description[:2000],
            "task_status_id": int(status_id),
            "task_tags": tags[:120],
            "task_assignees_id": [],
        }
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=15) as client:
                r = client.post(
                    f"{self.base_url}/case/tasks/add",
                    params={"cid": case_id},
                    headers=self._headers(),
                    json=payload,
                )
                r.raise_for_status()
                body = r.json()
                return {"status": "created", "task_id": str((body.get("data") or {}).get("id", ""))}
        except Exception as e:
            return {"status": "error", "error": str(e)}
