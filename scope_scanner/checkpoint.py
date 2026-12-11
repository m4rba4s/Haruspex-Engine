from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from .discovery import DiscoveryStore
from .scope import Scope, ScopeError


class CheckpointStore:
    def __init__(self, path: Path, target: str, scope: Scope) -> None:
        self.path = path
        self.target = target
        self.scope_fingerprint = self._scope_fingerprint(scope)

    @staticmethod
    def _scope_fingerprint(scope: Scope) -> str:
        payload = json.dumps(
            {
                "domains": sorted(scope.domains),
                "suffixes": sorted(scope.suffixes),
                "networks": sorted(str(network) for network in scope.networks),
            },
            sort_keys=True,
        ).encode()
        return hashlib.sha256(payload).hexdigest()

    def save(self, completed: set[str], results: list[dict[str, Any]], discoveries: DiscoveryStore) -> None:
        document = {
            "schema_version": 1,
            "target": self.target,
            "scope_sha256": self.scope_fingerprint,
            "completed_modules": sorted(completed),
            "results": results,
            "discoveries": discoveries.snapshot(),
        }
        self._write_atomic(document)

    def load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"completed_modules": [], "results": [], "discoveries": []}
        if self.path.stat().st_size > 16 * 1024 * 1024:
            raise ScopeError("Checkpoint exceeds the 16 MiB safety limit")
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ScopeError(f"Cannot load checkpoint: {exc}") from exc
        if not isinstance(document, dict) or document.get("schema_version") != 1:
            raise ScopeError("Unsupported checkpoint schema")
        if document.get("target") != self.target or document.get("scope_sha256") != self.scope_fingerprint:
            raise ScopeError("Checkpoint target or scope does not match the current scan")
        if not isinstance(document.get("completed_modules"), list) or not isinstance(document.get("results"), list):
            raise ScopeError("Checkpoint is missing valid module state")
        if not isinstance(document.get("discoveries"), list):
            raise ScopeError("Checkpoint is missing valid discovery state")
        return document

    def _write_atomic(self, document: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(document, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        finally:
            if temporary.exists():
                temporary.unlink()
