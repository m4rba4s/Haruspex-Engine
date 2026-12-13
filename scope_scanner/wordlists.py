from __future__ import annotations

import hashlib
import http.client
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from .scope import ScopeError

_REVISION = "0d0d3f348bf35f373f50c033c05b1ef18c92e4c3"
_PATHS = {
    "subdomains": {
        "quick": "Discovery/DNS/subdomains-top1million-5000.txt",
        "standard": "Discovery/DNS/subdomains-top1million-20000.txt",
        "deep": "Discovery/DNS/subdomains-top1million-110000.txt",
    },
    "directories": {
        "quick": "Discovery/Web-Content/common.txt",
        "standard": "Discovery/Web-Content/raft-small-words.txt",
        "deep": "Discovery/Web-Content/raft-medium-words.txt",
    },
    "vhost": {
        "quick": "Discovery/DNS/subdomains-top1million-5000.txt",
        "standard": "Discovery/DNS/subdomains-top1million-20000.txt",
        "deep": "Discovery/DNS/subdomains-top1million-110000.txt",
    },
    "parameters": {
        "quick": "Discovery/Web-Content/burp-parameter-names.txt",
        "standard": "Discovery/Web-Content/burp-parameter-names.txt",
        "deep": "Discovery/Web-Content/burp-parameter-names.txt",
    },
}


@dataclass(frozen=True, slots=True)
class Wordlist:
    kind: str
    profile: str
    path: Path
    sha256: str


class WordlistManager:
    def __init__(self, cache_dir: Path | None = None) -> None:
        self.cache_dir = cache_dir or Path.home() / ".haruspex" / "wordlists"
        self.manifest_path = self.cache_dir / "integrity.json"

    def _manifest(self) -> dict[str, str]:
        if not self.manifest_path.is_file():
            return {}
        try:
            value = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_manifest(self, manifest: dict[str, str]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = self.manifest_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.manifest_path)

    def _valid_file(self, path: Path, expected_hash: str) -> bool:
        if not path.is_file():
            return False
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest() == expected_hash

    def is_cached(self, kind: str, profile: str) -> bool:
        if kind not in _PATHS or profile not in _PATHS[kind]:
            return False
        expected_hash = self._manifest().get(f"{kind}/{profile}", "")
        destination = self.cache_dir / f"{kind}-{profile}.txt"
        return bool(expected_hash) and self._valid_file(destination, expected_hash)

    def ensure(self, kind: str, profile: str, auto_download: bool) -> Wordlist | None:
        if kind not in _PATHS or profile not in _PATHS[kind]:
            raise ValueError(f"Unknown wordlist profile: {kind}/{profile}")
        relative_path = _PATHS[kind][profile]
        key = f"{kind}/{profile}"
        manifest = self._manifest()
        destination = self.cache_dir / f"{kind}-{profile}.txt"
        expected_hash = manifest.get(key, "")
        if expected_hash and self._valid_file(destination, expected_hash):
            return Wordlist(kind, profile, destination, expected_hash)
        if not auto_download:
            if os.environ.get("SCOPE_SCAN_NO_WORDLIST_PROMPT") == "1":
                return None
            try:
                answer = input(f"Download {kind} wordlist for {profile}? [y/N]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return None
            if answer not in {"y", "yes"}:
                return None
        sha256 = self._download(kind, profile, relative_path, destination)
        manifest[key] = sha256
        self._save_manifest(manifest)
        return Wordlist(kind, profile, destination, sha256)

    def _download(self, kind: str, profile: str, relative_path: str, destination: Path) -> str:
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        url_path = f"/danielmiessler/SecLists/{_REVISION}/{relative_path}"
        last_error: Exception | None = None
        for attempt in range(3):
            # Default HTTPS implementation verifies GitHub certificates and hostnames.
            connection = http.client.HTTPSConnection("raw.githubusercontent.com", 443, timeout=30)  # nosemgrep
            digest = hashlib.sha256()
            temporary = destination.with_suffix(".download")
            try:
                connection.request("GET", url_path, headers={"User-Agent": "ScopeScan/2.0 wordlist-manager"})
                response = connection.getresponse()
                if response.status != 200:
                    raise ScopeError(f"Wordlist download returned HTTP {response.status}")
                total = 0
                with temporary.open("wb") as handle:
                    while True:
                        chunk = response.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > 64 * 1024 * 1024:
                            raise ScopeError("Wordlist exceeds the 64 MiB download limit")
                        handle.write(chunk)
                        digest.update(chunk)
                        if total % (4 * 1024 * 1024) < 65536:
                            print(f"Downloading {kind}/{profile}: {total / (1024 * 1024):.1f} MiB")
                os.chmod(temporary, 0o600)
                os.replace(temporary, destination)
                return digest.hexdigest()
            except (OSError, http.client.HTTPException, ScopeError) as exc:
                last_error = exc
                temporary.unlink(missing_ok=True)
                time.sleep(0.2 * (attempt + 1))
            finally:
                connection.close()
        raise ScopeError(f"Unable to download wordlist {kind}/{profile}: {last_error}")

    def entries(self, wordlist: Wordlist, limit: int) -> list[str]:
        entries = []
        with wordlist.path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                value = line.strip()
                if not value or value.startswith("#"):
                    continue
                entries.append(value)
                if len(entries) >= limit:
                    break
        return entries
