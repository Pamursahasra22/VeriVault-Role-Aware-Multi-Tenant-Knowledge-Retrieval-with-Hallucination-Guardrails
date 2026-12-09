"""Tenant-isolated local disk storage service with strict path confinement."""

from __future__ import annotations

import uuid
from pathlib import Path

from app.core.exceptions import NotFoundError
from app.core.file_security import (
    resolve_confined_storage_path,
    verify_existing_storage_path,
)


class LocalTenantStorageService:
    """Persists uploaded documents under {base_dir}/{org_id}/{document_id}{ext} safely."""

    def __init__(self, base_dir: str | Path) -> None:
        self._base_dir = Path(base_dir).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def save_document(
        self,
        *,
        org_id: uuid.UUID,
        document_id: uuid.UUID,
        extension: str,
        content: bytes,
    ) -> Path:
        """Write validated bytes atomically inside the tenant's isolated directory."""
        target = resolve_confined_storage_path(self._base_dir, org_id, document_id, extension)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_suffix(target.suffix + ".tmp")
        tmp_path.write_bytes(content)
        tmp_path.replace(target)
        return target

    def read_document(self, stored_path: str) -> bytes:
        """Read a confined document file from disk."""
        target = verify_existing_storage_path(self._base_dir, stored_path)
        if not target.is_file():
            raise NotFoundError("Stored document file could not be found.")
        return target.read_bytes()

    def resolve_readable_path(self, stored_path: str) -> Path:
        """Return a verified confined Path suitable for FastAPI FileResponse streaming."""
        target = verify_existing_storage_path(self._base_dir, stored_path)
        if not target.is_file():
            raise NotFoundError("Stored document file could not be found.")
        return target

    def delete_document(self, stored_path: str) -> bool:
        """Delete a confined document file if present."""
        target = verify_existing_storage_path(self._base_dir, stored_path)
        if target.is_file():
            target.unlink()
            return True
        return False
