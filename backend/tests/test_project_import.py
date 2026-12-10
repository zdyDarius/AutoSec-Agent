from __future__ import annotations

import io
import zipfile

import pytest

from autosec.services.project_import import (
    ProjectImportError,
    extract_archive,
    import_archive,
)


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_zip_slip_is_rejected(tmp_path):
    data = _zip({"../../etc/evil": b"pwn"})
    with pytest.raises(ProjectImportError):
        extract_archive(data, "evil.zip", tmp_path)


def test_absolute_path_is_rejected(tmp_path):
    data = _zip({"/etc/evil": b"pwn"})
    with pytest.raises(ProjectImportError):
        extract_archive(data, "evil.zip", tmp_path)


def test_normal_archive_is_extracted_and_analyzed(tmp_path):
    data = _zip(
        {
            "demo/package.json": b'{"name":"demo","dependencies":{"express":"^4"}}',
            "demo/server.js": b"const app = require('express')();\napp.listen(3000)\n",
        }
    )
    imported = import_archive(data, "demo.zip", __import__("uuid").uuid4(), "demo")
    assert imported.root.name == "demo"
    assert imported.tech_stack["language"] == "JavaScript/TypeScript"
    assert imported.tech_stack["framework"] == "Express"
    assert imported.total_lines >= 2


def test_disguised_unknown_archive_is_rejected(tmp_path):
    with pytest.raises(ProjectImportError):
        extract_archive(b"not an archive", "evil.rar", tmp_path)
