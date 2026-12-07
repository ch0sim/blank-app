"""zip, 붙여넣기, 개별 파일 업로드를 검사할 파일 목록으로 바꾼다."""
from __future__ import annotations

import io
import posixpath
import zipfile
from dataclasses import dataclass, field

from detector.findings import Origin, SourceFile

MAX_ZIP_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024  # 압축을 푼 전체 용량 (zip 폭탄 방지)
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv"}
SCAN_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm",
    ".json", ".py", ".yml", ".yaml", ".toml", ".txt", ".rules",
}


class LoaderError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 한국어 메시지를 담는다."""


@dataclass
class LoadResult:
    files: list[SourceFile] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def _wanted(path: str) -> bool:
    parts = path.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    if "/.next/cache/" in f"/{path}":
        return False
    name = parts[-1]
    if name.startswith(".env") or name == ".gitignore":
        return True
    return posixpath.splitext(name)[1].lower() in SCAN_EXTS


def _decode(data: bytes) -> str | None:
    """바이너리면 None. UTF-8로 읽고, 안 되면 cp949, 그래도 안 되면 대체 문자로 읽는다."""
    if b"\x00" in data[:8192]:
        return None
    for enc in ("utf-8", "cp949"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _add(result: LoadResult, path: str, data: bytes, origin: Origin) -> None:
    if len(data) > MAX_FILE_BYTES:
        result.skipped.append((path, "1MB를 넘어서 건너뛰었어요"))
        return
    text = _decode(data)
    if text is None:
        result.skipped.append((path, "텍스트 파일이 아니라서 건너뛰었어요"))
        return
    result.files.append(SourceFile(path, text, origin))


def _safe_path(name: str) -> str | None:
    name = name.replace("\\", "/")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return None
    norm = posixpath.normpath(name)
    if norm.startswith("..") or "/../" in f"/{norm}/":
        return None
    return norm


def load_zip(data: bytes) -> LoadResult:
    if len(data) > MAX_ZIP_BYTES:
        raise LoaderError("zip 파일이 50MB를 넘어요. node_modules 같은 폴더를 빼고 다시 압축해 주세요.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise LoaderError("zip 파일을 열 수 없어요. 올바른 zip 파일인지 확인해 주세요.") from e
    result = LoadResult()
    total = 0
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            path = _safe_path(info.filename)
            if path is None or not _wanted(path):
                continue
            if info.file_size > MAX_FILE_BYTES:
                result.skipped.append((path, "1MB를 넘어서 건너뛰었어요"))
                continue
            if total + info.file_size > MAX_TOTAL_BYTES:
                result.skipped.append((path, "전체 용량 한도(압축 해제 기준 200MB)를 넘어서 건너뛰었어요"))
                continue
            total += info.file_size
            try:
                raw = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError):
                result.skipped.append((path, "압축을 풀 수 없어서 건너뛰었어요"))
                continue
            _add(result, path, raw, "zip")
    return result


def load_paste(text: str, filename: str = "pasted.js") -> LoadResult:
    return LoadResult(files=[SourceFile(filename.strip() or "pasted.js", text, "paste")])


def load_uploads(files: list[tuple[str, bytes]]) -> LoadResult:
    result = LoadResult()
    for name, data in files:
        _add(result, name, data, "upload")
    return result
