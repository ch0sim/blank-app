import base64
import json
from pathlib import Path

from detector.findings import SourceFile

FIXTURES = Path(__file__).parent / "fixtures"


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def jwt(payload: dict) -> str:
    return f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(payload)}.{'s' * 43}"


def load_dir(name: str) -> list[SourceFile]:
    root = FIXTURES / name
    return [
        SourceFile(p.relative_to(root).as_posix(), p.read_text(encoding="utf-8"), "zip")
        for p in sorted(root.rglob("*"))
        if p.is_file()
    ]
