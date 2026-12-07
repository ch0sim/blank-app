"""검사 대상 파일과 검사 결과의 데이터 구조."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Origin = Literal["zip", "paste", "upload", "url"]


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str
    origin: Origin
