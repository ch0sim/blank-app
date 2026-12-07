"""파일이 브라우저로 가는지, 서버에서만 도는지 판정한다."""
from __future__ import annotations

import posixpath
import re

from detector.findings import FileKind

_SERVER_PATH = re.compile(
    r"(^|/)(api|server|functions|backend|netlify/functions|supabase/functions|pages/api)/"
    r"|(^|/)app/(.+/)?route\.(ts|js|mjs)$"
    r"|(^|/)(server|app)\.(js|ts|mjs|cjs)$"
)
_SERVER_TEXT = re.compile(
    r"express\(\)|require\(['\"]express['\"]\)|from ['\"]express['\"]|fastify|['\"]use server['\"]"
    r"|Deno\.serve|from (fastapi|flask|django)|import (flask|fastapi|django)|^import os\b"
    r"|module\.exports\s*=\s*(async\s*)?\(?\s*req\b|export default (async )?function handler",
    re.M,
)
_CLIENT_PATH = re.compile(r"(^|/)(public|dist|build|out|\.next/static)/")
_CLIENT_TEXT = re.compile(
    r"\bdocument\.|\bwindow\.|\buseState\b|\buseEffect\b|['\"]use client['\"]|\blocalStorage\b|<template>"
)
_CONFIG_NAMES = {"package.json", "firebase.json", "database.rules.json", ".gitignore"}


def classify(path: str, text: str, origin: str) -> FileKind:
    if origin in ("upload", "url"):
        return "client"
    name = posixpath.basename(path)
    if (
        name.startswith(".env")
        or name in _CONFIG_NAMES
        or ".config." in name
        or name.endswith(".rules")
    ):
        return "config"
    head = text[:4000]
    if re.search(r"^\s*['\"]use client['\"]", head):
        return "client"
    if _SERVER_PATH.search(path) or _SERVER_TEXT.search(head) or name.endswith(".py"):
        return "server"
    ext = posixpath.splitext(name)[1].lower()
    if ext in (".html", ".htm", ".vue", ".svelte") or _CLIENT_PATH.search(path) or _CLIENT_TEXT.search(head):
        return "client"
    return "unknown"
