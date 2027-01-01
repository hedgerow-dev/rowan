"""Origin checks that compare the whole value or the parsed host (py-origin-prefix-check)."""

from urllib.parse import urlparse

ALLOWED = {"http://localhost:3000", "http://127.0.0.1:3000"}


def valid_origin(origin: str | None) -> bool:
    return origin is None or origin in ALLOWED


def valid_host(origin: str) -> bool:
    return urlparse(origin).hostname in ("localhost", "127.0.0.1")


def is_web_origin(origin: str) -> bool:
    return origin.startswith("https://") or origin.startswith("http://")


def origin_label(origin: str) -> str:
    return origin.strip().lower()


def from_github(remote) -> bool:
    return remote.origin.url.startswith("https://github.com/")


def web_scheme(origin: str) -> bool:
    return origin.startswith(("http://", "https://"))


def format_checks(origin: str) -> bool:
    return (
        "://" in origin
        or "\r\n" in origin
        or ":" in origin
        or "//" in origin
        or origin.startswith("/")
        or origin.startswith("ws://")
        or origin.startswith("https:")
        or "#" in origin
        or "\\" in origin
        or "?" in origin
        or origin.startswith(("https://", "http://"))
        or origin.startswith(("http", "https"))
    )
