"""Origin and Referer checked by prefix or substring (py-origin-prefix-check).
"http://localhost.attacker.example" starts with "http://localhost"."""

ALLOWED = ["http://localhost", "http://127.0.0.1"]


def valid_origin(request_origin: str | None) -> bool:
    if request_origin is None:
        return True
    for allowed in ALLOWED:
        if request_origin == allowed or request_origin.startswith(allowed):  # expect: check
            return True
    return False


def from_localhost(request) -> bool:
    return request.headers.get("origin", "").startswith("http://localhost")  # expect: check


def any_allowed(origin: str) -> bool:
    return origin.startswith(tuple(ALLOWED))  # expect: check


def referer_ok(referer: str) -> bool:
    return "127.0.0.1" in referer  # expect: check
