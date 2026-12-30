# Vendored from Rowan v1 (rowan/install_opengrep.py at 0.3.12 plus 59e859a and 7ae928c,
# removed from this repo in ad3f04c). MIT, same copyright as the rest of Rowan.
"""Download and install the Opengrep binary.

Usage (via the CLI):
    rowan install-engine                      # the pinned version, hash-verified
    rowan install-engine --prefix /usr/local
    rowan install-engine --version v2.2.0    # any other tag needs cosign
    rowan install-engine --version latest
    rowan install-engine --allow-unverified   # NOT recommended

The default is PINNED_VERSION, checked against SHA-256 hashes shipped in this
file, so a first install needs no extra tool. Each hash was verified against
Opengrep's Sigstore signature when it was pinned. A mismatch always fails.

For any other version, Opengrep's release pipeline signs every platform asset with Sigstore
(cosign keyless signing, verifiable against the public Rekor transparency
log) -- each `<asset>` ships alongside a `<asset>.sig` and `<asset>.cert`.
On Unix we download the raw signed binary directly (no archive extraction, so
there is no tar/zip-slip surface); on Windows the signed release ships as a
`.zip` archive containing `opengrep.exe` and its runtime DLLs, which is
verified before safe extraction. We verify it with `cosign verify-blob`
whenever cosign is available on PATH, which is required by default: if
cosign is missing, or the release has no `.sig`/`.cert` assets, install()
refuses to proceed unless the caller explicitly passes
`require_signature=False` (`--allow-unverified` on the CLI).
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlparse

GITHUB_API = "https://api.github.com/repos/opengrep/opengrep/releases"
BINARY_NAME = "opengrep"
REQUIRED_OPENGREP_MAJOR = 2
_VERSION_RE = re.compile(r"^(?:opengrep\s+)?v?((\d+)\.\d+(?:\.\d+)?(?:[-+][^\s]*)?)$")
_VERSION_PROBE_TIMEOUT = 15
_ENV_ALLOW = frozenset({"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"})
_SAFE_TAG_RE = re.compile(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?")

# The only hosts a release asset URL may resolve to. GitHub's release API
# always returns assets on one of these; anything else means the API
# response was tampered with or the endpoint itself was compromised.
# github.com answers a release download with a redirect to its asset CDN;
# release-assets.githubusercontent.com is the host it uses now (checked
# 2026-09-28), objects.githubusercontent.com the older one.
_ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)
_DOWNLOAD_TIMEOUT_SECONDS = 60

# Opengrep's release workflow signs each binary as this GitHub Actions OIDC
# identity. Pinning both the issuer and a repo-scoped identity pattern means
# verification fails for a binary signed by any other identity, not just any
# signature that happens to validate.
_COSIGN_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_COSIGN_IDENTITY_REGEXP = (
    r"^https://github\.com/opengrep/opengrep/\.github/workflows/.*\.yml@refs/(heads|tags)/.*$"
)


# The engine version installed by default, and the SHA-256 of each release
# asset Rowan selects. Verified 2026-12-30: every hash equals GitHub's recorded
# asset digest, and every asset passed `cosign verify-blob` against Opengrep's
# release workflow identity (logged in Rekor). Bump the version and all five
# hashes together, re-verifying each signature.
PINNED_VERSION = "v2.2.0"
PINNED_SHA256: dict[str, str] = {
    "opengrep_osx_arm64": "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618",
    "opengrep_osx_x86": "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc",
    "opengrep_windows_x86.zip": "2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c",
    "opengrep_linux_aarch64": "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca",
    "opengrep_linux_x86": "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74",
}


class SignatureVerificationError(RuntimeError):
    """Raised when a downloaded binary fails cosign signature verification."""


def engines_dir() -> Path:
    """Directory holding Rowan's own versioned Opengrep installs."""
    return Path.home() / ".local" / "share" / "rowan" / "engines" / "opengrep"


def _is_windows() -> bool:
    return platform.system().lower() == "windows"


def binary_name() -> str:
    """Platform executable filename for Opengrep."""
    # Windows only finds executables with an extension on PATH (PL-17).
    return f"{BINARY_NAME}.exe" if _is_windows() else BINARY_NAME


def clean_env() -> dict[str, str]:
    """Allowlisted child-process environment with a deterministic C.UTF-8 locale."""
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENV_ALLOW}
    env.update(LC_ALL="C.UTF-8", LANG="C.UTF-8")
    return env


def is_auto_discovered(bin_dir: Path) -> bool:
    """Whether `bin_dir` is a directory Rowan discovers without PATH."""
    dest_resolved = bin_dir.resolve()
    try:
        managed = (
            dest_resolved.parent.parent == engines_dir().resolve() and dest_resolved.name == "bin"
        )
        legacy = dest_resolved == (Path.home() / ".local" / "bin").resolve()
    except RuntimeError:
        return False
    return managed or legacy


class _Probe(NamedTuple):
    version: str | None
    major: int | None
    error: str | None


def _parse_version(output: str) -> tuple[int, str] | None:
    text = output.strip()
    if not text:
        return None
    match = _VERSION_RE.fullmatch(text)
    if match is None:
        return None
    return int(match.group(2)), match.group(1)


def _dir_version_key(name: str) -> tuple[int, tuple[int, ...], int, str]:
    parsed = _parse_version(name)
    if parsed is None:
        return (0, (), 0, name)
    version = parsed[1].split("-", 1)[0].split("+", 1)[0]
    is_final = 0 if "-" in parsed[1] else 1
    return (1, tuple(int(part) for part in version.split(".")), is_final, name)


@functools.lru_cache(maxsize=64)
def _probe_version_cached(binary: str, stat_key: tuple[int, int, int, int, int]) -> _Probe:
    if os.name != "nt" and not os.access(binary, os.X_OK):
        return _Probe(None, None, "not executable")
    env = clean_env()
    try:
        proc = subprocess.run(  # noqa: S603
            [binary, "--version"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_VERSION_PROBE_TIMEOUT,
        )
    except PermissionError:
        return _Probe(None, None, "not executable")
    except subprocess.TimeoutExpired:
        return _Probe(None, None, "timed out")
    except OSError as exc:
        return _Probe(None, None, exc.strerror or type(exc).__name__)
    if proc.returncode != 0:
        return _Probe(None, None, f"exited {proc.returncode}")
    raw = proc.stdout.strip()
    if not raw:
        return _Probe(None, None, "empty --version output")
    parsed = _parse_version(raw)
    if parsed is None:
        snippet = " ".join(raw.split())[:40]
        return _Probe(None, None, f"unrecognized version {snippet!r}")
    major, version = parsed
    return _Probe(version, major, None)


def _probe_binary(binary: str) -> _Probe:
    try:
        resolved = os.path.realpath(binary)
        st = os.stat(resolved)
    except OSError as exc:
        return _Probe(None, None, exc.strerror or type(exc).__name__)
    if not stat.S_ISREG(st.st_mode):
        return _Probe(None, None, "not a regular file")
    return _probe_version_cached(
        resolved, (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode)
    )


def _candidate_paths() -> list[str]:
    """Candidate Opengrep binary paths in lookup priority order, deduplicated by realpath."""
    name = binary_name()
    raw: list[Path] = []
    try:
        home = Path.home()
    except RuntimeError:
        home = None
    if home is not None:
        managed = engines_dir()
        raw.append(managed / PINNED_VERSION / "bin" / name)
        try:
            if managed.is_dir():
                others = sorted(
                    (
                        child
                        for child in managed.iterdir()
                        if child.name != PINNED_VERSION and child.is_dir()
                    ),
                    key=lambda p: _dir_version_key(p.name),
                    reverse=True,
                )
                for child in others:
                    raw.append(child / "bin" / name)
        except OSError:
            pass
        raw.append(home / ".local" / "bin" / name)
        raw.append(home / ".opengrep" / "cli" / "latest" / name)

    out: list[str] = []
    seen: set[str] = set()

    def add(path_str: str) -> None:
        try:
            key = os.path.realpath(path_str)
        except OSError:
            key = path_str
        if key not in seen:
            seen.add(key)
            out.append(path_str)

    for path in raw:
        try:
            if path.is_file():
                add(str(path))
        except OSError:
            continue

    path_env = os.environ.get("PATH", "")
    for entry in path_env.split(os.pathsep):
        cleaned = entry.strip('"')
        if not cleaned:
            continue
        found = shutil.which(os.path.join(cleaned, BINARY_NAME))
        if found:
            add(os.path.abspath(found))

    return out


def locate_opengrep() -> tuple[str | None, str]:
    """Return `(binary, error_message)` from one walk over candidate Opengrep installs.

    Lookup order:
    1. Rowan's pinned private install:
       ~/.local/share/rowan/engines/opengrep/<PINNED_VERSION>/bin/opengrep
    2. Other Rowan-managed installs under
       ~/.local/share/rowan/engines/opengrep/*/bin/opengrep (newest version first)
    3. ~/.local/bin/opengrep
    4. ~/.opengrep/cli/latest/opengrep
    5. Every `opengrep` executable on PATH, in PATH order

    Candidates that cannot be executed, fail `--version`, or report a major version
    other than 2 are skipped. Version probes are cached by file identity and metadata.
    """
    rejected: list[tuple[str, str]] = []
    for candidate in _candidate_paths():
        probe = _probe_binary(candidate)
        if probe.major == REQUIRED_OPENGREP_MAJOR:
            return candidate, ""
        detail = probe.version or probe.error or "unknown"
        rejected.append((candidate, detail))
    base = f"no compatible Opengrep {REQUIRED_OPENGREP_MAJOR}.x binary found"
    if rejected:
        found = ", ".join(f"{path} ({detail})" for path, detail in rejected)
        return None, f"{base}; found {found}; run `rowan install-engine`"
    return None, f"{base}; run `rowan install-engine`"


def default_prefix(version: str = PINNED_VERSION) -> Path:
    """Default install prefix for an Opengrep release tag."""
    if not _SAFE_TAG_RE.fullmatch(version):
        raise RuntimeError(f"Refusing unexpected release tag {version!r}.")
    root = engines_dir().resolve()
    target = (root / version).resolve()
    if not target.is_relative_to(root) or target == root:
        raise RuntimeError(f"Refusing unsafe install tag {version!r}.")
    return engines_dir() / version


def _detect_asset_name() -> str:
    """Return the platform's signed release asset name."""
    machine = platform.machine().lower()
    system = platform.system().lower()
    is_arm = machine in ("arm64", "aarch64")

    if system == "darwin":
        return f"opengrep_osx_{'arm64' if is_arm else 'x86'}"
    if system == "windows":
        return "opengrep_windows_x86.zip"
    return f"opengrep_linux_{'aarch64' if is_arm else 'x86'}"


def _fetch_release_info(version: str | None = None) -> dict:
    """Fetch release metadata. `version` pins a specific tag (e.g. "v1.14.0");
    omitted, this resolves whatever GitHub currently calls "latest", which
    moves without notice and picks up a yanked or backdoored release
    automatically. Prefer passing a version once you have found one you
    trust, especially in CI.
    """
    url = f"{GITHUB_API}/tags/{version}" if version else f"{GITHUB_API}/latest"
    headers = {"User-Agent": "rowan-installer"}
    # Unauthenticated API calls share a 60-per-hour limit per IP, which CI
    # runners exhaust. A token raises it; it is only sent to the API, and is
    # dropped if a redirect leaves the host.
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310
    opener = urllib.request.build_opener(_DropAuthOnHostChange())
    with opener.open(req, timeout=30) as r:
        return json.loads(r.read())


class _DropAuthOnHostChange(urllib.request.HTTPRedirectHandler):
    """urllib keeps the Authorization header across redirects; never let it
    follow one to a different host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urlparse(newurl).hostname != urlparse(req.full_url).hostname:
            new.remove_header("Authorization")
        return new


def _asset_url(release: dict, name: str) -> str | None:
    asset = next((a for a in release.get("assets", []) if a["name"] == name), None)
    return asset["browser_download_url"] if asset else None


def _check_download_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_DOWNLOAD_HOSTS:
        raise RuntimeError(
            f"Refusing to download from {url!r}: expected https:// on one of "
            f"{sorted(_ALLOWED_DOWNLOAD_HOSTS)}, got scheme={parsed.scheme!r} "
            f"host={parsed.hostname!r}. The release API response may be "
            "compromised or the endpoint mistrusted."
        )


class _AllowlistedRedirects(urllib.request.HTTPRedirectHandler):
    """Apply the download allowlist to every redirect target, not only the
    first URL (PL-16)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_download_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(url: str, dest: Path) -> None:
    _check_download_url(url)
    opener = urllib.request.build_opener(_AllowlistedRedirects)
    with opener.open(url, timeout=_DOWNLOAD_TIMEOUT_SECONDS) as response, open(dest, "wb") as out:
        shutil.copyfileobj(response, out)


def verify_signature(binary_path: Path, sig_path: Path, cert_path: Path) -> None:
    """Verify binary_path against its Sigstore cosign signature/certificate.

    Raises SignatureVerificationError if cosign reports failure. Callers
    are responsible for deciding what to do when cosign itself is missing
    (this function assumes it's on PATH).
    """
    # List-form args, no shell=True; "cosign" is resolved via PATH lookup by
    # the OS (callers already check shutil.which("cosign") before calling
    # this), all other arguments are fixed strings or paths we downloaded.
    result = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "cosign",
            "verify-blob",
            "--certificate",
            str(cert_path),
            "--signature",
            str(sig_path),
            "--certificate-identity-regexp",
            _COSIGN_IDENTITY_REGEXP,
            "--certificate-oidc-issuer",
            _COSIGN_OIDC_ISSUER,
            str(binary_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise SignatureVerificationError(
            f"cosign signature verification FAILED for {binary_path.name}:\n"
            f"{result.stderr.strip()}\n"
            "Refusing to install a binary that fails signature verification."
        )
    print(f"Signature verified (cosign): {binary_path.name}")


def _check_pinned_sha256(dl_path: Path, asset_name: str, tag: str, expected: str) -> None:
    digest = hashlib.sha256(dl_path.read_bytes()).hexdigest()
    if digest != expected:
        # Never overridable: a wrong hash for the pinned release means the
        # download is not the binary Opengrep published.
        raise SignatureVerificationError(
            f"SHA-256 mismatch for {asset_name} {tag}: got {digest}, "
            f"expected {expected}. Refusing to install."
        )
    print(f"Verified SHA-256 against the pinned {tag} release: {asset_name}")


def _verify_with_cosign(
    release: dict, asset_name: str, tag: str, dl_path: Path, tmp: Path, require_signature: bool
) -> None:
    cosign = shutil.which("cosign")
    sig_url = _asset_url(release, f"{asset_name}.sig")
    cert_url = _asset_url(release, f"{asset_name}.cert")
    if not cosign:
        msg = (
            "cosign is not installed -- cannot verify the signature of the "
            "downloaded Opengrep binary. Install cosign "
            "(https://docs.sigstore.dev/cosign/system_config/installation/) for "
            "a verified install."
        )
        if require_signature:
            raise RuntimeError(
                f"{msg}\nRefusing to install unverified. Pass --allow-unverified to override."
            )
        print(f"WARNING: {msg}", file=sys.stderr)
    elif not (sig_url and cert_url):
        msg = f"no .sig/.cert assets found for {asset_name!r} in release {tag}"
        if require_signature:
            raise RuntimeError(
                f"{msg}.\nRefusing to install unverified. Pass --allow-unverified to override."
            )
        print(f"WARNING: {msg} -- skipping signature verification.", file=sys.stderr)
    else:
        sig_path = tmp / f"{asset_name}.sig"
        cert_path = tmp / f"{asset_name}.cert"
        _download(sig_url, sig_path)
        _download(cert_url, cert_path)
        verify_signature(dl_path, sig_path, cert_path)


def _extract_zip(archive_path: Path, dest: Path, binary_path: Path) -> None:
    """Extract a verified Windows zip archive into `dest`, rejecting unsafe paths."""
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(archive_path) as zf:
        members: list[zipfile.ZipInfo] = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            if stat.S_ISLNK(info.external_attr >> 16):
                raise RuntimeError(f"Refusing symlink entry in archive: {info.filename!r}")
            if (
                not info.filename
                or info.filename in (".", "..")
                or "/" in info.filename
                or "\\" in info.filename
                or ":" in info.filename
            ):
                raise RuntimeError(f"Refusing unsafe archive entry: {info.filename!r}")
            target = (dest_resolved / info.filename).resolve()
            if not target.is_relative_to(dest_resolved) or target == dest_resolved:
                raise RuntimeError(f"Refusing archive entry outside destination: {info.filename!r}")
            members.append(info)
        if binary_path.name not in {info.filename for info in members}:
            raise RuntimeError(f"Archive did not contain expected binary {binary_path.name!r}")
        with tempfile.TemporaryDirectory() as stage_str:
            stage = Path(stage_str)
            for info in members:
                target = stage / info.filename
                with zf.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
            dest.mkdir(parents=True, exist_ok=True)
            for info in members:
                shutil.move(str(stage / info.filename), str(dest_resolved / info.filename))


def install(
    prefix: Path | None = None, require_signature: bool = True, version: str | None = None
) -> Path:
    """Download, verify, and install the Opengrep binary.

    When `prefix` is None, the binary is placed in Rowan's private versioned
    directory (`~/.local/share/rowan/engines/opengrep/<tag>/bin`) so it never
    overwrites an existing `~/.local/bin/opengrep` or `~/.opengrep` install.

    `version` defaults to PINNED_VERSION, which is verified against the
    built-in SHA-256 for this platform and needs no cosign; "latest" asks
    GitHub for its newest release. For any version other than the pin,
    `require_signature` (default True) makes cosign verification against
    Opengrep's own release-workflow identity mandatory: install() refuses if
    cosign is missing or the release has no signature assets. Pass
    `require_signature=False` only when you understand and accept that risk.
    """
    version = version or PINNED_VERSION
    asset_name = _detect_asset_name()
    pinned_sha256 = PINNED_SHA256.get(asset_name) if version == PINNED_VERSION else None
    if require_signature and pinned_sha256 is None and not shutil.which("cosign"):
        raise RuntimeError(
            "cosign is not installed -- cannot verify the Opengrep binary. "
            "Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) "
            "or pass --allow-unverified to override."
        )
    print(f"Fetching Opengrep release info ({version})...")
    release = _fetch_release_info(None if version == "latest" else version)
    tag = release["tag_name"]
    if pinned_sha256 is not None and tag != PINNED_VERSION:
        raise RuntimeError(f"Release API returned {tag!r}, expected {PINNED_VERSION!r}.")

    url = _asset_url(release, asset_name)
    if url is None:
        available = [a["name"] for a in release.get("assets", [])]
        raise RuntimeError(
            f"No asset matching {asset_name!r} in release {tag}.\n"
            f"Available: {available}\n"
            "Check https://github.com/opengrep/opengrep/releases"
        )
    print(f"Downloading {asset_name} ({tag}) from {url} ...")

    install_prefix = prefix if prefix is not None else default_prefix(tag)
    dest = install_prefix / "bin"
    windows = _is_windows()
    binary_path = dest / binary_name()

    with tempfile.TemporaryDirectory() as tmp:
        dl_path = Path(tmp) / asset_name
        _download(url, dl_path)

        if pinned_sha256 is not None:
            _check_pinned_sha256(dl_path, asset_name, tag, pinned_sha256)
        else:
            _verify_with_cosign(release, asset_name, tag, dl_path, Path(tmp), require_signature)

        dest.mkdir(parents=True, exist_ok=True)
        if asset_name.endswith(".zip"):
            _extract_zip(dl_path, dest, binary_path)
        else:
            shutil.copy2(dl_path, binary_path)
            # Owner-only execute: this binary is trusted and run on every scan,
            # so other local users on a shared machine should not be able to
            # execute (or, on some filesystem configurations, race-replace) it.
            if not windows:
                binary_path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

    print(f"Installed: {binary_path}")
    print(f"Version: {tag}")
    # Rowan finds its own private install and ~/.local/bin itself (locate_opengrep);
    # any other custom prefix has to be on PATH.
    on_path = str(dest) in os.environ.get("PATH", "").split(os.pathsep)
    if not is_auto_discovered(dest) and not on_path:
        print(
            f'\nNote: add {dest} to your PATH if it isn\'t already:\n  export PATH="{dest}:$PATH"'
        )
    return binary_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Install the Opengrep binary for Rowan taint analysis"
    )
    parser.add_argument(
        "--prefix",
        type=Path,
        default=None,
        help="Install prefix (binary goes to <prefix>/bin). "
        f"Defaults to ~/.local/share/rowan/engines/opengrep/{PINNED_VERSION}",
    )
    parser.add_argument(
        "--version",
        default=None,
        help=f"Release tag (default {PINNED_VERSION}, hash-verified); other tags or 'latest' need cosign",
    )
    parser.add_argument(
        "--allow-unverified",
        action="store_true",
        help="Install even if cosign or the release's signature assets are unavailable. NOT recommended.",
    )
    args = parser.parse_args()

    try:
        install(args.prefix, require_signature=not args.allow_unverified, version=args.version)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
