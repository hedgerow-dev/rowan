"""Guards done in a helper or in a caller, which only the cross-file layer sees
(test_guards.test_scan_helper_cases). Each route named guarded_* must give no
finding and each kept_* must give one. Never imported."""

import os
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI

app = FastAPI()
ROOT = Path("/srv/kb")


def check_inside(base, path):
    if not path.resolve().is_relative_to(base.resolve()):
        raise ValueError(path)


def check_logs(base, path):
    if not path.resolve().is_relative_to(base.resolve()):
        print("outside", path)


def is_inside(base, path):
    return path.resolve().is_relative_to(base.resolve())


def write_meta(kb_path):
    kb_path.write_text("{}")


# The caller checks the argument before the call (langflow knowledge_bases.py
# create_knowledge_base: _validate_kb_path_containment, then the KB helpers).


@app.post("/a")
def guarded_caller_checks(name: str):
    kb_path = (ROOT / name).resolve()
    check_inside(ROOT, kb_path)
    write_meta(kb_path)


@app.post("/b")
def kept_caller_check_does_not_raise(name: str):
    kb_path = (ROOT / name).resolve()
    check_logs(ROOT, kb_path)
    write_meta(kb_path)


@app.post("/c")
def kept_caller_checks_other_variable(name: str, other: str):
    kb_path = (ROOT / name).resolve()
    check_inside(ROOT, (ROOT / other).resolve())
    write_meta(kb_path)


@app.post("/d")
def kept_caller_prefix_without_resolve(name: str):
    kb_path = os.path.join("/srv/kb", name)
    if not kb_path.startswith("/srv/kb/"):
        raise ValueError(name)
    write_meta(Path(kb_path))


@app.post("/e")
def kept_caller_bool_unused(name: str):
    kb_path = (ROOT / name).resolve()
    is_inside(ROOT, kb_path)
    write_meta(kb_path)


# A method that raises unless the id has no separator and no leading dot, and
# returns a path built from it (langflow lfx/cli/flow_store.py FlowStore._safe_path).
# Its result is checked, and so is the id after the call.


class FlowStore:
    def __init__(self, directory):
        self._dir = Path(directory)

    def _safe_path(self, flow_id):
        if "/" in flow_id or "\\" in flow_id or flow_id.startswith("."):
            raise ValueError(flow_id)
        path = self._dir / f"{flow_id}.json"
        try:
            path.resolve().relative_to(self._dir.resolve())
        except ValueError as exc:
            raise ValueError(flow_id) from exc
        return path

    def _slash_only(self, flow_id):
        if "/" in flow_id:
            raise ValueError(flow_id)
        return self._dir / f"{flow_id}.json"

    def _logs_only(self, flow_id):
        if "/" in flow_id or "\\" in flow_id or flow_id.startswith("."):
            print("bad id", flow_id)
        return self._dir / f"{flow_id}.json"

    def read(self, flow_id):
        return self._safe_path(flow_id).read_text()

    def write(self, flow_id, data):
        target = self._safe_path(flow_id)
        tmp = self._dir / f"{flow_id}.tmp"
        tmp.write_text(data)
        tmp.replace(target)

    def read_slash_only(self, flow_id):
        return self._slash_only(flow_id).read_text()

    def read_logs_only(self, flow_id):
        return self._logs_only(flow_id).read_text()

    def write_other(self, flow_id, other, data):
        self._safe_path(other)
        tmp = self._dir / f"{flow_id}.tmp"
        tmp.write_text(data)


STORE = FlowStore("/srv/flows")


@app.get("/f")
def guarded_method_result(flow_id: str):
    return STORE.read(flow_id)


@app.post("/g")
def guarded_method_argument_after(flow_id: str, data: str):
    STORE.write(flow_id, data)


@app.get("/h")
def kept_method_slash_only(flow_id: str):
    # Only "/" is rejected: "..\\x", or ".." used as a path segment, still climbs.
    return STORE.read_slash_only(flow_id)


@app.get("/i")
def kept_method_logs_only(flow_id: str):
    return STORE.read_logs_only(flow_id)


@app.post("/j")
def kept_method_checks_other_argument(flow_id: str, data: str):
    STORE.write_other(flow_id, "fixed", data)


# An async method that rejects separators and ".." in both names before joining
# them (langflow services/storage/local.py LocalStorageService._validated_path).


class LocalStorage:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)

    async def _validated_path(self, flow_id, file_name):
        if "/" in file_name or "\\" in file_name or ".." in file_name:
            raise ValueError(file_name)
        if not flow_id or "/" in flow_id or "\\" in flow_id or ".." in flow_id:
            raise ValueError(flow_id)
        folder_path = self.data_dir / flow_id
        file_path = folder_path / file_name
        return file_path

    async def _flow_id_checked(self, flow_id, file_name):
        if not flow_id or "/" in flow_id or "\\" in flow_id or ".." in flow_id:
            raise ValueError(flow_id)
        folder_path = self.data_dir / flow_id
        file_path = folder_path / file_name
        return file_path

    async def delete_file(self, flow_id, file_name):
        file_path = await self._validated_path(flow_id, file_name)
        file_path.unlink()

    async def delete_file_name_unchecked(self, flow_id, file_name):
        file_path = await self._flow_id_checked(flow_id, file_name)
        file_path.unlink()


STORAGE = LocalStorage("/srv/files")


@app.delete("/k")
async def guarded_async_method_both_names(name: str):
    await STORAGE.delete_file("flow", name)


@app.delete("/l")
async def kept_async_method_other_name_checked(name: str):
    await STORAGE.delete_file_name_unchecked("flow", name)


# A helper that returns the realpath only when it is the base or under it, with a
# base resolved at run time (langflow api/v1/flows_helpers.py _get_safe_flow_path).


def safe_flow_path(fs_path, base):
    try:
        base_resolved = os.path.realpath(str(base))
    except (OSError, ValueError) as e:
        raise ValueError(base) from e
    try:
        resolved = os.path.realpath(os.path.join(base_resolved, fs_path))
    except (OSError, ValueError) as e:
        raise ValueError(fs_path) from e
    if resolved != base_resolved and not resolved.startswith(base_resolved + os.sep):
        raise ValueError(fs_path)
    return Path(resolved)


def joined_flow_path(fs_path, base):
    base_resolved = os.path.realpath(str(base))
    joined = os.path.join(base_resolved, fs_path)
    if joined != base_resolved and not joined.startswith(base_resolved + os.sep):
        raise ValueError(fs_path)
    return Path(joined)


def unseparated_flow_path(fs_path, base):
    base_resolved = os.path.realpath(str(base))
    resolved = os.path.realpath(os.path.join(base_resolved, fs_path))
    if resolved != base_resolved and not resolved.startswith(base_resolved):
        raise ValueError(fs_path)
    return Path(resolved)


@app.post("/m")
def guarded_helper_realpath_runtime_base(fs_path: str):
    safe_flow_path(fs_path, ROOT).touch()


@app.post("/n")
def kept_helper_prefix_without_realpath(fs_path: str):
    # "../etc/x" joined is /srv/kb/../etc/x, which starts with /srv/kb/.
    joined_flow_path(fs_path, ROOT).touch()


@app.post("/o")
def kept_helper_prefix_without_separator(fs_path: str):
    # "../kb2/x" resolves to /srv/kb2/x, which starts with /srv/kb.
    unseparated_flow_path(fs_path, ROOT).touch()


def save_decoded(name, data):
    open(os.path.join("/srv/uploads", unquote(name)), "w").write(data)


@app.post("/p")
def kept_caller_separators_callee_decodes(name: str, data: str):
    # The callee decodes "%2e%2e%2f" after the caller's check.
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(name)
    save_decoded(name, data)


# A check in a classmethod or staticmethod that raises unless the name has no
# separator and no "..", called as a statement before the name is used: on cls, on
# self, or on the class by name.


CACHE_ROOT = "/srv/cache"


class Cache:
    @classmethod
    def _check_name(cls, name):
        if "/" in name or "\\" in name or ".." in name:
            raise ValueError(name)

    @staticmethod
    def _check_static(name):
        if "/" in name or "\\" in name or ".." in name:
            raise ValueError(name)

    @classmethod
    def _logs_name(cls, name):
        if "/" in name or "\\" in name or ".." in name:
            print("bad name", name)

    @classmethod
    def read_cls(cls, name):
        cls._check_name(name)
        return open(os.path.join(CACHE_ROOT, name)).read()

    @classmethod
    def read_cls_static(cls, name):
        cls._check_static(name)
        return open(os.path.join(CACHE_ROOT, name)).read()

    def read_self_static(self, name):
        self._check_static(name)
        return open(os.path.join(CACHE_ROOT, name)).read()

    @classmethod
    def read_class_by_name(cls, name):
        Cache._check_name(name)
        return open(os.path.join(CACHE_ROOT, name)).read()

    @classmethod
    def read_cls_logs_only(cls, name):
        cls._logs_name(name)
        return open(os.path.join(CACHE_ROOT, name)).read()

    @classmethod
    def read_cls_other_name(cls, name, other):
        cls._check_name(other)
        return open(os.path.join(CACHE_ROOT, name)).read()


@app.get("/m")
def guarded_classmethod_on_cls(name: str):
    return Cache.read_cls(name)


@app.get("/n")
def guarded_staticmethod_on_cls(name: str):
    return Cache.read_cls_static(name)


@app.get("/o")
def guarded_staticmethod_on_self(name: str):
    return Cache().read_self_static(name)


@app.get("/p")
def guarded_classmethod_on_class_name(name: str):
    return Cache.read_class_by_name(name)


@app.get("/q")
def kept_classmethod_logs_only(name: str):
    return Cache.read_cls_logs_only(name)


@app.get("/r")
def kept_classmethod_checks_other_argument(name: str):
    return Cache.read_cls_other_name(name, "fixed")
