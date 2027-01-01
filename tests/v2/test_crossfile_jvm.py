"""Focused unit and end-to-end tests for Java and Kotlin cross-file call resolution."""

from pathlib import Path

import pytest

from rowan2 import opengrep, resolve_jvm, resolve_ts
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import Severity


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _edge_map(edges):
    return [(e.caller, e.callee, e.how) for e in edges]


def test_java_spring_single_impl_and_multi_impl_dispatch(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/UserService.java": """
package com.app;
public interface UserService {
    String findUser(String id);
}
""",
            "src/com/app/UserServiceImpl.java": """
package com.app;
public class UserServiceImpl implements UserService, Runnable {
    public String findUser(String id) { return id; }
    public void run() {}
}
""",
            "src/com/app/Notifier.java": """
package com.app;
public interface Notifier {
    void send(String msg);
}
""",
            "src/com/app/EmailNotifier.java": """
package com.app;
public class EmailNotifier implements Notifier {
    public void send(String msg) {}
}
""",
            "src/com/app/SmsNotifier.java": """
package com.app;
public class SmsNotifier implements Notifier {
    public void send(String msg) {}
}
""",
            "src/com/app/Controller.java": """
package com.app;
public class Controller {
    private final UserService users;
    private final Notifier notifier;
    public Controller(UserService users, Notifier notifier) {
        this.users = users;
        this.notifier = notifier;
    }
    public String handle(String id) {
        notifier.send(id);
        return users.findUser(id);
    }
}
""",
        },
    )
    edges, tables = resolve_jvm.resolve_calls(root, cache=False)
    assert resolve_ts._well_formed(tables, set(tables))
    by_pair = _edge_map(edges)
    # Single-impl interface -> type-resolved (keeps full severity)
    assert (
        "com.app.Controller.handle",
        "com.app.UserServiceImpl.findUser",
        "type-resolved",
    ) in by_pair
    # Multi-impl interface -> override to each implementation
    assert ("com.app.Controller.handle", "com.app.EmailNotifier.send", "override") in by_pair
    assert ("com.app.Controller.handle", "com.app.SmsNotifier.send", "override") in by_pair


def test_java_lombok_imports_static_varargs_and_cache(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/util/Fmt.java": """
package com.util;
public class Fmt {
    public static String join(String sep, String... parts) { return sep; }
}
""",
            "src/com/app/Item.java": """
package com.app;
import lombok.Builder;
import lombok.Data;
@Data
@Builder
public class Item {
    private String name;
}
""",
            "src/com/app/Repo.java": """
package com.app;
public class Repo {
    public String load(String key) { return key; }
}
""",
            "src/com/app/Svc.java": """
package com.app;
import lombok.RequiredArgsConstructor;
import static com.util.Fmt.join;
@RequiredArgsConstructor
public class Svc {
    private final Repo repo;
    public String run(String x) {
        var greeting = "héllo";
        var item = Item.builder().name(x).build();
        var got = repo.load(item.getName());
        return join(greeting, got, x);
    }
}
""",
        },
    )
    edges, tables = resolve_jvm.resolve_calls(root, cache=True)
    assert resolve_ts._well_formed(tables, set(tables))
    # Verify variadic table entry is a 2-element [qualname, param] list
    fmt_table = tables["src/com/util/Fmt.java"]
    assert fmt_table["variadic"] == [["com.util.Fmt.join", "parts"]]

    by_pair = _edge_map(edges)
    assert ("com.app.Svc.run", "com.app.Item.builder", "type-resolved") in by_pair
    assert ("com.app.Svc.run", "com.app.Item.ItemBuilder.name", "type-resolved") in by_pair
    assert ("com.app.Svc.run", "com.app.Item.ItemBuilder.build", "type-resolved") in by_pair
    assert ("com.app.Svc.run", "com.app.Item.getName", "type-resolved") in by_pair
    assert ("com.app.Svc.run", "com.app.Repo.load", "type-resolved") in by_pair
    assert ("com.app.Svc.run", "com.util.Fmt.join", "type-resolved") in by_pair

    # Second call hits cache cleanly
    edges2, tables2 = resolve_jvm.resolve_calls(root, cache=True)
    assert edges2 == edges
    assert tables2 == tables


def test_kotlin_and_java_interop(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/Strings.kt": """
@file:JvmName("StrUtils")
package com.app
fun clean(s: String, trim: Boolean = true): String = s
""",
            "src/com/app/Helper.kt": """
package com.app
class Helper {
    fun process(v: String): String = v
    companion object {
        fun make(): Helper = Helper()
    }
}
fun runIt(x: String): String {
    val h = Helper.make()
    return h.let { it.process(x) }
}
""",
            "src/com/app/Caller.java": """
package com.app;
public class Caller {
    public String go(String x) {
        return StrUtils.clean(x);
    }
}
""",
        },
    )
    edges, tables = resolve_jvm.resolve_calls(root, cache=False)
    assert resolve_ts._well_formed(tables, set(tables))
    by_pair = _edge_map(edges)
    assert ("com.app.Caller.go", "com.app.StrUtils.clean", "type-resolved") in by_pair
    assert ("com.app.HelperKt.runIt", "com.app.Helper.Companion.make", "type-resolved") in by_pair
    assert ("com.app.HelperKt.runIt", "com.app.Helper.process", "type-resolved") in by_pair


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_java_spring_crossfile_sqli_keeps_high_severity(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/UserService.java": """
package com.app;
public interface UserService {
    Object find(String name);
}
""",
            "src/com/app/UserServiceImpl.java": """
package com.app;
import org.springframework.jdbc.core.JdbcTemplate;
public class UserServiceImpl implements UserService {
    private final JdbcTemplate jdbcTemplate;
    public UserServiceImpl(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }
    public Object find(String name) {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return jdbcTemplate.queryForList(sql);
    }
}
""",
            "src/com/app/UserController.java": """
package com.app;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class UserController {
    private final UserService userService;
    public UserController(UserService userService) {
        this.userService = userService;
    }
    @GetMapping("/users")
    public Object get(@RequestParam String name) {
        return userService.find(name);
    }
}
""",
        },
    )
    res = scan(root, load_rules(), cache=False)
    sqli = [f for f in res.findings if f.rule == "java-sql-injection.http_input"]
    assert len(sqli) == 1
    assert sqli[0].severity == Severity.high
    assert sqli[0].sink.file == "src/com/app/UserServiceImpl.java"
    assert sqli[0].flow[0].file == "src/com/app/UserController.java"
    assert not any(a.kind == "override-call" for a in sqli[0].assumptions)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_kotlin_crossfile_sqli(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/Repo.kt": """
package com.app
import org.springframework.jdbc.core.JdbcTemplate
class Repo(private val jdbc: JdbcTemplate) {
    fun find(name: String): Any = jdbc.queryForList("SELECT * FROM users WHERE name = '" + name + "'")
}
""",
            "src/com/app/Ctrl.kt": """
package com.app
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
@RestController
class Ctrl(private val repo: Repo) {
    @GetMapping("/u")
    fun get(@RequestParam name: String): Any {
        return repo.find(name)
    }
}
""",
        },
    )
    res = scan(root, load_rules(), cache=False)
    sqli = [f for f in res.findings if f.rule == "kotlin-sql-injection.http_input"]
    assert len(sqli) == 1
    assert sqli[0].severity == Severity.high
    assert sqli[0].sink.file == "src/com/app/Repo.kt"
    assert sqli[0].flow[0].file == "src/com/app/Ctrl.kt"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_java_to_kotlin_crossfile_sqli(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/Repo.kt": """
package com.app
import org.springframework.jdbc.core.JdbcTemplate
class Repo(private val jdbc: JdbcTemplate) {
    fun find(name: String): Any = jdbc.queryForList("SELECT * FROM users WHERE name = '" + name + "'")
}
""",
            "src/com/app/UserController.java": """
package com.app;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class UserController {
    private final Repo repo;
    public UserController(Repo repo) {
        this.repo = repo;
    }
    @GetMapping("/u")
    public Object get(@RequestParam String name) {
        return repo.find(name);
    }
}
""",
        },
    )
    res = scan(root, load_rules(), cache=False)
    sqli = [f for f in res.findings if f.rule == "kotlin-sql-injection.http_input"]
    assert len(sqli) == 1
    assert sqli[0].severity == Severity.high
    assert sqli[0].flow[0].file == "src/com/app/UserController.java"
    assert sqli[0].sink.file == "src/com/app/Repo.kt"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_kotlin_to_java_crossfile_sqli(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/UserServiceImpl.java": """
package com.app;
import org.springframework.jdbc.core.JdbcTemplate;
public class UserServiceImpl {
    private final JdbcTemplate jdbcTemplate;
    public UserServiceImpl(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }
    public Object find(String name) {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return jdbcTemplate.queryForList(sql);
    }
}
""",
            "src/com/app/Ctrl.kt": """
package com.app
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
@RestController
class Ctrl(private val svc: UserServiceImpl) {
    @GetMapping("/u")
    fun get(@RequestParam name: String): Any {
        return svc.find(name)
    }
}
""",
        },
    )
    res = scan(root, load_rules(), cache=False)
    sqli = [f for f in res.findings if f.rule == "java-sql-injection.http_input"]
    assert len(sqli) == 1
    assert sqli[0].severity == Severity.high
    assert sqli[0].flow[0].file == "src/com/app/Ctrl.kt"
    assert sqli[0].sink.file == "src/com/app/UserServiceImpl.java"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_kotlin_named_args_reordered_binding(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/Repo.kt": """
package com.app
import org.springframework.jdbc.core.JdbcTemplate
class Repo(private val jdbc: JdbcTemplate) {
    fun search(filter: String, limit: String): Any {
        return jdbc.queryForList("SELECT * FROM users WHERE name = '" + filter + "'")
    }
}
""",
            "src/com/app/Ctrl.kt": """
package com.app
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
@RestController
class Ctrl(private val repo: Repo) {
    @GetMapping("/bad")
    fun bad(@RequestParam name: String): Any {
        return repo.search(limit = "10", filter = name)
    }
    @GetMapping("/safe")
    fun safe(@RequestParam count: String): Any {
        return repo.search(filter = "fixed", limit = count)
    }
}
""",
        },
    )
    _edges, tables = resolve_jvm.resolve_calls(root, cache=False)
    ctrl_table = tables["src/com/app/Ctrl.kt"]
    assert len(ctrl_table["call_keywords"]) == 4

    res = scan(root, load_rules(), cache=False)
    sqli = [f for f in res.findings if f.rule == "kotlin-sql-injection.http_input"]
    assert len(sqli) == 1
    assert sqli[0].flow[0].file == "src/com/app/Ctrl.kt"
    assert sqli[0].flow[0].line == 10


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_java_safe_jdbc_lookup_does_not_taint_result(tmp_path):
    root = _write(
        tmp_path,
        {
            "src/com/app/UserService.java": """
package com.app;
import org.springframework.jdbc.core.JdbcTemplate;
public class UserService {
    private final JdbcTemplate jdbcTemplate;
    public UserService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }
    public String loadEmail(String id) {
        return jdbcTemplate.queryForObject("SELECT email FROM users WHERE id = ?", String.class, id);
    }
}
""",
            "src/com/app/Ctrl.java": """
package com.app;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class Ctrl {
    private final UserService userService;
    public Ctrl(UserService userService) {
        this.userService = userService;
    }
    @GetMapping("/run")
    public void run(@RequestParam String id) throws Exception {
        String email = userService.loadEmail(id);
        Runtime.getRuntime().exec(email);
    }
}
""",
        },
    )
    res = scan(root, load_rules(), cache=False)
    cmd = [f for f in res.findings if f.rule == "java-command-injection.http_input"]
    assert cmd == []


def test_java_parallel_maven_modules_prefer_same_module_fqn(tmp_path):
    impl_body = """
package com.app;
public class FileStorageLocalServiceImpl implements FileStorageService {
    public String upload(String name) {
        return name;
    }
}
"""
    iface_body = """
package com.app;
public interface FileStorageService {
    String upload(String name);
}
"""
    ctrl_body = """
package com.app;
public class FileController {
    private final FileStorageService storage;
    public FileController(FileStorageService storage) {
        this.storage = storage;
    }
    public String handle(String name) {
        return storage.upload(name);
    }
}
"""
    root = _write(
        tmp_path,
        {
            "java8-springboot2/src/main/java/com/app/FileStorageService.java": iface_body,
            "java8-springboot2/src/main/java/com/app/FileStorageLocalServiceImpl.java": impl_body,
            "java8-springboot2/src/main/java/com/app/FileController.java": ctrl_body,
            "java17-springboot3/src/main/java/com/app/FileStorageService.java": iface_body,
            "java17-springboot3/src/main/java/com/app/FileStorageLocalServiceImpl.java": impl_body,
            "java17-springboot3/src/main/java/com/app/FileController.java": ctrl_body,
        },
    )
    edges, _tables = resolve_jvm.resolve_calls(root, cache=False)
    upload_edges = [e for e in edges if e.callee == "com.app.FileStorageLocalServiceImpl.upload"]
    assert len(upload_edges) == 2
    by_caller = {e.file: e.callee_file for e in upload_edges}
    assert by_caller == {
        "java8-springboot2/src/main/java/com/app/FileController.java": (
            "java8-springboot2/src/main/java/com/app/FileStorageLocalServiceImpl.java"
        ),
        "java17-springboot3/src/main/java/com/app/FileController.java": (
            "java17-springboot3/src/main/java/com/app/FileStorageLocalServiceImpl.java"
        ),
    }


def test_java_parallel_modules_isolate_impls_and_prefer_main_over_test(tmp_path):
    root = _write(
        tmp_path,
        {
            "mod-a/src/main/java/com/app/Worker.java": """
package com.app;
public interface Worker {
    String work(String x);
}
""",
            "mod-a/src/main/java/com/app/WorkerImpl.java": """
package com.app;
public class WorkerImpl implements Worker {
    public String work(String x) { return x; }
}
""",
            "mod-a/src/main/java/com/app/Caller.java": """
package com.app;
public class Caller {
    private final Worker worker;
    private final SharedHelper helper;
    public Caller(Worker worker, SharedHelper helper) {
        this.worker = worker;
        this.helper = helper;
    }
    public String run(String x) {
        return helper.clean(worker.work(x));
    }
}
""",
            "mod-a/src/test/java/com/app/SharedHelper.java": """
package com.app;
public class SharedHelper {
    public String clean(String x) { return x; }
}
""",
            "shared/src/main/java/com/app/SharedHelper.java": """
package com.app;
public class SharedHelper {
    public String clean(String x) { return x; }
}
""",
            "mod-b/src/main/java/com/app/Worker.java": """
package com.app;
public interface Worker {
    String work(String x);
}
""",
            "mod-b/src/main/java/com/app/WorkerImpl.java": """
package com.app;
public class WorkerImpl implements Worker {
    public String work(String x) { return x; }
}
""",
            "mod-b/src/main/java/com/app/ExtraWorkerImpl.java": """
package com.app;
public class ExtraWorkerImpl implements Worker {
    public String work(String x) { return x; }
}
""",
        },
    )
    edges, _tables = resolve_jvm.resolve_calls(root, cache=False)
    mod_a_work = [
        e
        for e in edges
        if e.file == "mod-a/src/main/java/com/app/Caller.java"
        and e.callee == "com.app.WorkerImpl.work"
    ]
    assert len(mod_a_work) == 1
    assert mod_a_work[0].how == "type-resolved"
    assert mod_a_work[0].callee_file == "mod-a/src/main/java/com/app/WorkerImpl.java"
    assert not any(
        e.file == "mod-a/src/main/java/com/app/Caller.java"
        and e.callee == "com.app.ExtraWorkerImpl.work"
        for e in edges
    )
    mod_a_helper = [
        e
        for e in edges
        if e.file == "mod-a/src/main/java/com/app/Caller.java"
        and e.callee == "com.app.SharedHelper.clean"
    ]
    assert len(mod_a_helper) == 1
    assert mod_a_helper[0].callee_file == "shared/src/main/java/com/app/SharedHelper.java"
