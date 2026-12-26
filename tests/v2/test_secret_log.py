"""Tests for rowan2.secret_log (whole-object Pydantic / dataclass secret logging, CWE-532)."""

from pathlib import Path

from rowan2 import secret_log
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, Severity, SourceKind


def test_secret_object_in_log_pydantic_nested_and_dataclass(tmp_path):
    (tmp_path / "config.py").write_text(
        "from dataclasses import dataclass, field\n"
        "from pydantic import BaseModel, Field, SecretStr\n"
        "\n"
        "class DBConfig(BaseModel):\n"
        "    host: str = 'localhost'\n"
        "    password: str | None = None\n"
        "\n"
        "class AppConfig(BaseModel):\n"
        "    name: str = 'app'\n"
        "    db: DBConfig\n"
        "\n"
        "class SafeSecretStrConfig(BaseModel):\n"
        "    api_key: SecretStr\n"
        "\n"
        "class SafeHiddenFieldConfig(BaseModel):\n"
        "    api_key: str = Field(default='', repr=False)\n"
        "\n"
        "class SafeCustomReprConfig(BaseModel):\n"
        "    password: str = ''\n"
        "    def __repr__(self) -> str:\n"
        "        return 'SafeCustomReprConfig(password=***)'\n"
        "\n"
        "@dataclass\n"
        "class ClientCreds:\n"
        "    client_id: str\n"
        "    client_secret: str\n"
        "\n"
        "@dataclass\n"
        "class SafeDataclass:\n"
        "    client_secret: str = field(repr=False)\n"
        "\n"
        "class SafeMetaConfig(BaseModel):\n"
        "    password_path: str = '/etc/pw'\n"
        "    api_key_env: str = 'API_KEY'\n"
        "    has_password: bool = False\n",
        encoding="utf-8",
    )
    (tmp_path / "runner.py").write_text(
        "import dataclasses\n"
        "import logging\n"
        "from config import (\n"
        "    AppConfig,\n"
        "    ClientCreds,\n"
        "    DBConfig,\n"
        "    SafeCustomReprConfig,\n"
        "    SafeDataclass,\n"
        "    SafeHiddenFieldConfig,\n"
        "    SafeMetaConfig,\n"
        "    SafeSecretStrConfig,\n"
        ")\n"
        "\n"
        "logger = logging.getLogger(__name__)\n"
        "\n"
        "def redact(obj):\n"
        "    return '<redacted>'\n"
        "\n"
        "class Worker:\n"
        "    def __init__(self, config: AppConfig):\n"
        "        self.config = config\n"
        "\n"
        "    def start(self):\n"
        "        logger.info(f'Starting with {self.config}')\n"
        "        logger.info('App name: %s', self.config.name)\n"
        "\n"
        "def dump_cases(db: DBConfig, creds: ClientCreds):\n"
        "    logger.debug('DB: %s', db)\n"
        "    logging.warning('Creds: %s', dataclasses.asdict(creds))\n"
        "    logger.info(db.model_dump())\n"
        "    logger.info(db.model_dump(exclude={'password'}))\n"
        "    logger.info('Redacted: %s', redact(db))\n"
        "    logger.info('Type: %s', type(db))\n"
        "\n"
        "def safe_models(\n"
        "    a: SafeSecretStrConfig,\n"
        "    b: SafeHiddenFieldConfig,\n"
        "    c: SafeCustomReprConfig,\n"
        "    d: SafeDataclass,\n"
        "    e: SafeMetaConfig,\n"
        "):\n"
        "    logger.info(f'{a} {b} {c} {d} {e}')\n",
        encoding="utf-8",
    )
    findings = secret_log.scan_py(tmp_path)
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("runner.py", 24),  # f'Starting with {self.config}'
        ("runner.py", 28),  # logger.debug('DB: %s', db)
        ("runner.py", 29),  # dataclasses.asdict(creds)
        ("runner.py", 30),  # db.model_dump()
    }
    sample = next(f for f in findings if f.sink.line == 24)
    assert sample.rule == secret_log.RULE
    assert sample.cwe == "CWE-532"
    assert sample.evidence_tier == EvidenceTier.pattern_only
    assert sample.severity == Severity.medium
    assert sample.source_kind == SourceKind.credential
    assert sample.flow[0].file == "config.py"
    assert sample.flow[0].line == 6


def test_secret_object_in_log_end_to_end_and_clean_on_rowan2(tmp_path):
    (tmp_path / "app.py").write_text(
        "import logging\n"
        "from pydantic import BaseModel\n"
        "class Settings(BaseModel):\n"
        "    api_key: str\n"
        "def boot(s: Settings):\n"
        "    logging.info('boot %s', s)\n",
        encoding="utf-8",
    )
    res = scan(tmp_path / "app.py", load_rules())
    assert [f.rule for f in res.findings] == [secret_log.RULE]
    assert secret_log.scan_py(Path("rowan2")) == []


def test_secret_object_in_log_round_20_edge_cases(tmp_path):
    (tmp_path / "models.py").write_text(
        "from typing import Annotated, Literal\n"
        "from pydantic import BaseModel, Field\n"
        "class DB(BaseModel):\n"
        "    password: str\n"
        "    api_key: str\n"
        "class PartialOverride(DB):\n"
        "    password: str = Field(default='', repr=False)\n"
        "class BaseApp(BaseModel):\n"
        "    db: DB\n"
        "class CustomReprSub(BaseApp):\n"
        "    def __repr__(self) -> str:\n"
        "        return 'CustomReprSub'\n"
        "class SafeLiteralAndAnnotated(BaseModel):\n"
        "    auth_token: Literal['none', 'header'] = 'none'\n"
        "    secret: Annotated[str, Field(repr=False, description='hidden')] = ''\n"
        "    password: Annotated[bool, Field(description='flag')] = False\n",
        encoding="utf-8",
    )
    (tmp_path / "use_log.py").write_text(
        "import logging\n"
        "from models import CustomReprSub, DB, PartialOverride, SafeLiteralAndAnnotated\n"
        "def f(po: PartialOverride, sub: CustomReprSub, safe: SafeLiteralAndAnnotated, db: DB):\n"
        "    logging.log(20, 'po=%s', po)\n"
        "    logging.info('nested=' + str(sub.db))\n"
        "    logging.info('custom=%s safe=%s', sub, safe)\n"
        "class Outer:\n"
        "    def __init__(self):\n"
        "        cfg = DB(password='x', api_key='y')\n"
        "        self.local_cfg = cfg\n"
        "    def make_inner(self):\n"
        "        class Inner:\n"
        "            def __init__(self):\n"
        "                self.nested_only = DB(password='x', api_key='y')\n"
        "        return Inner()\n"
        "    def run(self):\n"
        "        logging.info('%s', self.local_cfg)\n"
        "        logging.info('%s', self.nested_only)\n",
        encoding="utf-8",
    )
    findings = secret_log.scan_py(tmp_path)
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("use_log.py", 4),  # logging.log + PartialOverride still exposes api_key
        ("use_log.py", 5),  # CustomReprSub inherits field_models for .db + str concat
        ("use_log.py", 17),  # local var -> self.local_cfg inside __init__
    }
    # Line 6 (CustomReprSub + SafeLiteralAndAnnotated) and line 18 (Inner self.nested_only) stay clean.
    assert ("use_log.py", 6) not in got
    assert ("use_log.py", 18) not in got


def test_secret_object_in_log_round_20b_regressions(tmp_path):
    (tmp_path / "models.py").write_text(
        "from pydantic import BaseModel, Field\n"
        "class Config(BaseModel):\n"
        "    api_key: str\n"
        "class Other(BaseModel):\n"
        "    class Config:\n"
        "        frozen = True\n"
        "class RedactedBase(BaseModel):\n"
        "    def __repr__(self) -> str:\n"
        "        return 'REDACTED'\n"
        "class InheritedRedacted(RedactedBase):\n"
        "    password: str\n"
        "class ExcludeOnly(BaseModel):\n"
        "    password: str = Field(default='', exclude=True)\n"
        "class ReprHiddenOnly(BaseModel):\n"
        "    password: str = Field(default='', repr=False)\n"
        "class ParentNested(BaseModel):\n"
        "    db: Config\n"
        "class SafeSubNested(ParentNested):\n"
        "    db: str = 'safe'\n",
        encoding="utf-8",
    )
    (tmp_path / "third_party_case.py").write_text(
        "import logging\n"
        "from typing import Callable\n"
        "import uvicorn\n"
        "from third_party_lib import Config as ExtConfig\n"
        "from models import (\n"
        "    Config,\n"
        "    ExcludeOnly,\n"
        "    InheritedRedacted,\n"
        "    ReprHiddenOnly,\n"
        "    SafeSubNested,\n"
        ")\n"
        "config = Config(api_key='s')\n"
        "def ext(c: ExtConfig, app):\n"
        "    uc = uvicorn.Config(app, host='127.0.0.1')\n"
        "    logging.info('%s %s', c, uc)\n"
        "def meta(cls: type[Config], factory: Callable[[], Config]):\n"
        "    logging.info('%s %s', cls, factory)\n"
        "class ShadowWorker:\n"
        "    def __init__(self, config: str):\n"
        "        self.config = config\n"
        "    def run(self):\n"
        "        logging.info('%s', self.config)\n"
        "def repr_vs_dump(\n"
        "    cfg: Config,\n"
        "    red: InheritedRedacted,\n"
        "    exc: ExcludeOnly,\n"
        "    rh: ReprHiddenOnly,\n"
        "    sub: SafeSubNested,\n"
        "):\n"
        "    logging.info('%s', cfg.model_dump(include={'host'}))\n"
        "    logging.info('%s', red)\n"
        "    logging.info('%s', exc)\n"
        "    logging.info('%s', exc.model_dump())\n"
        "    logging.info('%s', rh)\n"
        "    logging.info('%s', rh.model_dump())\n"
        "    logging.info('%s', sub.db)\n"
        "def try_and_if(flag: bool):\n"
        "    try:\n"
        "        c = Config(api_key='s')\n"
        "    except Exception:\n"
        "        return\n"
        "    logging.info('%s', c)\n"
        "    if flag:\n"
        "        x = 'a'\n"
        "    else:\n"
        "        x = 'b'\n"
        "    logging.info('%s', x)\n",
        encoding="utf-8",
    )
    findings = secret_log.scan_py(tmp_path)
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("third_party_case.py", 32),  # ExcludeOnly still prints password in repr
        ("third_party_case.py", 35),  # ReprHiddenOnly still dumps password in model_dump()
        ("third_party_case.py", 42),  # try-assigned Config still logged after try
    }
