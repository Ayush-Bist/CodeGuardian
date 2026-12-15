"""Runtime configuration, read from environment variables.

Every Azure / remote setting is optional. When a setting is absent the platform falls back to a
local implementation (JSON document store, local hybrid index, in-process agents and tools), so the
whole system runs offline for development, tests and evaluation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

AGENT_NAMES = ("repo_scanner", "code_validation", "report_generator", "report_validation", "pr_gate")
MCP_SERVER_NAMES = ("repo", "analysis", "github", "report")
GROQ_BASE_URL = "https://api.groq.com/openai/v1"
GROQ_DEFAULT_MODEL = "llama-3.3-70b-versatile"


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name)
    return value if value not in (None, "") else default


def _int(name: str, default: int) -> int:
    value = _env(name)
    return int(value) if value is not None else default


def _bool(name: str, default: bool) -> bool:
    value = _env(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _path(name: str, default: Path) -> Path:
    value = _env(name)
    return Path(value).resolve() if value else default


@dataclass(frozen=True)
class Settings:
    # Local paths
    data_dir: Path
    workspace_dir: Path
    knowledge_dir: Path

    # Azure OpenAI (chat + embeddings). Without an endpoint the LLM layer is disabled.
    azure_openai_endpoint: str | None = None
    azure_openai_api_key: str | None = None
    azure_openai_api_version: str = "2024-10-21"
    azure_openai_chat_deployment: str = "gpt-4o"
    azure_openai_embedding_deployment: str = "text-embedding-3-small"
    # Any OpenAI-compatible chat API (e.g. Groq) - used only when Azure OpenAI is not configured.
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_chat_model: str | None = None

    # Azure AI Search (hybrid vector + keyword)
    azure_search_endpoint: str | None = None
    azure_search_api_key: str | None = None
    azure_search_index: str = "codeguardian-knowledge"
    azure_search_memory_index: str = "codeguardian-memory"

    # Cosmos DB + Blob Storage
    cosmos_endpoint: str | None = None
    cosmos_database: str = "codeguardian"
    blob_account_url: str | None = None
    blob_container: str = "reports"

    # Managed identity client id (user-assigned). Empty -> DefaultAzureCredential chain.
    azure_client_id: str | None = None

    # GitHub
    github_api_url: str = "https://api.github.com"
    github_token: str | None = None          # read-only scan token
    github_write_token: str | None = None    # separate write scope (checks, reviews)
    github_webhook_secret: str | None = None
    check_run_name: str = "CodeGuardian AI"

    # Service wiring. Missing URL -> call in-process.
    agent_urls: dict[str, str] = field(default_factory=dict)
    mcp_urls: dict[str, str] = field(default_factory=dict)
    a2a_shared_token: str | None = None
    api_key: str | None = None
    public_base_url: str = "http://localhost:8000"

    # Budgets & limits
    max_files: int = 2000
    max_file_bytes: int = 400_000
    files_per_group: int = 25
    max_parallel_groups: int = 4
    max_llm_calls: int = 60
    max_tokens_per_scan: int = 400_000
    llm_files_per_scan: int = 40
    tool_timeout_s: int = 300
    agent_timeout_s: int = 600
    max_report_retries: int = 2

    # Behaviour
    allow_local_repos: bool = True
    semgrep_config: str = "p/python"
    analysers: tuple[str, ...] | None = None  # None = every installed analyser
    appinsights_connection_string: str | None = None

    @property
    def llm_provider(self) -> str | None:
        """'azure' (preferred), 'openai-compatible' (e.g. Groq), or None = deterministic path only."""
        if self.azure_openai_endpoint:
            return "azure"
        if self.llm_api_key and self.llm_base_url:
            return "openai-compatible"
        return None

    @property
    def llm_enabled(self) -> bool:
        return self.llm_provider is not None

    @property
    def embeddings_enabled(self) -> bool:
        """Only Azure OpenAI serves embeddings; otherwise the local hashing embedder is used."""
        return self.llm_provider == "azure"

    @property
    def checkpoint_db(self) -> Path:
        return self.data_dir / "checkpoints.sqlite"


def _service_urls(prefix: str, names: tuple[str, ...]) -> dict[str, str]:
    urls = {}
    for name in names:
        value = _env(f"{prefix}{name.upper()}")
        if value:
            urls[name] = value.rstrip("/")
    return urls


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    data_dir = _path("CG_DATA_DIR", PROJECT_ROOT / ".codeguardian")
    settings = Settings(
        data_dir=data_dir,
        workspace_dir=_path("CG_WORKSPACE_DIR", data_dir / "workspace"),
        knowledge_dir=_path("CG_KNOWLEDGE_DIR", PROJECT_ROOT / "knowledge"),
        azure_openai_endpoint=_env("AZURE_OPENAI_ENDPOINT"),
        azure_openai_api_key=_env("AZURE_OPENAI_API_KEY"),
        azure_openai_api_version=_env("AZURE_OPENAI_API_VERSION", "2024-10-21"),
        llm_base_url=_env("LLM_BASE_URL") or (GROQ_BASE_URL if _env("GROQ_API_KEY") else None),
        llm_api_key=_env("LLM_API_KEY") or _env("GROQ_API_KEY"),
        llm_chat_model=_env("LLM_CHAT_MODEL") or _env("GROQ_MODEL") or (GROQ_DEFAULT_MODEL if _env("GROQ_API_KEY") else None),
        azure_openai_chat_deployment=_env("AZURE_OPENAI_CHAT_DEPLOYMENT", "gpt-4o"),
        azure_openai_embedding_deployment=_env("AZURE_OPENAI_EMBEDDING_DEPLOYMENT", "text-embedding-3-small"),
        azure_search_endpoint=_env("AZURE_SEARCH_ENDPOINT"),
        azure_search_api_key=_env("AZURE_SEARCH_API_KEY"),
        azure_search_index=_env("AZURE_SEARCH_INDEX", "codeguardian-knowledge"),
        azure_search_memory_index=_env("AZURE_SEARCH_MEMORY_INDEX", "codeguardian-memory"),
        cosmos_endpoint=_env("COSMOS_ENDPOINT"),
        cosmos_database=_env("COSMOS_DATABASE", "codeguardian"),
        blob_account_url=_env("BLOB_ACCOUNT_URL"),
        blob_container=_env("BLOB_CONTAINER", "reports"),
        azure_client_id=_env("AZURE_CLIENT_ID"),
        github_api_url=_env("GITHUB_API_URL", "https://api.github.com").rstrip("/"),
        github_token=_env("GITHUB_TOKEN"),
        github_write_token=_env("GITHUB_WRITE_TOKEN"),
        github_webhook_secret=_env("GITHUB_WEBHOOK_SECRET"),
        check_run_name=_env("CG_CHECK_RUN_NAME", "CodeGuardian AI"),
        agent_urls=_service_urls("A2A_URL_", AGENT_NAMES),
        mcp_urls=_service_urls("MCP_URL_", MCP_SERVER_NAMES),
        a2a_shared_token=_env("A2A_SHARED_TOKEN"),
        api_key=_env("CG_API_KEY"),
        public_base_url=_env("CG_PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/"),
        max_files=_int("CG_MAX_FILES", 2000),
        max_file_bytes=_int("CG_MAX_FILE_BYTES", 400_000),
        files_per_group=_int("CG_FILES_PER_GROUP", 25),
        max_parallel_groups=_int("CG_MAX_PARALLEL_GROUPS", 4),
        max_llm_calls=_int("CG_MAX_LLM_CALLS", 60),
        max_tokens_per_scan=_int("CG_MAX_TOKENS_PER_SCAN", 400_000),
        llm_files_per_scan=_int("CG_LLM_FILES_PER_SCAN", 40),
        tool_timeout_s=_int("CG_TOOL_TIMEOUT_S", 300),
        agent_timeout_s=_int("CG_AGENT_TIMEOUT_S", 600),
        max_report_retries=_int("CG_MAX_REPORT_RETRIES", 2),
        allow_local_repos=_bool("CG_ALLOW_LOCAL_REPOS", True),
        semgrep_config=_env("CG_SEMGREP_CONFIG", "p/python"),
        analysers=tuple(a.strip() for a in _env("CG_ANALYSERS").split(",") if a.strip()) if _env("CG_ANALYSERS") else None,
        appinsights_connection_string=_env("APPLICATIONINSIGHTS_CONNECTION_STRING"),
    )
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.workspace_dir.mkdir(parents=True, exist_ok=True)
    return settings
