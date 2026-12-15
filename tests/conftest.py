import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEEDED = ROOT / "seeded_repo"

AZURE_VARS = [
    "AZURE_OPENAI_ENDPOINT", "AZURE_SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "GITHUB_TOKEN",
    "GITHUB_WRITE_TOKEN", "APPLICATIONINSIGHTS_CONNECTION_STRING", "CG_API_KEY", "A2A_SHARED_TOKEN",
]


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets a private data dir and runs fully offline/in-process."""
    for var in AZURE_VARS + [k for k in os.environ if k.startswith(("A2A_URL_", "MCP_URL_"))]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-webhook-secret")
    # Deterministic: results must not depend on which analyser binaries this machine has installed.
    monkeypatch.setenv("CG_ANALYSERS", "builtin")
    from codeguardian import runtime

    runtime.reset()
    yield tmp_path
    runtime.reset()


@pytest.fixture
def seeded_copy(tmp_path) -> Path:
    target = tmp_path / "seeded_copy"
    shutil.copytree(SEEDED, target)
    return target


@pytest.fixture
def workspace_repo(tmp_path):
    """A repo already 'cloned' into the workspace (tools refuse paths outside it)."""
    from codeguardian.tools.repo_tools import clone_repo

    return clone_repo(str(SEEDED), scan_id="testscan")["repo_path"]
