import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "soc_app"))
sys.path.insert(0, str(ROOT / "src" / "generator"))

import pytest
from agentsec_soc.server import create_app
from agentsec_soc.store import MemoryStore
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    return TestClient(create_app(MemoryStore()))
