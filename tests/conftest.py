"""
Pytest configuration and global test fixtures for SBOMGuard.
"""
import pytest

from sbomguard.core import cache
from sbomguard.core.circuit_breaker import ALL_BREAKERS


@pytest.fixture(autouse=True)
def isolate_cache_backend(monkeypatch):
    """Keep unit tests independent from persistent Redis state."""
    monkeypatch.setattr(cache, "get_redis_client", lambda: None)
    cache.CacheService.clear()
    yield
    cache.CacheService.clear()


@pytest.fixture(autouse=True)
def reset_circuit_breakers():
    """Ensure all circuit breakers start each test in clean CLOSED state."""
    for breaker in ALL_BREAKERS:
        breaker.reset()
