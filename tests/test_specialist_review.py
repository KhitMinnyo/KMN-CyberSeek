import asyncio

import pytest

from core.specialist_review import run_review_batch
from core.specialists import (
    ContextReference,
    HandoffBudgetExceeded,
    SpecialistService,
    SpecialistRequest,
)


class ReviewConnector:
    def __init__(self):
        self.active = 0
        self.max_active = 0
        self.calls = 0

    async def ask_raw_async(self, system_prompt, user_prompt):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        await asyncio.sleep(0.01)
        self.active -= 1
        return {"hypotheses": ["Needs independent review"],
                "missing_evidence": ["A second source"],
                "citations": ["finding:f1"], "uncertainty": 0.6}


def test_review_batch_runs_bounded_roles_and_never_verifies(tmp_path):
    async def scenario():
        connector = ReviewConnector()
        service = SpecialistService(connector, tmp_path / "handoffs.db", "session", concurrency=2)
        try:
            results = await run_review_batch(
                service, "session", ["api", "evidence"], "Review evidence quality",
                (ContextReference("finding:f1", "A session finding"),),
            )
            assert [result["role"] for result in results] == ["api", "evidence"]
            assert all(result["verified"] is False for result in results)
            assert all("commands" not in result for result in results)
            assert connector.max_active == 2
            assert len(service.records()) == 2
        finally:
            service.close()

    asyncio.run(scenario())


def test_review_batch_checks_session_budget_before_dispatch(tmp_path):
    async def scenario():
        connector = ReviewConnector()
        service = SpecialistService(connector, tmp_path / "budget.db", "session", max_handoffs=2)
        reference = ContextReference("finding:f1", "A session finding")
        try:
            await service.run(SpecialistRequest("api", "Initial review", (reference,)))
            with pytest.raises(HandoffBudgetExceeded):
                await run_review_batch(service, "session", ["api", "evidence"], "Review", (reference,))
            assert connector.calls == 1
        finally:
            service.close()

    asyncio.run(scenario())


@pytest.mark.parametrize("roles", [[], ["api"], ["api", "api"], ["api", "unknown"]])
def test_review_batch_rejects_invalid_role_sets_before_dispatch(tmp_path, roles):
    async def scenario():
        connector = ReviewConnector()
        service = SpecialistService(connector, tmp_path / "invalid.db", "session")
        try:
            with pytest.raises(ValueError):
                await run_review_batch(
                    service, "session", roles, "Review", (ContextReference("finding:f1", "summary"),)
                )
            assert connector.calls == 0
        finally:
            service.close()

    asyncio.run(scenario())
