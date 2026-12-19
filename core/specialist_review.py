"""Operator-triggered coordination for bounded analysis-only specialists."""

import asyncio

from core.model_telemetry import model_call_context
from core.specialists import (
    ContextReference,
    HandoffBudgetExceeded,
    ROLES,
    SpecialistRequest,
)


async def run_review_batch(service, session_id, roles, question, references):
    """Run distinct specialists over the same session-owned, non-executable context."""
    if (not isinstance(roles, (list, tuple)) or not 2 <= len(roles) <= 4
            or any(not isinstance(role, str) or role not in ROLES for role in roles)
            or len(set(roles)) != len(roles)):
        raise ValueError("Review requires two to four distinct specialist roles")
    if not isinstance(question, str) or not 1 <= len(question.strip()) <= 4096:
        raise ValueError("Review question must contain 1-4096 characters")
    if (not isinstance(references, tuple) or not 1 <= len(references) <= 16
            or any(not isinstance(reference, ContextReference) for reference in references)
            or len({reference.ref for reference in references}) != len(references)):
        raise ValueError("Review requires 1-16 distinct typed references")
    if len(service.records()) + len(roles) > service.max_handoffs:
        raise HandoffBudgetExceeded("Session specialist review budget exhausted")

    async def review(role):
        prompt = f"Review the supplied references from the {role} perspective. Operator question: {question.strip()}"
        with model_call_context(session_id, "specialist"):
            result = await service.run(SpecialistRequest(role, prompt, references))
        return result.to_dict()

    return await asyncio.gather(*(review(role) for role in roles))
