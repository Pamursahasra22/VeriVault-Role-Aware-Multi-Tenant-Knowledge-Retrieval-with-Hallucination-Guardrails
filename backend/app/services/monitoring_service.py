"""Backend Audit Logging, Security Monitoring (Agent 5), and Real-Time Analytics Service.

All KPIs, charts, audit trails, and security alerts are computed strictly from real
PostgreSQL tables inside verified tenant-RLS sessions (zero dummy or fabricated metrics).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.security_monitor import (
    AnomalyAlert,
    UserActivitySnapshot,
    compute_average,
    compute_percentile,
    evaluate_suspicious_patterns,
)
from app.models.entities import (
    AuditLog,
    Document,
    Message,
    Organization,
    RetrievalLog,
    SecurityEvent,
    User,
    VerificationResult,
)

_UNAUTHORIZED_EVENT_TYPES: tuple[str, ...] = (
    "unauthorized_role_access",
    "prompt_injection_query_blocked",
    "auth_login_failed",
    "refresh_token_replay_detected",
    "malicious_upload",
    "suspicious_access_burst",
    "coordinated_prompt_injection_attack",
)


class MonitoringService:
    """Computes real tenant analytics, runs Agent 5 anomaly checks, and serves audit/security feeds."""

    async def run_post_query_security_check(
        self,
        *,
        session: AsyncSession,
        org_id: uuid.UUID,
        user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> tuple[AnomalyAlert, ...]:
        """Inspect recent rolling-window telemetry for suspicious patterns and record escalated alerts."""
        now = datetime.now(timezone.utc)
        cutoff_15m = now - timedelta(minutes=15)
        cutoff_10m = now - timedelta(minutes=10)
        cutoff_30m = now - timedelta(minutes=30)

        denied_count = int(
            (
                await session.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.user_id == user_id,
                        SecurityEvent.created_at >= cutoff_15m,
                        SecurityEvent.event_type.in_(
                            ("unauthorized_role_access", "prompt_injection_query_blocked", "auth_login_failed")
                        ),
                    )
                )
            ).scalar_one()
        )

        injection_count = int(
            (
                await session.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.user_id == user_id,
                        SecurityEvent.created_at >= cutoff_15m,
                        SecurityEvent.event_type == "prompt_injection_query_blocked",
                    )
                )
            ).scalar_one()
        )

        zero_evidence_count = int(
            (
                await session.execute(
                    select(func.count(RetrievalLog.id)).where(
                        RetrievalLog.organization_id == org_id,
                        RetrievalLog.user_id == user_id,
                        RetrievalLog.created_at >= cutoff_10m,
                        RetrievalLog.permission_decision == "no_authorized_evidence",
                    )
                )
            ).scalar_one()
        )

        hallucination_reject_count = int(
            (
                await session.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.user_id == user_id,
                        SecurityEvent.created_at >= cutoff_30m,
                        SecurityEvent.event_type == "hallucination_rejected",
                    )
                )
            ).scalar_one()
        )

        existing_alert_rows = (
            await session.execute(
                select(SecurityEvent.event_type).where(
                    SecurityEvent.organization_id == org_id,
                    SecurityEvent.user_id == user_id,
                    SecurityEvent.created_at >= cutoff_15m,
                    SecurityEvent.event_type.in_(
                        (
                            "coordinated_prompt_injection_attack",
                            "suspicious_access_burst",
                            "unauthorized_data_reconnaissance",
                            "hallucination_spike_alert",
                        )
                    ),
                )
            )
        ).scalars().all()

        snapshot = UserActivitySnapshot(
            denied_events_15m=denied_count,
            prompt_injection_events_15m=injection_count,
            zero_evidence_queries_10m=zero_evidence_count,
            hallucination_rejections_30m=hallucination_reject_count,
            existing_alert_types_15m=frozenset(existing_alert_rows),
        )
        alerts = evaluate_suspicious_patterns(snapshot)

        for alert in alerts:
            session.add(
                SecurityEvent(
                    organization_id=org_id,
                    user_id=user_id,
                    event_type=alert.event_type,
                    severity=alert.severity,
                    description=alert.description,
                    ip_address=ip_address,
                    event_metadata=alert.metadata,
                )
            )
        return alerts

    async def get_analytics_overview(
        self,
        *,
        session: AsyncSession,
        org_id: uuid.UUID,
        window_days: int = 14,
    ) -> dict[str, Any]:
        """Aggregate all 10 Dashboard KPIs and 6 interactive charts strictly from real DB records."""
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=window_days)

        # 1. Core entity counts (strictly tenant-scoped under RLS)
        total_orgs = int(
            (await session.execute(select(func.count(Organization.id)).where(Organization.id == org_id))).scalar_one()
        )
        total_users = int(
            (await session.execute(select(func.count(User.id)).where(User.organization_id == org_id))).scalar_one()
        )
        total_docs = int(
            (await session.execute(select(func.count(Document.id)).where(Document.organization_id == org_id))).scalar_one()
        )
        total_questions = int(
            (
                await session.execute(
                    select(func.count(Message.id)).where(
                        Message.organization_id == org_id,
                        Message.sender == "user",
                    )
                )
            ).scalar_one()
        )
        successful_retrievals = int(
            (
                await session.execute(
                    select(func.count(RetrievalLog.id)).where(
                        RetrievalLog.organization_id == org_id,
                        RetrievalLog.permission_decision == "allowed",
                    )
                )
            ).scalar_one()
        )
        unauthorized_attempts = int(
            (
                await session.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.event_type.in_(_UNAUTHORIZED_EVENT_TYPES),
                    )
                )
            ).scalar_one()
        )
        unsupported_detections = int(
            (
                await session.execute(
                    select(func.count(VerificationResult.id)).where(
                        VerificationResult.organization_id == org_id,
                        or_(
                            VerificationResult.verdict.in_(("rejected", "regenerated_passed")),
                            VerificationResult.contradicted_claims > 0,
                            VerificationResult.neutral_claims > 0,
                        ),
                    )
                )
            ).scalar_one()
        )

        # 2. Real response latencies & faithfulness scores
        assistant_messages = (
            await session.execute(
                select(Message.created_at, Message.response_status, Message.latency_ms).where(
                    Message.organization_id == org_id,
                    Message.sender == "assistant",
                )
            )
        ).all()
        all_latencies = [int(row.latency_ms) for row in assistant_messages if row.latency_ms is not None]

        ver_rows = (
            await session.execute(
                select(
                    VerificationResult.created_at,
                    VerificationResult.verdict,
                    VerificationResult.faithfulness_score,
                    VerificationResult.verification_latency_ms,
                ).where(VerificationResult.organization_id == org_id)
            )
        ).all()
        scored_faithfulness = [
            float(row.faithfulness_score)
            for row in ver_rows
            if row.verdict not in {"skipped"}
        ]

        kpis = {
            "total_organizations": total_orgs,
            "total_registered_users": total_users,
            "total_uploaded_documents": total_docs,
            "total_questions_asked": total_questions,
            "successful_retrieval_requests": successful_retrievals,
            "unauthorized_access_attempts": unauthorized_attempts,
            "unsupported_answer_detection_count": unsupported_detections,
            "average_faithfulness_score": compute_average(scored_faithfulness, digits=4),
            "average_response_time_ms": compute_average(all_latencies, digits=2),
            "p95_response_latency_ms": compute_percentile(all_latencies, 95.0),
        }

        # 3. Chart 1 & Chart 6: Daily AI queries & Daily System Performance
        date_keys = [
            (now - timedelta(days=offset)).strftime("%Y-%m-%d")
            for offset in range(window_days - 1, -1, -1)
        ]
        daily_query_buckets: dict[str, dict[str, int]] = {
            d: {"total_queries": 0, "verified_queries": 0, "fallback_queries": 0}
            for d in date_keys
        }
        daily_resp_latencies: dict[str, list[int]] = {d: [] for d in date_keys}
        daily_ret_latencies: dict[str, list[int]] = {d: [] for d in date_keys}
        daily_ver_latencies: dict[str, list[int]] = {d: [] for d in date_keys}
        daily_faithfulness: dict[str, list[float]] = {d: [] for d in date_keys}

        for row in assistant_messages:
            if row.created_at >= cutoff:
                day = row.created_at.strftime("%Y-%m-%d")
                if day in daily_query_buckets:
                    daily_query_buckets[day]["total_queries"] += 1
                    if row.response_status in {"verified", "regenerated_verified"}:
                        daily_query_buckets[day]["verified_queries"] += 1
                    elif row.response_status == "fallback":
                        daily_query_buckets[day]["fallback_queries"] += 1
                    daily_resp_latencies[day].append(int(row.latency_ms or 0))

        retrieval_rows = (
            await session.execute(
                select(
                    RetrievalLog.created_at,
                    RetrievalLog.detected_departments,
                    RetrievalLog.permission_decision,
                    RetrievalLog.retrieval_latency_ms,
                    RetrievalLog.top_similarity_score,
                ).where(RetrievalLog.organization_id == org_id)
            )
        ).all()

        for row in retrieval_rows:
            if row.created_at >= cutoff:
                day = row.created_at.strftime("%Y-%m-%d")
                if day in daily_ret_latencies:
                    daily_ret_latencies[day].append(int(row.retrieval_latency_ms or 0))

        for row in ver_rows:
            if row.created_at >= cutoff:
                day = row.created_at.strftime("%Y-%m-%d")
                if day in daily_ver_latencies:
                    daily_ver_latencies[day].append(int(row.verification_latency_ms or 0))
                    if row.verdict != "skipped":
                        daily_faithfulness[day].append(float(row.faithfulness_score))

        daily_ai_queries = [
            {"date": d, **daily_query_buckets[d]} for d in date_keys
        ]
        system_performance = [
            {
                "date": d,
                "avg_response_ms": compute_average(daily_resp_latencies[d], digits=2),
                "p95_response_ms": compute_percentile(daily_resp_latencies[d], 95.0),
                "avg_retrieval_ms": compute_average(daily_ret_latencies[d], digits=2),
                "avg_verification_ms": compute_average(daily_ver_latencies[d], digits=2),
                "avg_faithfulness_score": compute_average(daily_faithfulness[d], digits=4),
            }
            for d in date_keys
        ]

        # 4. Chart 2: Department-wise usage (documents + retrieval queries)
        doc_dept_rows = (
            await session.execute(
                select(Document.department, func.count(Document.id))
                .where(Document.organization_id == org_id)
                .group_by(Document.department)
            )
        ).all()
        dept_docs: dict[str, int] = {str(r[0]): int(r[1]) for r in doc_dept_rows}
        dept_queries: dict[str, int] = defaultdict(int)
        for row in retrieval_rows:
            for dept in (row.detected_departments or []):
                dept_queries[str(dept)] += 1

        all_depts = sorted(set(dept_docs.keys()) | set(dept_queries.keys()))
        department_wise_usage = [
            {
                "department": dept,
                "documents_count": dept_docs.get(dept, 0),
                "queries_count": dept_queries.get(dept, 0),
            }
            for dept in all_depts
        ]

        # 5. Chart 3: Verification outcomes breakdown
        ver_counts: dict[str, int] = defaultdict(int)
        for row in ver_rows:
            ver_counts[str(row.verdict)] += 1
        verification_outcomes = [
            {"verdict": v, "count": ver_counts.get(v, 0)}
            for v in ("passed", "regenerated_passed", "rejected", "fallback", "skipped")
        ]

        # 6. Chart 4: Security events grouped by type & severity
        sec_rows = (
            await session.execute(
                select(
                    SecurityEvent.event_type,
                    SecurityEvent.severity,
                    func.count(SecurityEvent.id),
                )
                .where(SecurityEvent.organization_id == org_id)
                .group_by(SecurityEvent.event_type, SecurityEvent.severity)
                .order_by(func.count(SecurityEvent.id).desc())
            )
        ).all()
        security_events = [
            {"event_type": str(r[0]), "severity": str(r[1]), "count": int(r[2])}
            for r in sec_rows
        ]

        # 7. Chart 5: Retrieval activity grouped by permission_decision
        ret_by_decision: dict[str, list[tuple[int, float | None]]] = defaultdict(list)
        for row in retrieval_rows:
            ret_by_decision[str(row.permission_decision)].append(
                (int(row.retrieval_latency_ms or 0), row.top_similarity_score)
            )
        retrieval_activity = []
        for decision in ("allowed", "no_authorized_evidence", "denied", "skipped"):
            entries = ret_by_decision.get(decision, [])
            lats = [e[0] for e in entries]
            sims = [float(e[1]) for e in entries if e[1] is not None]
            retrieval_activity.append(
                {
                    "permission_decision": decision,
                    "count": len(entries),
                    "avg_latency_ms": compute_average(lats, digits=2),
                    "avg_similarity": compute_average(sims, digits=4),
                }
            )

        return {
            "window_days": window_days,
            "kpis": kpis,
            "daily_ai_queries": daily_ai_queries,
            "department_wise_usage": department_wise_usage,
            "verification_outcomes": verification_outcomes,
            "security_events": security_events,
            "retrieval_activity": retrieval_activity,
            "system_performance": system_performance,
        }

    async def get_ai_performance(
        self,
        *,
        session: AsyncSession,
        org_id: uuid.UUID,
        window_days: int = 14,
    ) -> dict[str, Any]:
        """Return detailed AI faithfulness, claim breakdown, regeneration recovery, and P50/P95 latencies."""
        overview = await self.get_analytics_overview(
            session=session, org_id=org_id, window_days=window_days
        )

        ver_rows = (
            await session.execute(
                select(VerificationResult).where(VerificationResult.organization_id == org_id)
            )
        ).scalars().all()
        msg_latencies = (
            await session.execute(
                select(Message.latency_ms).where(
                    Message.organization_id == org_id,
                    Message.sender == "assistant",
                )
            )
        ).scalars().all()
        ret_latencies = (
            await session.execute(
                select(RetrievalLog.retrieval_latency_ms).where(
                    RetrievalLog.organization_id == org_id
                )
            )
        ).scalars().all()

        scored = [v for v in ver_rows if v.verdict != "skipped"]
        return {
            "window_days": window_days,
            "total_verified_responses": len(scored),
            "total_claims_evaluated": sum(int(v.total_claims) for v in scored),
            "supported_claims_total": sum(int(v.supported_claims) for v in scored),
            "contradicted_claims_total": sum(int(v.contradicted_claims) for v in scored),
            "neutral_claims_total": sum(int(v.neutral_claims) for v in scored),
            "average_faithfulness_score": compute_average(
                [float(v.faithfulness_score) for v in scored], digits=4
            ),
            "regeneration_triggered_count": sum(1 for v in scored if v.regeneration_attempts > 0),
            "regeneration_recovered_count": sum(
                1 for v in scored if v.verdict == "regenerated_passed"
            ),
            "rejection_count": sum(1 for v in scored if v.verdict == "rejected"),
            "p50_response_latency_ms": compute_percentile(
                [int(x) for x in msg_latencies if x is not None], 50.0
            ),
            "p95_response_latency_ms": compute_percentile(
                [int(x) for x in msg_latencies if x is not None], 95.0
            ),
            "avg_retrieval_latency_ms": compute_average(
                [int(x) for x in ret_latencies if x is not None], digits=2
            ),
            "avg_verification_latency_ms": compute_average(
                [int(v.verification_latency_ms) for v in scored], digits=2
            ),
            "daily_trend": overview["system_performance"],
        }

    async def list_audit_logs(
        self,
        *,
        session: AsyncSession,
        org_id: uuid.UUID,
        action: str | None = None,
        status: str | None = None,
        user_id: uuid.UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated immutable audit log records strictly within the tenant."""
        filters = [AuditLog.organization_id == org_id]
        if action:
            filters.append(AuditLog.action == action)
        if status:
            filters.append(AuditLog.status == status)
        if user_id:
            filters.append(AuditLog.user_id == user_id)

        total = int((await session.execute(select(func.count(AuditLog.id)).where(*filters))).scalar_one())

        rows = (
            await session.execute(
                select(AuditLog, User.email)
                .outerjoin(User, User.id == AuditLog.user_id)
                .where(*filters)
                .order_by(AuditLog.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()

        items = [
            {
                "id": log.id,
                "organization_id": log.organization_id,
                "user_id": log.user_id,
                "user_email": email,
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id,
                "status": log.status,
                "ip_address": log.ip_address,
                "user_agent": log.user_agent,
                "details": log.details or {},
                "created_at": log.created_at,
            }
            for log, email in rows
        ]
        return items, total

    async def list_security_events(
        self,
        *,
        session: AsyncSession,
        org_id: uuid.UUID,
        event_type: str | None = None,
        severity: str | None = None,
        user_id: uuid.UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
        """Return paginated security events and severity counts strictly within the tenant."""
        filters = [SecurityEvent.organization_id == org_id]
        if event_type:
            filters.append(SecurityEvent.event_type == event_type)
        if severity:
            filters.append(SecurityEvent.severity == severity)
        if user_id:
            filters.append(SecurityEvent.user_id == user_id)

        total = int(
            (await session.execute(select(func.count(SecurityEvent.id)).where(*filters))).scalar_one()
        )

        sev_rows = (
            await session.execute(
                select(SecurityEvent.severity, func.count(SecurityEvent.id))
                .where(SecurityEvent.organization_id == org_id)
                .group_by(SecurityEvent.severity)
            )
        ).all()
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for sev, cnt in sev_rows:
            severity_counts[str(sev)] = int(cnt)

        rows = (
            await session.execute(
                select(SecurityEvent, User.email)
                .outerjoin(User, User.id == SecurityEvent.user_id)
                .where(*filters)
                .order_by(SecurityEvent.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()

        items = [
            {
                "id": evt.id,
                "organization_id": evt.organization_id,
                "user_id": evt.user_id,
                "user_email": email,
                "event_type": evt.event_type,
                "severity": evt.severity,
                "description": evt.description,
                "ip_address": evt.ip_address,
                "metadata": evt.event_metadata or {},
                "created_at": evt.created_at,
            }
            for evt, email in rows
        ]
        return items, total, severity_counts
