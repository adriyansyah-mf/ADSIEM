# worker/worker/models.py
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, Column, DateTime, ForeignKey, Float, Index, Integer, LargeBinary, SmallInteger, String, Text,
    UniqueConstraint, ARRAY, text,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import DeclarativeBase
from pgvector.sqlalchemy import Vector

class Base(DeclarativeBase):
    pass

def now_utc():
    return datetime.now(timezone.utc)

class Agent(Base):
    __tablename__ = "agents"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    group_id     = Column(String(100), nullable=False, default="default")
    hostname     = Column(String(255), nullable=False)
    status       = Column(String(30), nullable=False, default="online")
    ip_addresses = Column(JSONB)   # server-api services/agent_addresses.py
    approved     = Column(Boolean, nullable=False, default=True)
    last_seen_at = Column(DateTime(timezone=True))
    stop_reason  = Column(String(30))
    version      = Column(String(50))
    flow_poll_at = Column(DateTime(timezone=True))
    is_isolated  = Column(Boolean, nullable=False, default=False)
    # durable evidence health from heartbeats (server-api writes them)
    evidence_health    = Column(JSONB)
    evidence_health_at = Column(DateTime(timezone=True))

class FleetHunt(Base):
    __tablename__ = "fleet_hunts"
    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    status           = Column(String(20), nullable=False, default="running")
    total_agents     = Column(Integer, nullable=False, default=0)
    completed_agents = Column(Integer, nullable=False, default=0)

class Flow(Base):
    __tablename__ = "flows"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id     = Column(UUID(as_uuid=True))
    status       = Column(String(20), nullable=False, default="scheduled")
    timeout      = Column(Integer, nullable=False)
    error        = Column(Text)
    created_at   = Column(DateTime(timezone=True), nullable=False, default=now_utc)
    started_at   = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))

class AgentTask(Base):
    __tablename__ = "agent_tasks"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id      = Column(UUID(as_uuid=True))
    fleet_hunt_id = Column(UUID(as_uuid=True))
    task_type     = Column(String(50), nullable=False)
    params        = Column(JSONB, nullable=False, default=dict)
    status        = Column(String(20), nullable=False, default="pending")
    error         = Column(Text)
    result        = Column(JSONB)
    created_at    = Column(DateTime(timezone=True), nullable=False, default=now_utc)
    completed_at  = Column(DateTime(timezone=True))

class Rule(Base):
    __tablename__ = "rules"
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title       = Column(String(255), nullable=False, default="Untitled")
    description = Column(Text)
    content     = Column(Text, nullable=False)
    level       = Column(String(20), nullable=False, default="medium")
    tags        = Column(ARRAY(Text), nullable=False, default=list)
    mitre_tags  = Column(ARRAY(Text), nullable=False, default=list)
    is_enabled  = Column(Boolean, nullable=False, default=True)
    group_id    = Column(String(100))
    # analyst tuning: alerts take this level instead of the rule's own (NULL = rule level)
    level_override = Column(String(20))
    # Central Intel provenance (server-api owns the schema; source defaults to "custom")
    version       = Column(Integer, nullable=False, default=1)
    source        = Column(String(20), nullable=False, default="custom", server_default="custom")
    external_id   = Column(String(255))
    sigma_status  = Column(String(20))
    upstream_hash = Column(String(64))
    cip_newer_available = Column(Boolean, nullable=False, default=False, server_default="false")

class Decoder(Base):
    __tablename__ = "decoders"
    id         = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name       = Column(String(255), unique=True, nullable=False)
    log_type   = Column(String(100), nullable=False)
    content    = Column(Text, nullable=False)
    is_enabled = Column(Boolean, nullable=False, default=True)
    priority   = Column(Integer, nullable=False, default=100)
    source        = Column(Text)
    external_id   = Column(Text)
    upstream_hash = Column(Text)
    cip_newer_available = Column(Boolean, nullable=False, default=False, server_default="false")

class Alert(Base):
    __tablename__ = "alerts"
    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title            = Column(String(255), nullable=False)
    severity         = Column(String(20), nullable=False, default="medium")
    status           = Column(String(30), nullable=False, default="new")
    rule_id          = Column(UUID(as_uuid=True), ForeignKey("rules.id", ondelete="SET NULL"))
    event_id         = Column(UUID(as_uuid=True))  # pointer into Elasticsearch `logs` index _id, no FK
    agent_id         = Column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"))
    group_id         = Column(String(100), nullable=False, default="default")
    source_ip        = Column(String(45))
    hostname         = Column(String(255))
    assignee_id      = Column(UUID(as_uuid=True))
    duplicate_count  = Column(Integer, nullable=False, default=0)
    acknowledged_at  = Column(DateTime(timezone=True))
    resolved_at      = Column(DateTime(timezone=True))
    mitre_techniques = Column(JSONB, nullable=False, default=list)
    kill_chain_stage = Column(String(50))
    ai_verdict       = Column(String(50))  # set by ai_analyst._set_alert_verdict; column created by server-api
    context          = Column(JSONB, nullable=False, default=dict)  # alert_manager.alert_context
    created_at       = Column(DateTime(timezone=True), default=now_utc)
    updated_at       = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)

class WebhookConfig(Base):
    __tablename__ = "webhook_configs"
    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name           = Column(String(255), nullable=False)
    url            = Column(Text, nullable=False)
    is_enabled     = Column(Boolean, nullable=False, default=True)
    group_id       = Column(String(100))
    payload_format = Column(String(50), nullable=False, server_default='default')

class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"
    id                = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id          = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    webhook_config_id = Column(UUID(as_uuid=True), ForeignKey("webhook_configs.id", ondelete="CASCADE"), nullable=False)
    payload           = Column(JSONB, nullable=False, default=dict)
    status            = Column(String(20), nullable=False, default="pending")
    attempts          = Column(Integer, nullable=False, default=0)
    last_attempted_at = Column(DateTime(timezone=True))
    created_at        = Column(DateTime(timezone=True), default=now_utc)
    updated_at        = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)

class Case(Base):
    __tablename__ = "cases"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title         = Column(String(255), nullable=False)
    description   = Column(Text)
    severity      = Column(String(20), nullable=False, default="medium")
    status        = Column(String(30), nullable=False, default="open")
    alert_id      = Column(UUID(as_uuid=True))
    assignee_id   = Column(UUID(as_uuid=True))
    ai_reasoning  = Column(Text)
    ai_confidence = Column(Float)
    ioc_data      = Column(JSONB, nullable=False, default=dict)
    search_intel  = Column(JSONB, nullable=False, default=dict)
    created_by_ai = Column(Boolean, nullable=False, default=False)
    escalated_at  = Column(DateTime(timezone=True))
    group_id      = Column(String(100), nullable=False, default="default")
    created_at    = Column(DateTime(timezone=True), default=now_utc)
    updated_at    = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)

class CaseInvestigation(Base):
    """Mirror of the server's case_investigations (server-api models.py). The server creates and migrates
    the table; the worker only inserts autonomous rows (autonomous_trigger.py). The server's table has no
    DB defaults for these columns, so they are set here."""
    __tablename__ = "case_investigations"
    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id          = Column(UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id         = Column(String(100), nullable=False, default="default")
    status           = Column(String(20), nullable=False, default="queued")
    steps            = Column(JSONB, nullable=False, default=list)
    budget_overrides = Column(JSONB, nullable=False, default=dict)
    rounds_used      = Column(Integer, nullable=False, default=0)
    active_seconds   = Column(Float, nullable=False, default=0.0)
    cancel_requested = Column(Boolean, nullable=False, default=False)
    mode             = Column(String(20), nullable=False, default="manual", server_default="manual")
    trigger_alert_id = Column(UUID(as_uuid=True))
    created_at       = Column(DateTime(timezone=True), default=now_utc)
    updated_at       = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)


class CaseAlert(Base):
    __tablename__ = "case_alerts"
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True)
    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True, index=True)
    status = Column(String(20), nullable=False, default="linked")
    method = Column(String(20), nullable=False, default="ai")
    reason = Column(Text, nullable=False, default="")
    confidence = Column(Float)
    indicators = Column(JSONB, nullable=False, default=list)
    accounts = Column(JSONB, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), default=now_utc)


class SoarCaseEvent(Base):
    __tablename__ = "soar_case_events"
    id = Column(UUID(as_uuid=True), primary_key=True)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    group_id = Column(String(100), nullable=False)
    event = Column(String(40), nullable=False)
    ready = Column(Boolean, nullable=False, default=True)
    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL"))
    created_at = Column(DateTime(timezone=True), default=now_utc)
    processed_at = Column(DateTime(timezone=True), index=True)


class CaseNote(Base):
    __tablename__ = "case_notes"
    id              = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id         = Column(UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    author_id       = Column(UUID(as_uuid=True))
    content         = Column(Text, nullable=False)
    is_ai_generated = Column(Boolean, nullable=False, default=False)
    created_at      = Column(DateTime(timezone=True), default=now_utc)

class CaseEmbedding(Base):
    __tablename__ = "case_embeddings"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id      = Column(UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"),
                          nullable=False, unique=True)
    group_id     = Column(String(100), nullable=False, default="default")
    embedding    = Column(Vector(384), nullable=False)
    summary_text = Column(Text, nullable=False)
    created_at   = Column(DateTime(timezone=True), default=now_utc)

class AlertNote(Base):
    __tablename__ = "alert_notes"
    id         = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id   = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    author_id  = Column(UUID(as_uuid=True))
    content    = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now_utc)

class UebaFeatureSnapshot(Base):
    __tablename__ = "ueba_feature_snapshots"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_type   = Column(String(20),  nullable=False)
    entity_value  = Column(String(255), nullable=False)
    group_id      = Column(String(100), nullable=False, default="default")
    features      = Column(JSONB,       nullable=False, default=dict)
    risk_score    = Column(Float,       nullable=False, default=0.0)
    snapshot_hour = Column(DateTime(timezone=True), nullable=False)
    created_at    = Column(DateTime(timezone=True), default=now_utc)

class UebaEntityScore(Base):
    __tablename__ = "ueba_entity_scores"
    entity_type     = Column(String(20),  primary_key=True)
    entity_value    = Column(String(255), primary_key=True)
    group_id        = Column(String(100), nullable=False, default="default")
    risk_score      = Column(Float,       nullable=False, default=0.0)
    anomaly_count   = Column(Integer,     nullable=False, default=0)
    last_anomaly_at = Column(DateTime(timezone=True))
    last_seen_at    = Column(DateTime(timezone=True))
    updated_at      = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    feature_profile = Column(JSONB,                   nullable=False, default=dict)

class UebaAnomaly(Base):
    __tablename__ = "ueba_anomalies"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_type   = Column(String(20),  nullable=False)
    entity_value  = Column(String(255), nullable=False)
    group_id      = Column(String(100), nullable=False, default="default")
    anomaly_score = Column(Float,       nullable=False)
    risk_score    = Column(Float,       nullable=False)
    features      = Column(JSONB,       nullable=False, default=dict)
    alert_id         = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL"))
    mitre_techniques = Column(JSONB,               nullable=False, default=list)
    reasons          = Column(JSONB,               nullable=False, default=list)  # ueba.explain output
    ai_narrative     = Column(Text)
    ai_action        = Column(String(20))
    case_id          = Column(UUID(as_uuid=True))  # FK omitted — worker models omit FK constraints by convention
    hash_ti_hits     = Column(JSONB,               nullable=False, default=list)
    domain_ti_hits   = Column(JSONB,               nullable=False, default=list)
    url_ti_hits      = Column(JSONB,               nullable=False, default=list)
    ip_ti_hits       = Column(JSONB,               nullable=False, default=list)
    powershell_hits  = Column(JSONB,               nullable=False, default=list)
    command_hits     = Column(JSONB,               nullable=False, default=list)
    detected_at      = Column(DateTime(timezone=True), default=now_utc)

class ThreatHunt(Base):
    __tablename__ = "threat_hunts"
    id                = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type          = Column(String(20),  nullable=False)
    ioc_value         = Column(Text,        nullable=False)
    status            = Column(String(20),  nullable=False, default="pending")
    group_id          = Column(String(64),  nullable=False, default="default")
    alert_count       = Column(Integer,     nullable=False, default=0)
    event_count       = Column(Integer,     nullable=False, default=0)
    fim_count         = Column(Integer,     nullable=False, default=0)
    risk_level        = Column(String(20))
    timeline          = Column(JSONB)
    analysis          = Column(Text)
    related_alert_ids = Column(JSONB)
    created_by        = Column(UUID(as_uuid=True))
    created_at        = Column(DateTime(timezone=True), default=now_utc)
    completed_at      = Column(DateTime(timezone=True))

class RetroHunt(Base):
    """server-api/app/models/models.py RetroHunt: the worker runs pending ones."""
    __tablename__ = "retro_hunts"
    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind           = Column(String(10), nullable=False)
    ioc_type       = Column(String(20))
    ioc_value      = Column(Text)
    rule_id        = Column(UUID(as_uuid=True))
    rule_title     = Column(Text)
    days           = Column(Integer, nullable=False, default=30)
    group_id       = Column(String(100), nullable=False, default="default")
    trigger        = Column(String(20), nullable=False, default="manual")
    create_alerts  = Column(Boolean, nullable=False, default=True)
    status         = Column(String(20), nullable=False, default="pending")
    scanned        = Column(Integer, nullable=False, default=0)
    matched        = Column(Integer, nullable=False, default=0)
    hosts          = Column(Integer, nullable=False, default=0)
    alerts_created = Column(Integer, nullable=False, default=0)
    truncated      = Column(Boolean, nullable=False, default=False)
    results        = Column(JSONB)
    error          = Column(Text)
    created_by     = Column(UUID(as_uuid=True))
    created_at     = Column(DateTime(timezone=True), default=now_utc)
    started_at     = Column(DateTime(timezone=True))
    finished_at    = Column(DateTime(timezone=True))


class HygieneSnapshot(Base):
    """Read-only here: the agents' posture reports (server-api writes them)."""
    __tablename__ = "hygiene_snapshots"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id     = Column(UUID(as_uuid=True), nullable=False)
    hostname     = Column(String(255))
    group_id     = Column(String(100), nullable=False, default="default")
    os_name      = Column(String(100))
    os_version   = Column(String(100))
    kernel       = Column(String(100))
    packages     = Column(JSONB, nullable=False, default=list)
    collected_at = Column(DateTime(timezone=True), default=now_utc)

class CveIntel(Base):
    """What the world knows about a CVE (worker/vuln_intel.py): CISA KEV
    (exploited in the wild) and FIRST EPSS (chance of exploitation in 30 days)."""
    __tablename__ = "cve_intel"
    cve_id          = Column(String(32), primary_key=True)
    epss            = Column(Float)
    epss_percentile = Column(Float)
    kev             = Column(Boolean, nullable=False, default=False, server_default="false")
    kev_name        = Column(Text)
    kev_date_added  = Column(String(10))   # YYYY-MM-DD
    kev_due_date    = Column(String(10))
    kev_ransomware  = Column(Boolean, nullable=False, default=False, server_default="false")
    updated_at      = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)

class MsrcFix(Base):
    """A Windows build (10.0.26100) is vulnerable to cve_id below fixed_ubr:
    from Microsoft's monthly CVRF documents (worker/vuln_intel.py). Client and
    server editions can share a build with different UBRs (Windows 11 24H2
    and Server 2025 are both 26100)."""
    __tablename__ = "msrc_fixes"
    cve_id    = Column(String(32), primary_key=True)
    build     = Column(String(32), primary_key=True)
    edition   = Column(String(10), primary_key=True)  # client | server
    fixed_ubr = Column(Integer, nullable=False)
    kb        = Column(String(20))
    severity  = Column(String(20))   # critical/high/medium/low (MSRC Critical/Important/Moderate/Low)
    cvss      = Column(Float)
    impact    = Column(String(100))  # Remote Code Execution, Elevation of Privilege…
    title     = Column(Text)
    release   = Column(String(20), nullable=False)  # the CVRF document: 2026-Oct

class NvdCve(Base):
    """A CVE mirrored from NVD (worker/nvd_sync.py)."""
    __tablename__ = "nvd_cves"
    cve_id        = Column(String(32), primary_key=True)
    cvss          = Column(Float)
    severity      = Column(String(20))
    title         = Column(String(300))
    published     = Column(DateTime(timezone=True))
    last_modified = Column(DateTime(timezone=True))

class NvdCpeMatch(Base):
    """A vulnerable CPE match of an NVD CVE: vendor/product with a version, or a version range."""
    __tablename__ = "nvd_cpe_matches"
    id                 = Column(BigInteger, primary_key=True, autoincrement=True)
    cve_id             = Column(String(32), ForeignKey("nvd_cves.cve_id", ondelete="CASCADE"), nullable=False, index=True)
    vendor             = Column(String(255), nullable=False)
    product            = Column(String(255), nullable=False, index=True)
    version            = Column(String(100), nullable=False, default="*")
    update             = Column(String(100), nullable=False, default="*")
    version_start_incl = Column(String(100))
    version_start_excl = Column(String(100))
    version_end_incl   = Column(String(100))
    version_end_excl   = Column(String(100))

class HostVulnerability(Base):
    """One CVE on one host (worker/vuln_scan.py): open while the last scan
    still finds it, resolved_at once it does not."""
    __tablename__ = "host_vulnerabilities"
    __table_args__ = (UniqueConstraint("agent_id", "cve_id", "package", name="uq_host_vuln"),)
    id                = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id          = Column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id          = Column(String(100), nullable=False, default="default", index=True)
    hostname          = Column(String(255))
    cve_id            = Column(String(64), nullable=False, index=True)
    source            = Column(String(10), nullable=False)    # osv | msrc | nvd
    confidence        = Column(String(10))                    # nvd rows only: high | low
    package           = Column(String(255), nullable=False, default="")
    installed_version = Column(String(255))
    fixed_version     = Column(String(255))
    kb                = Column(String(20))
    severity          = Column(String(20))
    cvss              = Column(Float)
    title             = Column(Text)
    first_seen        = Column(DateTime(timezone=True), default=now_utc)
    last_seen         = Column(DateTime(timezone=True), default=now_utc)
    resolved_at       = Column(DateTime(timezone=True))

class AlertSuppression(Base):
    __tablename__ = "alert_suppressions"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_type  = Column(String(20),  nullable=False)  # ip | hostname | user | rule_title
    entity_value = Column(String(255), nullable=False)
    reason       = Column(Text)
    group_id     = Column(String(100), nullable=False, default="default")
    is_active    = Column(Boolean, nullable=False, default=True)
    created_by   = Column(UUID(as_uuid=True))
    created_at   = Column(DateTime(timezone=True), default=now_utc)
    expires_at   = Column(DateTime(timezone=True))  # NULL = never
    hit_count    = Column(BigInteger, nullable=False, default=0, server_default="0")
    last_hit_at  = Column(DateTime(timezone=True))

class IocWhitelist(Base):
    """A trusted IoC (ip, cidr, domain, sha256) for one group or every group ("*").
    Mode protect: alerts stay visible, the IoC is never blocked automatically;
    silence: no alert either (worker/ioc_whitelist.py has the matching)."""
    __tablename__ = "ioc_whitelist"
    __table_args__ = (UniqueConstraint("group_id", "ioc_type", "value", name="uq_ioc_whitelist_entry"),)
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type    = Column(String(10), nullable=False)   # ip | cidr | domain | sha256
    value       = Column(String(255), nullable=False)  # canonical (ioc_whitelist.normalize_entry)
    mode        = Column(String(10), nullable=False, default="protect", server_default="protect")
    reason      = Column(Text, nullable=False, default="", server_default="")
    group_id    = Column(String(100), nullable=False, default="default")
    is_active   = Column(Boolean, nullable=False, default=True, server_default="true")
    created_by  = Column(UUID(as_uuid=True))
    created_at  = Column(DateTime(timezone=True), default=now_utc)
    expires_at  = Column(DateTime(timezone=True))  # NULL = never
    hit_count   = Column(BigInteger, nullable=False, default=0, server_default="0")
    last_hit_at = Column(DateTime(timezone=True))


class ShiftHandover(Base):
    __tablename__ = "shift_handovers"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    group_id     = Column(String(100), nullable=False, default="default")
    shift_label  = Column(String(50), nullable=False, default="day")
    summary      = Column(Text, nullable=False)
    open_alerts  = Column(Integer, nullable=False, default=0)
    open_cases   = Column(Integer, nullable=False, default=0)
    escalations  = Column(Integer, nullable=False, default=0)
    created_by   = Column(UUID(as_uuid=True))
    created_at   = Column(DateTime(timezone=True), default=now_utc)

class HuntSchedule(Base):
    __tablename__ = "hunt_schedules"
    id              = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name            = Column(String(255), nullable=False)
    ioc_type        = Column(String(20), nullable=False)
    ioc_value       = Column(String(255), nullable=False)
    interval_hours  = Column(Integer, nullable=False, default=24)
    group_id        = Column(String(100), nullable=False, default="default")
    is_enabled      = Column(Boolean, nullable=False, default=True)
    last_run_at     = Column(DateTime(timezone=True))
    created_by      = Column(UUID(as_uuid=True))
    created_at      = Column(DateTime(timezone=True), default=now_utc)


class SopDocument(Base):
    __tablename__ = "sop_documents"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    group_id     = Column(String(100), nullable=False, default="default")
    filename     = Column(String(500), nullable=False)
    content_type = Column(String(100), nullable=False, default="text/plain")
    raw_text     = Column(Text, nullable=False)
    status       = Column(String(20), nullable=False, default="pending")  # pending/indexed/failed
    uploaded_by  = Column(UUID(as_uuid=True))
    created_at   = Column(DateTime(timezone=True), default=now_utc)
    updated_at   = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)


class SopChunk(Base):
    __tablename__ = "sop_chunks"
    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    document_id  = Column(UUID(as_uuid=True), ForeignKey("sop_documents.id", ondelete="CASCADE"),
                          nullable=False)
    group_id     = Column(String(100), nullable=False, default="default")
    chunk_index  = Column(Integer, nullable=False)
    chunk_text   = Column(Text, nullable=False)
    embedding    = Column(Vector(384), nullable=False)
    created_at   = Column(DateTime(timezone=True), default=now_utc)

class SoarPlaybook(Base):
    __tablename__ = "soar_playbooks"
    id                 = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name               = Column(String(255), nullable=False)
    description        = Column(Text)
    trigger_conditions = Column(JSONB, nullable=False, default=dict)
    graph              = Column(JSONB)          # workflow graph; NULL = legacy linear actions
    trigger_event      = Column(String(30))     # from the graph's Trigger node
    is_enabled         = Column(Boolean, nullable=False, default=True)
    group_id           = Column(String(100), nullable=False, default="default")
    created_at         = Column(DateTime(timezone=True), default=now_utc)
    updated_at         = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)

class SoarRun(Base):
    __tablename__ = "soar_playbook_runs"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    playbook_id   = Column(UUID(as_uuid=True), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False)
    group_id      = Column(String(100), nullable=False, default="default")
    status        = Column(String(20), nullable=False, default="queued")
    trigger_event = Column(String(30), nullable=False)
    alert_id      = Column(UUID(as_uuid=True))
    graph         = Column(JSONB, nullable=False)
    context       = Column(JSONB, nullable=False, default=dict)
    waiting_node  = Column(String(40))
    wait_until    = Column(DateTime(timezone=True))
    error         = Column(Text)
    created_by    = Column(UUID(as_uuid=True))
    created_at    = Column(DateTime(timezone=True), default=now_utc)
    updated_at    = Column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    finished_at   = Column(DateTime(timezone=True))

class SoarRunStep(Base):
    __tablename__ = "soar_playbook_run_steps"
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id      = Column(UUID(as_uuid=True), ForeignKey("soar_playbook_runs.id", ondelete="CASCADE"), nullable=False)
    node_id     = Column(String(40), nullable=False)
    node_type   = Column(String(20), nullable=False)
    status      = Column(String(20), nullable=False)
    output_name = Column(String(20))
    input       = Column(JSONB)
    output      = Column(JSONB)
    error       = Column(Text)
    attempts    = Column(Integer, nullable=False, default=1)
    started_at  = Column(DateTime(timezone=True), default=now_utc)
    duration_ms = Column(Integer)

class SoarAction(Base):
    __tablename__ = "soar_actions"
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    playbook_id = Column(UUID(as_uuid=True), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False)
    action_type = Column(String(50), nullable=False)   # enrich_ioc | send_webhook | create_case | suppress_alert | add_note
    order_index = Column(Integer, nullable=False, default=0)
    params      = Column(JSONB, nullable=False, default=dict)
    created_at  = Column(DateTime(timezone=True), default=now_utc)

class EvidenceInbox(Base):
    """Mirror of server-api's durable inbox (app/models/models.py). The API owns
    the schema and acceptance; the worker owns dispatch, processing and retention.
    payload is a JSONB scalar string holding the envelope JSON: json.loads it."""
    __tablename__ = "evidence_inbox"
    __table_args__ = (
        UniqueConstraint("agent_id", "event_id", name="uq_evidence_inbox_agent_event"),
        CheckConstraint("status IN ('pending', 'completed', 'dead_letter')", name="ck_evidence_status"),
        CheckConstraint("payload_bytes >= 0", name="ck_evidence_payload_bytes"),
        Index("idx_evidence_dispatch", "next_dispatch_at", postgresql_where=text("status = 'pending'")),
        Index("idx_evidence_attempt", "next_attempt_at", postgresql_where=text("status = 'pending'")),
        Index("idx_evidence_retention", "completed_at", postgresql_where=text("status = 'completed'")),
        Index("idx_evidence_open", "agent_id", "status", "received_at",
              postgresql_where=text("status <> 'completed'")),
    )
    receipt_id       = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id         = Column(UUID(as_uuid=True), nullable=False)
    event_id         = Column(UUID(as_uuid=True), nullable=False)
    group_id         = Column(String(100), nullable=False)
    hostname         = Column(String(255), nullable=False)
    payload_digest   = Column(String(64), nullable=False)
    payload          = Column(JSONB(none_as_null=True), nullable=True)  # None is SQL NULL: released by retention
    payload_bytes    = Column(BigInteger, nullable=False)
    collected_at     = Column(DateTime(timezone=True), nullable=False)
    received_at      = Column(DateTime(timezone=True), nullable=False, default=now_utc, server_default=text("now()"))
    status           = Column(String(20), nullable=False, default="pending", server_default="pending")
    failure_count    = Column(Integer, nullable=False, default=0, server_default="0")
    last_error       = Column(Text, nullable=True)
    next_attempt_at  = Column(DateTime(timezone=True), nullable=False, default=now_utc, server_default=text("now()"))
    next_dispatch_at = Column(DateTime(timezone=True), nullable=False, default=now_utc, server_default=text("now()"))
    dispatch_count   = Column(Integer, nullable=False, default=0, server_default="0")
    completed_at     = Column(DateTime(timezone=True), nullable=True)

class EvidenceGroupUsage(Base):
    __tablename__ = "evidence_group_usage"
    __table_args__ = (CheckConstraint("payload_bytes >= 0", name="ck_evidence_usage_bytes"),)
    group_id      = Column(String(100), primary_key=True)
    payload_bytes = Column(BigInteger, nullable=False, default=0, server_default="0")


class SyslogSource(Base):
    """Read side of server-api's syslog_sources (syslog_receiver.py)."""
    __tablename__ = "syslog_sources"
    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name          = Column(String(255), nullable=False)
    group_id      = Column(String(100), nullable=False, default="default")
    cidr          = Column(String(64), nullable=False)
    log_type      = Column(String(100), nullable=False)
    enabled       = Column(Boolean, nullable=False, default=True)
    message_count = Column(BigInteger, nullable=False, default=0)
    last_seen_at  = Column(DateTime(timezone=True))


class EntityRisk(Base):
    """Accumulated risk of a host or user from every alert it is part of
    (Sigma, IOA, IoC matches, behaviour findings, UEBA), decaying with a 24 h
    half-life (worker/worker/entity_risk.py). risk_score is the value at
    updated_at; readers apply the decay to now."""
    __tablename__ = "entity_risk"
    entity_type   = Column(String(20),  primary_key=True)   # host, user
    entity_value  = Column(String(255), primary_key=True)
    group_id      = Column(String(100), primary_key=True)
    risk_score    = Column(Float,   nullable=False, default=0.0)
    peak_score    = Column(Float,   nullable=False, default=0.0)
    alert_count   = Column(Integer, nullable=False, default=0)
    tactics       = Column(JSONB,   nullable=False, default=dict)  # tactic -> last seen (epoch seconds)
    sources       = Column(JSONB,   nullable=False, default=dict)  # sigma/ioa/ioc/behavior/ueba/... -> count
    recent        = Column(JSONB,   nullable=False, default=list)  # last contributions, newest first
    last_alert_at = Column(DateTime(timezone=True))
    risk_alert_at = Column(DateTime(timezone=True))                # last [Risk] alert raised
    updated_at    = Column(DateTime(timezone=True), nullable=False, default=now_utc)
    __table_args__ = (Index("ix_entity_risk_group_score", "group_id", "risk_score"),)


class LateralEdge(Base):
    """One observed path between two hosts of a group (worker/worker/lateral.py):
    an authentication (SSH, Windows network/RDP logon) or a connection to a
    remote-administration port. src/dst are agent hostnames when the address
    is known, else the address. first_seen marks when the path was new."""
    __tablename__ = "lateral_edges"
    group_id   = Column(String(100), primary_key=True)
    src        = Column(String(255), primary_key=True)
    dst        = Column(String(255), primary_key=True)
    protocol   = Column(String(20),  primary_key=True)   # ssh, smb, rdp, winrm, rpc, logon
    users      = Column(JSONB,   nullable=False, default=list)
    count      = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=now_utc)
    last_seen  = Column(DateTime(timezone=True), nullable=False, default=now_utc)
    __table_args__ = (Index("ix_lateral_edges_group_last", "group_id", "last_seen"),)


class CipContentState(Base):
    """Mirror of server-api's cip_content_state (one row, id = 1): pinned content keys, mode,
    last report and the staged package. Keep the column names identical."""
    __tablename__ = "cip_content_state"
    id                   = Column(SmallInteger, primary_key=True, autoincrement=False)
    content_keys         = Column(JSONB, nullable=False, default=list, server_default="[]")
    mode                 = Column(String(10), nullable=False, default="auto", server_default="auto")
    channel              = Column(String(20), nullable=False, default="stable", server_default="stable")
    last_run_at          = Column(DateTime(timezone=True))
    last_package_version = Column(Text)
    last_error           = Column(Text)
    last_summary         = Column(JSONB)
    applied_hash         = Column(Text)
    # {channel: generated_at of the newest applied package}: older or equal packages are replays
    applied_generated_at = Column(JSONB, nullable=False, default=dict, server_default="{}")
    staged_package       = Column(LargeBinary)
    staged_version       = Column(Text)
    staged_hash          = Column(Text)
    staged_at            = Column(DateTime(timezone=True))


class CipConnection(Base):
    """Mirror of server-api's cip_connection (app/models/models.py), one row with
    id = 1. The API owns the schema; the worker's sync loop reads and updates it.
    Column names match the API copy. enrolled_by is the API's FK to users."""
    __tablename__ = "cip_connection"
    id                 = Column(SmallInteger, primary_key=True, autoincrement=False)
    cip_url            = Column(Text)
    installation_id    = Column(UUID(as_uuid=True))
    org_id             = Column(UUID(as_uuid=True))
    private_key        = Column(Text)
    public_key         = Column(Text)
    content_public_key = Column(Text)
    counter            = Column(BigInteger, nullable=False, default=0, server_default="0")
    status             = Column(String(20), nullable=False, default="disconnected", server_default="disconnected")
    consent_version    = Column(Integer)
    enrolled_at        = Column(DateTime(timezone=True))
    enrolled_by        = Column(UUID(as_uuid=True))
    last_sync_at       = Column(DateTime(timezone=True))
    last_ok_at         = Column(DateTime(timezone=True))
    last_error         = Column(Text)
    community_cursor   = Column(BigInteger, nullable=False, default=0, server_default="0")
    sharing_stale      = Column(Boolean, nullable=False, default=False, server_default="false")
    last_upload_ok_at  = Column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_cip_connection_single_row"),
        CheckConstraint("status IN ('disconnected', 'connected', 'frozen', 'revoked')",
                        name="ck_cip_connection_status"),
    )
