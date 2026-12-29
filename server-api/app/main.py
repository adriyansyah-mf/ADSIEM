import json
import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.core.config import settings
from app.core.limiter import limiter
from app.core.database import engine, Base
from app.core.es_client import ensure_index as ensure_es_index
import app.models.models  # noqa: F401 — ensure all models are registered before create_all
from app.api.routes import auth, users, agents, ingest, logs, events, alerts, rules, decoders, webhooks, system
from app.api.routes.cases import router as cases_router
from app.api.routes.investigations import router as investigations_router
from app.api.routes.investigation_chat import router as investigation_chat_router
from app.api.routes.yara_drafts import router as yara_drafts_router
from app.api.routes.evidence import router as evidence_router
from app.api.routes.iocs import router as iocs_router
from app.api.routes.agent_updates import router as agent_updates_router
from app.api.routes.benign_patterns import router as benign_patterns_router
from app.api.routes.settings import router as settings_router
from app.api.routes.platform_health import router as platform_health_router
from app.api.routes.hygiene import router as hygiene_router
from app.api.routes.ueba import router as ueba_router
from app.api.routes.fim import router as fim_router
from app.api.routes.hunts import router as hunts_router
from app.api.routes.watchlist import router as watchlist_router
from app.api.routes.tasks import router as tasks_router, fleet_router
from app.api.routes.artifacts import router as artifacts_router
from app.api.routes.flows import router as flows_router, artifact_router as flow_artifacts_router, agent_router as agent_flows_router
from app.api.routes.yara_rules import router as yara_router
from app.api.routes.yara_rules import capability_router as yara_capability_router
from app.api.routes.prevention_rules import router as prevention_router, agent_router as prevention_agent_router
from app.api.routes.malware_hashes import router as malware_hashes_router, agent_router as malware_hashes_agent_router
from app.api.routes.malware_samples import router as malware_samples_router, agent_router as malware_samples_agent_router
from app.api.routes.web_protection import router as web_protection_router, agent_router as web_protection_agent_router
from app.api.routes.ip_blocks import router as ip_blocks_router, agent_router as ip_blocks_agent_router
from app.api.routes.prevalence import agent_router as prevalence_agent_router
from app.api.routes.entity_risk import router as entity_risk_router
from app.api.routes.lateral import router as lateral_router
from app.api.routes.netflow import router as netflow_router
from app.api.routes.policies import router as policies_router, agent_router as policies_agent_router
from app.api.routes.case_assignment import router as case_assignment_router
from app.api.routes.enrollment_tokens import router as enrollment_tokens_router
from app.api.routes.audit_logs import router as audit_logs_router
from app.api.routes.log_archive import router as log_archive_router
from app.api.routes.incident_reports import router as incident_reports_router
from app.api.routes.export import router as export_router
from app.api.routes.suppressions import router as suppressions_router
from app.api.routes.ioc_whitelist import router as ioc_whitelist_router
from app.api.routes.syslog_sources import router as syslog_sources_router
from app.api.routes.metrics import router as metrics_router
from app.api.routes.handover import router as handover_router
from app.api.routes.hunt_schedules import router as hunt_schedules_router
from app.api.routes.sop import router as sop_router
from app.api.routes.knowledge import router as knowledge_router
from app.api.routes.soar import router as soar_router
from app.api.routes.search import router as search_router
from app.api.routes.reports import router as reports_router
from app.api.routes.assistant import router as assistant_router
from app.api.routes.retro_hunts import router as retro_hunts_router
from app.api.routes.intel import router as intel_router
from app.api.routes.ai_skills import router as ai_skills_router
from app.api.routes.rule_quality import router as rule_quality_router
from app.api.routes.mitre import router as mitre_router
from app.api.routes.compliance import router as compliance_router
from app.api.routes.ws import router as ws_router, manager as ws_manager
from app.api.routes.stream import router as stream_router
from app.api.routes.elastic import router as elastic_router

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(
        __import__("logging").getLevelName(settings.LOG_LEVEL.upper())
    ),
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
)

# vuln_scan_hours was "6" under this description; _seed_settings moves such an
# untouched row to the daily default once, by changing the description with it.
VULN_SCAN_HOURS_OLD_DESC = "Hours between vulnerability scans of every host"
VULN_SCAN_HOURS_DESC = "Hours between vulnerability scans of every host (default 24: once a day)"

_DEFAULT_SETTINGS = [
    ("org_name",           "",                          False, "Organization name shown on generated PDF reports"),
    ("ninerouter_api_key", "",                          True,  "9router API key for AI analyst — generate via POST /api/keys against the 9router dashboard API (see docs/PROJECT_OVERVIEW.md)"),
    ("ninerouter_model",   "combo",                      False, "9router combo name to route AI analyst requests through"),
    ("investigation_model", "",                          False, "9router model/combo for AI case investigations — pick one with native tool calling and a large context window; empty = ninerouter_model"),
    ("investigation_debate_agents", "3",                 False, "AI investigation review panel: reviewers (0-6) who debate the lead investigator's draft before it is final; 0 = off"),
    ("investigation_debate_rounds", "2",                 False, "AI investigation review panel: debate rounds (1-3); reviewers answer each other from the second round"),
    ("investigation_debate_model", "",                   False, "9router model/combo for the review panel's reviewers (no tools); empty = the investigation model"),
    ("ai_command_execution", "off",                     False, "Let AI investigations ask to run commands on endpoints: off, or approval (an analyst with agents:manage approves each command before it runs)"),
    ("ai_command_autoapprove", "",                      False, "Comma-separated programs AI commands may run without approval (e.g. whoami,hostname,ipconfig); shells and interpreters always need approval"),
    ("agent_log_silence_minutes", "240",                False, "Alert when an agent still heartbeats but has sent no logs for this many minutes (0 = off)"),
    ("behavior_beacon_ignore", "",                      False, "Programs, full program paths, IPs or CIDRs that are never reported as beaconing (comma or newline separated), e.g. telegraf, restic, C:\\Program Files\\Backup\\agent.exe, 52.84.0.0/16 for a backup or monitoring service; a bare name does not cover a copy running from a temp or user folder, and a program's own timers seen while its host learned are left out already"),
    ("behavior_dns_tunnel_ignore", "",                  False, "Domains never reported as a possible DNS tunnel (comma or newline separated), e.g. an antivirus or reputation service that looks names up with hash-like subdomains; lookups a host made while it learned are left out already"),
    ("soar_http_allowlist", "",                         False, "Internal hosts or CIDRs SOAR HTTP Request nodes may call (comma or newline separated), e.g. 10.0.5.20, fw.corp.local, 10.10.0.0/24. Public addresses are always allowed; cloud metadata never is"),
    ("case_ioc_exclusions", "",                         False, "IPs, CIDRs and domains never used to group alerts into one campaign case — e.g. your own public IPs, proxies, shared SaaS (comma separated; public DNS resolvers and major update/CDN domains are excluded already)"),
    ("case_ioc_window_days", "7",                       False, "An AI case keeps collecting alerts that share its IOCs while active and touched within this many days"),
    ("case_host_campaign_days", "3",                    False, "Alerts with no attacker IOC (local process, service, driver alerts) join the open AI case on their host only if that case was opened within this many days; later ones start a new case linked to it"),
    ("knowledge_pat_enabled", "true",                   False, "Keep PayloadsAllTheThings in the AI knowledge base, refreshed weekly (true/false)"),
    ("knowledge_pat_url", "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/zip/refs/heads/master", False, "Where the PayloadsAllTheThings zip is downloaded from — point it at an internal mirror if the server has no GitHub access"),
    ("ninerouter_search_provider", "searxng",            False, "9router /v1/search provider/combo for AI research queries (searxng, tavily, or a dashboard search-combo for multi-provider auto-fallback)"),
    ("ai_analyst_enabled", "true",                      False, "Enable automatic AI triage on every alert (true/false)"),
    ("ai_autonomous_soc_enabled", "false",             False, "Let the AI investigate qualifying alerts on its own and, when its review panel confirms an attack, write an incident report and propose response actions; no action runs until an operator approves it (true/false). Off: the AI only investigates when an analyst starts it"),
    ("ai_autonomous_min_severity", "high",             False, "Minimum alert severity the autonomous AI SOC investigates on its own (info/low/medium/high/critical)"),
    ("ai_confidence_threshold","0.0",                    False, "Minimum AI confidence (0.0-1.0) to create/escalate a case — notes always written regardless"),
    ("ueba_alerts_enabled", "false",                    False, "Raise an alert (and through AI triage, a case) for UEBA anomalies (true/false). Off: anomalies and entity risk scores are still recorded on the UEBA page"),
    ("ai_min_severity",    "high",                      False, "Minimum alert severity investigated by the AI analyst (info/low/medium/high/critical); lower alerts get status below_threshold"),
    ("bruteforce_digest_enabled", "true",               False, "Collect failed-only brute force from public IPs into one AI case per day instead of a case per attacker IP (true/false)"),
    ("case_auto_assign",   "false",                     False, "Assign every new case to the available analyst of its group with the fewest open cases (true/false)"),
    ("searxng_url",        "http://searxng:8080",        False, "Internal URL of SearXNG instance used for threat intel search"),
    ("virustotal_api_key", "",                          True,  "VirusTotal API key — free tier: 500 req/day (virustotal.com)"),
    ("malwarebazaar_enabled", "false",                  False, "Allow AI case investigations to send observed file hashes to MalwareBazaar (true/false). Metadata only: no file uploads or sample downloads"),
    ("malwarebazaar_api_key", "",                       True,  "MalwareBazaar Auth-Key from auth.abuse.ch (free): downloads new malware hashes for the known-malware set (malware_feed_enabled) and, with malwarebazaar_enabled=true, lets AI investigations look hashes up. Check abuse.ch fair-use/commercial terms"),
    ("abusech_auth_key",  "",                          True,  "abuse.ch Auth-Key (free, auth.abuse.ch) for the URLhaus feed in Web Protection; falls back to malwarebazaar_api_key when empty"),
    ("phishtank_app_key",  "",                          True,  "PhishTank application key (free, phishtank.org) for the PhishTank feed in Web Protection"),
    ("loldrivers_feed_enabled", "true",                False, "Download the vulnerable and malicious Windows drivers listed by LOLDrivers (loldrivers.io) once a day into the known-malware set; agents check every loaded driver against it (group policy vulnerable_drivers). Only downloads, nothing is sent (true/false)"),
    ("malware_feed_enabled", "true",                   False, "Download new malware hashes from MalwareBazaar every 30 minutes into the known-malware set agents check (needs malwarebazaar_api_key; only downloads, nothing is sent) (true/false)"),
    ("ip_feed_tor_enabled", "true",                    False, "Add the Tor Project's exit node list to the IP Blocklist for every group every 6 hours (agents drop or report Tor traffic as the group's ip_ioc policy says; only downloads, nothing is sent). false removes the entries (true/false)"),
    ("vuln_intel_enabled", "true",                    False, "Download CISA KEV, FIRST EPSS and Microsoft's monthly security update data once a day to prioritise vulnerabilities (only downloads, nothing is sent) (true/false)"),
    ("vuln_msrc_months",   "6",                       False, "How many monthly Microsoft security releases to keep for Windows patch checks (1-24); older fixes are covered by newer cumulative updates"),
    ("vuln_nvd_enabled",   "true",                    False, "Mirror NVD's CVE database (CVEs and the software versions they affect) once a day to find vulnerabilities in installed software on every host (only downloads, nothing is sent) (true/false)"),
    ("nvd_api_key",        "",                        True,  "NVD API key (free, nvd.nist.gov/developers/request-an-api-key): the NVD sync then runs about 10x faster (0.6 s instead of 6 s between requests)"),
    ("vuln_scan_enabled",  "true",                    False, "Match hosts' installed packages (OSV.dev, sends package names and versions, no host names) and Windows builds (Microsoft data) to known vulnerabilities (true/false)"),
    ("vuln_scan_hours",    "24",                      False, VULN_SCAN_HOURS_DESC),
    ("malware_feed_retention_days", "180",             False, "Feed hashes not seen again for this many days stop being checked (0 = keep forever)"),
    ("malware_hash_learn_yara", "true",                False, "Add the SHA-256 of every file that matches a critical YARA rule to the known-malware set, so every agent knows it (true/false)"),
    ("malware_hash_action", "detect",                  False, "What agents do with a known-malware hash: off, detect (critical alert), or block (also kill the process at start and quarantine the file written in a watched directory)"),
    ("malware_hash_block_groups", "",                  False, "With malware_hash_action=block: agent groups that block (comma separated; empty = all); agents in other groups detect"),
    ("yara_ai_generation", "draft_only",                False, "AI YARA drafting from investigation evidence: off, draft_only (collect file features and save disabled drafts), or full (adds validation, test scans and activation; falls back to draft_only until the full-YARA capability exists)"),
    ("abuseipdb_api_key",  "",                          True,  "AbuseIPDB API key — free tier: 1000 req/day (abuseipdb.com)"),
    ("otx_api_key",        "",                          True,  "AlienVault OTX API key — free (otx.alienvault.com)"),
    ("greynoise_api_key",  "",                          True,  "GreyNoise API key — optional, community endpoint used if empty"),
    ("shodan_api_key",     "",                          True,  "Shodan API key — enables exposed-port/CVE lookup for IPs seen in alerts (shodan.io/product/api)"),
    ("smtp_enabled",      "false",     False, "Enable email alert notifications (true/false)"),
    ("smtp_host",         "",          False, "SMTP server hostname (e.g. smtp.gmail.com)"),
    ("smtp_port",         "587",       False, "SMTP port (587=STARTTLS, 465=SSL, 25=plain)"),
    ("smtp_user",         "",          False, "SMTP username / login email"),
    ("smtp_password",     "",          True,  "SMTP password or app password"),
    ("smtp_from",         "",          False, "From address (defaults to smtp_user if empty)"),
    ("smtp_to",           "",          False, "Comma-separated recipient email addresses"),
    ("smtp_min_severity", "high",      False, "Minimum severity to email (info/low/medium/high/critical)"),
    ("retention_logs_days",      "90",  False, "Delete logs (raw message and decoded fields) older than N days (0=keep forever)"),
    ("retention_alerts_days",   "180",  False, "Delete closed/resolved alerts older than N days, except alerts of a case that is not resolved/closed yet (0=keep forever)"),
    ("retention_telemetry_days", "90",  False, "Delete FIM events, lateral movement edges, resolved vulnerabilities, UEBA anomalies outside active cases and older hygiene snapshots (the newest per host stays) older than N days (0=keep forever)"),
    ("retention_jobs_days",      "30",  False, "Delete finished agent tasks, flows, SOAR runs, retro-hunts and webhook deliveries older than N days (0=keep forever). Audit logs are never deleted"),
    ("archive_enabled",         "true", False, "Write every finished day of logs, and every closed alert before it is deleted, to a gzip file with a checksum chain in BACKUP_DIR/archive. Logs are deleted only after they are archived. false = retention as before, no archive"),
    ("retention_archive_days",  "365",  False, "Delete archive files older than N days (0=keep forever). Restore a day with: docker compose exec worker python -m worker.archive restore YYYY-MM-DD"),
    ("retention_restored_days", "7",    False, "Logs restored from the archive are deleted again after N days (0=keep until deleted by hand)"),
    ("backup_keep",             "14",   False, "How many Postgres dumps the backup service keeps; older ones are deleted after each dump (1-3650)"),
    ("es_snapshot_retain_days", "14",   False, "Elasticsearch snapshots older than N days are deleted (1-3650). Snapshots are a short-term safety net: the log archive keeps history"),
    ("redis_stream_maxlen",     str(settings.REDIS_STREAM_MAXLEN), False, "Most log lines the Redis queue holds before the oldest are dropped (10000-100000000). A bigger queue rides out longer worker outages but needs more Redis memory"),
    ("dlq_maxlen",              "200000", False, "Most log lines the dead-letter queue holds for retry before the oldest are dropped (1000-100000000)"),
    ("es_disk_guard_percent",   "85",   False, "When Elasticsearch disk usage reaches this percent, delete the oldest days of logs until it is below (0=off). Elasticsearch stops ingest at its 95% flood stage"),
    ("es_disk_guard_keep_days", "3",    False, "The disk guard never deletes logs newer than this many days"),
    ("ingest_batch_size",       "",     False, "Most log lines one worker reads from the Redis queue per batch (10-5000, empty = CONSUME_BATCH env, 100). Bigger batches mean fewer round trips at high EPS"),
    ("ingest_concurrency_min",  "",     False, "Fewest log sources one worker processes at once (1-256, empty = CONSUME_CONCURRENCY_MIN env, 4)"),
    ("ingest_concurrency_max",  "",     False, "Most log sources one worker processes at once while the queue lags and the container has CPU and memory to spare (1-256, empty = CONSUME_CONCURRENCY_MAX env, 16)"),
    ("es_logs_replicas",        "",     False, "Replica copies of the logs index (0-5, empty = leave as is). Capped at data nodes - 1: on a single node use 0, or the cluster stays yellow"),
    ("es_logs_refresh_seconds", "",     False, "How often new log lines become searchable, in seconds (0-300, 0 = Elasticsearch default 1 s, empty = leave as is). 30 cuts indexing load at high EPS; searches and correlation see lines that much later"),
    ("retro_hunt_on_block",     "true", False, "Adding an IP, domain or hash to a blocklist searches the stored logs for it (retro-hunt) and alerts on every host that saw it (true / false)"),
    ("retro_hunt_days",         "30",   False, "How many days back a retro-hunt searches by default (1-365)"),
    ("retention_netflow_days",  "30",   False, "Delete NetFlow/IPFIX flow summaries (Network flows page) older than N days (0=keep forever)"),
    ("netflow_detection_enabled", "true", False, "Alert on large outbound transfers, port scans, host sweeps and beaconing seen in NetFlow/IPFIX (true / false)"),
    ("netflow_exfil_mb",        "1024", False, "NetFlow: alert when one internal host sends more than this many MB to the internet in an hour (0=off)"),
    ("netflow_scan_ports",      "100",  False, "NetFlow: alert when one internal host reaches this many ports of one host in 15 minutes (0=off)"),
    ("netflow_sweep_hosts",     "50",   False, "NetFlow: alert when one internal host reaches this many hosts on one port in 15 minutes (0=off)"),
    ("netflow_ioc_alerts",      "true", False, "NetFlow: alert when a flow goes to or comes from an address on the IP blocklist or a threat feed (true / false)"),
    ("netflow_silent_minutes",  "15",   False, "NetFlow: alert when a registered exporter sends no flows for this many minutes (0=off)"),
    ("netflow_beacon_events",   "12",   False, "NetFlow: alert when an internal host contacts one internet address and port at a regular interval, seen in at least this many minutes of the last 6 hours (0=off)"),
    ("netflow_beacon_ignore",   "",     False, "NetFlow: destinations never reported as beaconing: CIDRs and AS numbers, comma separated (e.g. AS40934 for FortiGuard, 13.107.0.0/16)"),
    ("netflow_internal_networks", "",   False, "NetFlow: your own public networks, counted as internal besides private space, comma separated (e.g. 103.204.15.0/24). Sets traffic direction and which end gets a country"),
]

async def _merge_log_retention(db) -> None:
    """Raw logs and events became one Elasticsearch document, so their two retention
    settings became retention_logs_days. It takes the longer of the old values, the
    age the purge already used, so nothing starts being deleted earlier."""
    from app.models.models import PlatformSetting
    old = [s for k in ("retention_raw_logs_days", "retention_events_days")
           if (s := await db.get(PlatformSetting, k)) is not None]
    if not old:
        return
    if await db.get(PlatformSetting, "retention_logs_days") is None:
        values = [int(s.value) for s in old if (s.value or "").strip().lstrip("-").isdigit()]
        days = str(max(max(values, default=90), 0))
        description = next(d for k, _, _, d in _DEFAULT_SETTINGS if k == "retention_logs_days")
        db.add(PlatformSetting(key="retention_logs_days", value=days, is_secret=False, description=description))
    for s in old:
        await db.delete(s)


async def _seed_settings() -> None:
    from sqlalchemy import select
    from app.core.database import AsyncSessionLocal
    from app.models.models import PlatformSetting
    async with AsyncSessionLocal() as db:
        await _merge_log_retention(db)
        for key, default, is_secret, description in _DEFAULT_SETTINGS:
            existing = await db.get(PlatformSetting, key)
            if existing is None:
                db.add(PlatformSetting(key=key, value=default, is_secret=is_secret, description=description))
        scan = await db.get(PlatformSetting, "vuln_scan_hours")
        if scan is not None and scan.description == VULN_SCAN_HOURS_OLD_DESC:
            if scan.value == "6":
                scan.value = "24"
            scan.description = VULN_SCAN_HOURS_DESC
        await db.commit()

async def _migrate_cip_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE cip_connection
            ADD COLUMN IF NOT EXISTS community_cursor BIGINT NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS sharing_stale BOOLEAN NOT NULL DEFAULT false,
            ADD COLUMN IF NOT EXISTS last_upload_ok_at TIMESTAMPTZ
        """))

async def _migrate_ueba_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE ueba_anomalies
            ADD COLUMN IF NOT EXISTS mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS ai_narrative TEXT,
            ADD COLUMN IF NOT EXISTS ai_action VARCHAR(20),
            ADD COLUMN IF NOT EXISTS case_id UUID REFERENCES cases(id) ON DELETE SET NULL
        """))
        await conn.execute(text("""
            ALTER TABLE ueba_entity_scores
            ADD COLUMN IF NOT EXISTS feature_profile JSONB NOT NULL DEFAULT '{}'::jsonb
        """))
        await conn.execute(text("""
            ALTER TABLE ueba_anomalies
            ADD COLUMN IF NOT EXISTS reasons JSONB NOT NULL DEFAULT '[]'::jsonb
        """))
        await conn.execute(text("""
            ALTER TABLE ueba_feature_snapshots
            ADD COLUMN IF NOT EXISTS risk_score FLOAT NOT NULL DEFAULT 0.0
        """))
        await conn.execute(text("""
            ALTER TABLE ueba_anomalies
            ADD COLUMN IF NOT EXISTS hash_ti_hits JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS domain_ti_hits JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS url_ti_hits JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS ip_ti_hits JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS powershell_hits JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS command_hits JSONB NOT NULL DEFAULT '[]'::jsonb
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_anomalies_case_id
            ON ueba_anomalies(case_id)
            WHERE case_id IS NOT NULL
        """))
        # alert detail looks up the anomaly that raised a UEBA alert
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_anomalies_alert_id
            ON ueba_anomalies(alert_id)
            WHERE alert_id IS NOT NULL
        """))
        # Performance indexes for multi-tenant queries and sorted lists
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_entity_scores_group_risk
            ON ueba_entity_scores(group_id, risk_score DESC)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_anomalies_group_detected
            ON ueba_anomalies(group_id, detected_at DESC)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_anomalies_entity_detected
            ON ueba_anomalies(entity_type, entity_value, detected_at DESC)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_ueba_snapshots_group_type_hour
            ON ueba_feature_snapshots(group_id, entity_type, snapshot_hour DESC)
        """))

async def _migrate_alerts_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE alerts
            ADD COLUMN IF NOT EXISTS duplicate_count INTEGER NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS ai_verdict VARCHAR(50),
            ADD COLUMN IF NOT EXISTS context JSONB NOT NULL DEFAULT '{}'::jsonb
        """))
        await conn.execute(text("""
            ALTER TABLE cases
            ADD COLUMN IF NOT EXISTS ai_confidence FLOAT
        """))
        await conn.execute(text("ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS columns JSONB"))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS alert_suppressions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                entity_type VARCHAR(50) NOT NULL,
                entity_value VARCHAR(500) NOT NULL,
                reason TEXT,
                group_id VARCHAR(100) NOT NULL DEFAULT 'default',
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("""
            ALTER TABLE alert_suppressions
            ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS hit_count BIGINT NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_hit_at TIMESTAMPTZ
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS shift_handovers (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                group_id VARCHAR(100) NOT NULL DEFAULT 'default',
                shift_label VARCHAR(50) NOT NULL DEFAULT 'day',
                summary TEXT NOT NULL DEFAULT '',
                open_alerts INTEGER NOT NULL DEFAULT 0,
                open_cases INTEGER NOT NULL DEFAULT 0,
                escalations INTEGER NOT NULL DEFAULT 0,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS alert_notes (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
                author_id UUID REFERENCES users(id) ON DELETE SET NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_alert_notes_alert_id ON alert_notes(alert_id)
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS hunt_schedules (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                name VARCHAR(200) NOT NULL,
                ioc_type VARCHAR(50) NOT NULL,
                ioc_value VARCHAR(500) NOT NULL,
                interval_hours INTEGER NOT NULL DEFAULT 24,
                group_id VARCHAR(100) NOT NULL DEFAULT 'default',
                is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
                last_run_at TIMESTAMPTZ,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS case_embeddings (
                id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                case_id      UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                group_id     VARCHAR(100) NOT NULL DEFAULT 'default',
                embedding    vector(384) NOT NULL,
                summary_text TEXT NOT NULL,
                created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                CONSTRAINT uq_case_embeddings_case_id UNIQUE (case_id)
            )
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_case_embeddings_group
            ON case_embeddings(group_id)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_case_embeddings_ivfflat
            ON case_embeddings
            USING ivfflat (embedding vector_cosine_ops)
            WITH (lists = 10)
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS sop_documents (
                id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                group_id     VARCHAR(100) NOT NULL DEFAULT 'default',
                filename     VARCHAR(500) NOT NULL,
                content_type VARCHAR(100) NOT NULL DEFAULT 'text/plain',
                raw_text     TEXT NOT NULL,
                status       VARCHAR(20) NOT NULL DEFAULT 'pending',
                uploaded_by  UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_sop_documents_group
            ON sop_documents(group_id)
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS sop_chunks (
                id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                document_id  UUID NOT NULL REFERENCES sop_documents(id) ON DELETE CASCADE,
                group_id     VARCHAR(100) NOT NULL DEFAULT 'default',
                chunk_index  INTEGER NOT NULL,
                chunk_text   TEXT NOT NULL,
                created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """))
        await conn.execute(text("""
            ALTER TABLE sop_chunks
            ADD COLUMN IF NOT EXISTS embedding vector(384)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_sop_chunks_group
            ON sop_chunks(group_id)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_sop_chunks_ivfflat
            ON sop_chunks
            USING ivfflat (embedding vector_cosine_ops)
            WITH (lists = 10)
        """))
        await conn.execute(text("""
            CREATE TABLE IF NOT EXISTS feedback_embeddings (
                id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                feedback_id  UUID NOT NULL REFERENCES ai_feedback(id) ON DELETE CASCADE,
                group_id     VARCHAR(100) NOT NULL DEFAULT 'default',
                embedding    vector(384) NOT NULL,
                rating       VARCHAR(20) NOT NULL,
                summary_text TEXT NOT NULL,
                created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                CONSTRAINT uq_feedback_embeddings_feedback_id UNIQUE (feedback_id)
            )
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_feedback_embeddings_group
            ON feedback_embeddings(group_id)
        """))
        await conn.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_feedback_embeddings_ivfflat
            ON feedback_embeddings
            USING ivfflat (embedding vector_cosine_ops)
            WITH (lists = 10)
        """))

async def _migrate_webhook_payload_format() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE webhook_configs ADD COLUMN IF NOT EXISTS payload_format VARCHAR(50) NOT NULL DEFAULT 'default'"))

async def _migrate_mfa_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret TEXT"))
        await conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE"))

async def _migrate_agent_flow_poll() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS flow_poll_at TIMESTAMPTZ"))

async def _migrate_agent_asset_tier() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS asset_tier INTEGER"))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS asset_role VARCHAR(100)"))

async def _migrate_agent_evidence_health() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS evidence_health JSONB"))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS evidence_health_at TIMESTAMPTZ"))

async def _migrate_hygiene_network() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE hygiene_snapshots ADD COLUMN IF NOT EXISTS network JSONB"))

async def _migrate_host_vuln_confidence() -> None:
    # NVD matches (worker/cpe_match.py) carry high | low; create_all never adds
    # a column to an existing table. Server-api must deploy before the worker.
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE host_vulnerabilities ADD COLUMN IF NOT EXISTS confidence VARCHAR(10)"))

async def _migrate_agent_web_block_health() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS web_block_health JSONB"))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS web_block_health_at TIMESTAMPTZ"))

async def _migrate_agent_sensor_health() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS sensor_health JSONB"))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS sensor_health_at TIMESTAMPTZ"))

async def _migrate_agent_config_status() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS config_version VARCHAR(64)"))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS config_error TEXT"))

async def _migrate_investigation_ledger_columns() -> None:
    """Columns the investigation ledger (services/investigation_ledger.py) adds to existing tables."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        for col in ("phase VARCHAR(20)", "report_json JSONB", "debate JSONB",
                    "budget_overrides JSONB NOT NULL DEFAULT '{}'::jsonb",
                    "lease_owner VARCHAR(120)", "lease_expires_at TIMESTAMPTZ",
                    "rounds_used INTEGER NOT NULL DEFAULT 0", "active_seconds DOUBLE PRECISION NOT NULL DEFAULT 0",
                    "mode VARCHAR(20) NOT NULL DEFAULT 'manual'", "trigger_alert_id UUID", "gate JSONB",
                    "incident_report TEXT"):
            await conn.execute(text(f"ALTER TABLE case_investigations ADD COLUMN IF NOT EXISTS {col}"))
        for col in ("created_by_investigation_id UUID", "promoted_at TIMESTAMPTZ", "promoted_by UUID"):
            await conn.execute(text(f"ALTER TABLE flow_artifacts ADD COLUMN IF NOT EXISTS {col}"))
        for col in ("origin VARCHAR(20) NOT NULL DEFAULT 'manual'", "draft_id UUID", "validation JSONB",
                    "test_result JSONB", "activated_by UUID", "activated_at TIMESTAMPTZ"):
            await conn.execute(text(f"ALTER TABLE yara_rules ADD COLUMN IF NOT EXISTS {col}"))

async def _migrate_agent_integrity() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        for col in ("binary_sha256 VARCHAR(64)", "config_sha256 VARCHAR(64)", "integrity_version VARCHAR(50)",
                    "stop_reason VARCHAR(30)", "ip_addresses JSONB", "ip_addresses_at TIMESTAMPTZ",
                    "firewall_blocks JSONB", "firewall_blocks_at TIMESTAMPTZ"):
            await conn.execute(text(f"ALTER TABLE agents ADD COLUMN IF NOT EXISTS {col}"))

async def _migrate_malware_hashes_tlsh() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE malware_hashes ADD COLUMN IF NOT EXISTS tlsh VARCHAR(72) NOT NULL DEFAULT ''"))

async def _seed_web_allowlist() -> None:
    from app.core.database import AsyncSessionLocal
    from app.services.web_blocks import seed_builtin_allowlist
    async with AsyncSessionLocal() as db:
        await seed_builtin_allowlist(db)

async def _seed_prevention_pack() -> None:
    from app.core.database import AsyncSessionLocal
    from app.services.prevention_pack import seed_pack
    async with AsyncSessionLocal() as db:
        await seed_pack(db)

async def _migrate_agent_update_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        for col in ("update_ring INTEGER NOT NULL DEFAULT 2", "update_status JSONB", "update_status_at TIMESTAMPTZ"):
            await conn.execute(text(f"ALTER TABLE agents ADD COLUMN IF NOT EXISTS {col}"))

async def _migrate_audit_log_group() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS group_id VARCHAR(100) NOT NULL DEFAULT 'default'"))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_logs_group_created ON audit_logs(group_id, created_at DESC)"))
        from app.services import audit_chain
        await audit_chain.ensure(conn)

async def _migrate_web_block_indexes() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_web_block_entries_expiry ON web_block_entries (expires_at) "
            "WHERE status = 'active' AND expires_at IS NOT NULL"))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_web_block_entries_group_seq ON web_block_entries (group_id, seq)"))

async def _migrate_agent_token_rotation() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE agents
            ADD COLUMN IF NOT EXISTS token_issued_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS prev_token_hash TEXT,
            ADD COLUMN IF NOT EXISTS prev_token_expires_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS token_rotate_requested BOOLEAN NOT NULL DEFAULT false
        """))
        # tokens issued before rotation existed date from enrollment
        await conn.execute(text(
            "UPDATE agents SET token_issued_at = COALESCE(enrolled_at, created_at, now()) WHERE token_issued_at IS NULL"
        ))
        # every agent request looks its token up: don't scan the table for it
        await conn.execute(text("CREATE INDEX IF NOT EXISTS ix_agents_token_hash ON agents (token_hash)"))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_agents_prev_token_hash ON agents (prev_token_hash) "
            "WHERE prev_token_hash IS NOT NULL"
        ))


async def _migrate_agent_enrollment_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE enrollment_tokens
            ADD COLUMN IF NOT EXISTS max_uses INTEGER DEFAULT 1,
            ADD COLUMN IF NOT EXISTS use_count INTEGER NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS require_approval BOOLEAN NOT NULL DEFAULT false
        """))
        # tokens used before use_count existed were single-use and are spent
        await conn.execute(text(
            "UPDATE enrollment_tokens SET use_count = 1 WHERE used_at IS NOT NULL AND use_count = 0"
        ))
        await conn.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT true"))

async def _migrate_rule_source_columns() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE rules
            ADD COLUMN IF NOT EXISTS source VARCHAR(20) NOT NULL DEFAULT 'custom',
            ADD COLUMN IF NOT EXISTS external_id VARCHAR(255),
            ADD COLUMN IF NOT EXISTS sigma_status VARCHAR(20),
            ADD COLUMN IF NOT EXISTS upstream_hash VARCHAR(64),
            ADD COLUMN IF NOT EXISTS level_override VARCHAR(20)
        """))
        # SigmaHQ import upserts by rule id
        await conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_rules_source_external_id
            ON rules(source, external_id) WHERE external_id IS NOT NULL
        """))

async def _migrate_content_source_columns() -> None:
    from app.core.cip_migrations import migrate_content_source_columns
    await migrate_content_source_columns(engine)

async def _migrate_cip_content_flag() -> None:
    """rules/decoders/yara_rules.cip_newer_available: set by the Central Intel content sync when
    a newer central version exists but local edits stopped it. The cip_content_state table itself
    comes from create_all."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        for table in ("rules", "decoders", "yara_rules"):
            await conn.execute(text(
                f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS cip_newer_available BOOLEAN NOT NULL DEFAULT false"))

async def _migrate_policy_staging() -> None:
    """Staged protection policy rollout (routes/policies.py)."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE agent_policies
            ADD COLUMN IF NOT EXISTS staged_settings JSONB,
            ADD COLUMN IF NOT EXISTS staged_ring INTEGER,
            ADD COLUMN IF NOT EXISTS staged_by VARCHAR(255),
            ADD COLUMN IF NOT EXISTS staged_at TIMESTAMPTZ
        """))

async def _migrate_user_availability() -> None:
    """users.available (case auto-assignment, worker/case_assign.py). ALTER only
    when the column is missing: users is read by every request, and an ALTER
    takes an exclusive lock even when IF NOT EXISTS makes it a no-op."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        exists = (await conn.execute(text(
            "SELECT 1 FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'available'"
        ))).first()
        if not exists:
            await conn.execute(text(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS available BOOLEAN NOT NULL DEFAULT true"))

async def _migrate_drop_alerts_event_fk() -> None:
    """Drop the legacy alerts.event_id -> events(id) foreign key.

    Events moved to Elasticsearch, so the events table no longer receives rows,
    but databases created before that move still carry the constraint. Every
    detection then failed to insert with a ForeignKeyViolationError, silently
    dropping all alerts. event_id now just points at an ES document _id.
    """
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text(
            "ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_event_id_fkey"
        ))

async def _migrate_hunt_workflow_columns() -> None:
    """Hypothesis, findings and verdict on threat hunts (services/hunt_workflow.py)."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.execute(text("""
            ALTER TABLE threat_hunts
            ADD COLUMN IF NOT EXISTS hypothesis TEXT,
            ADD COLUMN IF NOT EXISTS findings JSONB NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN IF NOT EXISTS verdict VARCHAR(20),
            ADD COLUMN IF NOT EXISTS conclusion TEXT,
            ADD COLUMN IF NOT EXISTS concluded_by UUID REFERENCES users(id) ON DELETE SET NULL,
            ADD COLUMN IF NOT EXISTS concluded_at TIMESTAMPTZ
        """))

async def _ws_redis_listener():
    """Subscribe to Redis ws:alerts channel and broadcast to WebSocket clients."""
    import asyncio
    from app.core.redis_factory import get_client
    redis = await get_client()
    pubsub = redis.pubsub()
    try:
        await pubsub.subscribe("ws:alerts")
        async for message in pubsub.listen():
            if message["type"] == "message":
                try:
                    data = json.loads(message["data"])
                    await ws_manager.broadcast(data)
                except Exception:
                    pass
    except asyncio.CancelledError:
        pass
    finally:
        try:
            await pubsub.unsubscribe("ws:alerts")
        except Exception:
            pass
        await pubsub.aclose()  # always runs: the connection must go back to the shared pool


async def _stop_task(task) -> None:
    """Cancel `task` and wait until its cleanup (finally blocks) has run."""
    import asyncio
    task.cancel()
    try:
        await task
    except (asyncio.CancelledError, Exception):
        pass


_STARTUP_LOCK_KEY = 727501001  # arbitrary fixed key for the session-level advisory lock below

async def lifespan(app: FastAPI):
    from sqlalchemy import text
    # Multiple server-api replicas start concurrently (docker compose recreates
    # both at once). Without this lock they'd all run create_all + the
    # _migrate_* ALTER TABLE statements at the same time, and Postgres
    # serializes concurrent ALTER TABLE on the same relation — with enough
    # migration functions this chain of AccessExclusiveLock waits can stall
    # for a very long time (observed: 70s+, health check timing out and the
    # container never becoming ready). A session-level advisory lock makes
    # only one replica run migrations at a time; the rest wait briefly, then
    # find everything already exists via IF NOT EXISTS and proceed instantly.
    lock_conn = await engine.connect()
    await lock_conn.execute(text("SELECT pg_advisory_lock(:key)"), {"key": _STARTUP_LOCK_KEY})
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await _seed_settings()
        await _migrate_ueba_columns()
        await _migrate_cip_columns()
        await _migrate_alerts_columns()
        from app.services.soar_schema import migrate_soar
        await migrate_soar()
        from app.services.evidence_schema import migrate_evidence
        await migrate_evidence()
        await _migrate_webhook_payload_format()
        await _migrate_mfa_columns()
        await _migrate_agent_flow_poll()
        await _migrate_agent_integrity()
        await _migrate_agent_evidence_health()
        await _migrate_agent_asset_tier()
        await _migrate_agent_web_block_health()
        await _migrate_agent_sensor_health()
        await _migrate_agent_config_status()
        await _migrate_hygiene_network()
        await _migrate_host_vuln_confidence()
        await _migrate_agent_update_columns()
        await _migrate_malware_hashes_tlsh()
        await _migrate_web_block_indexes()
        await _seed_web_allowlist()
        await _seed_prevention_pack()
        await _migrate_audit_log_group()
        await _migrate_agent_enrollment_columns()
        await _migrate_agent_token_rotation()
        await _migrate_rule_source_columns()
        await _migrate_content_source_columns()
        await _migrate_cip_content_flag()
        await _migrate_drop_alerts_event_fk()
        await _migrate_policy_staging()
        await _migrate_user_availability()
        await _migrate_investigation_ledger_columns()
        await _migrate_hunt_workflow_columns()
        from app.services.knowledge_schema import migrate_knowledge
        await migrate_knowledge()
        # The built-in YARA pack (yara/builtin, copied into the image): new
        # rules added enabled, changed ones updated, analysts' toggles kept.
        # After every migration: it needs yara_rules.origin, which an upgraded
        # database only gets from _migrate_investigation_ledger_columns.
        from app.api.routes.yara_rules import legacy_contents
        from app.services.yara_builtin import sync_builtin_rules
        await sync_builtin_rules(legacy_contents())
        # The investigator's built-in skills (skills/*.md): same contract as the YARA pack
        from app.services.ai_skills import sync_builtin_skills
        await sync_builtin_skills()
        # feed hashes labelled "exe" etc. before the feed skipped format tags
        from app.core.database import AsyncSessionLocal
        from worker import malware_hashes as _mh
        async with AsyncSessionLocal() as _db:
            await _mh.clear_generic_labels(_db)
    finally:
        await lock_conn.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": _STARTUP_LOCK_KEY})
        await lock_conn.close()
    await ensure_es_index()
    import asyncio
    from app.services import investigator
    _listener_task = asyncio.create_task(_ws_redis_listener())
    # adopts investigations whose replica died or restarted (lease expired)
    _investigation_scheduler = asyncio.create_task(investigator.scheduler_loop())
    from app.services import report_schedules
    _report_scheduler = asyncio.create_task(report_schedules.scheduler_loop())  # one replica claims each run
    from app.services import benign_learning
    _benign_learner = asyncio.create_task(benign_learning.scheduler_loop())  # advisory lock: one replica learns
    from app.services.evidence_schema import ensure_open_index
    _evidence_index = asyncio.create_task(ensure_open_index())  # minutes on a large inbox: not on the startup path
    yield
    _evidence_index.cancel()
    _investigation_scheduler.cancel()
    _report_scheduler.cancel()
    _benign_learner.cancel()
    await investigator.shutdown()  # hand running investigations to another replica
    await _stop_task(_listener_task)  # its finally closes the pubsub: before the client goes
    from app.core.redis_client import close_redis
    await close_redis()

app = FastAPI(title="SIEM Platform API", version="1.0.0", lifespan=lifespan)

app.state.limiter = limiter


async def _rate_limited(request, exc):
    """A login hitting the limit is a brute-force signal: audit it, then answer 429 as before."""
    if request.url.path == "/api/auth/login":
        from app.services.audit import audit_safe
        await audit_safe(None, None, "login_rate_limited", "user", None, {"limit": str(exc.detail)}, outcome="denied")
    return _rate_limit_exceeded_handler(request, exc)

app.add_exception_handler(RateLimitExceeded, _rate_limited)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

for router in [
    auth.router, users.router, agents.router, ingest.router,
    logs.router, events.router, alerts.router, rules.router,
    decoders.router, webhooks.router, system.router, cases_router, settings_router, platform_health_router, hygiene_router, ueba_router, fim_router, hunts_router, watchlist_router,
    tasks_router, fleet_router, artifacts_router, yara_router, yara_capability_router,
    flows_router, flow_artifacts_router, agent_flows_router,
    enrollment_tokens_router, audit_logs_router, log_archive_router,
    export_router, suppressions_router, ioc_whitelist_router, syslog_sources_router, metrics_router, handover_router,
    hunt_schedules_router, sop_router, soar_router, search_router,
    reports_router, assistant_router, mitre_router, compliance_router, ws_router, stream_router, elastic_router,
    investigations_router, investigation_chat_router, yara_drafts_router, knowledge_router, evidence_router,
    iocs_router, ai_skills_router, retro_hunts_router, intel_router, rule_quality_router, incident_reports_router,
    prevention_router, prevention_agent_router, malware_hashes_router, malware_hashes_agent_router, malware_samples_router, malware_samples_agent_router, web_protection_agent_router, web_protection_router, ip_blocks_agent_router, ip_blocks_router, prevalence_agent_router, entity_risk_router, lateral_router, netflow_router, policies_router, policies_agent_router, case_assignment_router, agent_updates_router, benign_patterns_router,
]:
    app.include_router(router)
from app.api.routes.vulnerabilities import router as vulnerabilities_router  # noqa: E402
app.include_router(vulnerabilities_router)
from app.api.routes.ml_false_positives import router as ml_false_positives_router  # noqa: E402
app.include_router(ml_false_positives_router)
from app.api.routes.saved_searches import router as saved_searches_router  # noqa: E402
from app.api.routes.dashboards import router as dashboards_router  # noqa: E402
app.include_router(saved_searches_router)
app.include_router(dashboards_router)
from app.api.routes.central_intel import router as central_intel_router  # noqa: E402
app.include_router(central_intel_router)
from app.core.request_context import RequestContextMiddleware  # noqa: E402
app.add_middleware(RequestContextMiddleware)
