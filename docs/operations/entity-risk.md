# Entity risk (risk-based alerting)

Every new alert, whatever produced it (Sigma rules, IOA chains, IoC matches, behaviour findings, UEBA, YARA, known malware, agent tamper, network IDS, App Control), adds risk to the **host** and the **user** it names. Many small signals on one machine add up to one ranked view instead of sitting in separate queues (`worker/worker/entity_risk.py`).

## Scoring

| | |
|---|---|
| Points per alert | informational 2, low 5, medium 15, high 30, critical 50 |
| Tactic bonus | +10 for each MITRE tactic the entity has not shown in the last 24 h (Sigma `attack.<tactic>` tags; for UEBA alerts, the kill-chain stage of their techniques) |
| Decay | halves every 24 h without new alerts |
| Cap | 100 |

Deduplicated (same title within 30 min) and suppressed alerts add nothing. Users come from the alert's user or its `user.name` / `User` / `TargetUserName` field.

## No alert of its own

The score ranks hosts and users; it does not raise an alert. The alerts it adds up are already in the queue, and a `[Risk]` summary alert on top of them only doubled the noise. Earlier versions raised `[Risk] Host …: risk N/100 across N tactics` at `entity_risk_alert_threshold`; that setting is no longer read, and the `risk_alert_at` column stays empty.

## Where to see it

- Dashboard → **Entity risk**: hosts and users by current risk, their tactics, sources, latest alert; open one for every contributing alert with the points it added.
- API: `GET /api/entity-risk?entity_type=host|user|all&min_risk=&limit=`, `GET /api/entity-risk/{host|user}/{value}` (group scoped; the decay is applied when read).
- Table `entity_risk` (one row per entity and group; the score stored is the value at `updated_at`).

Tests: `tests/worker/test_entity_risk_scoring.py`, `tests/worker/test_entity_risk.int.py`, `tests/server-api/test_entity_risk_api.int.py`.
