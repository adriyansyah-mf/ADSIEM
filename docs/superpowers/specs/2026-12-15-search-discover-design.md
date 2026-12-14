# Search as a Discover-style explorer — design

Date: 2026-12-15. Status: draft, awaiting approval. Approach A (evolve the
existing Search page) chosen by the user.

## Why

Analysts coming from Wazuh expect the Discover workflow: browse every field the
data has, click a value to filter in or out, build the table out of the fields
they care about, and toggle filters on and off while they pivot. ADSIEM's Search
(`TelemetryExplorer`, used by `/logs` and `/events`) already has the query bar,
time range, clickable histogram, a short facet sidebar, saved searches and a
detail drawer, but the fields are a hard-coded list of 3–8, the columns are
fixed, and the visual filter is a nested AND/OR panel rather than pills.

## Goals

1. **Field sidebar with every field.** The list comes from the `logs` index
   mapping (`_field_caps`), including the dynamic `decoded_fields.*`. It is
   searchable, split into *Selected* (current columns) and *Available*. Clicking
   a field shows its top 5 values in the current query/window, each with ⊕
   (filter for) and ⊖ (filter out), plus "add/remove column" and "exists".
2. **Filter pills** under the query bar. Each pill is one condition, with
   actions: edit, remove, disable (kept but not applied) and negate.
   Operators: is, is not, is one of,
   is not one of, exists, does not exist, is between (numbers and dates),
   contains, starts with.
3. **Dynamic columns.** Default `Time` + the current summary column; any field
   can be added, removed, moved left/right. Columns live in the URL (`cols=`)
   and in saved searches.
4. **Document detail with Table and JSON tabs.** Table lists every field of the
   document flattened (`decoded_fields.process.name` …) with ⊕ / ⊖ /
   toggle-column / exists per row. JSON shows the raw `_source`.
5. **Field and value autocomplete** in the query bar: field names after a
   separator, top values after `field:`.

## Non-goals

- No new storage, index or reindex. No change to how logs are ingested.
- No Kibana/OpenSearch Dashboards, no DQL parser: the query bar stays Lucene
  (`query_string`), which already supports `field:value`, AND/OR/NOT, ranges.
- No visualisation builder (Dashboards/widgets already cover that).
- No sorting by arbitrary columns in this round (see "Left to the builder").

## Anti-goals

- A field list or value suggestions that reach data from another group: values
  (top 5, autocomplete) must go through the same group filter as the results.
- Anything that lets a caller send arbitrary ES DSL or regex/leading-wildcard
  queries (the existing sanitiser and `_ALLOWED_FILTER_FIELDS` stay the gate).
- Breaking saved searches, "Save as rule", dashboard widgets or links that
  already carry `q`, `range`, `from`, `to`.

## How it works today (what this touches)

- `dashboard/src/components/TelemetryExplorer.tsx` — the page; `FIELDS`
  hard-coded per kind; facets via `useTelemetryFacets`; rows via
  `useTelemetryRecords`; expandable rows; `TelemetryDetails` drawer.
- `dashboard/src/components/QueryBuilder.tsx` — nested AND/OR editor producing
  `{logic, children:[{field, operator, value}]}`.
- `server-api/app/core/query_builder.py` — `tree_to_query` turns that tree into
  a bool query; operators contains/equals/not_equals/starts_with/exists/
  not_exists/gt/gte/lt/lte; field allow-list + `decoded_fields.*`.
- `server-api/app/api/routes/logs.py`, `events.py` — list (search_after cursor)
  and `/facets` (histogram + top values of a fixed `FACET_FIELDS`).
- `server-api/app/services/telemetry_facets.py` — one ES aggregation request.
- `RawLogOut` returns only id/agent/log_type/raw_message/received_at, so a log
  row today cannot show a `decoded_fields.*` column.
- `SavedSearch` model: `query`, `filter_tree` (JSONB), `log_type`, `kind`.

## Design

### Backend

1. **`GET /api/{logs,events}/fields`** → `[{name, type, aggregatable}]` from
   `GET logs/_field_caps?fields=*`, skipping metadata fields and `.keyword`
   sub-fields (the keyword twin is used internally for terms/term queries, as
   `_keyword_field` already does). Cached in-process for 5 minutes. Field
   *names* come from the index mapping, which is shared by all groups; that is
   accepted (names, not values). Same permission as the list.
2. **Facets for any field:** `/facets` accepts `fields=` (comma-separated, max
   10, each through `_field_allowed`); default stays the current
   `FACET_FIELDS` so existing callers do not change. Text fields aggregate on
   their `.keyword`; non-aggregatable fields return no values instead of an
   error.
3. **Value suggestions** reuse the same facets call (`fields=<one>`, plus an
   optional `prefix=` turned into an `include` regex on the terms agg, escaped,
   max 64 chars).
4. **List rows carry the document.** `RawLogOut` gains optional
   `decoded_fields` (and `decoder`, `location`) so columns and the detail Table
   tab work on Logs as they already do on Events. Additive field: old clients
   ignore it.
5. **Operators** in `query_builder.py`: add `one_of` / `not_one_of` (value is a
   list, max 50, `terms` on the keyword field), `between` (value `[from, to]`,
   `range` gte/lte), and a `negate: true` flag on any condition (wraps it in
   `must_not`). Conditions with `disabled: true` are skipped. Everything else
   unchanged; old trees still parse.

### Data shape

The pills are the top-level AND group of the existing `filter_tree`:

```json
{"logic": "AND", "children": [
  {"field": "log_type", "operator": "equals", "value": "linux_auth"},
  {"field": "decoded_fields.user.name", "operator": "equals", "value": "root", "negate": true},
  {"field": "agent_id", "operator": "one_of", "value": ["a1", "a2"], "disabled": true},
  {"logic": "OR", "children": [ ... ]}
]}
```

A nested group (from today's builder or saved searches) shows as one pill,
labelled with a short rendering of the group, whose edit opens the existing
`QueryBuilder` for that group. So nothing saved today is lost, and the builder
remains the "advanced" editor.

Saved searches gain `columns` (JSONB list of field names, nullable). Alembic
migration, nullable, no backfill.

### URL state

`q`, `range`, `from`, `to` as today; new `filters` (the tree, JSON,
URL-encoded) and `cols` (comma-separated). This makes a Discover view a
shareable link and fixes today's gap where the builder tree is lost on reload.

### Frontend layout

```
[ Lucene query ........................ ] [Last 24h ▾] [Search]
 (log_type: linux_auth ✎ ⊘ ×) (NOT user.name: root …) (+ Add filter)
┌ Fields [search…] ┐  ▁▂▅▇▃▂▁▁▃▅ histogram (click to zoom)
│ Selected         │  Time     │ agent   │ source.ip │ message
│  source.ip   ×   │ ▸ 14:02   │ web-01  │ 10.0.0.5  │ Failed…
│ Available        │   ├ Table │ JSON
│  user.name  ▾    │   │ decoded_fields.user.name  root  ⊕ ⊖ ▦
│   root 412 ⊕ ⊖   │
└──────────────────┘
```

New components (each small and testable): `FieldSidebar`, `FilterPills` +
`FilterEditor` (popover: field, operator, value(s); "edit as advanced" for
groups), `DocTable` (dynamic columns), `DocDetail` (Table/JSON tabs, used in the
expanded row), and query-bar autocomplete inside `QueryInput`. The existing
"Filter on this IP/host/user" links become ⊕ actions, and the facet-click
`addTerm` (which appends Lucene text) becomes "add pill".

The page keeps working for both kinds; `kind` only picks the endpoint, the
default columns and the placeholder text.

## Constraints

- One ES index `logs` (raw logs and events merged per line); `decoded_fields`
  dynamically mapped, strings with a `.keyword` twin.
- Group scoping via `get_scoped_group` on every new route.
- Search is the most used page: no extra request per row; the field list is
  fetched once per page load (cached), top values only when a field is opened.
- Dashboard stack: React + react-router + react-query, `cv-*` canvas styles.

## Testing

- Backend unit tests for the new operators, `negate`, `disabled`, list/range
  validation and field allow-list rejection; route tests for `/fields`
  filtering and `/facets?fields=` group scoping.
- The dashboard has no test runner today, and adding one is not part of this
  work. Tree ⇄ pills conversion and URL encode/decode live as pure functions in
  `dashboard/src/lib/discoverState.ts`, so they stay easy to test later; for now
  they are checked by `tsc`/`npm run build` and the manual pass below.
- Saved-search widgets on Dashboards also run `tree_to_query`, so they pick up
  the new operators automatically; check one widget built from a search with
  a negated pill.
- Manual check on a dev stack: Logs and Events, saved search load/save with
  columns, Save as rule still carries `q`.

## Left to the builder (my calls, open to correction)

- Column sorting is out for now: `search_after` pagination is keyed on
  `created_at`; sorting by other fields needs a different cursor and is a
  follow-up if asked.
- Field types shown as small icons (text, keyword, number, date, ip).
- Field-list cache 5 min in server-api memory; no Redis.
- "Save as rule" keeps passing only the Lucene query, as today; turning pills
  into rule conditions is a follow-up.
- Exact visual styling within the existing `cv-*` system.
