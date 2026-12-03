-- Campaign intelligence, phase 1: typed entities extracted from normalized events (ip, netblock, asn, principal,
-- access_key, user_agent_fp, path_template, resource, account) and the event↔entity association the campaign
-- correlator links across. security_events stays immutable for the app role: derived features live here instead.
CREATE TABLE entities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  type text NOT NULL,
  value text NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  event_count bigint NOT NULL DEFAULT 0,
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  extractor_version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT entities_value_len CHECK (char_length(value) BETWEEN 1 AND 512)
);
--> statement-breakpoint
CREATE UNIQUE INDEX entities_tenant_type_value_uq ON entities (tenant_id, type, value);
--> statement-breakpoint
CREATE INDEX entities_tenant_type_seen_idx ON entities (tenant_id, type, last_seen);
--> statement-breakpoint
-- netblock / asn are derived from ip entities (not linked per event): reach events through these ip lookups
CREATE INDEX entities_ip_netblock_idx ON entities (tenant_id, (attributes->>'netblock')) WHERE type = 'ip';
--> statement-breakpoint
CREATE INDEX entities_ip_asn_idx ON entities (tenant_id, (attributes->>'asn')) WHERE type = 'ip';
--> statement-breakpoint
CREATE TABLE event_entities (
  -- no FK to tenants: rows already cascade through events and entities, and RLS enforces the tenant; skipping the
  -- extra FK check matters because this is the highest-volume insert on the ingestion path
  tenant_id uuid NOT NULL,
  event_id uuid NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
  entity_id uuid NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('actor', 'target', 'context')),
  -- denormalized from security_events so windowed entity queries never scan events
  event_timestamp timestamptz NOT NULL,
  PRIMARY KEY (event_id, entity_id, role)
);
--> statement-breakpoint
CREATE INDEX event_entities_entity_ts_idx ON event_entities (tenant_id, entity_id, event_timestamp);
--> statement-breakpoint
CREATE INDEX event_entities_tenant_ts_idx ON event_entities (tenant_id, event_timestamp);
--> statement-breakpoint
ALTER TABLE entities ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE entities FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY tenant_isolation ON entities USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant());
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON entities TO vigil_app;
--> statement-breakpoint
ALTER TABLE event_entities ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE event_entities FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY tenant_isolation ON event_entities USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant());
--> statement-breakpoint
-- associations are facts about immutable events: insert/delete (backfill, retention) but never update
GRANT SELECT, INSERT, DELETE ON event_entities TO vigil_app;
--> statement-breakpoint
-- Retention: event_entities rows go with their events (FK cascade); entities no event references any more and
-- not seen within the retention window are pruned too.
CREATE OR REPLACE FUNCTION vigil_purge_expired_events(p_tenant uuid, p_days integer) RETURNS integer
  LANGUAGE plpgsql AS $$
DECLARE n integer;
BEGIN
  DELETE FROM security_events e WHERE e.tenant_id = p_tenant AND e.event_timestamp < now() - make_interval(days => p_days)
    AND NOT EXISTS (SELECT 1 FROM incident_events ie WHERE ie.event_id = e.id);
  GET DIAGNOSTICS n = ROW_COUNT;
  DELETE FROM entities en WHERE en.tenant_id = p_tenant AND en.last_seen < now() - make_interval(days => p_days)
    AND NOT EXISTS (SELECT 1 FROM event_entities ee WHERE ee.entity_id = en.id);
  RETURN n;
END $$;
