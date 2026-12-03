-- Campaign intelligence, phase 3: cross-entity campaign correlation. An incident stays the unit of work; campaign
-- incidents aggregate findings from several actors. Every finding→incident link records why it was made.
ALTER TABLE incidents ADD COLUMN kind text NOT NULL DEFAULT 'single' CHECK (kind IN ('single', 'campaign'));
--> statement-breakpoint
ALTER TABLE incidents ADD COLUMN campaign_score real;
--> statement-breakpoint
-- aggregate the correlator scores against: targets (path templates / actions), timing signatures, rule ids,
-- accounts, finding count, continuation_of
ALTER TABLE incidents ADD COLUMN campaign jsonb NOT NULL DEFAULT '{}'::jsonb;
--> statement-breakpoint
ALTER TABLE incidents ADD COLUMN merged_into uuid REFERENCES incidents(id) ON DELETE SET NULL;
--> statement-breakpoint
CREATE TABLE incident_entities (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  entity_id uuid NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('actor', 'target', 'context')),
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  event_count integer NOT NULL DEFAULT 0,
  PRIMARY KEY (incident_id, entity_id, role)
);
--> statement-breakpoint
CREATE INDEX incident_entities_entity_idx ON incident_entities (tenant_id, entity_id);
--> statement-breakpoint
CREATE TABLE incident_links (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  -- founding | attach | bridge | analyst_merge | analyst_split | legacy
  decision text NOT NULL,
  score real,
  reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
  correlation_version integer NOT NULL,
  created_by text NOT NULL DEFAULT 'correlator',
  created_at timestamptz NOT NULL DEFAULT now(),
  rejected_at timestamptz,
  rejected_by uuid REFERENCES users(id)
);
--> statement-breakpoint
CREATE INDEX incident_links_incident_idx ON incident_links (tenant_id, incident_id, created_at);
--> statement-breakpoint
CREATE INDEX incident_links_finding_idx ON incident_links (finding_id);
--> statement-breakpoint
CREATE TABLE correlation_decisions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  incident_id uuid REFERENCES incidents(id) ON DELETE CASCADE,
  -- attach | new | bridge | merge | split | reject_link
  action text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('system', 'user')),
  actor_id text NOT NULL,
  reason text,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE INDEX correlation_decisions_incident_idx ON correlation_decisions (tenant_id, incident_id, created_at);
--> statement-breakpoint
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['incident_entities', 'incident_links', 'correlation_decisions'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant())', t);
  END LOOP;
END $$;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON incident_entities TO vigil_app;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON incident_links TO vigil_app;
--> statement-breakpoint
-- decision history is append-only for the app
GRANT SELECT, INSERT ON correlation_decisions TO vigil_app;
