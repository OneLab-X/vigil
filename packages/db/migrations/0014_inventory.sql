-- Campaign intelligence, phase 6: read-only configuration inventory for exposure / attack-path analysis.
-- A snapshot holds the reduced graph (assets, capability grants, trusts, memberships, public exposures); paths are
-- computed from it on read. Inventory is opt-in per connection.
ALTER TABLE cloud_connections ADD COLUMN inventory_enabled boolean NOT NULL DEFAULT false;
--> statement-breakpoint
CREATE TABLE inventory_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  connection_id uuid NOT NULL REFERENCES cloud_connections(id) ON DELETE CASCADE,
  provider text NOT NULL,
  account text NOT NULL,
  source text NOT NULL,
  status text NOT NULL CHECK (status IN ('succeeded', 'failed')),
  error text,
  counts jsonb NOT NULL DEFAULT '{}'::jsonb,
  warnings jsonb NOT NULL DEFAULT '[]'::jsonb,
  snapshot jsonb,
  collected_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE INDEX inventory_snapshots_conn_idx ON inventory_snapshots (tenant_id, connection_id, collected_at DESC);
--> statement-breakpoint
ALTER TABLE inventory_snapshots ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE inventory_snapshots FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY tenant_isolation ON inventory_snapshots USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant());
--> statement-breakpoint
-- snapshots are immutable facts: insert, read and prune only
GRANT SELECT, INSERT, DELETE ON inventory_snapshots TO vigil_app;
