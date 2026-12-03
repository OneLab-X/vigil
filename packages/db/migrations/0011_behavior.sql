-- Campaign intelligence, phase 2: behavioural feature observations (bounded sample per window) and the robust
-- per-tenant baselines (median / MAD) computed from them for `z_gte` conditions in behaviour rules.
CREATE TABLE behavior_observations (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scope text NOT NULL,           -- actor field | window minutes | filter hash (see behaviorScope in packages/core)
  feature text NOT NULL,
  window_start timestamptz NOT NULL,
  actor_hash text NOT NULL,      -- sha256 prefix of the actor value; baselines need no identifiers
  value double precision NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, scope, feature, window_start, actor_hash)
);
--> statement-breakpoint
CREATE INDEX behavior_observations_window_idx ON behavior_observations (tenant_id, window_start);
--> statement-breakpoint
CREATE TABLE behavior_baselines (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scope text NOT NULL,
  feature text NOT NULL,
  median double precision NOT NULL,
  mad double precision NOT NULL,
  samples integer NOT NULL,
  window_days integer NOT NULL,
  computed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, scope, feature)
);
--> statement-breakpoint
ALTER TABLE behavior_observations ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE behavior_observations FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY tenant_isolation ON behavior_observations USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant());
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON behavior_observations TO vigil_app;
--> statement-breakpoint
ALTER TABLE behavior_baselines ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE behavior_baselines FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY tenant_isolation ON behavior_baselines USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant());
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON behavior_baselines TO vigil_app;
