-- Campaign intelligence, phase 7: human-controlled response. Playbooks (versioned, tenant-editable), response plans
-- per incident, their steps, and approval decisions. Vigil generates copy-ready commands; people run them.
CREATE TABLE response_playbooks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  playbook_id text NOT NULL,
  version integer NOT NULL DEFAULT 1,
  definition jsonb NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  owner text,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE UNIQUE INDEX response_playbooks_uq ON response_playbooks (tenant_id, playbook_id, version);
--> statement-breakpoint
CREATE TABLE response_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  version integer NOT NULL,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'pending_approval', 'approved', 'rejected', 'superseded', 'completed')),
  required_approvals integer NOT NULL DEFAULT 1,
  inputs jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by uuid REFERENCES users(id),
  submitted_by uuid REFERENCES users(id),
  submitted_at timestamptz,
  approved_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE UNIQUE INDEX response_plans_uq ON response_plans (tenant_id, incident_id, version);
--> statement-breakpoint
CREATE TABLE response_plan_steps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  plan_id uuid NOT NULL REFERENCES response_plans(id) ON DELETE CASCADE,
  seq integer NOT NULL,
  dedup_key text NOT NULL,
  source text NOT NULL CHECK (source IN ('playbook', 'exposure', 'ai', 'analyst')),
  playbook_id text,
  step_key text NOT NULL,
  title text NOT NULL,
  why text NOT NULL,
  targets jsonb NOT NULL DEFAULT '[]'::jsonb,
  risk text NOT NULL,
  rollback text NOT NULL,
  owner_role text NOT NULL,
  instructions text NOT NULL,
  commands jsonb NOT NULL DEFAULT '[]'::jsonb,
  verify jsonb NOT NULL,
  evidence_event_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'accepted', 'rejected', 'done', 'verified', 'verification_failed')),
  edited boolean NOT NULL DEFAULT false,
  due_minutes integer NOT NULL,
  due_at timestamptz,
  done_by uuid REFERENCES users(id),
  done_at timestamptz,
  done_note text,
  verified_at timestamptz,
  verification jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE UNIQUE INDEX response_plan_steps_uq ON response_plan_steps (plan_id, seq);
--> statement-breakpoint
CREATE INDEX response_plan_steps_due_idx ON response_plan_steps (tenant_id, status, due_at);
--> statement-breakpoint
CREATE TABLE response_plan_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  plan_id uuid NOT NULL REFERENCES response_plans(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id),
  decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  comment text,
  created_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE UNIQUE INDEX response_plan_approvals_uq ON response_plan_approvals (plan_id, user_id);
--> statement-breakpoint
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['response_playbooks', 'response_plans', 'response_plan_steps', 'response_plan_approvals'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = vigil_current_tenant()) WITH CHECK (tenant_id = vigil_current_tenant())', t);
  END LOOP;
END $$;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON response_playbooks TO vigil_app;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON response_plans TO vigil_app;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON response_plan_steps TO vigil_app;
--> statement-breakpoint
-- approval decisions are append-only
GRANT SELECT, INSERT ON response_plan_approvals TO vigil_app;
