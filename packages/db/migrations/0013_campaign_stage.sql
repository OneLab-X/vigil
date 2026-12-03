-- Campaign intelligence, phase 4: kill-chain progression per incident. attempted_stage = furthest stage any
-- detection maps to; stage = furthest stage backed by a successful event (see packages/core/src/campaign/stages.ts).
ALTER TABLE incidents ADD COLUMN stage text;
--> statement-breakpoint
ALTER TABLE incidents ADD COLUMN attempted_stage text;
--> statement-breakpoint
CREATE INDEX incidents_kind_idx ON incidents (tenant_id, kind, last_seen);
