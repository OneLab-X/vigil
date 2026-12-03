export type Role = "owner" | "admin" | "analyst" | "viewer";
export type Permission =
  | "read" | "incidents:write" | "investigations:run" | "verdicts:review" | "knowledge:propose" | "knowledge:approve"
  | "rules:write" | "connections:write" | "ingestion:run" | "agents:write" | "members:write" | "notifications:write" | "audit:read"
  | "operations:read" | "response:write" | "response:approve";

const GRANTS: Record<Role, Permission[]> = {
  viewer: ["read"],
  analyst: ["read", "incidents:write", "investigations:run", "verdicts:review", "knowledge:propose", "knowledge:approve", "response:write"],
  admin: ["read", "incidents:write", "investigations:run", "verdicts:review", "knowledge:propose", "knowledge:approve", "rules:write", "connections:write", "ingestion:run", "agents:write", "notifications:write", "audit:read", "operations:read", "response:write", "response:approve"],
  owner: ["read", "incidents:write", "investigations:run", "verdicts:review", "knowledge:propose", "knowledge:approve", "rules:write", "connections:write", "ingestion:run", "agents:write", "members:write", "notifications:write", "audit:read", "operations:read", "response:write", "response:approve"],
};

export const can = (role: Role | null | undefined, p: Permission) => !!role && GRANTS[role].includes(p);
export const permissionsFor = (role: Role) => GRANTS[role];
