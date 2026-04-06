-- ShadowGuard — Netlify admin + fleet + access requests (run in Supabase SQL Editor)
-- Run AFTER supabase_migration.sql (blocked_sites). Safe to re-run: uses IF NOT EXISTS / IF EXISTS where possible.
--
-- Department → groups: enrolled_agents.department is aggregated into agent_groups rows (sync_kind = department,
-- name = lower(trim(department))). Admins scope rules with Group only. If you have legacy scope_departments rules,
-- run supabase_migrate_dept_rules_to_groups.sql once after this file.

-- ── blocked_sites: allow multiple rows per domain (scoped rules) + group scope ─────────────
ALTER TABLE blocked_sites ADD COLUMN IF NOT EXISTS scope_groups text[] DEFAULT '{}';

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'blocked_sites_domain_key'
  ) THEN
    ALTER TABLE blocked_sites DROP CONSTRAINT blocked_sites_domain_key;
  END IF;
END $$;

DROP INDEX IF EXISTS blocked_sites_unique_global_domain;
CREATE UNIQUE INDEX blocked_sites_unique_global_domain ON blocked_sites (lower(domain))
WHERE (
  (scope_departments IS NULL OR scope_departments = '{}')
  AND (scope_devices IS NULL OR scope_devices = '{}')
  AND (scope_groups IS NULL OR scope_groups = '{}')
);

-- ── Enrolled agents (heartbeat + fleet UI) ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS enrolled_agents (
  id                  text PRIMARY KEY,
  display_name        text NOT NULL,
  department          text NOT NULL DEFAULT 'General',
  heartbeat_secret    text NOT NULL,
  last_seen           timestamptz,
  hostname            text,
  platform            text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT enrolled_agents_secret_unique UNIQUE (heartbeat_secret)
);

ALTER TABLE enrolled_agents ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "enrolled authenticated select" ON enrolled_agents;
CREATE POLICY "enrolled authenticated select"
  ON enrolled_agents FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "enrolled authenticated insert" ON enrolled_agents;
CREATE POLICY "enrolled authenticated insert"
  ON enrolled_agents FOR INSERT TO authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "enrolled authenticated update" ON enrolled_agents;
CREATE POLICY "enrolled authenticated update"
  ON enrolled_agents FOR UPDATE TO authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "enrolled authenticated delete" ON enrolled_agents;
CREATE POLICY "enrolled authenticated delete"
  ON enrolled_agents FOR DELETE TO authenticated USING (true);

-- Agents call this with anon key + secret (no direct table access for anon)
CREATE OR REPLACE FUNCTION public.agent_heartbeat(
  p_agent_id   text,
  p_secret     text,
  p_hostname   text,
  p_platform   text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  UPDATE enrolled_agents
  SET
    last_seen = now(),
    hostname  = COALESCE(NULLIF(trim(p_hostname), ''), hostname),
    platform  = COALESCE(NULLIF(trim(p_platform), ''), platform)
  WHERE id = p_agent_id AND heartbeat_secret = p_secret;
END;
$$;

GRANT EXECUTE ON FUNCTION public.agent_heartbeat(text, text, text, text) TO anon, authenticated;

-- ── Access requests (blocked page → admin queue) ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS access_requests (
  id            bigserial PRIMARY KEY,
  created_at    timestamptz NOT NULL DEFAULT now(),
  domain        text NOT NULL,
  agent_id      text,
  agent_name    text,
  hostname      text,
  department    text,
  reason        text,
  status        text NOT NULL DEFAULT 'pending',
  resolved_at   timestamptz,
  CONSTRAINT access_requests_status_chk CHECK (status IN ('pending', 'approved', 'rejected'))
);

ALTER TABLE access_requests ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "access_requests anon insert" ON access_requests;
CREATE POLICY "access_requests anon insert"
  ON access_requests FOR INSERT TO anon WITH CHECK (true);

DROP POLICY IF EXISTS "access_requests authenticated select" ON access_requests;
CREATE POLICY "access_requests authenticated select"
  ON access_requests FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "access_requests authenticated update" ON access_requests;
CREATE POLICY "access_requests authenticated update"
  ON access_requests FOR UPDATE TO authenticated USING (true) WITH CHECK (true);

-- ── Agent groups (scoped rules + membership) ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agent_groups (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name          text NOT NULL,
  department    text NOT NULL DEFAULT '',
  devices       text[] NOT NULL DEFAULT '{}',
  agent_ids     text[] NOT NULL DEFAULT '{}',
  sync_kind     text NOT NULL DEFAULT 'manual',
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT agent_groups_sync_kind_chk CHECK (sync_kind IN ('manual', 'department'))
);

-- Existing DBs: add sync_kind if table was created from an older script
ALTER TABLE agent_groups ADD COLUMN IF NOT EXISTS sync_kind text NOT NULL DEFAULT 'manual';
ALTER TABLE agent_groups DROP CONSTRAINT IF EXISTS agent_groups_sync_kind_chk;
ALTER TABLE agent_groups ADD CONSTRAINT agent_groups_sync_kind_chk CHECK (sync_kind IN ('manual', 'department'));

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'agent_groups_name_key'
  ) THEN
    ALTER TABLE agent_groups DROP CONSTRAINT agent_groups_name_key;
  END IF;
END $$;

DROP INDEX IF EXISTS agent_groups_name_lower_uidx;
CREATE UNIQUE INDEX agent_groups_name_lower_uidx ON agent_groups (lower(name));

ALTER TABLE agent_groups ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "agent_groups public read" ON agent_groups;
CREATE POLICY "agent_groups public read"
  ON agent_groups FOR SELECT USING (true);

DROP POLICY IF EXISTS "agent_groups authenticated insert" ON agent_groups;
CREATE POLICY "agent_groups authenticated insert"
  ON agent_groups FOR INSERT TO authenticated WITH CHECK (sync_kind = 'manual');

DROP POLICY IF EXISTS "agent_groups authenticated update" ON agent_groups;
CREATE POLICY "agent_groups authenticated update"
  ON agent_groups FOR UPDATE TO authenticated
  USING (sync_kind = 'manual')
  WITH CHECK (sync_kind = 'manual');

DROP POLICY IF EXISTS "agent_groups authenticated delete" ON agent_groups;
CREATE POLICY "agent_groups authenticated delete"
  ON agent_groups FOR DELETE TO authenticated USING (sync_kind = 'manual');

-- Rebuild rows derived from enrolled_agents.department (name = lower(trim(department)))
CREATE OR REPLACE FUNCTION public.refresh_department_groups()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  rec record;
BEGIN
  DELETE FROM agent_groups WHERE sync_kind = 'department';

  FOR rec IN
    SELECT
      lower(trim(department)) AS gname,
      coalesce(array_agg(id ORDER BY created_at), ARRAY[]::text[]) AS ids
    FROM enrolled_agents
    GROUP BY lower(trim(department))
  LOOP
    IF rec.gname IS NULL OR rec.gname = '' THEN
      CONTINUE;
    END IF;
    BEGIN
      INSERT INTO agent_groups (name, department, devices, agent_ids, sync_kind)
      VALUES (rec.gname, '', '{}', rec.ids, 'department');
    EXCEPTION
      WHEN unique_violation THEN
        -- Manual group already owns this name (case-insensitive); skip auto row
        NULL;
    END;
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public.trigger_refresh_department_groups()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  PERFORM public.refresh_department_groups();
  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS enrolled_agents_refresh_department_groups ON enrolled_agents;
CREATE TRIGGER enrolled_agents_refresh_department_groups
  AFTER INSERT OR UPDATE OR DELETE ON enrolled_agents
  FOR EACH STATEMENT
  EXECUTE PROCEDURE public.trigger_refresh_department_groups();

-- Initial backfill (safe if enrolled_agents is empty)
SELECT public.refresh_department_groups();
