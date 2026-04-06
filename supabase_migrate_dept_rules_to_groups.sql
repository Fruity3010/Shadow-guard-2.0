-- One-time migration: move legacy department-scoped rules to group scope.
-- Run AFTER supabase_netlify_admin.sql (department groups + refresh_department_groups exist).
--
-- Auto groups use name = lower(trim(department)) from enrolled_agents. Map each distinct
-- scope_departments value to the same lower(trim(...)) string so rules match those groups.
-- If you used mixed-case department labels on rules, adjust the UPDATE below before running.

UPDATE blocked_sites
SET
  scope_groups = (
    SELECT array_agg(lower(trim(d)))
    FROM unnest(coalesce(scope_departments, '{}')) AS d
  ),
  scope_departments = '{}'
WHERE scope_departments IS NOT NULL
  AND scope_departments <> '{}';

-- Optional: ensure a department group exists for each distinct label (usually already created by trigger)
SELECT public.refresh_department_groups();
