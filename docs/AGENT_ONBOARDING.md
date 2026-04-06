# ShadowGuard — enrolling agents and tracking status

## Flow

1. **Admin** opens the **Netlify-hosted** admin console (`admin-dashboard` → ShadowGuard Admin) and signs in with Supabase Auth.
2. In **Agents & groups** → **Enroll agent**, enter name and department, then **Generate config** and copy the JSON.
3. Save it as `agent_config.json` on the laptop (next to `simple_blocker.py` / installer). It must include **`supabase_url`** and **`supabase_anon_key`** plus **`agent_id`** / **`agent_token`** from enrollment.
4. Run **`setup_windows.ps1`** (Administrator) or **`setup_macos.sh`** (`sudo`) on that machine.
5. The agent starts the proxy and **agent reporter** thread (rules + heartbeats go to Supabase).

**Why a file at all?** The device needs a **stable secret** (`agent_token`) tied to `enrolled_agents.heartbeat_secret` so the `agent_heartbeat` RPC can authenticate. Rules, **manual** groups, and **department-derived** groups then update over the air — you do not edit JSON when membership or blocklists change.

*(Optional legacy: Flask dashboard enrollment at `/agents` if you still run `dashboard.py`.)*

## Online / offline

- **Supabase (recommended):** With **`supabase_url`**, **`supabase_anon_key`**, **`agent_id`**, and **`agent_token`** (from Netlify admin enrollment), the reporter calls the **`agent_heartbeat`** RPC about every **60 seconds**. The admin **Agents & groups** tab shows **online** if `last_seen` is within about **3 minutes**.
- **Legacy Flask:** If you use **`server_url`** instead, heartbeats go to `/api/agents/<agent_id>/heartbeat`.
- **Hostname** on the agent comes from `socket.gethostname()` in the heartbeat payload.

## Department vs group (Netlify + Supabase)

- **Department (auto):** For each distinct `lower(trim(department))` among enrolled agents, Supabase maintains an **`agent_groups`** row with `sync_kind = department` and `agent_ids` filled automatically (database trigger). Use rule scope **Group** and select that name (shown as “Dept (auto): …” in the dropdown).
- **Manual groups:** Created in **Agents & groups**; pick enrolled agents and optional extra hostnames. Rule scope **Group** uses the same name.
- **No separate “department” rule scope** in the Netlify UI — department coverage is always via those auto groups. Legacy rows with `scope_departments` can be migrated with **`supabase_migrate_dept_rules_to_groups.sql`**.

## Security

- **Netlify admin:** Use Supabase Auth; only authenticated users can change rules, agents, manual groups, or access requests. Run **`supabase_netlify_admin.sql`** so RLS, RPCs, and department triggers are applied.
- **Legacy Flask:** **`SHADOWGUARD_ADMIN_TOKEN`** if you still use `dashboard.py`.

## Supabase checklist

| Step | Notes |
|------|--------|
| Run **`supabase_migration.sql`** | Base `blocked_sites` + RLS |
| Run **`supabase_netlify_admin.sql`** | Fleet, access requests, groups, `agent_heartbeat`, department sync trigger |
| Optional **`supabase_migrate_dept_rules_to_groups.sql`** | One-time if you had `scope_departments` rules |
| **Auth** | Create admin users under Authentication |
| **Anon policies** | Must allow `access_requests` insert and `agent_heartbeat` execute (included in script) |
| **Backups / PITR** | Enable in project settings for production |
| **Rate limits** | Not included; consider a trigger or Edge Function on `access_requests` if exposed |

## Optional: display name on install

- Setup scripts can prompt to set **`agent_name`** in `agent_config.json` before the proxy starts.

## Access requests

- Users submit from the **blocked page**; admins use the **Access requests** tab in the Netlify admin (writes to Supabase `access_requests`, approve adds an **allow** rule scoped to hostname).

## Agent groups (manual)

- In **Agents & groups**, save **manual** `agent_groups` with enrolled **agent_ids**; rule scope **Group** picks the name from the dropdown. Do not use a manual group name that collides (case-insensitive) with a department auto-group unless you intend to override — if a manual row already exists, the trigger **skips** creating the auto row for that name.
