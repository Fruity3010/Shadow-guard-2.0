-- ShadowGuard 2.0 — Supabase Schema
-- Run this in the Supabase SQL Editor (Dashboard → SQL Editor → New query)

-- 1. Blocked sites table
create table if not exists blocked_sites (
  id            uuid primary key default gen_random_uuid(),
  domain        text not null unique,
  category      text default 'custom',
  methods       text[] default '{GET,POST}',
  risk_score    integer default 50,
  reason        text default '',
  mode          text default 'block',
  scope_departments text[] default '{}',
  scope_devices     text[] default '{}',
  created_at    timestamptz default now()
);

-- 2. Enable Row Level Security
alter table blocked_sites enable row level security;

-- 3. Anyone with the anon key can read (agents need this)
create policy "Allow public read"
  on blocked_sites for select
  using (true);

-- 4. Only authenticated users (admin) can insert
create policy "Authenticated users can insert"
  on blocked_sites for insert
  to authenticated
  with check (true);

-- 5. Only authenticated users (admin) can update
create policy "Authenticated users can update"
  on blocked_sites for update
  to authenticated
  using (true)
  with check (true);

-- 6. Only authenticated users (admin) can delete
create policy "Authenticated users can delete"
  on blocked_sites for delete
  to authenticated
  using (true);

-- Netlify admin (access requests, fleet, groups, scoped rules): run
-- supabase_netlify_admin.sql in the SQL editor after this migration.
