-- Snapx License Panel — schemat bazy danych (Supabase)
-- Uruchom w Supabase SQL Editor.
-- Bezpieczne do ponownego uruchomienia (IF NOT EXISTS).

-- 1) Tabela licencji
create table if not exists public.licenses (
  id bigserial primary key,
  license_key text not null unique,
  status text not null default 'active',  -- active | banned | expired
  note text,
  expires_at timestamptz,                  -- NULL = lifetime
  hwid text,                               -- legacy single-device binding
  created_at timestamptz not null default now(),
  last_seen timestamptz,
  last_app_version text,
  max_devices integer not null default 1,
  heartbeat_timeout_seconds integer not null default 180,
  offline_grace_seconds integer not null default 86400,
  telegram_username text
);

create index if not exists idx_licenses_license_key on public.licenses(license_key);
create index if not exists idx_licenses_status on public.licenses(status);
create index if not exists idx_licenses_created_at on public.licenses(created_at desc);

-- 2) Urządzenia (multi-device)
create table if not exists public.license_devices (
  id bigserial primary key,
  license_key text not null references public.licenses(license_key) on delete cascade,
  hwid text not null,
  status text not null default 'active',  -- active | banned
  first_seen timestamptz not null default now(),
  last_seen timestamptz,
  app_version text,
  unique(license_key, hwid)
);

create index if not exists idx_license_devices_license_key on public.license_devices(license_key);
create index if not exists idx_license_devices_last_seen on public.license_devices(last_seen);

-- 3) Sesje
create extension if not exists pgcrypto;

create table if not exists public.license_sessions (
  id uuid primary key default gen_random_uuid(),
  license_key text not null references public.licenses(license_key) on delete cascade,
  device_id bigint references public.license_devices(id) on delete set null,
  status text not null default 'active',  -- active | ended
  started_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  app_version text
);

create index if not exists idx_license_sessions_license_key on public.license_sessions(license_key);
create index if not exists idx_license_sessions_last_seen on public.license_sessions(last_seen);

-- 4) Logi bezpieczeństwa (bez IP)
create table if not exists public.access_logs (
  id bigserial primary key,
  created_at timestamptz not null default now(),
  license_key text,
  hwid_attempt text,
  message text,
  severity text not null default 'info'   -- info | warning | critical
);

create index if not exists idx_access_logs_created_at on public.access_logs(created_at desc);
