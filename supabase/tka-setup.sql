-- TKA Data management shared storage schema and RLS
-- Run in the Supabase SQL Editor as a project administrator.
begin;

create table if not exists public.tka_access_allowlist (
  email text primary key,
  role text not null default 'member',
  created_at timestamptz not null default now(),
  constraint tka_access_allowlist_email_lower check (email = lower(btrim(email))),
  constraint tka_access_allowlist_role_valid check (role in ('admin','member'))
);
alter table public.tka_access_allowlist add column if not exists role text not null default 'member';
alter table public.tka_access_allowlist enable row level security;
revoke all on public.tka_access_allowlist from public, anon;
grant select, insert, update, delete on public.tka_access_allowlist to authenticated;

create or replace function public.can_access_tka()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select auth.uid() is not null and exists (
    select 1 from public.tka_access_allowlist a
    where a.email = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
$$;
revoke all on function public.can_access_tka() from public, anon;
grant execute on function public.can_access_tka() to authenticated;

create or replace function public.can_manage_tka_access()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select auth.uid() is not null and exists (
    select 1 from public.tka_access_allowlist a
    where a.email = lower(coalesce(auth.jwt() ->> 'email', '')) and a.role = 'admin'
  );
$$;
revoke all on function public.can_manage_tka_access() from public, anon;
grant execute on function public.can_manage_tka_access() to authenticated;

create table if not exists public.tka_patients (
  id uuid primary key,
  patient_data jsonb not null check (jsonb_typeof(patient_data) = 'object'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);
alter table public.tka_patients enable row level security;
revoke all on public.tka_patients from public, anon;
grant select, insert, update, delete on public.tka_patients to authenticated;

do $$
begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='tka_patients' and policyname='tka_shared_access') then
    create policy tka_shared_access on public.tka_patients for all to authenticated
      using (public.can_access_tka()) with check (public.can_access_tka());
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='tka_access_allowlist' and policyname='tka_access_self_read') then
    create policy tka_access_self_read on public.tka_access_allowlist for select to authenticated
      using (email = lower(coalesce(auth.jwt() ->> 'email', '')));
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='tka_access_allowlist' and policyname='tka_access_admin_manage') then
    create policy tka_access_admin_manage on public.tka_access_allowlist for all to authenticated
      using (public.can_manage_tka_access()) with check (public.can_manage_tka_access());
  end if;
end $$;

create or replace function public.set_tka_patient_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  new.updated_by = auth.uid();
  return new;
end;
$$;
do $$
begin
  if not exists (select 1 from pg_trigger where tgname='set_tka_patient_updated_at' and tgrelid='public.tka_patients'::regclass) then
    create trigger set_tka_patient_updated_at before insert or update on public.tka_patients
      for each row execute function public.set_tka_patient_updated_at();
  end if;
end $$;

-- Bootstrap the initial administrator once, replacing the placeholder with an approved email:
-- insert into public.tka_access_allowlist (email, role)
-- values (lower('admin@example.org'), 'admin')
-- on conflict (email) do update set role = 'admin';

commit;
