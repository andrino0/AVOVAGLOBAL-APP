-- AVOVA GLOBAL — cadastro privado de voluntários do AVOVA Bem.
create table if not exists public.avova_bem_volunteers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  city text not null check (char_length(trim(city)) between 2 and 100),
  phone text check (phone is null or char_length(phone) <= 30),
  details text check (details is null or char_length(details) <= 800),
  status text not null default 'pending_review'
    check (status in ('pending_review','approved','paused')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists avova_bem_volunteers_user_created_idx
  on public.avova_bem_volunteers (user_id, created_at desc);
create unique index if not exists avova_bem_volunteers_one_active_per_user_idx
  on public.avova_bem_volunteers (user_id)
  where status in ('pending_review','approved');
alter table public.avova_bem_volunteers enable row level security;
revoke all on table public.avova_bem_volunteers from anon, public;
grant select, insert on table public.avova_bem_volunteers to authenticated;
drop policy if exists "AVOVA Bem voluntário: consulta próprio cadastro" on public.avova_bem_volunteers;
create policy "AVOVA Bem voluntário: consulta próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.uid()) = user_id);
drop policy if exists "AVOVA Bem voluntário: cria próprio cadastro" on public.avova_bem_volunteers;
create policy "AVOVA Bem voluntário: cria próprio cadastro"
  on public.avova_bem_volunteers for insert to authenticated
  with check ((select auth.uid()) = user_id and status = 'pending_review');

-- Revisão administrativa: somente papel confiável em app_metadata pode consultar e aprovar voluntários.
grant update (status, updated_at) on public.avova_bem_volunteers to authenticated;
drop policy if exists "AVOVA Bem voluntário: administração revisa cadastros" on public.avova_bem_volunteers;
create policy "AVOVA Bem voluntário: administração revisa cadastros"
  on public.avova_bem_volunteers for all to authenticated
  using ((select auth.jwt()->'app_metadata'->>'role') = 'admin')
  with check ((select auth.jwt()->'app_metadata'->>'role') = 'admin');
