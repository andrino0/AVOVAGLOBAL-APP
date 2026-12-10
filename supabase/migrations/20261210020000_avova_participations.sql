-- AVOVA GLOBAL — cadastros básicos de participação nos quatro módulos.
create table if not exists public.avova_participations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  module text not null check (module in ('avova_educa','avova_planeta','avova_digital','avova_protege')),
  participation_type text not null check (participation_type in ('offer','request')),
  city text not null check (char_length(trim(city)) between 2 and 100),
  details text not null check (char_length(trim(details)) between 5 and 1200),
  contact_preference text not null check (contact_preference in ('email','platform')),
  status text not null default 'pending_review' check (status in ('pending_review','approved','in_progress','completed','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_participations enable row level security;
revoke all on table public.avova_participations from anon, public;
grant select, insert, update on table public.avova_participations to authenticated;
drop policy if exists "AVOVA participação: usuário consulta próprios registros" on public.avova_participations;
create policy "AVOVA participação: usuário consulta próprios registros" on public.avova_participations
  for select to authenticated using ((select auth.uid()) = user_id);
drop policy if exists "AVOVA participação: usuário cria registro próprio" on public.avova_participations;
create policy "AVOVA participação: usuário cria registro próprio" on public.avova_participations
  for insert to authenticated with check ((select auth.uid()) = user_id and status = 'pending_review');
drop policy if exists "AVOVA participação: usuário cancela registro pendente" on public.avova_participations;
create policy "AVOVA participação: usuário cancela registro pendente" on public.avova_participations
  for update to authenticated using ((select auth.uid()) = user_id and status = 'pending_review')
  with check ((select auth.uid()) = user_id and status in ('pending_review','cancelled'));
