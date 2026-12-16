-- AVOVA Bem: todo cadastro de voluntário é aprovado automaticamente.
-- Não altera solicitações de ajuda nem expõe documentos privados.
alter table public.avova_bem_volunteers
  alter column status set default 'approved';

-- Cadastros que estavam aguardando análise passam a ser aprovados.
update public.avova_bem_volunteers
set status = 'approved', updated_at = now()
where status = 'pending_review';

-- O cliente só pode criar seu próprio cadastro já aprovado.
drop policy if exists "AVOVA Bem voluntário: cria próprio cadastro"
  on public.avova_bem_volunteers;
create policy "AVOVA Bem voluntário: cria próprio cadastro"
  on public.avova_bem_volunteers
  for insert to authenticated
  with check ((select auth.uid()) = user_id and status = 'approved');

-- O banco força a aprovação, mesmo se o aplicativo enviar outro status.
create or replace function public.avova_bem_auto_approve_volunteer()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  new.status := 'approved';
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists avova_bem_auto_approve_volunteer
  on public.avova_bem_volunteers;
create trigger avova_bem_auto_approve_volunteer
before insert on public.avova_bem_volunteers
for each row execute function public.avova_bem_auto_approve_volunteer();

revoke all on function public.avova_bem_auto_approve_volunteer()
  from public, anon, authenticated;

comment on column public.avova_bem_volunteers.status is
  'Novos cadastros são aprovados automaticamente; administração pode pausar ou reativar.';
