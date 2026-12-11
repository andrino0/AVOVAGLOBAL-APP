-- AVOVA GLOBAL — participação de voluntários no pagamento de contas.
-- Mantém os documentos privados e libera acesso somente após uma solicitação ser aprovada
-- (status = 'available') e um voluntário autenticado assumir a solicitação.

create table if not exists public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.avova_bem_opportunities enable row level security;
revoke all on table public.avova_bem_opportunities from anon, public;
grant select (request_id, utility_type, amount, due_date, city, status, created_at) on table public.avova_bem_opportunities to authenticated;

create table if not exists public.avova_bem_claims (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references public.avova_bem_requests(id) on delete cascade,
  helper_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'active' check (status in ('active','completed','withdrawn')),
  created_at timestamptz not null default now()
);

alter table public.avova_bem_claims enable row level security;
revoke all on table public.avova_bem_claims from anon, public;
grant select, insert on table public.avova_bem_claims to authenticated;

do $$
begin
  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='avova_bem_opportunities'
      and policyname='AVOVA Bem: voluntários veem oportunidades liberadas'
  ) then
    create policy "AVOVA Bem: voluntários veem oportunidades liberadas"
      on public.avova_bem_opportunities for select to authenticated
      using (
        status = 'available'
        or exists (
          select 1 from public.avova_bem_claims c
          where c.request_id = avova_bem_opportunities.request_id and c.helper_id = (select auth.uid())
        )
      );
  end if;
end $$;

do $$
begin
  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='avova_bem_claims'
      and policyname='AVOVA Bem: voluntário consulta sua participação'
  ) then
    create policy "AVOVA Bem: voluntário consulta sua participação"
      on public.avova_bem_claims for select to authenticated
      using (
        helper_id = (select auth.uid())
        or exists (
          select 1 from public.avova_bem_requests r
          where r.id = request_id and r.requester_id = (select auth.uid())
        )
      );
  end if;
  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='avova_bem_claims'
      and policyname='AVOVA Bem: voluntário assume oportunidade disponível'
  ) then
    create policy "AVOVA Bem: voluntário assume oportunidade disponível"
      on public.avova_bem_claims for insert to authenticated
      with check (
        helper_id = (select auth.uid())
        and exists (
          select 1 from public.avova_bem_opportunities o
          where o.request_id = avova_bem_claims.request_id and o.status = 'available'
        )
      );
  end if;
end $$;

create table if not exists public.avova_bem_claim_documents (
  request_id uuid not null references public.avova_bem_requests(id) on delete cascade,
  helper_id uuid not null references auth.users(id) on delete cascade,
  document_path text not null,
  created_at timestamptz not null default now(),
  primary key (request_id, helper_id)
);
alter table public.avova_bem_claim_documents enable row level security;
revoke all on table public.avova_bem_claim_documents from anon, public;
grant select on table public.avova_bem_claim_documents to authenticated;
create policy "AVOVA Bem: voluntário consulta somente documento da conta assumida"
  on public.avova_bem_claim_documents for select to authenticated
  using (helper_id = (select auth.uid()));

-- Sincroniza a vitrine pública restrita a usuários autenticados quando a equipe
-- aprova, assume ou encerra uma solicitação. A tabela da solicitação continua privada.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create or replace function private.sync_avova_bem_opportunity()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if new.status = 'available' then
    insert into public.avova_bem_opportunities
      (request_id, utility_type, amount, due_date, city, status)
    values
      (new.id, new.utility_type, new.amount, new.due_date, new.city, 'available')
    on conflict (request_id) do update
      set utility_type = excluded.utility_type,
          amount = excluded.amount,
          due_date = excluded.due_date,
          city = excluded.city,
          status = 'available',
          updated_at = now();
  elsif new.status in ('claimed','paid') then
    update public.avova_bem_opportunities
       set status = new.status, updated_at = now()
     where request_id = new.id;
  elsif new.status in ('rejected','cancelled') then
    delete from public.avova_bem_opportunities where request_id = new.id;
  end if;
  return new;
end;
$$;
revoke all on function private.sync_avova_bem_opportunity() from public, anon, authenticated;

drop trigger if exists avova_bem_sync_opportunity on public.avova_bem_requests;
create trigger avova_bem_sync_opportunity
after update of status on public.avova_bem_requests
for each row
when (old.status is distinct from new.status)
execute function private.sync_avova_bem_opportunity();

-- Ao assumir uma oportunidade, muda a solicitação para claimed; a atualização
-- acima retira a conta da lista geral de oportunidades.
create or replace function private.claim_avova_bem_opportunity()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_document_path text;
begin
  update public.avova_bem_requests
     set status = 'claimed', updated_at = now()
   where id = new.request_id and status = 'available'
   returning document_path into v_document_path;
  if not found then
    raise exception 'Esta solicitação não está mais disponível.';
  end if;
  insert into public.avova_bem_claim_documents (request_id, helper_id, document_path)
  values (new.request_id, new.helper_id, v_document_path);
  return new;
end;
$;
revoke all on function private.claim_avova_bem_opportunity() from public, anon, authenticated;

drop trigger if exists avova_bem_claim_opportunity on public.avova_bem_claims;
create trigger avova_bem_claim_opportunity
after insert on public.avova_bem_claims
for each row
execute function private.claim_avova_bem_opportunity();

-- O arquivo permanece privado. O solicitante mantém seu acesso original;
-- o voluntário só consegue ler o documento depois de assumir aquela conta.
do $$
begin
  if not exists (
    select 1 from pg_policies
    where schemaname='storage' and tablename='objects'
      and policyname='AVOVA Bem: voluntário consulta conta assumida'
  ) then
    create policy "AVOVA Bem: voluntário consulta conta assumida"
      on storage.objects for select to authenticated
      using (
        bucket_id = 'avova-bem-private'
        and exists (
          select 1 from public.avova_bem_claims c
          where c.request_id::text = (storage.foldername(name))[2]
            and c.helper_id = (select auth.uid())
            and c.status = 'active'
        )
      );
  end if;
end $$;
