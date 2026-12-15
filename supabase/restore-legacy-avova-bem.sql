-- AVOVA GLOBAL — restauração idempotente do backend antigo.
-- Execute no SQL Editor do projeto bfuvuwgeedxnbgatbbbl APÓS confirmar que o projeto está saudável.
-- Mantém o bucket de documentos privado e não apaga usuários nem solicitações.
-- Inclui o setup atual do AVOVA Bem, a tabela de participações e a política final de confirmação de pagamento.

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


-- AVOVA GLOBAL — restauração idempotente no projeto antigo bfuvuwgeedxnbgatbbbl.
-- Este arquivo NÃO deve ser executado em outro projeto. Mantém solicitações e usuários existentes.
-- O bucket avova-bem-private permanece privado.


-- ===== supabase/migrations/20261210010000_avova_bem_private_requests.sql =====
-- AVOVA GLOBAL — solicitações privadas do AVOVA Bem.
-- Os documentos das contas permanecem em bucket privado; não há leitura pública.
create table if not exists public.avova_bem_requests (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null check (char_length(trim(city)) between 2 and 100),
  description text check (description is null or char_length(description) <= 1000),
  document_path text not null,
  status text not null default 'pending_review'
    check (status in ('pending_review','available','claimed','paid','rejected','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.avova_bem_requests enable row level security;
revoke all on table public.avova_bem_requests from anon, public;
grant select, insert, update on table public.avova_bem_requests to authenticated;

do $$
begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='avova_bem_requests' and policyname='AVOVA Bem: usuário consulta as próprias solicitações') then
    create policy "AVOVA Bem: usuário consulta as próprias solicitações"
      on public.avova_bem_requests for select to authenticated
      using ((select auth.uid()) = requester_id);
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='avova_bem_requests' and policyname='AVOVA Bem: usuário cria solicitação própria') then
    create policy "AVOVA Bem: usuário cria solicitação própria"
      on public.avova_bem_requests for insert to authenticated
      with check ((select auth.uid()) = requester_id and status = 'pending_review');
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='avova_bem_requests' and policyname='AVOVA Bem: usuário cancela solicitação pendente') then
    create policy "AVOVA Bem: usuário cancela solicitação pendente"
      on public.avova_bem_requests for update to authenticated
      using ((select auth.uid()) = requester_id and status = 'pending_review')
      with check ((select auth.uid()) = requester_id and status in ('pending_review','cancelled'));
  end if;
end $$;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avova-bem-private', 'avova-bem-private', false, 8388608, array['application/pdf','image/jpeg','image/png'])
on conflict (id) do update
set public = false, file_size_limit = 8388608, allowed_mime_types = array['application/pdf','image/jpeg','image/png'];

do $$
begin
  if not exists (select 1 from pg_policies where schemaname='storage' and tablename='objects' and policyname='AVOVA Bem: usuário envia documento próprio') then
    create policy "AVOVA Bem: usuário envia documento próprio"
      on storage.objects for insert to authenticated
      with check (bucket_id = 'avova-bem-private' and (storage.foldername(name))[1] = (select auth.uid()::text));
  end if;
  if not exists (select 1 from pg_policies where schemaname='storage' and tablename='objects' and policyname='AVOVA Bem: usuário consulta documento próprio') then
    create policy "AVOVA Bem: usuário consulta documento próprio"
      on storage.objects for select to authenticated
      using (bucket_id = 'avova-bem-private' and (storage.foldername(name))[1] = (select auth.uid()::text));
  end if;
  if not exists (select 1 from pg_policies where schemaname='storage' and tablename='objects' and policyname='AVOVA Bem: usuário exclui documento próprio') then
    create policy "AVOVA Bem: usuário exclui documento próprio"
      on storage.objects for delete to authenticated
      using (bucket_id = 'avova-bem-private' and (storage.foldername(name))[1] = (select auth.uid()::text));
  end if;
end $$;



-- ===== supabase/migrations/20261213010000_avova_bem_volunteer_registration.sql =====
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



-- ===== supabase/migrations/20261213020000_avova_bem_volunteer_claims.sql =====
-- AVOVA GLOBAL — disponibilização e reserva segura de contas por voluntários aprovados.
-- Não altera nem remove solicitações existentes.
alter table public.avova_bem_requests
  add column if not exists claimed_by uuid references auth.users(id) on delete set null,
  add column if not exists claimed_at timestamptz,
  add column if not exists payment_reference text,
  add column if not exists payment_proof_path text,
  add column if not exists paid_at timestamptz;

create index if not exists avova_bem_requests_available_idx
  on public.avova_bem_requests (created_at)
  where status = 'available';
create index if not exists avova_bem_requests_claimed_by_idx
  on public.avova_bem_requests (claimed_by, created_at desc)
  where claimed_by is not null;

-- Voluntários aprovados podem ver apenas oportunidades liberadas e as que assumiram.
drop policy if exists "AVOVA Bem: voluntário vê oportunidades liberadas" on public.avova_bem_requests;
create policy "AVOVA Bem: voluntário vê oportunidades liberadas"
  on public.avova_bem_requests for select to authenticated
  using (
    (status = 'available' and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    ))
    or claimed_by = (select auth.uid())
  );

-- Reserva atômica: só um voluntário aprovado consegue assumir cada conta.
drop policy if exists "AVOVA Bem: voluntário assume oportunidade disponível" on public.avova_bem_requests;
create policy "AVOVA Bem: voluntário assume oportunidade disponível"
  on public.avova_bem_requests for update to authenticated
  using (
    status = 'available' and claimed_by is null
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  )
  with check (
    status = 'claimed' and claimed_by = (select auth.uid())
    and claimed_at is not null
  );

-- Administradores identificados por app_metadata podem liberar pedidos após análise.
drop policy if exists "AVOVA Bem: administrador gerencia solicitações" on public.avova_bem_requests;
create policy "AVOVA Bem: administrador gerencia solicitações"
  on public.avova_bem_requests for all to authenticated
  using ((select auth.jwt()->'app_metadata'->>'role') = 'admin')
  with check ((select auth.jwt()->'app_metadata'->>'role') = 'admin');

grant select on public.avova_bem_requests to authenticated;
revoke update on public.avova_bem_requests from authenticated;
grant update (status, updated_at, claimed_by, claimed_at, payment_reference, payment_proof_path, paid_at)
  on public.avova_bem_requests to authenticated;

-- O documento continua privado. O voluntário só o lê depois de assumir aquela conta.
drop policy if exists "AVOVA Bem: voluntário lê documento da conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário lê documento da conta assumida"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and exists (
      select 1 from public.avova_bem_requests r
      where r.document_path = storage.objects.name
        and r.claimed_by = (select auth.uid())
        and r.status in ('claimed','paid')
    )
  );

-- Apenas o voluntário responsável pode consultar os próprios dados de acompanhamento.



-- ===== supabase/migrations/20261213030000_avova_bem_payment_confirmation.sql =====
-- AVOVA Bem: permite ao voluntário responsável informar que concluiu o pagamento.
-- O pagamento continua sendo feito diretamente à concessionária.
drop policy if exists "AVOVA Bem: voluntário assume oportunidade disponível" on public.avova_bem_requests;
create policy "AVOVA Bem: voluntário assume oportunidade disponível"
  on public.avova_bem_requests for update to authenticated
  using (
    status = 'available' and claimed_by is null
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  )
  with check (
    status = 'claimed' and claimed_by = (select auth.uid())
    and claimed_at is not null
  );

-- Remover a policy permissiva antiga: políticas RLS permissivas são combinadas por OR.
-- A confirmação só pode ser feita por voluntário ainda aprovado e responsável pela conta.
drop policy if exists "AVOVA Bem: voluntário informa pagamento da própria conta" on public.avova_bem_requests;
drop policy if exists "AVOVA Bem: voluntário confirma pagamento da própria conta" on public.avova_bem_requests;
create policy "AVOVA Bem: voluntário confirma pagamento da própria conta"
  on public.avova_bem_requests
  for update
  to authenticated
  using (
    status = 'claimed'
    and claimed_by = (select auth.uid())
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  )
  with check (
    status = 'paid'
    and claimed_by = (select auth.uid())
    and paid_at is not null
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

grant update (status, updated_at, paid_at) on public.avova_bem_requests to authenticated;



-- Administradores também precisam abrir os documentos privados para revisar as solicitações.
drop policy if exists "AVOVA Bem: administrador lê documentos privados" on storage.objects;
create policy "AVOVA Bem: administrador lê documentos privados"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and (select auth.jwt()->'app_metadata'->>'role') = 'admin'
  );


-- AVOVA GLOBAL — permitir que o voluntário responsável confirme o pagamento da conta que assumiu.
-- Corrige o fluxo claimed -> paid sem permitir que outro voluntário altere a conta.
drop policy if exists "AVOVA Bem: voluntário confirma pagamento da própria conta" on public.avova_bem_requests;

create policy "AVOVA Bem: voluntário confirma pagamento da própria conta"
  on public.avova_bem_requests
  for update
  to authenticated
  using (
    status = 'claimed'
    and claimed_by = (select auth.uid())
    and exists (
      select 1
      from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid())
        and v.status = 'approved'
    )
  )
  with check (
    status = 'paid'
    and claimed_by = (select auth.uid())
    and paid_at is not null
    and exists (
      select 1
      from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid())
        and v.status = 'approved'
    )
  );


-- ===== Proteção de transições (migração 20261215010000) =====
-- AVOVA GLOBAL — proteção definitiva das transições do AVOVA Bem.
-- As políticas RLS permissivas são combinadas por OR. Este trigger valida a transição
-- completa no banco e impede alteração de campos fora do fluxo autorizado.
-- Não apaga nem modifica registros existentes.

create or replace function public.avova_bem_guard_request_update()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  v_uid uuid := auth.uid();
  v_admin boolean := coalesce(auth.jwt()->'app_metadata'->>'role' = 'admin', false);
  v_approved boolean := false;
begin
  -- Operações administrativas feitas pelo SQL Editor/serviço de manutenção.
  if current_user in ('postgres', 'service_role', 'supabase_admin') then
    return new;
  end if;

  if v_uid is null then
    raise exception 'Sessão AVOVA inválida.';
  end if;

  if v_admin then
    if old.status = 'pending_review'
       and new.status in ('available', 'rejected')
       and (to_jsonb(new) - array['status','updated_at'])
           is not distinct from
           (to_jsonb(old) - array['status','updated_at']) then
      return new;
    end if;
    raise exception 'Administrador só pode liberar ou rejeitar solicitações pendentes.';
  end if;

  if old.requester_id = v_uid
     and old.status = 'pending_review'
     and new.status = 'cancelled'
     and (to_jsonb(new) - array['status','updated_at'])
         is not distinct from
         (to_jsonb(old) - array['status','updated_at']) then
    return new;
  end if;

  select exists (
    select 1 from public.avova_bem_volunteers v
    where v.user_id = v_uid and v.status = 'approved'
  ) into v_approved;

  if v_approved
     and old.status = 'available'
     and old.claimed_by is null
     and new.status = 'claimed'
     and new.claimed_by = v_uid
     and new.claimed_at is not null
     and new.paid_at is null
     and (to_jsonb(new) - array['status','claimed_by','claimed_at','updated_at'])
         is not distinct from
         (to_jsonb(old) - array['status','claimed_by','claimed_at','updated_at']) then
    return new;
  end if;

  if v_approved
     and old.status = 'claimed'
     and old.claimed_by = v_uid
     and new.status = 'paid'
     and new.claimed_by = v_uid
     and new.paid_at is not null
     and (to_jsonb(new) - array['status','paid_at','updated_at'])
         is not distinct from
         (to_jsonb(old) - array['status','paid_at','updated_at']) then
    return new;
  end if;

  raise exception 'Alteração não permitida para esta solicitação.';
end;
$$;

drop trigger if exists avova_bem_guard_request_update
  on public.avova_bem_requests;
create trigger avova_bem_guard_request_update
before update on public.avova_bem_requests
for each row execute function public.avova_bem_guard_request_update();


create or replace function public.avova_bem_guard_volunteer_update()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  v_admin boolean := coalesce(auth.jwt()->'app_metadata'->>'role' = 'admin', false);
begin
  if current_user in ('postgres', 'service_role', 'supabase_admin') then
    return new;
  end if;

  if v_admin
     and old.status in ('pending_review','approved','paused')
     and new.status in ('approved','paused')
     and old.status is distinct from new.status
     and (to_jsonb(new) - array['status','updated_at'])
         is not distinct from
         (to_jsonb(old) - array['status','updated_at']) then
    return new;
  end if;

  raise exception 'Somente a administração AVOVA pode alterar o status do voluntário.';
end;
$$;

drop trigger if exists avova_bem_guard_volunteer_update
  on public.avova_bem_volunteers;
create trigger avova_bem_guard_volunteer_update
before update on public.avova_bem_volunteers
for each row execute function public.avova_bem_guard_volunteer_update();

-- As funções não são endpoints públicos; só são executadas pelos triggers.
revoke all on function public.avova_bem_guard_request_update() from public, anon, authenticated;
revoke all on function public.avova_bem_guard_volunteer_update() from public, anon, authenticated;
