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
