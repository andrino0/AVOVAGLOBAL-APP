-- AVOVA Bem: revisão administrativa de solicitações de contas.
-- Somente usuários com role confiável em app_metadata podem consultar e decidir.
-- Os documentos permanecem no bucket privado; o acesso administrativo usa link assinado temporário.
create index if not exists avova_bem_requests_pending_created_idx on public.avova_bem_requests (created_at) where status='pending_review';
drop policy if exists "AVOVA Bem: administração consulta solicitações" on public.avova_bem_requests;
create policy "AVOVA Bem: administração consulta solicitações" on public.avova_bem_requests for select to authenticated using ((select auth.jwt()->'app_metadata'->>'role')='admin');
drop policy if exists "AVOVA Bem: administração decide solicitações" on public.avova_bem_requests;
create policy "AVOVA Bem: administração decide solicitações" on public.avova_bem_requests for update to authenticated
using ((select auth.jwt()->'app_metadata'->>'role')='admin' and status='pending_review')
with check ((select auth.jwt()->'app_metadata'->>'role')='admin' and status in ('available','rejected'));
grant select, update (status,updated_at) on public.avova_bem_requests to authenticated;
comment on policy "AVOVA Bem: administração decide solicitações" on public.avova_bem_requests is 'Administração pode aprovar (available) ou rejeitar (rejected) somente contas pendentes; o trigger avova_bem_guard_request_update valida a transição.';
