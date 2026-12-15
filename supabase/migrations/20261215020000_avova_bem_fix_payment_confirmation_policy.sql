-- AVOVA Bem: corrigir a autorização da confirmação de pagamento da conta assumida.
-- A aprovação do voluntário e a transição segura são verificadas pelo trigger
-- avova_bem_guard_request_update(); a política RLS limita a linha ao responsável.

drop policy if exists "AVOVA Bem: voluntário confirma pagamento da própria conta"
  on public.avova_bem_requests;
drop policy if exists "AVOVA Bem: voluntário confirma pagamento da conta assumida"
  on public.avova_bem_requests;

create policy "AVOVA Bem: voluntário confirma pagamento da conta assumida"
  on public.avova_bem_requests
  for update
  to authenticated
  using (
    status = 'claimed'
    and claimed_by = (select auth.uid())
  )
  with check (
    status = 'paid'
    and claimed_by = (select auth.uid())
    and paid_at is not null
  );

grant select on public.avova_bem_requests to authenticated;
grant update (status, updated_at, paid_at)
  on public.avova_bem_requests to authenticated;
