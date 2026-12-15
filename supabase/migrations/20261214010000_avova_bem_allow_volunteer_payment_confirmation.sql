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
