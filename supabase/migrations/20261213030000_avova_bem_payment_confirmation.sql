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

drop policy if exists "AVOVA Bem: voluntário informa pagamento da própria conta" on public.avova_bem_requests;
create policy "AVOVA Bem: voluntário informa pagamento da própria conta"
  on public.avova_bem_requests for update to authenticated
  using (
    status = 'claimed' and claimed_by = (select auth.uid())
  )
  with check (
    status = 'paid' and claimed_by = (select auth.uid())
    and paid_at is not null
  );

grant update (status, updated_at, paid_at) on public.avova_bem_requests to authenticated;
