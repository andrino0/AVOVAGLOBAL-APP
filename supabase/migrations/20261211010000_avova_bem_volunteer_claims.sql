-- AVOVA GLOBAL — fluxo seguro de ajuda com contas (não aplicado automaticamente).
-- Pré-requisito: public.avova_bem_requests e bucket privado avova-bem-private já existem.
-- Administradores: auth.users.app_metadata.avova_role = 'admin' (nunca user_metadata).
-- Todas as operações que mudam estado são transacionais e chamadas por RPC autenticada.

create schema if not exists private;
create schema if not exists avova_bem_private;
revoke all on schema avova_bem_private from public, anon, authenticated;

-- Caminho do documento: exatamente requester_id/request_id/arquivo.ext.
-- Falha fechada se já existir uma constraint de mesmo nome para revisão manual.
do $constraint$
begin
  if exists (
    select 1 from pg_catalog.pg_constraint
    where conrelid = 'public.avova_bem_requests'::regclass
      and conname = 'avova_bem_document_path_owner_check'
  ) then
    raise exception 'A constraint avova_bem_document_path_owner_check já existe; confira sua definição antes de prosseguir.';
  end if;
  alter table public.avova_bem_requests
    add constraint avova_bem_document_path_owner_check
    check (
      document_path is not null
      and array_length(string_to_array(document_path, '/'), 1) = 3
      and split_part(document_path, '/', 1) = requester_id::text
      and split_part(document_path, '/', 2) = id::text
      and split_part(document_path, '/', 3)
        ~* '^[A-Za-z0-9][A-Za-z0-9_-]*\.(pdf|jpe?g|png)
create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status in ('approved','suspended')
                    then existing.status else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status in ('approved','suspended') then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
        v_current_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if p_user_id is null or p_approved is null then
    raise exception 'Informe o voluntário e a decisão administrativa.';
  end if;
  select v.status into v_current_status
    from public.avova_bem_volunteers v
   where v.user_id=p_user_id
   for update;
  if not p_approved and exists (
    select 1 from public.avova_bem_assignments a
    where a.volunteer_id=p_user_id and a.status='active'
  ) then
    raise exception 'Libere ou conclua as atribuições ativas antes de suspender este voluntário.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_request_id::text, 0));
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or array_length(string_to_array(r.document_path, '/'), 1) <> 3
     or split_part(r.document_path, '/', 3)
        !~* '^[A-Za-z0-9][A-Za-z0-9_-]*\.(pdf|jpe?g|png)       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
        v_volunteer_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  select v.status into v_volunteer_status
    from public.avova_bem_volunteers v
   where v.user_id=auth.uid()
   for share;
  if v_volunteer_status is distinct from 'approved' then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_request_id::text, 0));
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or array_length(string_to_array(v_req.document_path, '/'), 1) <> 3
     or split_part(v_req.document_path, '/', 3)
        !~* '^[A-Za-z0-9][A-Za-z0-9_-]*\.(pdf|jpe?g|png)                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
        v_volunteer_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  select v.status into v_volunteer_status
    from public.avova_bem_volunteers v
   where v.user_id=auth.uid()
   for share;
  if v_volunteer_status is distinct from 'approved' then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_request_id::text, 0));
  perform pg_advisory_xact_lock(hashtextextended(p_request_id::text, 0));
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_op public.avova_bem_opportunities%rowtype;
        v_request_id uuid;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if p_confirm is null then raise exception 'Informe se o pagamento foi confirmado ou recusado.'; end if;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  select p.request_id into v_request_id
    from public.avova_bem_payments p where p.id=p_payment_id;
  if not found then raise exception 'Pagamento não encontrado ou já analisado.'; end if;
  perform pg_advisory_xact_lock(hashtextextended(v_request_id::text, 0));
  select * into v_request from public.avova_bem_requests
   where id=v_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A solicitação não está mais na etapa de pagamento.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=v_request_id for update;
  if not found or v_op.status <> 'claimed' then
    raise exception 'A oportunidade não está mais na etapa de pagamento.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=v_request_id and status='active' for update;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' or v_payment.request_id <> v_request_id then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request_id uuid;
        v_request public.avova_bem_requests%rowtype;
        v_op public.avova_bem_opportunities%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select a.request_id into v_request_id
    from public.avova_bem_assignments a where a.id=p_assignment_id;
  if not found then raise exception 'Atribuição não encontrada ou não está ativa.'; end if;
  perform pg_advisory_xact_lock(hashtextextended(v_request_id::text, 0));
  select * into v_request from public.avova_bem_requests where id=v_request_id for update;
  select * into v_op from public.avova_bem_opportunities where request_id=v_request_id for update;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active'
     or v_request.id is null or v_request.status <> 'claimed'
     or v_op.request_id is null or v_op.status <> 'claimed' then
    raise exception 'Atribuição ou solicitação não está mais ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text
    and array_length(string_to_array(r.document_path, '/'), 1)=3
    and split_part(r.document_path, '/', 3)
      ~* '^[A-Za-z0-9][A-Za-z0-9_-]*\.(pdf|jpe?g|png)  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
      and array_length(string_to_array(p_object_name, '/'), 1)=3
      and split_part(p_object_name, '/', 3)
        ~* '^[A-Za-z0-9][A-Za-z0-9_-]*\.(pdf|jpe?g|png)  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';
;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';
;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';

    ) not valid;
  alter table public.avova_bem_requests
    validate constraint avova_bem_document_path_owner_check;
end;
$constraint$;

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','suspended')),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status = 'approved' and approved_by is not null and approved_at is not null)
      or status <> 'approved')
);
alter table public.avova_bem_volunteers enable row level security;
revoke all on public.avova_bem_volunteers from public, anon, authenticated;
grant select on public.avova_bem_volunteers to authenticated;
create policy "AVOVA Bem: voluntário consulta seu próprio cadastro"
  on public.avova_bem_volunteers for select to authenticated
  using (user_id = (select auth.uid()));
create policy "AVOVA Bem: administração consulta voluntários"
  on public.avova_bem_volunteers for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

create table public.avova_bem_opportunities (
  request_id uuid primary key references public.avova_bem_requests(id) on delete cascade,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null,
  status text not null default 'available' check (status in ('available','claimed','paid')),
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.avova_bem_opportunities enable row level security;
revoke all on public.avova_bem_opportunities from public, anon, authenticated;
grant select (request_id, utility_type, amount, due_date, city, status, approved_at, created_at)
  on public.avova_bem_opportunities to authenticated;
create policy "AVOVA Bem: somente voluntários aprovados veem oportunidades"
  on public.avova_bem_opportunities for select to authenticated
  using (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  );

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  volunteer_id uuid not null references auth.users(id),
  status text not null default 'active' check (status in ('active','released','completed')),
  assigned_at timestamptz not null default now(),
  ended_at timestamptz,
  ended_by uuid references auth.users(id),
  end_reason text
);
create unique index avova_bem_one_active_assignment_per_request
  on public.avova_bem_assignments(request_id) where status = 'active';
alter table public.avova_bem_assignments enable row level security;
revoke all on public.avova_bem_assignments from public, anon, authenticated;
grant select on public.avova_bem_assignments to authenticated;
create policy "AVOVA Bem: partes consultam sua atribuição"
  on public.avova_bem_assignments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id),
  assignment_id uuid not null references public.avova_bem_assignments(id),
  volunteer_id uuid not null references auth.users(id),
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_method text not null default 'direct_to_provider'
    check (payment_method = 'direct_to_provider'),
  receipt_reference text,
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  reported_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  review_note text
);
create unique index avova_bem_one_pending_payment_per_assignment
  on public.avova_bem_payments(assignment_id) where status = 'pending_confirmation';
alter table public.avova_bem_payments enable row level security;
revoke all on public.avova_bem_payments from public, anon, authenticated;
grant select on public.avova_bem_payments to authenticated;
create policy "AVOVA Bem: partes consultam registros de pagamento"
  on public.avova_bem_payments for select to authenticated
  using (
    volunteer_id = (select auth.uid())
    or exists (
      select 1 from public.avova_bem_requests r
      where r.id = request_id and r.requester_id = (select auth.uid())
    )
    or (select auth.jwt())->'app_metadata'->>'avova_role' = 'admin'
  );

create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  event_type text not null,
  request_id uuid references public.avova_bem_requests(id),
  assignment_id uuid references public.avova_bem_assignments(id),
  payment_id uuid references public.avova_bem_payments(id),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.avova_bem_audit_events enable row level security;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;
grant select on public.avova_bem_audit_events to authenticated;
create policy "AVOVA Bem: somente administração consulta auditoria"
  on public.avova_bem_audit_events for select to authenticated
  using ((select auth.jwt())->'app_metadata'->>'avova_role' = 'admin');

-- O próprio usuário pode pedir entrada na lista de voluntários; não ganha acesso até aprovação.
create or replace function public.request_avova_bem_volunteer_access()
returns text
language plpgsql security definer
set search_path = ''
as $request$
declare v_status text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  insert into public.avova_bem_volunteers as existing(user_id,status,updated_at)
  values (auth.uid(),'pending',now())
  on conflict (user_id) do update
    set status=case when existing.status='approved'
                    then 'approved' else 'pending' end,
        approved_by=case when existing.status='approved' then existing.approved_by else null end,
        approved_at=case when existing.status='approved' then existing.approved_at else null end,
        notes=case when existing.status='approved' then existing.notes else null end,
        updated_at=now()
  returning status into v_status;
  insert into public.avova_bem_audit_events(actor_id,event_type)
  values (auth.uid(),'volunteer_access_requested');
  return v_status;
end;
$request$;
revoke all on function public.request_avova_bem_volunteer_access() from public, anon;
grant execute on function public.request_avova_bem_volunteer_access() to authenticated;

-- Cadastro/aprovação de voluntário. Somente admin altera o estado.
create or replace function public.admin_set_avova_bem_volunteer(
  p_user_id uuid, p_approved boolean, p_notes text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_status text;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  v_status := case when p_approved then 'approved' else 'suspended' end;
  insert into public.avova_bem_volunteers(user_id,status,approved_by,approved_at,notes,updated_at)
  values (p_user_id,v_status,case when p_approved then auth.uid() end,
          case when p_approved then now() end,left(p_notes,1000),now())
  on conflict (user_id) do update
    set status=excluded.status, approved_by=excluded.approved_by,
        approved_at=excluded.approved_at, notes=excluded.notes, updated_at=now();
  insert into public.avova_bem_audit_events(actor_id,event_type,details)
  values (auth.uid(),case when p_approved then 'volunteer_approved' else 'volunteer_suspended' end,
          jsonb_build_object('volunteer_id',p_user_id,'notes',left(p_notes,1000)));
end;
$$;
revoke all on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) from public, anon;
grant execute on function public.admin_set_avova_bem_volunteer(uuid,boolean,text) to authenticated;

-- Publica uma solicitação somente após análise humana. Confere caminho e arquivo privado.
create or replace function public.admin_publish_avova_bem_request(p_request_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare r public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into r from public.avova_bem_requests where id=p_request_id for update;
  if not found or r.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  if r.document_path is null
     or split_part(r.document_path,'/',1) <> r.requester_id::text
     or split_part(r.document_path,'/',2) <> r.id::text
     or not exists (
       select 1 from storage.objects o
       where o.bucket_id='avova-bem-private' and o.name=r.document_path
     ) then
    raise exception 'Documento ausente ou caminho inválido; solicitação não publicada.';
  end if;
  insert into public.avova_bem_opportunities
    (request_id,utility_type,amount,due_date,city,status,approved_by,approved_at)
  values (r.id,r.utility_type,r.amount,r.due_date,r.city,'available',auth.uid(),now());
  update public.avova_bem_requests set status='available',updated_at=now() where id=r.id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_published',r.id,jsonb_build_object('amount',r.amount,'utility_type',r.utility_type));
end;
$$;
revoke all on function public.admin_publish_avova_bem_request(uuid) from public, anon;
grant execute on function public.admin_publish_avova_bem_request(uuid) to authenticated;

-- Reserva atômica: bloqueia a oportunidade, valida voluntário e documento, cria atribuição
-- e altera os estados na mesma transação. Não há INSERT direto permitido nas tabelas.
create or replace function public.claim_avova_bem_request(p_request_id uuid)
returns table (assignment_id uuid)
language plpgsql security definer
set search_path = ''
as $$
declare v_op public.avova_bem_opportunities%rowtype;
        v_req public.avova_bem_requests%rowtype;
        v_assignment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário ainda não foi aprovado.';
  end if;
  select * into v_op from public.avova_bem_opportunities
   where request_id=p_request_id for update;
  if not found or v_op.status <> 'available' then
    raise exception 'Esta conta não está mais disponível.';
  end if;
  select * into v_req from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_req.status <> 'available'
     or v_req.document_path is null
     or split_part(v_req.document_path,'/',1) <> v_req.requester_id::text
     or split_part(v_req.document_path,'/',2) <> v_req.id::text
     or not exists (select 1 from storage.objects o
                    where o.bucket_id='avova-bem-private' and o.name=v_req.document_path) then
    raise exception 'A solicitação ou o documento não está disponível para liberação.';
  end if;
  insert into public.avova_bem_assignments(request_id,volunteer_id,status)
  values (p_request_id,auth.uid(),'active') returning id into v_assignment;
  update public.avova_bem_requests set status='claimed',updated_at=now() where id=p_request_id;
  update public.avova_bem_opportunities set status='claimed',updated_at=now() where request_id=p_request_id;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id)
  values (auth.uid(),'request_claimed',p_request_id,v_assignment);
  return query select v_assignment;
end;
$$;
revoke all on function public.claim_avova_bem_request(uuid) from public, anon;
grant execute on function public.claim_avova_bem_request(uuid) to authenticated;

-- Voluntário registra o pagamento realizado diretamente à concessionária.
-- O valor precisa corresponder ao valor aprovado; a situação só muda após confirmação admin.
create or replace function public.report_avova_bem_payment(
  p_request_id uuid, p_paid_amount numeric, p_paid_at timestamptz,
  p_receipt_reference text default null
) returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
        v_payment uuid;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where request_id=p_request_id and volunteer_id=auth.uid() and status='active'
   for update;
  if not found then raise exception 'Você não possui uma atribuição ativa para esta conta.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'claimed' then
    raise exception 'A conta não está na etapa de pagamento.';
  end if;
  if p_paid_amount is null or p_paid_amount <= 0 or p_paid_amount <> v_request.amount then
    raise exception 'O valor informado precisa ser igual ao valor aprovado da conta.';
  end if;
  if p_paid_at is null or p_paid_at > now() + interval '5 minutes' then
    raise exception 'Informe uma data e hora de pagamento válidas.';
  end if;
  insert into public.avova_bem_payments
    (request_id,assignment_id,volunteer_id,paid_amount,paid_at,payment_method,receipt_reference)
  values (p_request_id,v_assignment.id,auth.uid(),p_paid_amount,p_paid_at,
          'direct_to_provider',nullif(left(trim(p_receipt_reference),120),''))
  returning id into v_payment;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id)
  values (auth.uid(),'payment_reported',p_request_id,v_assignment.id,v_payment);
  return v_payment;
end;
$$;
revoke all on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) from public, anon;
grant execute on function public.report_avova_bem_payment(uuid,numeric,timestamptz,text) to authenticated;

-- Confirmação administrativa fecha pagamento, atribuição, solicitação e oportunidade atomicamente.
create or replace function public.admin_confirm_avova_bem_payment(
  p_payment_id uuid, p_confirm boolean, p_review_note text default null
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_payment public.avova_bem_payments%rowtype;
        v_assignment public.avova_bem_assignments%rowtype;
        v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  select * into v_payment from public.avova_bem_payments where id=p_payment_id for update;
  if not found or v_payment.status <> 'pending_confirmation' then
    raise exception 'Pagamento não encontrado ou já analisado.';
  end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=v_payment.assignment_id for update;
  select * into v_request from public.avova_bem_requests
   where id=v_payment.request_id for update;
  if v_assignment.id is null or v_request.id is null
     or v_assignment.status <> 'active' or v_request.status <> 'claimed'
     or v_assignment.volunteer_id <> v_payment.volunteer_id
     or v_assignment.request_id <> v_payment.request_id
     or v_payment.paid_amount <> v_request.amount then
    raise exception 'Os registros não correspondem a uma atribuição ativa válida.';
  end if;
  update public.avova_bem_payments
    set status=case when p_confirm then 'confirmed' else 'rejected' end,
        reviewed_at=now(),reviewed_by=auth.uid(),review_note=left(p_review_note,1000)
    where id=p_payment_id;
  if not p_confirm and nullif(trim(p_review_note),'') is null then
    raise exception 'Informe o motivo para não confirmar o pagamento.';
  end if;
  if p_confirm then
    update public.avova_bem_assignments set status='completed',ended_at=now(),
      ended_by=auth.uid(),end_reason='payment_confirmed' where id=v_assignment.id and status='active';
    if not found then raise exception 'Não foi possível concluir a atribuição.'; end if;
    update public.avova_bem_requests set status='paid',updated_at=now()
      where id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a solicitação.'; end if;
    update public.avova_bem_opportunities set status='paid',updated_at=now()
      where request_id=v_request.id and status='claimed';
    if not found then raise exception 'Não foi possível atualizar a oportunidade.'; end if;
  end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,payment_id,details)
  values (auth.uid(),case when p_confirm then 'payment_confirmed' else 'payment_rejected' end,
          v_request.id,v_assignment.id,p_payment_id,jsonb_build_object('note',left(p_review_note,1000)));
end;
$$;
revoke all on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) from public, anon;
grant execute on function public.admin_confirm_avova_bem_payment(uuid,boolean,text) to authenticated;

-- Liberação administrativa de uma atribuição, mantendo histórico e reabrindo a conta.
create or replace function public.admin_release_avova_bem_assignment(
  p_assignment_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $$
declare v_assignment public.avova_bem_assignments%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da liberação.'; end if;
  select * into v_assignment from public.avova_bem_assignments
   where id=p_assignment_id for update;
  if not found or v_assignment.status <> 'active' then
    raise exception 'Atribuição não encontrada ou não está ativa.';
  end if;
  if exists (select 1 from public.avova_bem_payments p
             where p.assignment_id=v_assignment.id and p.status='pending_confirmation') then
    raise exception 'Analise o pagamento pendente antes de liberar a atribuição.';
  end if;
  update public.avova_bem_assignments set status='released',ended_at=now(),
    ended_by=auth.uid(),end_reason=left(p_reason,500)
   where id=v_assignment.id and status='active';
  if not found then raise exception 'A atribuição já foi encerrada.'; end if;
  update public.avova_bem_requests set status='available',updated_at=now()
   where id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A solicitação não pode ser reaberta; operação cancelada.'; end if;
  update public.avova_bem_opportunities set status='available',updated_at=now()
   where request_id=v_assignment.request_id and status='claimed';
  if not found then raise exception 'A oportunidade não pode ser reaberta; operação cancelada.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,assignment_id,details)
  values (auth.uid(),'assignment_released',v_assignment.request_id,v_assignment.id,
          jsonb_build_object('reason',left(p_reason,500)));
end;
$$;
revoke all on function public.admin_release_avova_bem_assignment(uuid,text) from public, anon;
grant execute on function public.admin_release_avova_bem_assignment(uuid,text) to authenticated;

-- Consulta limitada às atribuições ativas do próprio voluntário.
create or replace function public.get_my_active_avova_bem_assignments()
returns table (
  assignment_id uuid, request_id uuid, utility_type text, amount numeric,
  due_date date, city text, assigned_at timestamptz, pending_payment boolean
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  return query
    select a.id,r.id,r.utility_type,r.amount,r.due_date,r.city,a.assigned_at,
      exists (select 1 from public.avova_bem_payments p
              where p.assignment_id=a.id and p.status='pending_confirmation')
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid() and a.status='active' and r.status='claimed'
    order by a.assigned_at desc;
end;
$function$;
revoke all on function public.get_my_active_avova_bem_assignments() from public, anon;
grant execute on function public.get_my_active_avova_bem_assignments() to authenticated;

-- O caminho privado só é devolvido ao voluntário aprovado que mantém a atribuição ativa.
create or replace function public.get_my_avova_bem_document_path(p_request_id uuid)
returns text
language plpgsql security definer
set search_path = ''
as $function$
declare v_path text;
begin
  if auth.uid() is null then raise exception 'Entre na sua conta AVOVA.'; end if;
  if not exists (select 1 from public.avova_bem_volunteers v
                 where v.user_id=auth.uid() and v.status='approved') then
    raise exception 'Seu cadastro de voluntário não está aprovado.';
  end if;
  select r.document_path into v_path
  from public.avova_bem_requests r
  join public.avova_bem_assignments a on a.request_id=r.id
  where r.id=p_request_id and r.status='claimed'
    and a.volunteer_id=auth.uid() and a.status='active'
    and split_part(r.document_path,'/',1)=r.requester_id::text
    and split_part(r.document_path,'/',2)=r.id::text;
  if v_path is null then raise exception 'Documento indisponível para esta atribuição.'; end if;
  return v_path;
end;
$function$;
revoke all on function public.get_my_avova_bem_document_path(uuid) from public, anon;
grant execute on function public.get_my_avova_bem_document_path(uuid) to authenticated;

-- Helper privado: consulta dados protegidos sem depender das políticas RLS da tabela
-- do solicitante. O schema dedicado não é exposto pela Data API.
grant usage on schema avova_bem_private to authenticated;
create or replace function avova_bem_private.can_read_document(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $secure$
  select exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_volunteers v on v.user_id=a.volunteer_id
    join public.avova_bem_requests r on r.id=a.request_id
    where a.volunteer_id=auth.uid()
      and a.status='active'
      and v.status='approved'
      and r.status='claimed'
      and r.document_path=p_object_name
      and split_part(p_object_name,'/',1)=r.requester_id::text
      and split_part(p_object_name,'/',2)=r.id::text
  );
$secure$;
revoke all on function avova_bem_private.can_read_document(text) from public, anon;
grant execute on function avova_bem_private.can_read_document(text) to authenticated;

-- Storage continua privado. A política exige voluntário aprovado, atribuição ativa,
-- solicitação reivindicada e correspondência exata entre caminho e documento.
drop policy if exists "AVOVA Bem: voluntário consulta conta assumida" on storage.objects;
create policy "AVOVA Bem: voluntário aprovado consulta documento da atribuição ativa"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and avova_bem_private.can_read_document(storage.objects.name)
  );

-- Impede que o solicitante remova/substitua o arquivo depois que ele foi enviado
-- para análise; arquivos órfãos (upload sem solicitação) continuam removíveis.
drop policy if exists "AVOVA Bem: usuário exclui documento próprio" on storage.objects;
create policy "AVOVA Bem: usuário exclui somente arquivo ainda não enviado"
  on storage.objects for delete to authenticated
  using (
    bucket_id='avova-bem-private'
    and (storage.foldername(name))[1]=(select auth.uid()::text)
    and not exists (
      select 1 from public.avova_bem_requests r
      where r.document_path=storage.objects.name
        and r.status not in ('cancelled','rejected')
    )
  );

-- A equipe administrativa pode abrir o arquivo para análise, sem tornar o bucket público.
create policy "AVOVA Bem: administração consulta documentos para análise"
  on storage.objects for select to authenticated
  using (
    bucket_id='avova-bem-private'
    and (select auth.jwt())->'app_metadata'->>'avova_role'='admin'
  );

-- Filas administrativas: expõem somente o necessário para revisão interna.
create or replace function public.admin_list_avova_bem_pending_volunteers()
returns table (volunteer_id uuid, volunteer_email text, requested_at timestamptz)
language plpgsql security definer
set search_path = ''
as $admin$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select v.user_id,u.email,v.created_at
    from public.avova_bem_volunteers v
    join auth.users u on u.id=v.user_id
    where v.status='pending'
    order by v.created_at asc;
end;
$admin$;
revoke all on function public.admin_list_avova_bem_pending_volunteers() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_volunteers() to authenticated;

create or replace function public.admin_list_avova_bem_pending_requests()
returns table (
  request_id uuid, utility_type text, amount numeric, due_date date,
  city text, description text, document_path text, created_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select r.id,r.utility_type,r.amount,r.due_date,r.city,r.description,r.document_path,r.created_at
    from public.avova_bem_requests r
    where r.status='pending_review'
    order by r.created_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_requests() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_requests() to authenticated;

create or replace function public.admin_list_avova_bem_pending_payments()
returns table (
  payment_id uuid, request_id uuid, paid_amount numeric, paid_at timestamptz,
  receipt_reference text, volunteer_id uuid, reported_at timestamptz
)
language plpgsql security definer
set search_path = ''
as $function$
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  return query
    select p.id,p.request_id,p.paid_amount,p.paid_at,p.receipt_reference,p.volunteer_id,p.reported_at
    from public.avova_bem_payments p
    where p.status='pending_confirmation'
    order by p.reported_at asc;
end;
$function$;
revoke all on function public.admin_list_avova_bem_pending_payments() from public, anon;
grant execute on function public.admin_list_avova_bem_pending_payments() to authenticated;

create or replace function public.admin_reject_avova_bem_request(
  p_request_id uuid, p_reason text
) returns void
language plpgsql security definer
set search_path = ''
as $function$
declare v_request public.avova_bem_requests%rowtype;
begin
  if auth.uid() is null or (auth.jwt()->'app_metadata'->>'avova_role') is distinct from 'admin' then
    raise exception 'Ação restrita à administração.';
  end if;
  if nullif(trim(p_reason),'') is null then raise exception 'Informe o motivo da recusa.'; end if;
  select * into v_request from public.avova_bem_requests
   where id=p_request_id for update;
  if not found or v_request.status <> 'pending_review' then
    raise exception 'Solicitação não encontrada ou fora da etapa de análise.';
  end if;
  update public.avova_bem_requests set status='rejected',updated_at=now()
   where id=p_request_id and status='pending_review';
  if not found then raise exception 'Não foi possível recusar a solicitação.'; end if;
  insert into public.avova_bem_audit_events(actor_id,event_type,request_id,details)
  values (auth.uid(),'request_rejected',p_request_id,jsonb_build_object('reason',left(p_reason,500)));
end;
$function$;
revoke all on function public.admin_reject_avova_bem_request(uuid,text) from public, anon;
grant execute on function public.admin_reject_avova_bem_request(uuid,text) to authenticated;

comment on table public.avova_bem_volunteers is 'Aprovação administrativa de voluntários AVOVA Bem.';
comment on table public.avova_bem_assignments is 'Histórico de atribuições de contas a voluntários.';
comment on table public.avova_bem_payments is 'Comprovantes/referências de pagamentos diretos, sujeitos à confirmação administrativa.';
comment on table public.avova_bem_audit_events is 'Trilha de auditoria das operações administrativas e solidárias.';
