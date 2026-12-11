-- AVOVA GLOBAL / AVOVA Bem — rascunho de esquema-base para projeto novo.
-- DESTINO PRETENDIDO: rdhyqcyjrjwnhpwqygwx
-- ATENÇÃO: arquivo de revisão, NÃO aplicar diretamente.
-- Antes de virar migration: gerar arquivo com "supabase migration new avova_bem_core_schema",
-- copiar este conteúdo, testar em PostgreSQL local e revisar no PR.
--
-- Fase 1: tabelas, índices, RLS, bucket privado e políticas mínimas.
-- As operações privilegiadas (publicar, assumir, liberar, reportar/confirmar pagamento,
-- gerar URL assinada para voluntário) serão implementadas em migration separada,
-- após testar esta base e confirmar o modelo operacional.

begin;

create extension if not exists pgcrypto with schema extensions;

-- Perfis públicos mínimos. Autorização administrativa NUNCA fica nesta tabela.
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 120),
  city text check (city is null or char_length(city) between 2 and 100),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending','approved','suspended','rejected')),
  application_note text check (application_note is null or char_length(application_note) <= 1000),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint avova_bem_volunteer_review_consistency
    check ((status = 'pending' and reviewed_at is null) or status <> 'pending')
);

create table public.avova_bem_requests (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete restrict,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null check (char_length(trim(city)) between 2 and 100),
  description text check (description is null or char_length(description) <= 1000),
  status text not null default 'pending_review'
    check (status in ('pending_review','available','claimed','paid','rejected','cancelled')),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  rejection_reason text check (rejection_reason is null or char_length(rejection_reason) <= 1000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint avova_bem_request_review_consistency
    check ((status in ('pending_review','cancelled') and reviewed_at is null)
        or status not in ('pending_review','cancelled'))
);

create table public.avova_bem_documents (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references public.avova_bem_requests(id) on delete cascade,
  requester_id uuid not null references auth.users(id) on delete restrict,
  storage_path text not null unique,
  mime_type text not null check (mime_type in ('application/pdf','image/jpeg','image/png')),
  file_size_bytes bigint not null check (file_size_bytes between 1 and 8388608),
  created_at timestamptz not null default now(),
  constraint avova_bem_document_owner_path_check check (
    storage_path = requester_id::text || '/' || request_id::text || '/' || split_part(storage_path, '/', 3)
    and length(storage_path) - length(replace(storage_path, '/', '')) = 2
    and split_part(storage_path, '/', 3) ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.(pdf|jpg|jpeg|png)$'
  )
);

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id) on delete restrict,
  volunteer_id uuid not null references auth.users(id) on delete restrict,
  status text not null default 'active' check (status in ('active','released','completed')),
  claimed_at timestamptz not null default now(),
  released_at timestamptz,
  created_at timestamptz not null default now(),
  constraint avova_bem_assignment_release_consistency
    check ((status = 'active' and released_at is null) or (status <> 'active' and released_at is not null))
);

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  assignment_id uuid not null unique references public.avova_bem_assignments(id) on delete restrict,
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_reference text check (payment_reference is null or char_length(payment_reference) <= 160),
  volunteer_note text check (volunteer_note is null or char_length(volunteer_note) <= 1000),
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  confirmed_by uuid references auth.users(id) on delete set null,
  confirmed_at timestamptz,
  rejection_reason text check (rejection_reason is null or char_length(rejection_reason) <= 1000),
  created_at timestamptz not null default now(),
  constraint avova_bem_payment_confirmation_consistency check (
    (status = 'pending_confirmation' and confirmed_at is null and confirmed_by is null)
    or (status in ('confirmed','rejected') and confirmed_at is not null and confirmed_by is not null)
  )
);

-- Eventos append-only; escrita será feita apenas por RPCs privilegiadas da próxima fase.
create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id) on delete set null,
  entity_type text not null check (entity_type in ('request','volunteer','assignment','payment','document')),
  entity_id uuid,
  action text not null check (char_length(action) between 2 and 80),
  details jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object'),
  created_at timestamptz not null default now()
);

create index avova_bem_requests_requester_created_idx
  on public.avova_bem_requests (requester_id, created_at desc);
create index avova_bem_requests_available_idx
  on public.avova_bem_requests (created_at desc) where status = 'available';
create index avova_bem_volunteers_status_idx
  on public.avova_bem_volunteers (status);
create unique index avova_bem_one_active_assignment_per_request_idx
  on public.avova_bem_assignments (request_id) where status = 'active';
create unique index avova_bem_one_active_assignment_per_volunteer_idx
  on public.avova_bem_assignments (volunteer_id) where status = 'active';
create index avova_bem_assignments_volunteer_idx
  on public.avova_bem_assignments (volunteer_id, claimed_at desc);
create index avova_bem_payments_status_idx
  on public.avova_bem_payments (status, created_at desc);
create index avova_bem_audit_entity_idx
  on public.avova_bem_audit_events (entity_type, entity_id, created_at desc);

-- updated_at mantido pelo banco, não pelo cliente.
create function public.avova_bem_set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := pg_catalog.now();
  return new;
end;
$$;
revoke all on function public.avova_bem_set_updated_at() from public, anon, authenticated;

create trigger profiles_set_updated_at before update on public.profiles
for each row execute function public.avova_bem_set_updated_at();
create trigger volunteers_set_updated_at before update on public.avova_bem_volunteers
for each row execute function public.avova_bem_set_updated_at();
create trigger requests_set_updated_at before update on public.avova_bem_requests
for each row execute function public.avova_bem_set_updated_at();

-- Cria perfil básico no signup. Nome vem de metadata apenas como dado de exibição,
-- nunca como autorização. A função não pode ser chamada pela API.
create function public.avova_bem_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(nullif(pg_catalog.btrim(new.raw_user_meta_data ->> 'full_name'), ''), ''))
  on conflict (id) do nothing;
  return new;
end;
$$;
revoke all on function public.avova_bem_handle_new_user() from public, anon, authenticated;

create trigger avova_bem_on_auth_user_created
after insert on auth.users
for each row execute function public.avova_bem_handle_new_user();

-- RLS em TODAS as tabelas próprias.
alter table public.profiles enable row level security;
alter table public.avova_bem_volunteers enable row level security;
alter table public.avova_bem_requests enable row level security;
alter table public.avova_bem_documents enable row level security;
alter table public.avova_bem_assignments enable row level security;
alter table public.avova_bem_payments enable row level security;
alter table public.avova_bem_audit_events enable row level security;

-- Negar por padrão; liberar apenas operações explicitamente usadas pelo cliente.
revoke all on all tables in schema public from public, anon, authenticated;
grant select on public.profiles to authenticated;\ngrant update (display_name, city) on public.profiles to authenticated;
grant select on public.avova_bem_volunteers to authenticated;\ngrant insert (user_id, status, application_note) on public.avova_bem_volunteers to authenticated;
grant select on public.avova_bem_requests to authenticated;\ngrant insert (requester_id, utility_type, amount, due_date, city, description, status) on public.avova_bem_requests to authenticated;\ngrant update (status) on public.avova_bem_requests to authenticated;
grant select on public.avova_bem_documents to authenticated;\ngrant insert (request_id, requester_id, storage_path, mime_type, file_size_bytes) on public.avova_bem_documents to authenticated;
grant select on public.avova_bem_assignments to authenticated;
grant select, insert on public.avova_bem_payments to authenticated;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;\ngrant select on public.avova_bem_audit_events to authenticated;

-- Perfil: cada usuário vê e edita somente o próprio perfil.
create policy profiles_select_self on public.profiles
for select to authenticated using ((select auth.uid()) = id);
create policy profiles_update_self on public.profiles
for update to authenticated using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

-- Voluntários: candidatura própria; status e revisão só serão alterados por RPC/admin.
create policy volunteers_select_self_or_admin on public.avova_bem_volunteers
for select to authenticated
using (
  (select auth.uid()) = user_id
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
);
create policy volunteers_insert_self_pending on public.avova_bem_volunteers
for insert to authenticated
with check ((select auth.uid()) = user_id and status = 'pending' and reviewed_at is null);

-- Solicitações: solicitante vê a própria; voluntário aprovado vê somente oportunidades disponíveis.
create policy requests_select_owner_available_volunteer_admin on public.avova_bem_requests
for select to authenticated
using (
  requester_id = (select auth.uid())
  or ((select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin')
  or (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  )
);
create policy requests_insert_owner_pending on public.avova_bem_requests
for insert to authenticated
with check (requester_id = (select auth.uid()) and status = 'pending_review');

-- Solicitante só pode cancelar uma solicitação ainda não analisada.
create policy requests_update_owner_pending_cancel on public.avova_bem_requests
for update to authenticated
using (requester_id = (select auth.uid()) and status = 'pending_review')
with check (requester_id = (select auth.uid()) and status in ('pending_review','cancelled'));

-- Documento: metadados privados; upload só após criar a solicitação pendente.
create policy documents_select_owner_or_admin on public.avova_bem_documents
for select to authenticated
using (
  requester_id = (select auth.uid())
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
);
create policy documents_insert_owner_pending on public.avova_bem_documents
for insert to authenticated
with check (
  requester_id = (select auth.uid())
  and exists (
    select 1 from public.avova_bem_requests r
    where r.id = request_id and r.requester_id = (select auth.uid())
      and r.status = 'pending_review'
  )
);

-- Atribuições: leitura por voluntário participante, solicitante dono e admin.
-- Criação/alteração exclusivamente por RPC transacional na fase 2.
create policy audit_select_admin on public.avova_bem_audit_events\nfor select to authenticated\nusing ((select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin');\n\ncreate policy assignments_select_participants_admin on public.avova_bem_assignments
for select to authenticated
using (
  volunteer_id = (select auth.uid())
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
  or exists (
    select 1 from public.avova_bem_requests r
    where r.id = request_id and r.requester_id = (select auth.uid())
  )
);

-- Pagamentos: voluntário que reportou e admin; solicitante consulta o pagamento da própria solicitação.
create policy payments_select_participants_admin on public.avova_bem_payments
for select to authenticated
using (
  (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
  or exists (
    select 1 from public.avova_bem_assignments a
    where a.id = assignment_id and a.volunteer_id = (select auth.uid())
  )
  or exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id = a.request_id
    where a.id = assignment_id and r.requester_id = (select auth.uid())
  )
);
-- INSERT direto de pagamentos não terá policy: o GRANT será removido abaixo.
revoke insert on public.avova_bem_payments from authenticated;

-- Auditoria: sem acesso direto de clientes; RPCs futuras registram os eventos.
revoke all on public.avova_bem_audit_events from public, anon, authenticated;

-- Bucket privado. O solicitante pode enviar/ler somente o arquivo vinculado à sua solicitação.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'avova-bem-private',
  'avova-bem-private',
  false,
  8388608,
  array['application/pdf','image/jpeg','image/png']
)
on conflict (id) do update set
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

create policy avova_bem_storage_insert_requester_pending
on storage.objects for insert to authenticated
with check (
  bucket_id = 'avova-bem-private'
  and exists (
    select 1 from public.avova_bem_documents d
    join public.avova_bem_requests r on r.id = d.request_id
    where d.storage_path = name
      and d.requester_id = (select auth.uid())
      and r.requester_id = (select auth.uid())
      and r.status = 'pending_review'
  )
);

create policy avova_bem_storage_select_requester_admin
on storage.objects for select to authenticated
using (
  bucket_id = 'avova-bem-private'
  and (
    (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
    or exists (
      select 1 from public.avova_bem_documents d
      where d.storage_path = name and d.requester_id = (select auth.uid())
    )
  )
);

- AVOVA GLOBAL / AVOVA Bem — rascunho de esquema-base para projeto novo.
-- DESTINO PRETENDIDO: rdhyqcyjrjwnhpwqygwx
-- ATENÇÃO: arquivo de revisão, NÃO aplicar diretamente.
-- Antes de virar migration: gerar arquivo com "supabase migration new avova_bem_core_schema",
-- copiar este conteúdo, testar em PostgreSQL local e revisar no PR.
--
-- Fase 1: tabelas, índices, RLS, bucket privado e políticas mínimas.
-- As operações privilegiadas (publicar, assumir, liberar, reportar/confirmar pagamento,
-- gerar URL assinada para voluntário) serão implementadas em migration separada,
-- após testar esta base e confirmar o modelo operacional.

begin;

create extension if not exists pgcrypto with schema extensions;

-- Perfis públicos mínimos. Autorização administrativa NUNCA fica nesta tabela.
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 120),
  city text check (city is null or char_length(city) between 2 and 100),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.avova_bem_volunteers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending','approved','suspended','rejected')),
  application_note text check (application_note is null or char_length(application_note) <= 1000),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint avova_bem_volunteer_review_consistency
    check ((status = 'pending' and reviewed_at is null) or status <> 'pending')
);

create table public.avova_bem_requests (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete restrict,
  utility_type text not null check (utility_type in ('agua','energia')),
  amount numeric(12,2) not null check (amount > 0),
  due_date date not null,
  city text not null check (char_length(trim(city)) between 2 and 100),
  description text check (description is null or char_length(description) <= 1000),
  status text not null default 'pending_review'
    check (status in ('pending_review','available','claimed','paid','rejected','cancelled')),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  rejection_reason text check (rejection_reason is null or char_length(rejection_reason) <= 1000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint avova_bem_request_review_consistency
    check ((status in ('pending_review','cancelled') and reviewed_at is null)
        or status not in ('pending_review','cancelled'))
);

create table public.avova_bem_documents (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references public.avova_bem_requests(id) on delete cascade,
  requester_id uuid not null references auth.users(id) on delete restrict,
  storage_path text not null unique,
  mime_type text not null check (mime_type in ('application/pdf','image/jpeg','image/png')),
  file_size_bytes bigint not null check (file_size_bytes between 1 and 8388608),
  created_at timestamptz not null default now(),
  constraint avova_bem_document_owner_path_check check (
    storage_path = requester_id::text || '/' || request_id::text || '/' || split_part(storage_path, '/', 3)
    and length(storage_path) - length(replace(storage_path, '/', '')) = 2
    and split_part(storage_path, '/', 3) ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.(pdf|jpg|jpeg|png)$'
  )
);

create table public.avova_bem_assignments (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.avova_bem_requests(id) on delete restrict,
  volunteer_id uuid not null references auth.users(id) on delete restrict,
  status text not null default 'active' check (status in ('active','released','completed')),
  claimed_at timestamptz not null default now(),
  released_at timestamptz,
  created_at timestamptz not null default now(),
  constraint avova_bem_assignment_release_consistency
    check ((status = 'active' and released_at is null) or (status <> 'active' and released_at is not null))
);

create table public.avova_bem_payments (
  id uuid primary key default gen_random_uuid(),
  assignment_id uuid not null unique references public.avova_bem_assignments(id) on delete restrict,
  paid_amount numeric(12,2) not null check (paid_amount > 0),
  paid_at timestamptz not null,
  payment_reference text check (payment_reference is null or char_length(payment_reference) <= 160),
  volunteer_note text check (volunteer_note is null or char_length(volunteer_note) <= 1000),
  status text not null default 'pending_confirmation'
    check (status in ('pending_confirmation','confirmed','rejected')),
  confirmed_by uuid references auth.users(id) on delete set null,
  confirmed_at timestamptz,
  rejection_reason text check (rejection_reason is null or char_length(rejection_reason) <= 1000),
  created_at timestamptz not null default now(),
  constraint avova_bem_payment_confirmation_consistency check (
    (status = 'pending_confirmation' and confirmed_at is null and confirmed_by is null)
    or (status in ('confirmed','rejected') and confirmed_at is not null and confirmed_by is not null)
  )
);

-- Eventos append-only; escrita será feita apenas por RPCs privilegiadas da próxima fase.
create table public.avova_bem_audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id) on delete set null,
  entity_type text not null check (entity_type in ('request','volunteer','assignment','payment','document')),
  entity_id uuid,
  action text not null check (char_length(action) between 2 and 80),
  details jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object'),
  created_at timestamptz not null default now()
);

create index avova_bem_requests_requester_created_idx
  on public.avova_bem_requests (requester_id, created_at desc);
create index avova_bem_requests_available_idx
  on public.avova_bem_requests (created_at desc) where status = 'available';
create index avova_bem_volunteers_status_idx
  on public.avova_bem_volunteers (status);
create unique index avova_bem_one_active_assignment_per_request_idx
  on public.avova_bem_assignments (request_id) where status = 'active';
create unique index avova_bem_one_active_assignment_per_volunteer_idx
  on public.avova_bem_assignments (volunteer_id) where status = 'active';
create index avova_bem_assignments_volunteer_idx
  on public.avova_bem_assignments (volunteer_id, claimed_at desc);
create index avova_bem_payments_status_idx
  on public.avova_bem_payments (status, created_at desc);
create index avova_bem_audit_entity_idx
  on public.avova_bem_audit_events (entity_type, entity_id, created_at desc);

-- updated_at mantido pelo banco, não pelo cliente.
create function public.avova_bem_set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := pg_catalog.now();
  return new;
end;
$$;
revoke all on function public.avova_bem_set_updated_at() from public, anon, authenticated;

create trigger profiles_set_updated_at before update on public.profiles
for each row execute function public.avova_bem_set_updated_at();
create trigger volunteers_set_updated_at before update on public.avova_bem_volunteers
for each row execute function public.avova_bem_set_updated_at();
create trigger requests_set_updated_at before update on public.avova_bem_requests
for each row execute function public.avova_bem_set_updated_at();

-- Cria perfil básico no signup. Nome vem de metadata apenas como dado de exibição,
-- nunca como autorização. A função não pode ser chamada pela API.
create function public.avova_bem_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(nullif(pg_catalog.btrim(new.raw_user_meta_data ->> 'full_name'), ''), ''))
  on conflict (id) do nothing;
  return new;
end;
$$;
revoke all on function public.avova_bem_handle_new_user() from public, anon, authenticated;

create trigger avova_bem_on_auth_user_created
after insert on auth.users
for each row execute function public.avova_bem_handle_new_user();

-- RLS em TODAS as tabelas próprias.
alter table public.profiles enable row level security;
alter table public.avova_bem_volunteers enable row level security;
alter table public.avova_bem_requests enable row level security;
alter table public.avova_bem_documents enable row level security;
alter table public.avova_bem_assignments enable row level security;
alter table public.avova_bem_payments enable row level security;
alter table public.avova_bem_audit_events enable row level security;

-- Negar por padrão; liberar apenas operações explicitamente usadas pelo cliente.
revoke all on all tables in schema public from public, anon, authenticated;
grant select on public.profiles to authenticated;\ngrant update (display_name, city) on public.profiles to authenticated;
grant select on public.avova_bem_volunteers to authenticated;\ngrant insert (user_id, status, application_note) on public.avova_bem_volunteers to authenticated;
grant select on public.avova_bem_requests to authenticated;\ngrant insert (requester_id, utility_type, amount, due_date, city, description, status) on public.avova_bem_requests to authenticated;\ngrant update (status) on public.avova_bem_requests to authenticated;
grant select on public.avova_bem_documents to authenticated;\ngrant insert (request_id, requester_id, storage_path, mime_type, file_size_bytes) on public.avova_bem_documents to authenticated;
grant select on public.avova_bem_assignments to authenticated;
grant select, insert on public.avova_bem_payments to authenticated;
revoke all on public.avova_bem_audit_events from public, anon, authenticated;\ngrant select on public.avova_bem_audit_events to authenticated;

-- Perfil: cada usuário vê e edita somente o próprio perfil.
create policy profiles_select_self on public.profiles
for select to authenticated using ((select auth.uid()) = id);
create policy profiles_update_self on public.profiles
for update to authenticated using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

-- Voluntários: candidatura própria; status e revisão só serão alterados por RPC/admin.
create policy volunteers_select_self_or_admin on public.avova_bem_volunteers
for select to authenticated
using (
  (select auth.uid()) = user_id
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
);
create policy volunteers_insert_self_pending on public.avova_bem_volunteers
for insert to authenticated
with check ((select auth.uid()) = user_id and status = 'pending' and reviewed_at is null);

-- Solicitações: solicitante vê a própria; voluntário aprovado vê somente oportunidades disponíveis.
create policy requests_select_owner_available_volunteer_admin on public.avova_bem_requests
for select to authenticated
using (
  requester_id = (select auth.uid())
  or ((select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin')
  or (
    status = 'available'
    and exists (
      select 1 from public.avova_bem_volunteers v
      where v.user_id = (select auth.uid()) and v.status = 'approved'
    )
  )
);
create policy requests_insert_owner_pending on public.avova_bem_requests
for insert to authenticated
with check (requester_id = (select auth.uid()) and status = 'pending_review');

-- Solicitante só pode cancelar uma solicitação ainda não analisada.
create policy requests_update_owner_pending_cancel on public.avova_bem_requests
for update to authenticated
using (requester_id = (select auth.uid()) and status = 'pending_review')
with check (requester_id = (select auth.uid()) and status in ('pending_review','cancelled'));

-- Documento: metadados privados; upload só após criar a solicitação pendente.
create policy documents_select_owner_or_admin on public.avova_bem_documents
for select to authenticated
using (
  requester_id = (select auth.uid())
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
);
create policy documents_insert_owner_pending on public.avova_bem_documents
for insert to authenticated
with check (
  requester_id = (select auth.uid())
  and exists (
    select 1 from public.avova_bem_requests r
    where r.id = request_id and r.requester_id = (select auth.uid())
      and r.status = 'pending_review'
  )
);

-- Atribuições: leitura por voluntário participante, solicitante dono e admin.
-- Criação/alteração exclusivamente por RPC transacional na fase 2.
create policy audit_select_admin on public.avova_bem_audit_events\nfor select to authenticated\nusing ((select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin');\n\ncreate policy assignments_select_participants_admin on public.avova_bem_assignments
for select to authenticated
using (
  volunteer_id = (select auth.uid())
  or (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
  or exists (
    select 1 from public.avova_bem_requests r
    where r.id = request_id and r.requester_id = (select auth.uid())
  )
);

-- Pagamentos: voluntário que reportou e admin; solicitante consulta o pagamento da própria solicitação.
create policy payments_select_participants_admin on public.avova_bem_payments
for select to authenticated
using (
  (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
  or exists (
    select 1 from public.avova_bem_assignments a
    where a.id = assignment_id and a.volunteer_id = (select auth.uid())
  )
  or exists (
    select 1
    from public.avova_bem_assignments a
    join public.avova_bem_requests r on r.id = a.request_id
    where a.id = assignment_id and r.requester_id = (select auth.uid())
  )
);
-- INSERT direto de pagamentos não terá policy: o GRANT será removido abaixo.
revoke insert on public.avova_bem_payments from authenticated;

-- Auditoria: sem acesso direto de clientes; RPCs futuras registram os eventos.
revoke all on public.avova_bem_audit_events from public, anon, authenticated;

-- Bucket privado. O solicitante pode enviar/ler somente o arquivo vinculado à sua solicitação.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'avova-bem-private',
  'avova-bem-private',
  false,
  8388608,
  array['application/pdf','image/jpeg','image/png']
)
on conflict (id) do update set
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

create policy avova_bem_storage_insert_requester_pending
on storage.objects for insert to authenticated
with check (
  bucket_id = 'avova-bem-private'
  and exists (
    select 1 from public.avova_bem_documents d
    join public.avova_bem_requests r on r.id = d.request_id
    where d.storage_path = name
      and d.requester_id = (select auth.uid())
      and r.requester_id = (select auth.uid())
      and r.status = 'pending_review'
  )
);

create policy avova_bem_storage_select_requester_admin
on storage.objects for select to authenticated
using (
  bucket_id = 'avova-bem-private'
  and (
    (select auth.jwt() -> 'app_metadata' ->> 'avova_role') = 'admin'
    or exists (
      select 1 from public.avova_bem_documents d
      where d.storage_path = name and d.requester_id = (select auth.uid())
    )
  )
);

create policy avova_bem_storage_delete_requester_pending
on storage.objects for delete to authenticated
using (
  bucket_id = 'avova-bem-private'
  and exists (
    select 1 from public.avova_bem_documents d
    join public.avova_bem_requests r on r.id = d.request_id
    where d.storage_path = name
      and d.requester_id = (select auth.uid())
      and r.status = 'pending_review'
  )
);

commit;

-- IMPORTANTE PARA PROJETOS NOVOS:
-- Desde 2026-10-30, tabelas public novas não são expostas automaticamente à Data API.
-- Após revisão, habilitar explicitamente apenas o schema/tabelas necessários em
-- Project Settings > API > Data API. RLS continua obrigatório.
--
-- PENDÊNCIAS ANTES DE USAR:
-- 1) Validar este SQL em PostgreSQL 17 local (incluindo grants/policies/Storage).
-- 2) Revisar o uso de pgcrypto/gen_random_uuid conforme extensões já habilitadas.
-- 3) Criar RPCs transacionais para admin, claim/release, report/confirm e URL assinada.
-- 4) Testar quatro papéis: solicitante, voluntário aprovado, voluntário suspenso e admin.
-- 5) Testar Storage com objeto e metadados criados na ordem prevista.
