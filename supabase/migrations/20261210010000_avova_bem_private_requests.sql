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
