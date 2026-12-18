-- AVOVA Bem RLS smoke tests. Runs only in isolated CI PostgreSQL.
-- The fixtures below are synthetic and are rolled back at the end.
begin;

grant usage on schema auth, storage to authenticated;
grant execute on function auth.uid() to authenticated;
grant execute on function auth.jwt() to authenticated;
grant select on storage.objects to authenticated;
alter table storage.objects enable row level security;

insert into auth.users (id) values
('00000000-0000-4000-8000-000000000001'),
('00000000-0000-4000-8000-000000000002'),
('00000000-0000-4000-8000-000000000003'),
('00000000-0000-4000-8000-000000000004'),
('00000000-0000-4000-8000-000000000005');

insert into public.avova_bem_volunteers (user_id, status, reviewed_at)
values
('00000000-0000-4000-8000-000000000003', 'approved', now()),
('00000000-0000-4000-8000-000000000004', 'suspended', now());

insert into public.avova_bem_requests
(id, requester_id, utility_type, amount, due_date, city, status, reviewed_at)
values
('00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000001','agua',120,'2026-12-20','Pelotas','available',now()),
('00000000-0000-4000-8000-000000000102','00000000-0000-4000-8000-000000000002','energia',180,'2026-12-21','Pelotas','available',now()),
('00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000001','agua',90,'2026-12-22','Pelotas','claimed',now());

insert into public.avova_bem_documents
(id, request_id, requester_id, storage_path, mime_type, file_size_bytes)
values
('00000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000001',
 '00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000103/bill.pdf','application/pdf',1024);

insert into public.avova_bem_assignments
(id, request_id, volunteer_id, status)
values
('00000000-0000-4000-8000-000000000201','00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000003','active');

insert into storage.objects (bucket_id, name)
values
('avova-bem-private','00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000103/bill.pdf');

-- Requester: only their own requests and document.
set local role authenticated;
select set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000000001',true);
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000001","app_metadata":{}}',true);
do $$
begin
  if (select count(*) from public.avova_bem_requests) <> 2 then
    raise exception 'RLS TEST FAILED: requester must see exactly their two requests';
  end if;
  if exists (select 1 from public.avova_bem_requests where requester_id <> auth.uid()) then
    raise exception 'RLS TEST FAILED: requester can see another user request';
  end if;
  if (select count(*) from public.avova_bem_documents) <> 1 then
    raise exception 'RLS TEST FAILED: requester cannot see own document';
  end if;
  if (select count(*) from storage.objects) <> 1 then
    raise exception 'RLS TEST FAILED: requester cannot read own private bill';
  end if;
end
$$;

-- Approved volunteer: sees published opportunities and the request assigned to them.
select set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000000003',true);
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000003","app_metadata":{}}',true);
do $$
begin
  if (select count(*) from public.avova_bem_requests) <> 2 then
    raise exception 'RLS TEST FAILED: approved volunteer must see available and actively assigned requests';
  end if;
  if not exists (select 1 from public.avova_bem_requests where id='00000000-0000-4000-8000-000000000103') then
    raise exception 'RLS TEST FAILED: assigned volunteer cannot see claimed request';
  end if;
  if (select count(*) from public.avova_bem_documents) <> 1 then
    raise exception 'RLS TEST FAILED: active volunteer cannot see assigned bill metadata';
  end if;
  if (select count(*) from storage.objects) <> 1 then
    raise exception 'RLS TEST FAILED: active volunteer cannot read assigned private bill';
  end if;
end
$$;

-- Suspended volunteer: cannot browse available requests or documents.
select set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000000004',true);
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000004","app_metadata":{}}',true);
do $$
begin
  if exists (select 1 from public.avova_bem_requests) then
    raise exception 'RLS TEST FAILED: suspended volunteer can browse requests';
  end if;
  if exists (select 1 from public.avova_bem_documents) then
    raise exception 'RLS TEST FAILED: suspended volunteer can read document metadata';
  end if;
  if exists (select 1 from storage.objects) then
    raise exception 'RLS TEST FAILED: suspended volunteer can read private bill';
  end if;
end
$$;

-- Admin: app_metadata role, not user metadata, grants administrative reads.
select set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000000005',true);
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000005","app_metadata":{"avova_role":"admin"}}',true);
do $$
begin
  if (select count(*) from public.avova_bem_requests) <> 3 then
    raise exception 'RLS TEST FAILED: admin must see all requests';
  end if;
  if (select count(*) from public.avova_bem_volunteers) <> 2 then
    raise exception 'RLS TEST FAILED: admin must see volunteer applications';
  end if;
end
$$;

reset role;
rollback;
select 'PASS: requester, approved volunteer, suspended volunteer and admin RLS smoke tests' as result;
