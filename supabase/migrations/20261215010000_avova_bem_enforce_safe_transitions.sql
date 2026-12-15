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
