-- Administradores com role confiável em app_metadata podem ler documentos privados
-- para revisar solicitações antes de liberá-las aos voluntários.
drop policy if exists "AVOVA Bem: administrador lê documentos privados" on storage.objects;
create policy "AVOVA Bem: administrador lê documentos privados"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avova-bem-private'
    and (select auth.jwt()->'app_metadata'->>'role') = 'admin'
  );
