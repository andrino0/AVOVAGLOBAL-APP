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
