# AVOVA Bem — arquitetura do projeto Supabase novo

**Projeto-alvo:** `rdhyqcyjrjwnhpwqygwx` (AvovA Global, us-east-2)  
**Estado:** proposta para revisão; não aplicada.

## Decisões de arquitetura

- O projeto novo começa sem copiar usuários, documentos ou dados pessoais do projeto anterior.
- O identificador de autenticação é `auth.users.id`; o perfil público contém somente nome de exibição e cidade.
- Papéis administrativos são definidos exclusivamente em `auth.users.app_metadata` (claim `avova_role=admin`), nunca em `user_metadata` nem na tabela de perfil.
- O cliente não recebe permissão direta para criar atribuições, registrar/confirmar pagamentos, alterar estados administrativos ou gravar auditoria.
- A solicitação nasce como `pending_review`; a equipe publica como `available`; o voluntário aprovado assume atomicamente; o pagamento é informado pelo voluntário e confirmado pela equipe.
- Documentos ficam no bucket privado `avova-bem-private`. Solicitante e equipe têm leitura inicial; a liberação para voluntário será feita por RPC que valida atribuição ativa e gera URL assinada curta. Não haverá URL pública.
- O pagamento é feito diretamente pelo voluntário à concessionária. O AVOVA apenas registra e audita; não recebe nem movimenta dinheiro.

## Tabelas

| Tabela | Responsabilidade |
|---|---|
| `profiles` | Dados públicos mínimos do usuário |
| `avova_bem_volunteers` | Candidatura, aprovação e suspensão |
| `avova_bem_requests` | Solicitações e estado de moderação |
| `avova_bem_documents` | Metadados e caminho do arquivo privado |
| `avova_bem_assignments` | Reserva e histórico de atribuição |
| `avova_bem_payments` | Declaração e confirmação do pagamento |
| `avova_bem_audit_events` | Trilha append-only das ações relevantes |

## Estados

- Solicitação: `pending_review → available → claimed → paid`; caminhos administrativos alternativos: `rejected` e `cancelled`.
- Voluntário: `pending → approved`; a equipe também pode definir `suspended` ou `rejected`.
- Atribuição: `active → released` ou `completed`.
- Pagamento: `pending_confirmation → confirmed` ou `rejected`.

## Restrições importantes

- Índices únicos parciais impedem duas atribuições ativas para a mesma solicitação e limitam cada voluntário a uma atribuição ativa.
- Pagamentos permitem uma nova tentativa após rejeição, mas impedem dois pagamentos pendentes/confirmados para a mesma atribuição; um pagamento confirmado é definitivo.
- Valores e tamanhos de arquivo são validados no banco.
- Grants por coluna impedem que o navegador edite campos de moderação ou de auditoria.
- RLS habilitado em todas as tabelas próprias; acesso negado por padrão.
- Storage privado com limite de 8 MB e MIME allowlist PDF/JPEG/PNG.
- A função de criação automática de perfil usa `SECURITY DEFINER`, `search_path='' ` e EXECUTE revogado para papéis de API; os metadados usados são apenas nome de exibição.

## Fases de implementação

1. **Base de dados:** revisar e validar o rascunho SQL em PostgreSQL 17 local; verificar os índices parciais de atribuição/pagamento, as grants e as policies; só depois converter em migration usando `supabase migration new avova_bem_core_schema`.
2. **RPCs privilegiadas:** publicar, assumir, liberar, reportar, confirmar/rejeitar pagamento, auditoria e emissão de URL assinada. Cada RPC terá validação de `auth.uid()`, checagem de papel/estado, locks transacionais e grants mínimos.
3. **Auth:** configurar confirmação de e-mail, recuperação de senha, URLs de retorno e atribuição administrativa pelo painel seguro.
4. **Testes:** solicitante, voluntário aprovado, voluntário suspenso e administrador; testar acesso cruzado, upload/download, concorrência e transições inválidas.
5. **Integração do app:** apontar o AVOVA para o projeto novo somente depois dos testes.

## Atenção à Data API

O Supabase mudou a exposição automática de tabelas novas. No projeto novo, confirmar em **Project Settings → API → Data API** quais tabelas precisam ser expostas. A exposição não substitui RLS; não habilitar permissões amplas para `anon`.

## Não executar ainda

O SQL em `supabase/drafts/avova_bem_core_schema_draft.sql` é um rascunho de revisão, não uma migration pronta para produção. Ele ainda precisa de validação de sintaxe e execução em ambiente local. As RPCs privilegiadas e o acesso temporário do voluntário aos documentos pertencem à fase seguinte. Não aplicar no projeto remoto nem mesclar até a revisão e os testes.
