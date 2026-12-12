# AVOVA Bem — arquitetura do projeto Supabase novo

**Projeto-alvo:** `rdhyqcyjrjwnhpwqygwx` (AvovA Global, us-east-2)  
**Estado:** proposta para revisão; não aplicada.

## Decisões de arquitetura

- O projeto novo começa sem copiar usuários, documentos ou dados pessoais do projeto anterior.
- O identificador de autenticação é `auth.users.id`; o perfil público contém somente nome de exibição e cidade.
- Papéis administrativos são definidos exclusivamente em `auth.users.app_metadata` (claim `avova_role=admin`), nunca em `user_metadata` nem na tabela de perfil.
- O cliente não recebe permissão direta para criar atribuições, registrar/confirmar pagamentos, alterar estados administrativos ou gravar auditoria. O voluntário só pode informar pagamento pela RPC de registro, anexando comprovante privado obrigatório.
- A solicitação nasce como `pending_review`; a equipe publica como `available`; o voluntário aprovado assume atomicamente; o pagamento é informado pelo voluntário e confirmado pela equipe.
- A foto/PDF original da conta fica no bucket privado `avova-bem-private`. O solicitante e a equipe podem consultar; somente o voluntário aprovado que assumiu aquela solicitação pode receber, por RPC, uma URL assinada de curta duração para visualizar a conta e o código de barras. Ao liberar ou concluir a atribuição, o acesso do voluntário ao documento original termina. Não haverá URL pública.
- Para registrar que pagou, o voluntário envia um comprovante (foto ou PDF, até 8 MB) junto com valor e data. O comprovante fica no mesmo bucket privado, em caminho separado e vinculado à atribuição. O solicitante consegue abrir o comprovante da própria conta e acompanhar o estado do pagamento.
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
- Storage privado com limite de 8 MB e MIME allowlist PDF/JPEG/PNG. O voluntário ativo recebe acesso temporário ao documento da conta; o solicitante pode consultar o comprovante enviado pelo voluntário. Nenhum dos arquivos usa URL pública.
- A função de criação automática de perfil usa `SECURITY DEFINER`, `search_path='' ` e EXECUTE revogado para papéis de API; os metadados usados são apenas nome de exibição.

## Fases de implementação

1. **Base de dados:** revisar e validar o rascunho SQL em PostgreSQL 17 local; verificar os índices parciais de atribuição/pagamento, as grants e as policies; só depois converter em migration usando `supabase migration new avova_bem_core_schema`.
2. **RPCs privilegiadas:** publicar, assumir, liberar, reportar, confirmar/rejeitar pagamento, auditoria e emissão de URL assinada. A RPC de documento verifica a atribuição ativa e entrega URL assinada curta da conta original. A RPC de pagamento exige comprovante enviado ao caminho privado, valor e data; a solicitação passa a `paid` somente após confirmação administrativa. Cada RPC terá validação de `auth.uid()`, checagem de papel/estado, locks transacionais e grants mínimos.
3. **Auth:** configurar confirmação de e-mail, recuperação de senha, URLs de retorno e atribuição administrativa pelo painel seguro.
4. **Testes:** solicitante, voluntário aprovado, voluntário suspenso e administrador; testar acesso cruzado, visualização do código de barras apenas pelo voluntário atribuído, expiração da URL assinada, envio do comprovante, conferência pelo solicitante, concorrência e transições inválidas.
5. **Integração do app:** apontar o AVOVA para o projeto novo somente depois dos testes.

## Atenção à Data API

O Supabase mudou a exposição automática de tabelas novas. No projeto novo, confirmar em **Project Settings → API → Data API** quais tabelas precisam ser expostas. A exposição não substitui RLS; não habilitar permissões amplas para `anon`.

## Não executar ainda

O SQL em `supabase/drafts/avova_bem_core_schema_draft.sql` é um rascunho de revisão, não uma migration pronta para produção. Ele ainda precisa de validação de sintaxe e execução em ambiente local. As RPCs privilegiadas e o acesso temporário do voluntário aos documentos pertencem à fase seguinte. Não aplicar no projeto remoto nem mesclar até a revisão e os testes.
