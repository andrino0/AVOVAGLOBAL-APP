# AVOVA API (sem Supabase)

Backend próprio em Cloudflare Workers + D1 + R2. O navegador e o APK devem chamar esta API; não colocar chaves administrativas no frontend.

## Recursos
- Cadastro/login com PBKDF2-HMAC-SHA-256 (310.000 iterações), sessões aleatórias armazenadas somente como SHA-256 e expiração de 30 dias.
- Recuperação de senha por token de uso único (30 minutos), enviada via Resend.
- Solicitações AVOVA Bem, arquivos privados no R2, autorização de leitura para solicitante, voluntário que assumiu a conta ou administrador.
- Aprovação administrativa, reserva atômica de conta, confirmação de pagamento e participações.

## Configuração obrigatória antes de publicar
1. Criar D1 chamado `avova-db` e bucket R2 privado chamado `avova-private-files` (`wrangler d1 create avova-db` e `wrangler r2 bucket create avova-private-files`).
2. Copiar o `database_id` retornado pelo Cloudflare para `database_id` em `wrangler.toml`; nunca inventar esse ID.
3. Aplicar a migration versionada: `wrangler d1 migrations apply avova-db --remote`.
4. Configurar `RESEND_API_KEY` e `MAIL_FROM` com `wrangler secret put`; não colocar segredos no repositório nem no chat.
5. Configurar `ALLOWED_ORIGINS` com os domínios efetivos do site e publicar com `wrangler deploy`.
6. Depois do primeiro cadastro do responsável, promover somente o e-mail confirmado como administrador com `wrangler d1 execute avova-db --remote --command \"UPDATE users SET role='admin' WHERE email='EMAIL_CONFIRMADO';\"`. Fazer isso uma única vez e conferir o e-mail antes de executar.
7. Colocar a URL `https://<nome-do-worker>.<subdominio>.workers.dev` em `window.AVOVA_API_URL` nos dois arquivos `api-config.js` (site e Android), usando o endereço real mostrado pelo deploy.
8. Validar `/health`, cadastro, login, recuperação, upload privado, aprovação, reserva e pagamento com duas contas diferentes antes de publicar APK/site.

## Limitações importantes
- Não existe migração automática de senhas do antigo provedor. Usuários existentes precisarão criar senha nova/recuperar acesso depois de serem importados por um processo administrativo verificado.
- O Worker ainda precisa de endurecimento operacional antes de produção: rate limiting/WAF, auditoria administrativa, teste de concorrência, backup D1/R2 e fluxo de provisionamento inicial do administrador.
- Este diretório é a base do backend; não publicar o app apontando para ele até concluir a integração dos três módulos de frontend e os testes de ponta a ponta.
