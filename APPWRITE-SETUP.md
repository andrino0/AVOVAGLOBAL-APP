# AVOVA GLOBAL — conexão Appwrite

Esta branch substitui a autenticação que dependia do Worker Cloudflare por Appwrite Auth.

## Plano gratuito e limites

O Appwrite Free inclui autenticação, uma base TablesDB e um bucket por projeto, 2 GB de armazenamento e 5 GB de tráfego. O projeto pode ser pausado após 7 dias sem atividade no Console. Ao atingir limites, uploads ou chamadas podem ser bloqueados; não configure faturamento pago para este projeto. Consulte https://appwrite.io/pricing.

## Configuração necessária (uma vez)

1. Crie uma conta e um projeto no Appwrite Cloud, selecionando o plano Free: https://cloud.appwrite.io.
2. Em Project > Platforms, adicione uma plataforma Web com o hostname `andrino0.github.io`. Para teste local, adicione também `localhost`.
3. Copie o Endpoint e o Project ID do painel do projeto.
4. Preencha `api-config.js` e `android/app/src/main/assets/api-config.js` com esses dois valores:
   ```js
   window.AVOVA_APPWRITE = {
     endpoint: "https://REGION.cloud.appwrite.io/v1",
     projectId: "PROJECT_ID"
   };
   ```
   Esses dois valores são identificadores públicos. Nunca coloque API Key, senha ou segredo nesses arquivos.
5. Em Auth > Settings, habilite Email/Password e configure a URL de recuperação para o domínio do site.

## Situação desta migração

- Cadastro, login, consulta de sessão, logout e recuperação de senha passam a usar Appwrite Auth.
- A integração de AVOVA Bem, voluntários, participações, permissões administrativas e armazenamento privado ainda precisa ser migrada e testada antes de publicar esta branch ou gerar APK.
- Contas e senhas do antigo backend não são migradas automaticamente. Usuários precisarão criar uma nova conta no Appwrite após a ativação.
- Não publique a versão do app antes de concluir os módulos restantes e os testes ponta a ponta.
