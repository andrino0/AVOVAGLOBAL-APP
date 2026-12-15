// Cliente único Appwrite compartilhado pelo site e pelo aplicativo Android.
(() => {
  const cfg = window.AVOVA_APPWRITE || {};
  if (!window.Appwrite || !cfg.endpoint || !cfg.projectId) {
    window.avovaAppwriteReady = false;
    window.avovaAppwriteError = "Conexão Appwrite ainda não configurada.";
    return;
  }
  const client = new Appwrite.Client()
    .setEndpoint(String(cfg.endpoint).replace(/\/+$/, ""))
    .setProject(String(cfg.projectId));
  const account = new Appwrite.Account(client);
  window.avovaAppwrite = { client, account };
  window.avovaAppwriteReady = true;
})();
