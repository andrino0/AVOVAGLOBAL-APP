// AVOVA Bem — cadastro privado de voluntários que desejam pagar contas diretamente à concessionária.
(() => {
  const form = document.getElementById("bemVolunteerForm");
  if (!form) return;
  const message = document.getElementById("bemVolunteerMessage");
  const status = document.getElementById("bemVolunteerStatus");
  const submit = form.querySelector('button[type="submit"]');
  const table = "avova_bem_volunteers";
  const labels = { pending_review: "Cadastro recebido — aguardando análise", approved: "Cadastro aprovado", paused: "Cadastro pausado" };
  function show(text, type = "info") {
    message.textContent = text;
    message.className = "auth-message " + type;
  }
  async function load() {
    if (typeof supabaseClient === "undefined" || !supabaseClient) {
      status.textContent = "O serviço de cadastro não está disponível.";
      return;
    }
    const { data: { user }, error: authError } = await supabaseClient.auth.getUser();
    if (authError || !user) {
      status.textContent = "Entre na sua conta AVOVA para consultar seu cadastro.";
      return;
    }
    const { data, error } = await supabaseClient.from(table)
      .select("city,status,created_at").eq("user_id", user.id)
      .order("created_at", { ascending: false }).limit(1);
    if (error) {
      status.textContent = "A estrutura de voluntários ainda precisa ser ativada no Supabase.";
      return;
    }
    if (!data?.length) {
      status.textContent = "Você ainda não possui cadastro de voluntário.";
      return;
    }
    const item = data[0];
    status.textContent = (labels[item.status] || item.status) + " · " + item.city;
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (typeof supabaseClient === "undefined" || !supabaseClient) {
      show("O serviço de cadastro não está disponível. Tente novamente mais tarde.", "error");
      return;
    }
    submit.disabled = true;
    show("Enviando seu cadastro...");
    try {
      const { data: { user }, error: authError } = await supabaseClient.auth.getUser();
      if (authError) throw authError;
      if (!user) throw new Error("Entre com seu login AVOVA antes de se cadastrar.");
      const city = document.getElementById("bemVolunteerCity").value.trim();
      const phone = document.getElementById("bemVolunteerPhone").value.trim();
      const details = document.getElementById("bemVolunteerDetails").value.trim();
      const { data: existing, error: lookupError } = await supabaseClient.from(table)
        .select("id,status").eq("user_id", user.id)
        .in("status", ["pending_review", "approved"]).limit(1);
      if (lookupError) throw lookupError;
      if (existing?.length) throw new Error("Seu cadastro de voluntário já está registrado. Consulte o status abaixo.");
      const { error } = await supabaseClient.from(table).insert({
        user_id: user.id, city, phone: phone || null,
        details: details || null, status: "pending_review"
      });
      if (error) throw error;
      form.reset();
      show("Cadastro recebido! Obrigado por querer ajudar. Aguarde a análise da equipe AVOVA.", "success");
      await load();
    } catch (error) {
      const raw = String(error?.message || error);
      if (/avova_bem_volunteers|schema cache|does not exist/i.test(raw)) {
        show("A tela está preparada, mas a tabela de voluntários ainda precisa ser aplicada no Supabase. Nenhum cadastro foi enviado.", "error");
      } else show(raw, "error");
    } finally {
      submit.disabled = false;
    }
  });
  if (typeof supabaseClient !== "undefined" && supabaseClient) {
    supabaseClient.auth.onAuthStateChange(() => load());
    load();
  }
})();
