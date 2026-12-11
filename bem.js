// AVOVA Bem — solicitações privadas de ajuda com contas de água e energia.
(() => {
  const form = document.getElementById("bemRequestForm");
  if (!form) return;
  const message = document.getElementById("bemRequestMessage");
  const list = document.getElementById("bemRequestsList");
  const fileInput = document.getElementById("bemBillFile");
  const submitButton = form.querySelector('button[type="submit"]');
  const bucket = "avova-bem-private";
  const table = "avova_bem_requests";
  const statusLabels = {
    pending_review: "Aguardando análise",
    available: "Disponível para voluntários",
    claimed: "Voluntário em contato",
    paid: "Conta paga",
    rejected: "Não aprovada",
    cancelled: "Cancelada"
  };
  function showBemMessage(text, type = "info") {
    message.textContent = text;
    message.className = "auth-message " + type;
  }
  function escapeText(value) {
    return String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  }
  async function currentUser() {
    if (!window.supabase || typeof supabaseClient === "undefined" || !supabaseClient) return null;
    const { data, error } = await supabaseClient.auth.getUser();
    if (error) throw error;
    return data.user || null;
  }
  async function loadRequests() {
    if (typeof supabaseClient === "undefined" || !supabaseClient) {
      list.textContent = "O serviço de cadastro não está disponível neste momento.";
      return;
    }
    const { data: { user } } = await supabaseClient.auth.getUser();
    if (!user) {
      list.textContent = "Entre na sua conta para consultar suas solicitações.";
      return;
    }
    const { data, error } = await supabaseClient.from(table)
      .select("id,utility_type,amount,due_date,status,created_at")
      .order("created_at", { ascending: false });
    if (error) {
      list.textContent = "Não foi possível carregar suas solicitações. A estrutura do AVOVA Bem precisa estar ativada no banco.";
      return;
    }
    if (!data?.length) {
      list.textContent = "Você ainda não enviou solicitações.";
      return;
    }
    list.innerHTML = data.map(item => {
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const amount = Number(item.amount).toLocaleString("pt-BR", {style:"currency",currency:"BRL"});
      const date = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      const canCancel = item.status === "pending_review";
      return '<div class="bem-request-item"><div><strong>' + kind + ' · ' + amount + '</strong><p>Vencimento: ' + date + ' · ' + escapeText(statusLabels[item.status] || item.status) + '</p></div>' +
        (canCancel ? '<button type="button" data-cancel-request="' + escapeText(item.id) + '">Cancelar solicitação</button>' : '') + '</div>';
    }).join("");
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (typeof supabaseClient === "undefined" || !supabaseClient) {
      showBemMessage("O serviço de cadastro não está disponível. Atualize a página e tente novamente.", "error");
      return;
    }
    let uploadedPath = null;
    submitButton.disabled = true;
    showBemMessage("Enviando sua solicitação com segurança...");
    try {
      const user = await currentUser();
      if (!user) throw new Error("Entre na sua conta AVOVA antes de enviar uma solicitação.");
      const file = fileInput.files?.[0];
      if (!file) throw new Error("Anexe a conta de água ou energia.");
      const allowed = ["application/pdf", "image/jpeg", "image/png"];
      if (!allowed.includes(file.type)) throw new Error("Envie somente PDF, JPG ou PNG.");
      if (file.size > 8 * 1024 * 1024) throw new Error("O arquivo deve ter no máximo 8 MB.");
      const amount = Number(document.getElementById("bemAmount").value);
      if (!Number.isFinite(amount) || amount <= 0) throw new Error("Informe um valor válido para a conta.");
      const requestId = (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
      const extension = file.name.split(".").pop().toLowerCase().replace(/[^a-z0-9]/g, "") || "file";
      uploadedPath = user.id + "/" + requestId + "/conta." + extension;
      const { error: uploadError } = await supabaseClient.storage.from(bucket).upload(uploadedPath, file, {
        cacheControl: "0", upsert: false, contentType: file.type
      });
      if (uploadError) throw uploadError;
      const payload = {
        id: requestId,
        requester_id: user.id,
        utility_type: document.getElementById("bemUtilityType").value,
        amount,
        due_date: document.getElementById("bemDueDate").value,
        city: document.getElementById("bemCity").value.trim(),
        description: document.getElementById("bemDescription").value.trim() || null,
        document_path: uploadedPath,
        status: "pending_review"
      };
      const { error: insertError } = await supabaseClient.from(table).insert(payload);
      if (insertError) throw insertError;
      form.reset();
      showBemMessage("Solicitação enviada! Ela ficará privada enquanto aguarda análise. Nenhum documento foi exibido a outros usuários.", "success");
      await loadRequests();
    } catch (error) {
      if (uploadedPath) {
        try { await supabaseClient.storage.from(bucket).remove([uploadedPath]); } catch (_) {}
      }
      const raw = String(error?.message || error);
      if (/avova_bem_requests|avova-bem-private|schema cache|does not exist/i.test(raw)) {
        showBemMessage("A tela está pronta, mas a estrutura do AVOVA Bem ainda precisa ser aplicada no Supabase. Nenhum dado foi enviado.", "error");
      } else {
        showBemMessage(raw, "error");
      }
    } finally {
      submitButton.disabled = false;
    }
  });
  list.addEventListener("click", async event => {
    const button = event.target.closest("[data-cancel-request]");
    if (!button) return;
    button.disabled = true;
    const { error } = await supabaseClient.from(table)
      .update({status:"cancelled",updated_at:new Date().toISOString()})
      .eq("id", button.dataset.cancelRequest)
      .eq("status", "pending_review");
    if (error) showBemMessage("Não foi possível cancelar. Tente novamente.", "error");
    else { showBemMessage("Solicitação cancelada.", "success"); await loadRequests(); }
  });
  // O fluxo de voluntariado permanece desativado nesta etapa.
  // A implementação anterior fazia INSERT direto em avova_bem_claims
  // e podia deixar uma solicitação presa se a liberação do documento falhasse.
  // Será reativado somente após a migração segura com RPCs transacionais.
  const opportunitiesList = document.getElementById("bemAvailableList");
  const volunteerMessage = document.getElementById("bemVolunteerMessage");
  if (opportunitiesList) {
    opportunitiesList.textContent =
      "A área de oportunidades está passando por uma atualização de segurança. " +
      "As contas continuarão privadas durante essa etapa.";
  }
  if (volunteerMessage) {
    volunteerMessage.textContent = "";
    volunteerMessage.className = "auth-message";
  }

  if (typeof supabaseClient !== "undefined" && supabaseClient) {
    supabaseClient.auth.onAuthStateChange(() => { loadRequests(); loadOpportunities(); });
    loadRequests();
    loadOpportunities();
  }
})();
