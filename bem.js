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
  function createRequestUuid() {
    const cryptoApi = window.crypto;
    if (cryptoApi && typeof cryptoApi.randomUUID === "function") {
      return cryptoApi.randomUUID();
    }
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
      throw new Error("Este dispositivo não oferece geração segura de identificadores. Atualize o navegador e tente novamente.");
    }
    const bytes = new Uint8Array(16);
    cryptoApi.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
    return hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" +
      hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20);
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
      const requestId = createRequestUuid();
      const extensionByMime = {
        "application/pdf": "pdf",
        "image/jpeg": "jpg",
        "image/png": "png"
      };
      const extension = extensionByMime[file.type];
      if (!extension) throw new Error("O formato do arquivo não é permitido.");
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
      .update({status:"cancelled"})
      .eq("id", button.dataset.cancelRequest)
      .eq("status", "pending_review");
    if (error) showBemMessage("Não foi possível cancelar. Tente novamente.", "error");
    else { showBemMessage("Solicitação cancelada.", "success"); await loadRequests(); }
  });
  // Voluntariado: todas as mudanças de estado são feitas por RPC transacional no banco.
  const opportunitiesList = document.getElementById("bemAvailableList");
  const volunteerMessage = document.getElementById("bemVolunteerMessage");

  function showVolunteerMessage(text, type = "info") {
    if (!volunteerMessage) return;
    volunteerMessage.textContent = text;
    volunteerMessage.className = "auth-message " + type;
  }

  function money(value) {
    return Number(value).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
  }

  async function openAssignedDocument(requestId) {
    // Abre a janela durante o clique do usuário para evitar bloqueio do navegador móvel.
    const popup = window.open("about:blank", "_blank");
    try {
      const { data: path, error: pathError } = await supabaseClient.rpc(
        "get_my_avova_bem_document_path", { p_request_id: requestId }
      );
      if (pathError || !path) throw new Error(pathError?.message || "Documento indisponível para esta atribuição.");
      const { data, error } = await supabaseClient.storage.from(bucket).createSignedUrl(path, 300);
      if (error || !data?.signedUrl) throw new Error("Não foi possível gerar o acesso temporário ao documento. Tente novamente.");
      if (popup) popup.location.href = data.signedUrl;
      else throw new Error("O navegador bloqueou a nova janela. Permita pop-ups para abrir o documento.");
      showVolunteerMessage("Documento liberado em link privado por 5 minutos. Faça o pagamento diretamente à concessionária.", "success");
    } catch (error) {
      if (popup) popup.close();
      throw error;
    }
  }

  async function loadOpportunities() {
    if (!opportunitiesList) return;
    const { data: authData, error: authError } = await supabaseClient.auth.getUser();
    if (authError || !authData?.user) {
      opportunitiesList.textContent = "Entre na sua conta para consultar oportunidades.";
      return;
    }
    const { data, error } = await supabaseClient.from("avova_bem_opportunities")
      .select("request_id,utility_type,amount,due_date,city,status")
      .eq("status", "available")
      .order("created_at", { ascending: true });
    if (error) {
      opportunitiesList.textContent = "As oportunidades aparecem somente para voluntários aprovados. Se seu cadastro já foi aprovado, atualize a sessão e tente novamente.";
      return;
    }
    if (!data?.length) {
      opportunitiesList.textContent = "Não há contas aprovadas disponíveis neste momento.";
      return;
    }
    opportunitiesList.innerHTML = data.map(item => {
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const date = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      return '<div class="bem-request-item"><div><strong>' + kind + ' · ' + money(item.amount) +
        '</strong><p>' + escapeText(item.city) + ' · Vencimento: ' + date +
        '</p></div><button type="button" data-claim-request="' + escapeText(item.request_id) +
        '">Quero ajudar a pagar</button></div>';
    }).join("");
  }

  async function loadMyAssignments() {
    if (!opportunitiesList) return;
    const { data, error } = await supabaseClient.rpc("get_my_active_avova_bem_assignments");
    if (error) {
      // Um usuário comum não aprovado não deve receber oportunidades nem atribuições.
      return;
    }
    if (!data?.length) return;
    const heading = document.createElement("h4");
    heading.textContent = "Contas que estou ajudando";
    opportunitiesList.appendChild(heading);
    data.forEach(item => {
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const date = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      const card = document.createElement("div");
      card.className = "bem-request-item";
      const info = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = kind + " · " + money(item.amount);
      const detail = document.createElement("p");
      detail.textContent = (item.city || "") + " · Vencimento: " + date;
      info.append(strong, detail);
      const actions = document.createElement("div");
      actions.className = "bem-volunteer-actions";
      const docButton = document.createElement("button");
      docButton.type = "button";
      docButton.dataset.openBemDocument = item.request_id;
      docButton.textContent = "Ver documento (5 min)";
      const payButton = document.createElement("button");
      payButton.type = "button";
      payButton.dataset.reportBemPayment = item.request_id;
      payButton.dataset.amount = String(item.amount);
      payButton.disabled = Boolean(item.pending_payment);
      payButton.textContent = item.pending_payment
        ? "Pagamento aguardando confirmação"
        : "Registrar pagamento realizado";
      actions.append(docButton, payButton);
      card.append(info, actions);
      opportunitiesList.appendChild(card);
    });
  }

  async function refreshVolunteerArea() {
    if (!opportunitiesList) return;
    await loadOpportunities();
    await loadMyAssignments();
  }

    // Exibe somente as contas aprovadas e ainda abertas para pagamento.
  const payAvailableButton = document.getElementById("bemPayAvailableButton");
  const payAvailablePanel = document.getElementById("bemPayAvailablePanel");
  const payAvailableList = document.getElementById("bemPayAvailableList");
  if (payAvailableButton && payAvailablePanel && payAvailableList) {
    payAvailableButton.addEventListener("click", async () => {
      payAvailableButton.disabled = true;
      payAvailablePanel.hidden = false;
      payAvailableList.textContent = "Carregando contas disponíveis...";
      payAvailablePanel.scrollIntoView({ behavior: "smooth", block: "start" });
      try {
        const user = await currentUser();
        if (!user) {
          payAvailableList.textContent = "Entre na sua conta AVOVA para visualizar as contas disponíveis.";
          return;
        }
        const { data, error } = await supabaseClient.from("avova_bem_opportunities")
          .select("request_id,utility_type,amount,due_date,city")
          .eq("status", "available")
          .order("created_at", { ascending: true });
        if (error) {
          payAvailableList.textContent = "As contas disponíveis são exibidas para voluntários aprovados. Se seu cadastro já foi aprovado, entre novamente na sua conta.";
          return;
        }
        if (!data?.length) {
          payAvailableList.textContent = "Não há contas em aberto para pagamento neste momento.";
          return;
        }
        payAvailableList.innerHTML = data.map(item => {
          const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
          const date = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
          return '<article class="bem-open-bill"><strong>' + kind + ' · ' + money(item.amount) +
            '</strong><p>' + escapeText(item.city) + ' · Vencimento: ' + date + '</p></article>';
        }).join("");
      } catch (error) {
        payAvailableList.textContent = String(error?.message || "Não foi possível carregar as contas disponíveis.");
      } finally {
        payAvailableButton.disabled = false;
      }
    });
  }

  const adminPanel = document.getElementById("bemAdminPanel");
  const adminVolunteersList = document.getElementById("bemAdminVolunteersList");
  const adminRequestsList = document.getElementById("bemAdminRequestsList");
  const adminPaymentsList = document.getElementById("bemAdminPaymentsList");
  const volunteerSignupButton = document.getElementById("bemVolunteerSignup");
  const volunteerSignupMessage = document.getElementById("bemVolunteerSignupMessage");

  if (volunteerSignupButton) {
    volunteerSignupButton.addEventListener("click", async () => {
      volunteerSignupButton.disabled = true;
      if (volunteerSignupMessage) volunteerSignupMessage.textContent = "Enviando pedido de cadastro...";
      try {
        const { data, error } = await supabaseClient.rpc("request_avova_bem_volunteer_access");
        if (error) throw error;
        if (volunteerSignupMessage) {
          volunteerSignupMessage.textContent = data === "approved"
            ? "Seu cadastro de voluntário já está aprovado. As oportunidades serão carregadas."
            : data === "suspended"
              ? "Seu cadastro está suspenso. Entre em contato com a equipe AVOVA para solicitar uma revisão."
              : "Pedido enviado. A equipe AVOVA precisa aprovar seu cadastro antes de liberar as contas.";
          volunteerSignupMessage.className = "auth-message success";
        }
        await refreshVolunteerArea();
      } catch (error) {
        if (volunteerSignupMessage) {
          volunteerSignupMessage.textContent = String(error?.message || error);
          volunteerSignupMessage.className = "auth-message error";
        }
      } finally {
        volunteerSignupButton.disabled = false;
      }
    });
  }

  async function loadAdminPanel() {
    if (!adminPanel) return;
    const { data: authData } = await supabaseClient.auth.getUser();
    const isAdmin = authData?.user?.app_metadata?.avova_role === "admin";
    adminPanel.hidden = !isAdmin;
    if (!isAdmin) return;

    const [
      { data: volunteers, error: volunteersError },
      { data: requests, error: requestsError },
      { data: payments, error: paymentsError }
    ] = await Promise.all([
      supabaseClient.rpc("admin_list_avova_bem_pending_volunteers"),
      supabaseClient.rpc("admin_list_avova_bem_pending_requests"),
      supabaseClient.rpc("admin_list_avova_bem_pending_payments")
    ]);

    if (adminVolunteersList) {
      if (volunteersError) adminVolunteersList.textContent = "Não foi possível carregar os cadastros de voluntários.";
      else if (!volunteers?.length) adminVolunteersList.textContent = "Nenhum cadastro aguardando aprovação.";
      else adminVolunteersList.innerHTML = volunteers.map(item =>
        '<div class="bem-request-item"><div><strong>' + escapeText(item.volunteer_email || item.volunteer_id) +
        '</strong><p>Pedido recebido em ' + new Date(item.requested_at).toLocaleString("pt-BR") +
        '</p></div><button type="button" data-admin-approve-volunteer="' +
        escapeText(item.volunteer_id) + '">Aprovar voluntário</button></div>'
      ).join("");
    }

    if (adminRequestsList) {
      if (requestsError) adminRequestsList.textContent = "Não foi possível carregar as solicitações para análise.";
      else if (!requests?.length) adminRequestsList.textContent = "Nenhuma solicitação aguardando análise.";
      else adminRequestsList.innerHTML = requests.map(item => {
        const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
        const date = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
        return '<div class="bem-request-item"><div><strong>' + kind + ' · ' + money(item.amount) +
          '</strong><p>' + escapeText(item.city) + ' · Vencimento: ' + date +
          '</p><p>' + escapeText(item.description || "Sem mensagem adicional.") +
          '</p></div><div class="bem-volunteer-actions"><button type="button" data-admin-open-doc="' +
          escapeText(item.request_id) + '" data-document-path="' + escapeText(item.document_path) +
          '">Conferir conta</button><button type="button" data-admin-publish="' +
          escapeText(item.request_id) + '">Aprovar e publicar</button><button type="button" data-admin-reject-request="' +
          escapeText(item.request_id) + '">Recusar</button></div></div>';
      }).join("");
    }

    if (adminPaymentsList) {
      if (paymentsError) adminPaymentsList.textContent = "Não foi possível carregar os pagamentos para conferência.";
      else if (!payments?.length) adminPaymentsList.textContent = "Nenhum pagamento aguardando confirmação.";
      else adminPaymentsList.innerHTML = payments.map(item =>
        '<div class="bem-request-item"><div><strong>' + money(item.paid_amount) +
        '</strong><p>Conta: ' + escapeText(item.request_id) + ' · Pagamento: ' +
        new Date(item.paid_at).toLocaleString("pt-BR") + '</p><p>Referência: ' +
        escapeText(item.receipt_reference || "Não informada") + '</p></div><div class="bem-volunteer-actions">' +
        '<button type="button" data-admin-confirm-payment="' + escapeText(item.payment_id) +
        '">Confirmar pagamento</button><button type="button" data-admin-reject-payment="' +
        escapeText(item.payment_id) + '">Não confirmar</button></div></div>'
      ).join("");
    }
  }

  if (adminPanel) {
    adminPanel.addEventListener("click", async event => {
      const button = event.target.closest("button[data-admin-approve-volunteer],button[data-admin-open-doc],button[data-admin-publish],button[data-admin-reject-request],button[data-admin-confirm-payment],button[data-admin-reject-payment]");
      if (!button) return;
      button.disabled = true;
      try {
        if (button.dataset.adminApproveVolunteer) {
          const { error } = await supabaseClient.rpc("admin_set_avova_bem_volunteer", {
            p_user_id: button.dataset.adminApproveVolunteer,
            p_approved: true,
            p_notes: "Aprovado pela equipe AVOVA Bem."
          });
          if (error) throw error;
          showVolunteerMessage("Cadastro de voluntário aprovado.", "success");
        } else if (button.dataset.adminOpenDoc) {
          const popup = window.open("about:blank", "_blank");
          const { data, error } = await supabaseClient.storage.from(bucket).createSignedUrl(button.dataset.documentPath, 300);
          if (error || !data?.signedUrl) throw new Error("Não foi possível abrir o documento para análise.");
          if (popup) popup.location.href = data.signedUrl;
          else throw new Error("Permita pop-ups para abrir o documento.");
        } else if (button.dataset.adminPublish) {
          const { error } = await supabaseClient.rpc("admin_publish_avova_bem_request", {
            p_request_id: button.dataset.adminPublish
          });
          if (error) throw error;
          showVolunteerMessage("Solicitação aprovada e publicada para voluntários aprovados.", "success");
        } else if (button.dataset.adminRejectRequest) {
          const reason = window.prompt("Motivo da recusa (obrigatório):", "");
          if (reason === null) { button.disabled = false; return; }
          const { error } = await supabaseClient.rpc("admin_reject_avova_bem_request", {
            p_request_id: button.dataset.adminRejectRequest, p_reason: reason.trim()
          });
          if (error) throw error;
          showVolunteerMessage("Solicitação recusada e decisão registrada.", "success");
        } else if (button.dataset.adminConfirmPayment || button.dataset.adminRejectPayment) {
          const confirmPayment = Boolean(button.dataset.adminConfirmPayment);
          const note = window.prompt(confirmPayment
            ? "Observação da conferência (opcional):"
            : "Motivo para não confirmar (obrigatório):", "");
          if (note === null) { button.disabled = false; return; }
          const { error } = await supabaseClient.rpc("admin_confirm_avova_bem_payment", {
            p_payment_id: confirmPayment ? button.dataset.adminConfirmPayment : button.dataset.adminRejectPayment,
            p_confirm: confirmPayment,
            p_review_note: note.trim() || null
          });
          if (error) throw error;
          showVolunteerMessage(confirmPayment ? "Pagamento confirmado. A solicitação foi marcada como paga." : "Pagamento não confirmado; a atribuição continua ativa.", "success");
        }
        await loadAdminPanel();
        await refreshVolunteerArea();
      } catch (error) {
        showVolunteerMessage(String(error?.message || error), "error");
        button.disabled = false;
      }
    });
  }

  if (opportunitiesList) {
    opportunitiesList.addEventListener("click", async event => {
      const claimButton = event.target.closest("[data-claim-request]");
      const docButton = event.target.closest("[data-open-bem-document]");
      const payButton = event.target.closest("[data-report-bem-payment]");
      const button = claimButton || docButton || payButton;
      if (!button) return;
      button.disabled = true;
      try {
        if (claimButton) {
          const { data, error } = await supabaseClient.rpc("claim_avova_bem_request", {
            p_request_id: claimButton.dataset.claimRequest
          });
          if (error) throw error;
          const assignment = Array.isArray(data) ? data[0] : data;
          if (!assignment?.assignment_id) throw new Error("A reserva não retornou uma atribuição válida.");
          showVolunteerMessage("Conta atribuída a você com segurança. Use o botão 'Ver documento' na área 'Contas que estou ajudando'.", "success");
          await refreshVolunteerArea();
        } else if (docButton) {
          await openAssignedDocument(docButton.dataset.openBemDocument);
        } else if (payButton) {
          const amount = Number(payButton.dataset.amount);
          const reference = window.prompt("Informe uma referência do comprovante (opcional). Não informe dados bancários ou senhas:", "");
          if (reference === null) { button.disabled = false; return; }
          const { error } = await supabaseClient.rpc("report_avova_bem_payment", {
            p_request_id: payButton.dataset.reportBemPayment,
            p_paid_amount: amount,
            p_paid_at: new Date().toISOString(),
            p_receipt_reference: reference.trim() || null
          });
          if (error) throw error;
          showVolunteerMessage("Pagamento registrado e enviado para confirmação da equipe AVOVA. A conta só será marcada como paga após essa conferência.", "success");
          await refreshVolunteerArea();
        }
      } catch (error) {
        showVolunteerMessage(String(error?.message || error), "error");
        button.disabled = false;
      }
    });
  }

  if (typeof supabaseClient !== "undefined" && supabaseClient) {
    supabaseClient.auth.onAuthStateChange(() => { loadRequests(); refreshVolunteerArea(); loadAdminPanel(); });
    loadRequests();
    refreshVolunteerArea();
    loadAdminPanel();
  }
})();
