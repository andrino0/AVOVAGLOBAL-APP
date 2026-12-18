// AVOVA Bem — cadastro, consulta de oportunidades e reserva de contas por voluntários aprovados.
(() => {
  const form = document.getElementById("bemVolunteerForm");
  if (!form) return;
  const message = document.getElementById("bemVolunteerMessage");
  const status = document.getElementById("bemVolunteerStatus");
  const available = document.getElementById("bemAvailableRequests");
  const submit = form.querySelector('button[type="submit"]');
  const table = "avova_bem_volunteers";
  const requestsTable = "avova_bem_requests";
  const labels = {
    pending_review: "Cadastro recebido — aguardando análise",
    approved: "Cadastro aprovado",
    paused: "Cadastro pausado"
  };
  function show(text, type = "info") {
    message.textContent = text;
    message.className = "auth-message " + type;
  }
  function escapeText(value) {
    return String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  }
  async function getUser() {
    const { data, error } = await supabaseClient.auth.getUser();
    if (error) throw error;
    return data.user || null;
  }
  async function loadClaimed(user) {
    const { data, error } = await supabaseClient.from(requestsTable)
      .select("id,utility_type,amount,due_date,city,status,document_path,payment_code")
      .eq("claimed_by", user.id).in("status", ["claimed","paid"])
      .order("claimed_at", { ascending: false });
    if (error) throw error;
    if (!data?.length) return "<p>Você ainda não assumiu nenhuma conta.</p>";
    const cards = await Promise.all(data.map(async item => {
      let documentLink = "";
      if (item.document_path) {
        const { data: signed, error: signedError } = await supabaseClient.storage
          .from("avova-bem-private").createSignedUrl(item.document_path, 600);
        if (!signedError && signed?.signedUrl) {
          const docType = String(item.document_path).split(".").pop().toLowerCase();
          documentLink = '<p><button type="button" class="bem-open-document" data-open-document="' + escapeText(signed.signedUrl) + '" data-document-type="' + escapeText(docType) + '">Abrir conta</button> <small>Documento privado · link válido por 10 minutos</small></p>';
        } else {
          documentLink = "<p>Documento reservado; não foi possível gerar o link agora.</p>";
        }
      }
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const amount = Number(item.amount).toLocaleString("pt-BR", {style:"currency",currency:"BRL"});
      const due = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      const paymentButton = item.status === "claimed" ? '<p><button type="button" data-report-paid="' + escapeText(item.id) + '">Informar que paguei esta conta</button></p>' : "";
      return '<article class="bem-request-item"><div><strong>' + kind + " · " + amount + '</strong><p>' +
        escapeText(item.city) + " · Vencimento: " + due + " · " + (item.status === "paid" ? "Pagamento informado pelo voluntário" : "Aguardando pagamento") +
        "</p>" + (item.payment_code ? '<p><strong>Linha digitável:</strong> <span class="bem-payment-code">' + escapeText(item.payment_code) + '</span> <button type="button" data-copy-payment-code="' + escapeText(item.payment_code) + '">Copiar código</button></p>' : '<p class="bem-code-missing">Código da conta não informado; consulte o documento.</p>') + documentLink + paymentButton + "</div></article>";
    }));
    return cards.join("");
  }
  async function loadAvailable() {
    if (!available) return;
    const { data, error } = await supabaseClient.from(requestsTable)
      .select("id,utility_type,amount,due_date,city,payment_code")
      .eq("status", "available").is("claimed_by", null)
      .order("created_at", { ascending: true });
    if (error) {
      available.textContent = "Não foi possível carregar as contas disponíveis.";
      return;
    }
    if (!data?.length) {
      available.innerHTML = "<p>No momento, não há contas liberadas para voluntários.</p>";
      return;
    }
    available.innerHTML = data.map(item => {
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const amount = Number(item.amount).toLocaleString("pt-BR", {style:"currency",currency:"BRL"});
      const due = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      return '<article class="bem-request-item"><div><strong>' + kind + " · " + amount + '</strong><p>' +
        escapeText(item.city) + " · Vencimento: " + due +
        (item.payment_code ? '</p><p><strong>Linha digitável:</strong> <span class="bem-payment-code">' + escapeText(item.payment_code) + '</span> <button type="button" data-copy-payment-code="' + escapeText(item.payment_code) + '">Copiar código</button></p>' : '</p><p>Código da conta não informado.</p>') +
        '<button type="button" data-claim-request="' + escapeText(item.id) + '">Quero assumir esta conta</button></div></article>';
    }).join("");
  }
  async function loadAdminPanel(user) {
    const panel = document.getElementById("bemAdminPanel");
    if (!panel || user.app_metadata?.role !== "admin") return;
    panel.hidden = false;
    const volunteerBox = document.getElementById("bemAdminVolunteers");
    const requestsBox = document.getElementById("bemAdminRequests");
    const requestStatusLabels = {
      pending_review: "Aguardando análise",
      available: "Disponível para voluntários",
      claimed: "Assumida por voluntário",
      paid: "Pagamento informado",
      rejected: "Rejeitada",
      cancelled: "Cancelada"
    };
    const [{ data: volunteers, error: volunteerError }, { data: requests, error: requestError }] = await Promise.all([
      supabaseClient.from(table)
        .select("id,city,phone,details,created_at,status")
        .order("created_at", { ascending: false }),
      supabaseClient.from(requestsTable)
        .select("id,utility_type,amount,due_date,city,created_at,status,payment_code,document_path")
        .order("created_at", { ascending: false })
    ]);
    if (volunteerError) {
      volunteerBox.textContent = "Não foi possível carregar os cadastros de voluntários. Verifique a permissão de leitura desta conta administradora.";
    } else {
      volunteerBox.innerHTML = volunteers?.length ? volunteers.map(v => {
        const created = v.created_at ? new Date(v.created_at).toLocaleString("pt-BR") : "Data não informada";
        const action = v.status === "pending_review"
          ? '<button type="button" data-approve-volunteer="' + escapeText(v.id) + '">Aprovar voluntário</button>'
          : "";
        return '<article class="bem-request-item"><div><strong>' + escapeText(v.city || "Cidade não informada") + '</strong><p>' +
          escapeText(v.phone || "Sem telefone") + ' · ' + escapeText(v.details || "Sem observações") +
          '</p><p>Status: <strong>' + escapeText(labels[v.status] || v.status || "Não informado") + '</strong> · Cadastro: ' + escapeText(created) + '</p>' +
          action + '</div></article>';
      }).join("") : "<p>Nenhum cadastro de voluntário encontrado.</p>";
    }
    if (requestError) {
      requestsBox.textContent = "Não foi possível carregar as contas registradas. Verifique a permissão de leitura desta conta administradora.";
    } else {
      const cards = await Promise.all((requests || []).map(async r => {
        const kind = r.utility_type === "agua" ? "Água" : "Energia elétrica";
        const amount = Number(r.amount).toLocaleString("pt-BR", {style:"currency",currency:"BRL"});
        const due = r.due_date ? new Date(r.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
        const created = r.created_at ? new Date(r.created_at).toLocaleString("pt-BR") : "Data não informada";
        let documentLink = "<p>Documento não anexado.</p>";
        if (r.document_path) {
          const { data: signed, error: signedError } = await supabaseClient.storage
            .from("avova-bem-private").createSignedUrl(r.document_path, 600);
          if (!signedError && signed?.signedUrl) {
            const docType = String(r.document_path).split(".").pop().toLowerCase();
            documentLink = '<p><a href="' + escapeText(signed.signedUrl) + '" data-open-document="' + escapeText(signed.signedUrl) +
              '" data-document-type="' + escapeText(docType) + '" target="_blank" rel="noopener">Abrir conta</a> <small>Documento privado · link válido por 10 minutos</small></p>';
          } else {
            documentLink = "<p>Documento privado; esta conta não recebeu permissão para visualizá-lo.</p>";
          }
        }
        const paymentCode = r.payment_code
          ? '<p><strong>Linha digitável:</strong> ' + escapeText(r.payment_code) + '</p>'
          : "";
        const action = r.status === "pending_review"
          ? '<button type="button" data-release-request="' + escapeText(r.id) + '">Liberar para voluntários</button>'
          : "";
        return '<article class="bem-request-item"><div><strong>' + kind + " · " + amount + '</strong><p>' +
          escapeText(r.city || "Cidade não informada") + ' · Vencimento: ' + due +
          '</p><p>Status: <strong>' + escapeText(requestStatusLabels[r.status] || r.status || "Não informado") +
          '</strong> · Recebida: ' + escapeText(created) + '</p>' + paymentCode + documentLink + action + '</div></article>';
      }));
      requestsBox.innerHTML = cards.length ? cards.join("") : "<p>Nenhuma conta registrada.</p>";
    }
  }
  async function load() {
    if (typeof supabaseClient === "undefined" || !supabaseClient) {
      status.textContent = "O serviço de cadastro não está disponível.";
      return;
    }
    try {
      const user = await getUser();
      if (!user) {
        const adminPanel = document.getElementById("bemAdminPanel");
        if (adminPanel) {
          adminPanel.hidden = true;
          const volunteerBox = document.getElementById("bemAdminVolunteers");
          const requestsBox = document.getElementById("bemAdminRequests");
          if (volunteerBox) volunteerBox.replaceChildren();
          if (requestsBox) requestsBox.replaceChildren();
        }
        const claimedContainer = document.getElementById("bemClaimedRequests");
        if (claimedContainer) claimedContainer.innerHTML = "<p>Entre na sua conta para consultar suas contas assumidas.</p>";
        status.textContent = "Entre na sua conta AVOVA para consultar seu cadastro.";
        if (available) available.textContent = "Entre com seu login de voluntário para ver oportunidades.";
        return;
      }
      await loadAdminPanel(user);
      const { data, error } = await supabaseClient.from(table)
        .select("city,status,created_at").eq("user_id", user.id)
        .order("created_at", { ascending: false }).limit(1);
      if (error) throw error;
      if (!data?.length) {
        status.textContent = "Você ainda não possui cadastro de voluntário.";
        if (available) available.textContent = "Cadastre-se e aguarde a aprovação para visualizar contas disponíveis.";
        return;
      }
      const item = data[0];
      status.textContent = (labels[item.status] || item.status) + " · " + item.city;
      if (item.status === "approved") {
        await loadAvailable();
        const claimedHtml = await loadClaimed(user);
        const claimedContainer = document.getElementById("bemClaimedRequests");
        if (claimedContainer) claimedContainer.innerHTML = claimedHtml;
      } else if (available) {
        available.textContent = item.status === "paused"
          ? "Seu cadastro está pausado. Entre em contato com a equipe AVOVA."
          : "Seu cadastro será analisado pela equipe. As oportunidades aparecem aqui após a aprovação.";
      }
    } catch (error) {
      status.textContent = "Não foi possível consultar seu cadastro: " + (error.message || error);
    }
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
      const user = await getUser();
      if (!user) throw new Error("Entre com seu login AVOVA antes de se cadastrar.");
      if (!document.getElementById("bemVolunteerConsent").checked) {
        throw new Error("Confirme que deseja participar voluntariamente.");
      }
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
      show("Cadastro recebido! Aguarde a análise da equipe AVOVA.", "success");
      await load();
    } catch (error) {
      const raw = String(error?.message || error);
      if (/avova_bem_volunteers|schema cache|does not exist/i.test(raw)) {
        show("A estrutura de voluntários ainda precisa ser aplicada no Supabase. Nenhum cadastro foi enviado.", "error");
      } else show(raw, "error");
    } finally {
      submit.disabled = false;
    }
  });
  // Visualizador privado de contas: abre imagens/PDF em uma tela interna com retorno explícito.
  let documentViewer = null;
  function closeDocumentViewer(updateHistory = true) {
    if (!documentViewer) return;
    documentViewer.remove();
    documentViewer = null;
    if (updateHistory && history.state?.avovaDocumentViewer) history.back();
  }
  function openDocumentViewer(url, type) {
    closeDocumentViewer(false);
    const isPdf = type === "pdf";
    const content = isPdf
      ? '<iframe title="Documento da conta" src="' + escapeText(url) + '" style="width:100%;height:calc(100% - 64px);border:0;background:#fff"></iframe><p class="bem-viewer-fallback"><a href="' + escapeText(url) + '" target="_blank" rel="noopener">Se o PDF não aparecer, abrir em nova aba</a></p>'
      : '<img alt="Imagem da conta" src="' + escapeText(url) + '" style="display:block;max-width:100%;max-height:calc(100% - 76px);object-fit:contain;margin:12px auto;background:#fff">';
    documentViewer = document.createElement("div");
    documentViewer.className = "bem-document-viewer";
    documentViewer.setAttribute("role", "dialog");
    documentViewer.setAttribute("aria-modal", "true");
    documentViewer.innerHTML = '<div class="bem-document-toolbar"><button type="button" data-close-document>← Voltar</button><strong>Documento da conta</strong></div><div class="bem-document-content">' + content + '</div>';
    document.body.appendChild(documentViewer);
    if (!isPdf) {
      const image = documentViewer.querySelector("img");
      image.addEventListener("error", () => {
        const area = documentViewer?.querySelector(".bem-document-content");
        if (area) area.innerHTML = '<p class="bem-viewer-error">Não foi possível exibir a imagem. Gere um novo link e tente novamente.</p>';
      }, { once: true });
    }
    history.pushState({ avovaDocumentViewer: true }, "");
  }
  document.addEventListener("click", event => {
    const openButton = event.target.closest("[data-open-document]");
    if (openButton) {
      event.preventDefault();
      openDocumentViewer(openButton.dataset.openDocument, openButton.dataset.documentType);
      return;
    }
    if (event.target.closest("[data-close-document]")) closeDocumentViewer();
  });
  window.addEventListener("popstate", () => {
    if (documentViewer) closeDocumentViewer(false);
  });

  document.addEventListener("click", async event => {
    const copyButton = event.target.closest("[data-copy-payment-code]");
    if (!copyButton) return;
    const code = copyButton.dataset.copyPaymentCode;
    try {
      await navigator.clipboard.writeText(code);
      copyButton.textContent = "Código copiado!";
    } catch (_) {
      const field = document.createElement("textarea");
      field.value = code; document.body.appendChild(field); field.select();
      const copied = document.execCommand("copy"); field.remove();
      copyButton.textContent = copied ? "Código copiado!" : "Selecione o código para copiar";
    }
  });
  document.getElementById("bemClaimedRequests")?.addEventListener("click", async event => {
    const button = event.target.closest("[data-report-paid]");
    if (!button) return;
    if (!confirm("Confirma que você pagou esta conta diretamente à concessionária?")) return;
    button.disabled = true;
    try {
      const { data, error } = await supabaseClient.from(requestsTable)
        .update({status:"paid",paid_at:new Date().toISOString(),updated_at:new Date().toISOString()})
        .eq("id",button.dataset.reportPaid).eq("status","claimed").select("id").maybeSingle();
      if (error) throw error;
      if (!data) throw new Error("Não foi possível registrar. Atualize a tela e confira o status da conta.");
      show("Pagamento informado! O solicitante verá a atualização na área Minhas solicitações.", "success");
      await load();
    } catch (error) {
      show(error.message || String(error), "error");
      button.disabled = false;
    }
  });
  document.getElementById("bemAdminPanel")?.addEventListener("click", async event => {
    const approve = event.target.closest("[data-approve-volunteer]");
    const release = event.target.closest("[data-release-request]");
    if (!approve && !release) return;
    const button = approve || release;
    button.disabled = true;
    try {
      const targetTable = approve ? table : requestsTable;
      const payload = approve
        ? {status:"approved",updated_at:new Date().toISOString()}
        : {status:"available",updated_at:new Date().toISOString()};
      const targetId = approve ? approve.dataset.approveVolunteer : release.dataset.releaseRequest;
      const { error } = await supabaseClient.from(targetTable).update(payload).eq("id",targetId);
      if (error) throw error;
      show(approve ? "Voluntário aprovado." : "Conta liberada para voluntários.", "success");
      const user = await getUser();
      await loadAdminPanel(user);
      await load();
    } catch (error) {
      show(error.message || String(error), "error");
    } finally {
      button.disabled = false;
    }
  });
  available?.addEventListener("click", async event => {
    const button = event.target.closest("[data-claim-request]");
    if (!button) return;
    button.disabled = true;
    show("Reservando a conta para você...");
    try {
      const user = await getUser();
      if (!user) throw new Error("Sua sessão expirou. Entre novamente.");
      const { data, error } = await supabaseClient.from(requestsTable)
        .update({status:"claimed",claimed_by:user.id,claimed_at:new Date().toISOString(),updated_at:new Date().toISOString()})
        .eq("id", button.dataset.claimRequest).eq("status","available").is("claimed_by",null)
        .select("id").maybeSingle();
      if (error) throw error;
      if (!data) throw new Error("Outra pessoa acabou de assumir esta conta. Atualize a lista.");
      show("Conta reservada para você. Abra o documento na área 'Contas que assumi' e faça o pagamento diretamente à concessionária.", "success");
      await load();
    } catch (error) {
      show(error.message || String(error), "error");
      await loadAvailable();
    } finally {
      button.disabled = false;
    }
  });
  if (typeof supabaseClient !== "undefined" && supabaseClient) {
    supabaseClient.auth.onAuthStateChange(() => { load(); });
    load();
  }
})();
