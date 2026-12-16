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
  let lastAdminUser = null;
  let previousPendingCount = null;
  let adminRefreshTimer = null;
  const labels = {
    pending_review: "Cadastro recebido — ativação automática em andamento",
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
      .select("id,utility_type,amount,due_date,city,status,document_path")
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
          documentLink = '<p><a href="' + escapeText(signed.signedUrl) + '" target="_blank" rel="noopener">Abrir conta (link privado por 10 minutos)</a></p>';
        } else {
          documentLink = "<p>Documento reservado; não foi possível gerar o link agora.</p>";
        }
      }
      const kind = item.utility_type === "agua" ? "Água" : "Energia elétrica";
      const amount = Number(item.amount).toLocaleString("pt-BR", {style:"currency",currency:"BRL"});
      const due = item.due_date ? new Date(item.due_date + "T12:00:00").toLocaleDateString("pt-BR") : "—";
      const paid = item.status === "paid";
      const paymentButton = !paid ? '<p><button type="button" data-report-paid="' + escapeText(item.id) + '">Informar que paguei esta conta</button></p>' : "";
      return {
        paid,
        html: '<article class="bem-request-item"><div><strong>' + kind + " · " + amount + '</strong><p>' +
          escapeText(item.city) + " · Vencimento: " + due + " · " + (paid ? "Pagamento informado pelo voluntário" : "Aguardando pagamento") +
          "</p>" + documentLink + paymentButton + "</div></article>"
      };
    }));
    const active = cards.filter(item => !item.paid).map(item => item.html).join("");
    const history = cards.filter(item => item.paid).map(item => item.html).join("");
    return (active
      ? '<section class="bem-payment-active"><h4>Em andamento</h4>' + active + "</section>"
      : "") + (history
      ? '<section class="bem-payment-history"><h4>Histórico de pagamentos</h4><p>Contas pagas permanecem registradas aqui e não voltam para a lista de oportunidades.</p>' + history + "</section>"
      : "") || "<p>Você ainda não assumiu nenhuma conta.</p>";
  }
  async function loadAvailable() {
    if (!available) return;
    const { data, error } = await supabaseClient.from(requestsTable)
      .select("id,utility_type,amount,due_date,city")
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
        '</p><button type="button" data-claim-request="' + escapeText(item.id) + '">Quero assumir esta conta</button></div></article>';
    }).join("");
  }
  async function loadAdminPanel(user) {
    const panel = document.getElementById("bemAdminPanel");
    if (!panel || user.app_metadata?.role !== "admin") return;
    panel.hidden = false; lastAdminUser = user;
    const volunteerBox = document.getElementById("bemAdminVolunteers");
    const requestsBox = document.getElementById("bemAdminRequests");
    const [{data:volunteers,error:volunteerError},{data:requests,error:requestError}] = await Promise.all([
      supabaseClient.from(table).select("id,city,phone,details,created_at,status").eq("status","pending_review").order("created_at"),
      supabaseClient.from(requestsTable).select("id,utility_type,amount,due_date,city,created_at,document_path").eq("status","pending_review").order("created_at")
    ]);
    const count = requests?.length || 0;
    const countLabel=document.getElementById("bemAdminPendingCount"), bellBadge=document.getElementById("bemAdminPendingBadge");
    if(countLabel)countLabel.textContent=String(count);
    if(bellBadge){bellBadge.textContent=String(count);bellBadge.hidden=count===0;bellBadge.setAttribute("aria-label",count+" contas aguardando aprovação");}
    if(previousPendingCount!==null&&count>previousPendingCount)show("Nova solicitação recebida: "+(count-previousPendingCount)+" conta(s) aguardando sua aprovação.","info");
    previousPendingCount=count;
    if(!adminRefreshTimer)adminRefreshTimer=window.setInterval(()=>{if(lastAdminUser)loadAdminPanel(lastAdminUser);},60000);
    if(volunteerError)volunteerBox.textContent="Não foi possível carregar cadastros pendentes.";
    else volunteerBox.innerHTML=volunteers?.length?volunteers.map(v=>'<article class="bem-request-item"><div><strong>'+escapeText(v.city)+'</strong><p>'+escapeText(v.phone||"Sem telefone")+' · '+escapeText(v.details||"Sem observações")+'</p><button type="button" data-approve-volunteer="'+escapeText(v.id)+'">Aprovar voluntário</button></div></article>').join(""):"<p>Nenhum cadastro pendente.</p>";
    if(requestError)requestsBox.textContent="Não foi possível carregar solicitações pendentes. Verifique o acesso administrativo no Supabase.";
    else if(requests?.length){
      const cards=await Promise.all(requests.map(async r=>{
        const kind=r.utility_type==="agua"?"Água":"Energia elétrica";
        const amount=Number(r.amount).toLocaleString("pt-BR",{style:"currency",currency:"BRL"});
        const due=r.due_date?new Date(r.due_date+"T12:00:00").toLocaleDateString("pt-BR"):"—";
        const paymentCodeHtml="";
        let documentLink="<p>Documento privado indisponível para visualização neste momento.</p>";
        if(r.document_path){const {data:signed,error:signedError}=await supabaseClient.storage.from("avova-bem-private").createSignedUrl(r.document_path,600);if(!signedError&&signed?.signedUrl)documentLink='<p><a href="'+escapeText(signed.signedUrl)+'" target="_blank" rel="noopener">Visualizar conta (link privado por 10 minutos)</a></p>';}
        return '<article class="bem-request-item"><div><strong>'+kind+" · "+amount+'</strong><p>'+escapeText(r.city)+' · Vencimento: '+due+'</p>'+paymentCodeHtml+documentLink+'<p><button type="button" data-approve-request="'+escapeText(r.id)+'">APROVAR CONTA</button> <button type="button" data-reject-request="'+escapeText(r.id)+'">REJEITAR CONTA</button></p></div></article>';
      }));
      requestsBox.innerHTML=cards.join("");
    }else requestsBox.innerHTML="<p>Nenhuma conta aguardando análise.</p>";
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
        if (available) available.textContent = "Conclua seu cadastro para ter acesso automático às contas disponíveis.";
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
          : "Seu cadastro está aguardando a ativação automática. Atualize a tela em instantes.";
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
        details: details || null, status: "approved"
      });
      if (error) throw error;
      form.reset();
      show("Cadastro concluído! Você foi aprovado automaticamente e já pode acessar as contas disponíveis.", "success");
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
  document.getElementById("bemClaimedRequests")?.addEventListener("click", async event => {
    const button = event.target.closest("[data-report-paid]");
    if (!button) return;
    if (!confirm("Confirma que você pagou esta conta que assumiu diretamente à concessionária? Confira o código de barras e o valor antes de confirmar.")) return;
    button.disabled = true;
    try {
      const user = await getUser();
      if (!user) throw new Error("Sua sessão expirou. Entre novamente para confirmar o pagamento.");
      const { data, error } = await supabaseClient.from(requestsTable)
        .update({status:"paid",paid_at:new Date().toISOString(),updated_at:new Date().toISOString()})
        .eq("id",button.dataset.reportPaid).eq("claimed_by",user.id).eq("status","claimed")
        .select("id").maybeSingle();
      if (error) throw error;
      if (!data) throw new Error("Esta conta não está mais aguardando pagamento ou não está vinculada ao seu voluntário. Atualize a tela e confira o status.");
      show("Pagamento desta conta informado! A pessoa que solicitou ajuda verá a atualização em Minhas solicitações.", "success");
      await load();
    } catch (error) {
      show(error.message || String(error), "error");
      button.disabled = false;
    }
  });
  document.getElementById("bemAdminPanel")?.addEventListener("click",async event=>{
    const approveVolunteer=event.target.closest("[data-approve-volunteer]"),approveRequest=event.target.closest("[data-approve-request]"),rejectRequest=event.target.closest("[data-reject-request]");
    if(!approveVolunteer&&!approveRequest&&!rejectRequest)return;
    const button=approveVolunteer||approveRequest||rejectRequest;button.disabled=true;
    try{
      if(approveRequest||rejectRequest){
        const approving=Boolean(approveRequest),targetId=approving?approveRequest.dataset.approveRequest:rejectRequest.dataset.rejectRequest;
        if(!confirm("Confirma que deseja "+(approving?"aprovar e liberar esta conta aos voluntários":"rejeitar esta solicitação")+"?"))return;
        const {data,error}=await supabaseClient.from(requestsTable).update({status:approving?"available":"rejected",updated_at:new Date().toISOString()}).eq("id",targetId).eq("status","pending_review").select("id").maybeSingle();
        if(error)throw error;if(!data)throw new Error("Esta conta já foi analisada ou não está mais pendente. Atualize o painel.");
        show(approving?"Conta aprovada e liberada para voluntários.":"Solicitação rejeitada. Ela não será exibida aos voluntários.","success");
      }else{
        const {error}=await supabaseClient.from(table).update({status:"approved",updated_at:new Date().toISOString()}).eq("id",approveVolunteer.dataset.approveVolunteer);
        if(error)throw error;show("Voluntário aprovado.","success");
      }
      const user=await getUser();await loadAdminPanel(user);await load();
    }catch(error){show(error.message||String(error),"error");}finally{button.disabled=false;}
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
  const updateBell=document.getElementById("updateBell");
  updateBell?.addEventListener("click",event=>{
    const badge=document.getElementById("bemAdminPendingBadge");if(!badge||badge.hidden)return;
    event.preventDefault();event.stopImmediatePropagation();
    const details=document.getElementById("quero-pagar-conta");if(details)details.open=true;
    document.getElementById("bemAdminPanel")?.scrollIntoView({behavior:"smooth",block:"center"});
  },true);
  if (typeof supabaseClient !== "undefined" && supabaseClient) {
    supabaseClient.auth.onAuthStateChange(() => { load(); });
    load();
  }
})();
