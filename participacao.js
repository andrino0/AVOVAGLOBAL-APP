// AVOVA GLOBAL — cadastro básico de participação nos quatro módulos.
(() => {
  const form=document.getElementById("participationForm");
  if(!form)return;
  const message=document.getElementById("participationMessage");
  const list=document.getElementById("participationList");
  const submit=form.querySelector('button[type="submit"]');
  const labels={pending_review:"Aguardando análise",approved:"Aprovada",in_progress:"Em acompanhamento",completed:"Concluída",cancelled:"Cancelada"};
  const moduleNames={avova_educa:"AVOVA Educa",avova_planeta:"AVOVA Planeta",avova_digital:"AVOVA Digital",avova_protege:"AVOVA Protege"};
  const typeNames={offer:"Oferecer ajuda",request:"Solicitar ajuda"};
  const escapeHtml=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  function show(text,type="info"){message.textContent=text;message.className="auth-message "+type;}
  async function load(){
    if(typeof supabaseClient==="undefined"||!supabaseClient){list.textContent="O serviço de cadastro não está disponível.";return;}
    const {data:{user}}=await supabaseClient.auth.getUser();
    if(!user){list.textContent="Entre na sua conta para consultar seus registros.";return;}
    const {data,error}=await supabaseClient.from("avova_participations").select("id,module,participation_type,city,status,created_at").eq("user_id",user.id).order("created_at",{ascending:false});
    if(error){list.textContent="A estrutura de participação ainda precisa ser ativada no banco de dados. Nenhum cadastro foi enviado.";return;}
    if(!data?.length){list.textContent="Você ainda não possui participações cadastradas.";return;}
    list.innerHTML=data.map(item=>'<div class="bem-request-item"><div><strong>'+escapeHtml(moduleNames[item.module]||item.module)+' · '+escapeHtml(typeNames[item.participation_type]||item.participation_type)+'</strong><p>'+escapeHtml(item.city)+' · '+escapeHtml(labels[item.status]||item.status)+'</p></div>'+(item.status==="pending_review"?'<button type="button" data-cancel-participation="'+escapeHtml(item.id)+'">Cancelar</button>':"")+'</div>').join("");
  }
  form.addEventListener("submit",async e=>{
    e.preventDefault();
    if(typeof supabaseClient==="undefined"||!supabaseClient){show("O serviço de cadastro não está disponível. Tente novamente mais tarde.","error");return;}
    submit.disabled=true;show("Enviando sua manifestação...");
    try{
      const {data:{user},error:userError}=await supabaseClient.auth.getUser();
      if(userError)throw userError;
      if(!user)throw new Error("Entre na sua conta AVOVA antes de enviar.");
      const payload={user_id:user.id,module:document.getElementById("participationModule").value,participation_type:document.getElementById("participationType").value,city:document.getElementById("participationCity").value.trim(),details:document.getElementById("participationDetails").value.trim(),contact_preference:document.getElementById("participationContact").value,status:"pending_review"};
      const {error}=await supabaseClient.from("avova_participations").insert(payload);
      if(error)throw error;
      form.reset();show("Cadastro enviado para análise. Obrigado por participar!","success");await load();
    }catch(err){
      const raw=String(err?.message||err);
      if(/avova_participations|schema cache|does not exist/i.test(raw))show("A tela está preparada, mas a tabela segura ainda precisa ser criada no Supabase. Nenhum dado foi enviado.","error");
      else show(raw,"error");
    }finally{submit.disabled=false;}
  });
  list.addEventListener("click",async e=>{
    const button=e.target.closest("[data-cancel-participation]");
    if(!button)return;
    button.disabled=true;
    const {error}=await supabaseClient.from("avova_participations").update({status:"cancelled"}).eq("id",button.dataset.cancelParticipation).eq("status","pending_review");
    if(error)show("Não foi possível cancelar este registro.","error");else{show("Registro cancelado.","success");await load();}
  });
  if(typeof supabaseClient!=="undefined"&&supabaseClient){supabaseClient.auth.onAuthStateChange(()=>load());load();}
})();
