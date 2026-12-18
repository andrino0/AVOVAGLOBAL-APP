document.querySelectorAll("[data-toggle-password]").forEach(button=>{button.addEventListener("click",()=>{const input=document.getElementById(button.dataset.togglePassword);if(!input)return;const reveal=input.type==="password";input.type=reveal?"text":"password";button.textContent=reveal?"Ocultar":"Mostrar";button.setAttribute("aria-label",reveal?"Ocultar senha":"Mostrar senha");button.setAttribute("aria-pressed",String(reveal));});});

// Navegação do aplicativo: segue a mecânica do site, preservando os links próprios.
const pageHeader=document.querySelector(".topbar");
const floatingMenu=document.getElementById("floating-menu");
const floatingToggle=document.getElementById("floating-menu-toggle");
const floatingLinks=document.querySelectorAll("#floating-menu-panel a");
function closeFloatingMenu(){
 floatingMenu?.classList.remove("open");
 floatingToggle?.setAttribute("aria-expanded","false");
}
function updateFloatingMenu(){
 if(!pageHeader||!floatingMenu)return;
 const headerBottom=pageHeader.getBoundingClientRect().bottom;
 const authLocked=document.body.classList.contains("app-auth-locked");
 // A navegação flutuante só assume quando o cabeçalho inteiro saiu da tela.
 const shouldShow=!authLocked && headerBottom<=0;
 floatingMenu.classList.toggle("visible",shouldShow);
 if(!shouldShow)closeFloatingMenu();
}
function handleFloatingMenuScroll(){
 // Ao retomar a rolagem da página, recolhe o painel do menu flutuante.
 if(floatingMenu?.classList.contains("open"))closeFloatingMenu();
 updateFloatingMenu();
}
window.addEventListener("scroll",handleFloatingMenuScroll,{passive:true});
document.addEventListener("scroll",handleFloatingMenuScroll,{passive:true,capture:true});
window.addEventListener("wheel",closeFloatingMenu,{passive:true});
window.addEventListener("touchmove",closeFloatingMenu,{passive:true});
window.addEventListener("resize",updateFloatingMenu);
window.addEventListener("pageshow",updateFloatingMenu);
if(pageHeader && "ResizeObserver" in window){
 new ResizeObserver(updateFloatingMenu).observe(pageHeader);
}
requestAnimationFrame(updateFloatingMenu);
floatingToggle?.addEventListener("click",()=>{
 if(!floatingMenu?.classList.contains("visible"))return;
 const open=!floatingMenu.classList.contains("open");
 floatingMenu.classList.toggle("open",open);
 floatingToggle.setAttribute("aria-expanded",String(open));
});
floatingLinks.forEach(link=>link.addEventListener("click",closeFloatingMenu));
document.addEventListener("pointerdown",event=>{
 if(!floatingMenu?.classList.contains("open"))return;
 if(floatingMenu.contains(event.target))return;
 closeFloatingMenu();
},true);
document.addEventListener("keydown",event=>{if(event.key==="Escape")closeFloatingMenu();});

// // AVOVA GLOBAL — Supabase Auth (somente chave pública publishable no navegador).
const SUPABASE_URL="https://rdhyqcyjrjwnhpwqygwx.supabase.co";
const SUPABASE_PUBLISHABLE_KEY="sb_publishable_q_YKY4L4ibvhvdJmD5g1nQ_8XMdi384";
const authMessage=document.getElementById("authMessage");
const authSignedOut=document.getElementById("authSignedOut");
const authSignedIn=document.getElementById("authSignedIn");
const signupForm=document.getElementById("signupForm");
const loginForm=document.getElementById("loginForm");
const updatePasswordForm=document.getElementById("updatePasswordForm");
let supabaseClient=null;
let recoveryMode=false;

function normalizeAuthEmail(value){
  return String(value||"").normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g,"").trim().toLowerCase();
}
function showMessage(message,type="info"){
  if(!authMessage)return;
  authMessage.textContent=message;
  authMessage.className="auth-message "+type;
}
function setAuthView(user,{scrollToTop=false}={}){
  if(!authSignedOut||!authSignedIn)return;
  authSignedOut.hidden=!!user;
  authSignedIn.hidden=!user;
  document.body.classList.toggle("app-auth-locked",!user);
  document.body.classList.toggle("app-authenticated",!!user);
  if(user){
    const name=user.user_metadata?.display_name||user.user_metadata?.name||"Bem-vindo(a)!";
    document.getElementById("signedInName").textContent=name;
    document.getElementById("signedInEmail").textContent=user.email||"";
    closeFloatingMenu();
    if(scrollToTop)window.scrollTo(0,0);
    updateFloatingMenu();
  }else{
    closeFloatingMenu();
    if(scrollToTop)window.scrollTo(0,0);
  }
}
function setAuthTab(tab){
  const signup=tab==="signup";
  signupForm.hidden=!signup;
  loginForm.hidden=signup;
  document.getElementById("showSignup").classList.toggle("active",signup);
  document.getElementById("showLogin").classList.toggle("active",!signup);
  showMessage("");
}
function friendlyError(error){
  const message=String(error?.message||"Ocorreu um erro. Tente novamente.");
  if(error?.code==="invalid_credentials"||/invalid login credentials/i.test(message))return "E-mail ou senha não conferem. Use o mesmo e-mail e a senha cadastrados no AVOVA GLOBAL. Se o acesso funcionar no site e falhar aqui, informe este erro ao suporte.";
  if(/user already registered/i.test(message))return "Este e-mail já possui cadastro. Tente entrar.";
  if(/password should be at least/i.test(message))return "A senha precisa ter pelo menos 6 caracteres.";
  if(/email not confirmed/i.test(message))return "Confirme seu e-mail pelo link enviado antes de entrar.";
  if(/rate limit/i.test(message))return "Muitas tentativas. Aguarde um pouco e tente novamente.";
  return message;
}
if(window.supabase?.createClient){
  supabaseClient=window.supabase.createClient(SUPABASE_URL,SUPABASE_PUBLISHABLE_KEY,{
    auth:{
      autoRefreshToken:true,
      persistSession:true,
      detectSessionInUrl:true,
      storage:window.localStorage
    }
  });
  document.getElementById("showSignup").addEventListener("click",()=>setAuthTab("signup"));
  document.getElementById("showLogin").addEventListener("click",()=>setAuthTab("login"));
  signupForm.addEventListener("submit",async event=>{
    event.preventDefault();
    const button=signupForm.querySelector('button[type="submit"]');
    button.disabled=true;showMessage("Criando sua conta...");
    const name=document.getElementById("signupName").value.trim();
    const email=normalizeAuthEmail(document.getElementById("signupEmail").value);
    const password=document.getElementById("signupPassword").value;
    const {data,error}=await supabaseClient.auth.signUp({
      email,password,
      options:{data:{display_name:name},emailRedirectTo:"https://andrino0.github.io/AVOVAGLOBAL-APP/"}
    });
    button.disabled=false;
    if(error){showMessage(friendlyError(error),"error");return;}
    if(data.session){setAuthView(data.user,{scrollToTop:true});showMessage("Cadastro realizado. Você já está conectado(a).","success");}
    else{showMessage("Cadastro iniciado! Confira sua caixa de entrada e confirme seu e-mail para ativar a conta.","success");signupForm.reset();}
  });
  loginForm.addEventListener("submit",async event=>{
    event.preventDefault();
    const button=loginForm.querySelector('button[type="submit"]');
    button.disabled=true;showMessage("Verificando seus dados...");
    const {data,error}=await supabaseClient.auth.signInWithPassword({
      email:normalizeAuthEmail(document.getElementById("loginEmail").value),
      password:document.getElementById("loginPassword").value
    });
    button.disabled=false;
    if(error){console.warn("AVOVA Auth login recusado:",{code:error.code||null,status:error.status||null,message:error.message||null});showMessage(friendlyError(error),"error");return;}
    setAuthView(data.user,{scrollToTop:true});showMessage("Login realizado com sucesso!","success");
  });
  document.getElementById("forgotPassword").addEventListener("click",async()=>{
    const email=normalizeAuthEmail(document.getElementById("loginEmail").value);
    if(!email){showMessage("Digite seu e-mail no campo acima para receber o link de recuperação.","error");return;}
    showMessage("Enviando solicitação...");
    const {error}=await supabaseClient.auth.resetPasswordForEmail(email,{redirectTo:"https://andrino0.github.io/AVOVAGLOBAL-APP/"});
    if(error){showMessage(friendlyError(error),"error");return;}
    showMessage("Se o endereço estiver cadastrado, você receberá um e-mail com as instruções para redefinir a senha.","success");
  });
  updatePasswordForm.addEventListener("submit",async event=>{
    event.preventDefault();
    const password=document.getElementById("newPassword").value;
    const {error}=await supabaseClient.auth.updateUser({password});
    if(error){showMessage(friendlyError(error),"error");return;}
    recoveryMode=false;updatePasswordForm.hidden=true;updatePasswordForm.reset();
    showMessage("Senha alterada com sucesso!","success");
  });
  document.getElementById("logoutButton").addEventListener("click",async()=>{
    const {error}=await supabaseClient.auth.signOut();
    if(error){showMessage(friendlyError(error),"error");return;}
    setAuthView(null,{scrollToTop:true});setAuthTab("login");showMessage("Você saiu da sua conta.","success");
  });
  supabaseClient.auth.onAuthStateChange((event,session)=>{
    if(event==="PASSWORD_RECOVERY"){recoveryMode=true;setAuthView(session?.user||null);updatePasswordForm.hidden=false;showMessage("Defina sua nova senha abaixo.");}
    else if(event==="SIGNED_IN"||event==="INITIAL_SESSION"){setAuthView(session?.user||null);}
    else if(event==="SIGNED_OUT"){setAuthView(null);}
  });
}else{
  showMessage("Não foi possível carregar o serviço de cadastro. Verifique sua conexão e atualize a página.","error");
}


// Versão instalada e aviso de atualização via manifesto remoto.
const AVOVA_APP_VERSION="2.0.0";
const updateBell=document.getElementById("updateBell");
const updateNotice=document.getElementById("updateNotice");
const updateBellDot=document.getElementById("updateBellDot");
const alignUpdateBellWithLogo=()=>{
  if(!pageHeader||!updateBell||!window.matchMedia("(max-width: 800px)").matches)return;
  const brand=pageHeader.querySelector(".brand");
  if(!brand)return;
  const centeredTop=brand.offsetTop+(brand.offsetHeight-updateBell.offsetHeight)/2;
  updateBell.style.setProperty("top",Math.round(centeredTop)+"px","important");
  updateBell.style.setProperty("transform","none","important");
};
if(updateBell&&pageHeader){
  const scheduleBellAlignment=()=>requestAnimationFrame(alignUpdateBellWithLogo);
  scheduleBellAlignment();
  window.addEventListener("resize",scheduleBellAlignment);
  window.addEventListener("pageshow",scheduleBellAlignment);
  if("ResizeObserver" in window){
    const bellAlignmentObserver=new ResizeObserver(scheduleBellAlignment);
    bellAlignmentObserver.observe(pageHeader);
    const brand=pageHeader.querySelector(".brand");
    if(brand)bellAlignmentObserver.observe(brand);
  }
}
const updateNoticeTitle=document.getElementById("updateNoticeTitle");
const updateNoticeText=document.getElementById("updateNoticeText");
const updateDownloadButton=document.getElementById("updateDownloadButton");
const closeUpdateNotice=document.getElementById("closeUpdateNotice");
const versionFooter=document.getElementById("appVersionFooter");
if(versionFooter)versionFooter.textContent="Versão do aplicativo: "+AVOVA_APP_VERSION;
let avovaUpdateAvailable=false;
async function checkAvovaUpdate(){
  try{
    const response=await fetch("https://andrino0.github.io/AVOVAGLOBAL-APP/app-update.json?ts="+Date.now(),{cache:"no-store"});
    if(!response.ok)throw new Error("manifesto indisponível");
    const update=await response.json();
    const candidate=String(update.version||AVOVA_APP_VERSION).split(".").map(part=>Number.parseInt(part,10)||0);
    const installed=AVOVA_APP_VERSION.split(".").map(part=>Number.parseInt(part,10)||0);
    const parts=Math.max(candidate.length,installed.length);
    let comparison=0;
    for(let i=0;i<parts;i++){
      const difference=(candidate[i]||0)-(installed[i]||0);
      if(difference!==0){comparison=difference;break;}
    }
    avovaUpdateAvailable=comparison>0 && update.enabled!==false;
    if(updateBell)updateBell.hidden=!avovaUpdateAvailable;
    if(avovaUpdateAvailable&&typeof alignUpdateBellWithLogo==="function")requestAnimationFrame(alignUpdateBellWithLogo);
    if(updateBellDot)updateBellDot.hidden=!avovaUpdateAvailable;
    if(updateDownloadButton){
      updateDownloadButton.hidden=!avovaUpdateAvailable;
      if(avovaUpdateAvailable)updateDownloadButton.href=update.apk_url||"https://github.com/andrino0/AVOVAGLOBAL-APP/releases/latest/download/AVOVAGLOBAL.apk";
    }
    if(avovaUpdateAvailable){
      if(updateNoticeTitle)updateNoticeTitle.textContent=update.title||"Atualização disponível";
      if(updateNoticeText)updateNoticeText.textContent=update.message||"Há uma nova atualização do AVOVA GLOBAL. Toque no botão abaixo para atualizar.";
    }else{
      if(updateNoticeTitle)updateNoticeTitle.textContent="AVOVA GLOBAL atualizado";
      if(updateNoticeText)updateNoticeText.textContent="Você está utilizando a versão "+AVOVA_APP_VERSION+".";
    }
  }catch(error){
    avovaUpdateAvailable=false;
    if(updateBell)updateBell.hidden=true;
    if(updateBellDot)updateBellDot.hidden=true;
    console.warn("Não foi possível verificar atualizações do AVOVA GLOBAL.",error);
  }
}
if(updateBell&&updateNotice){
  // O aviso é movido para o nível raiz do body para não herdar contexto de posicionamento.
  if(updateNotice.parentElement!==document.body)document.body.appendChild(updateNotice);
  const positionUpdateNotice=()=>{
    if(updateNotice.hidden)return;
    const bellRect=updateBell.getBoundingClientRect();
    const noticeWidth=Math.min(310,window.innerWidth-24);
    const left=Math.max(12,Math.min(bellRect.right-noticeWidth,window.innerWidth-noticeWidth-12));
    updateNotice.style.setProperty("position","fixed","important");
    updateNotice.style.setProperty("top",Math.max(12,bellRect.bottom+8)+"px","important");
    updateNotice.style.setProperty("left",left+"px","important");
    updateNotice.style.setProperty("right","auto","important");
    updateNotice.style.setProperty("bottom","auto","important");
    updateNotice.style.setProperty("width",noticeWidth+"px","important");
    updateNotice.style.setProperty("max-width",noticeWidth+"px","important");
  };
  const dismissUpdateBell=()=>{
    updateNotice.hidden=true;
    updateBell.hidden=true;
    updateBell.setAttribute("aria-expanded","false");
  };
  updateBell.addEventListener("click",()=>{
    updateNotice.hidden=!updateNotice.hidden;
    updateBell.setAttribute("aria-expanded",String(!updateNotice.hidden));
    if(!updateNotice.hidden){
      if(!avovaUpdateAvailable){
        if(updateNoticeTitle)updateNoticeTitle.textContent="AVOVA GLOBAL atualizado";
        if(updateNoticeText)updateNoticeText.textContent="Você está utilizando a versão "+AVOVA_APP_VERSION+".";
        if(updateDownloadButton)updateDownloadButton.hidden=true;
      }
      positionUpdateNotice();
    }
  });
  closeUpdateNotice?.addEventListener("click",dismissUpdateBell);
  window.addEventListener("resize",positionUpdateNotice,{passive:true});
  window.addEventListener("orientationchange",positionUpdateNotice,{passive:true});
  updateDownloadButton?.addEventListener("click",()=>{
    updateDownloadButton.textContent="Abrindo...";
    updateDownloadButton.removeAttribute("aria-busy");
    
  });
  // Ao voltar do navegador, o botão continua disponível e não fica preso em "Abrindo".
  window.addEventListener("pageshow",()=>{
    if(updateDownloadButton){updateDownloadButton.textContent="Baixar atualização";updateDownloadButton.removeAttribute("aria-busy");}
  });
  document.addEventListener("visibilitychange",()=>{
    if(document.visibilityState==="visible"&&updateDownloadButton){
      updateDownloadButton.textContent="Baixar atualização";
      updateDownloadButton.removeAttribute("aria-busy");
    }
  });
  document.addEventListener("pointerdown",event=>{
    if(updateBell.hidden)return;
    if(updateBell.contains(event.target)||updateNotice.contains(event.target))return;
    dismissUpdateBell();
  },true);
  window.addEventListener("scroll",dismissUpdateBell,{passive:true});
  document.addEventListener("scroll",dismissUpdateBell,{passive:true,capture:true});
  checkAvovaUpdate();
  // Fecha somente quando há rolagem efetiva; não confunde arrasto/toque com scroll.
  window.addEventListener("scroll",closeNotice,{passive:true});
  document.addEventListener("scroll",closeNotice,{passive:true,capture:true});
  window.addEventListener("wheel",closeNotice,{passive:true});
}

// AVOVA GLOBAL 1.4.1 — botão flutuante circular acima da navegação Android.

// CI trigger: validate the corrected 1.4.0 Android release pipeline.


// AVOVA GLOBAL 2.0.0 — mantém qualquer campo ativo visível sem saltos de rolagem.
(function(){
  let activeField=null;
  let framePending=false;
  let retryTimer=null;

  function isFormField(element){
    return element instanceof HTMLInputElement
      || element instanceof HTMLTextAreaElement
      || element instanceof HTMLSelectElement
      || (element instanceof HTMLElement && element.isContentEditable);
  }

  function keepActiveFieldVisible(){
    if(!activeField || !activeField.isConnected || framePending)return;
    framePending=true;
    requestAnimationFrame(()=>{
      framePending=false;
      if(!activeField || !activeField.isConnected)return;
      const viewport=window.visualViewport;
      const visibleTop=viewport ? viewport.offsetTop : 0;
      const visibleBottom=viewport ? viewport.offsetTop+viewport.height : window.innerHeight;
      const rect=activeField.getBoundingClientRect();
      const margin=16;
      let delta=0;
      if(rect.bottom>visibleBottom-margin)delta=rect.bottom-(visibleBottom-margin);
      else if(rect.top<visibleTop+margin)delta=rect.top-(visibleTop+margin);
      if(Math.abs(delta)>1)window.scrollTo(window.scrollX,Math.max(0,window.scrollY+delta));
    });
  }

  document.addEventListener("focusin",event=>{
    if(!isFormField(event.target))return;
    activeField=event.target;
    keepActiveFieldVisible();
    if(retryTimer)clearTimeout(retryTimer);
    retryTimer=setTimeout(()=>{
      retryTimer=null;
      keepActiveFieldVisible();
    },180);
  },true);

  document.addEventListener("focusout",event=>{
    if(event.target!==activeField)return;
    setTimeout(()=>{
      if(document.activeElement!==activeField)activeField=null;
    },100);
  },true);

  if(window.visualViewport)window.visualViewport.addEventListener("resize",keepActiveFieldVisible,{passive:true});
  window.addEventListener("resize",keepActiveFieldVisible,{passive:true});
})();

// Preserva a posição e os campos preenchidos ao alternar para outro aplicativo.
// Senhas e arquivos não são armazenados; o estado fica somente nesta sessão da WebView.
(function(){
  const STATE_KEY="avova_app_view_state_v1";
  let saveQueued=false;
  function collectState(){
    const fields=[];
    document.querySelectorAll("input,textarea,select").forEach((field,index)=>{
      const type=(field.type||"").toLowerCase();
      if(type==="password"||type==="file"||type==="button"||type==="submit"||type==="reset")return;
      if(!field.id&&!field.name)return;
      const item={key:field.id||field.name,index,tag:field.tagName,type};
      if(type==="checkbox"||type==="radio")item.checked=field.checked;
      else item.value=field.value;
      fields.push(item);
    });
    try{
      sessionStorage.setItem(STATE_KEY,JSON.stringify({savedAt:Date.now(),x:window.scrollX,y:window.scrollY,fields}));
    }catch(error){}
  }
  function queueSave(){
    if(saveQueued)return;
    saveQueued=true;
    requestAnimationFrame(()=>{saveQueued=false;collectState();});
  }
  function restoreState(){
    let saved;
    try{saved=JSON.parse(sessionStorage.getItem(STATE_KEY)||"null");}catch(error){return;}
    if(!saved||Date.now()-Number(saved.savedAt||0)>12*60*60*1000)return;
    (saved.fields||[]).forEach(item=>{
      let field=item.key?document.getElementById(item.key):null;
      if(!field){
        const candidates=Array.from(document.querySelectorAll("input,textarea,select")).filter(el=>(el.id||el.name)==item.key);
        field=candidates[0]||null;
      }
      if(!field||field.type==="password"||field.type==="file")return;
      if(item.type==="checkbox"||item.type==="radio")field.checked=!!item.checked;
      else if(typeof item.value==="string")field.value=item.value;
    });
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(Number.isFinite(Number(saved.y)))window.scrollTo({left:Number(saved.x)||0,top:Number(saved.y),behavior:"instant"});
      updateFloatingMenu();
    }));
  }
  window.addEventListener("scroll",queueSave,{passive:true});
  document.addEventListener("input",queueSave,true);
  document.addEventListener("change",queueSave,true);
  window.addEventListener("pagehide",collectState);
  document.addEventListener("visibilitychange",()=>{
    if(document.visibilityState==="hidden")collectState();
  });
  window.addEventListener("pageshow",event=>{if(event.persisted)restoreState();});
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",restoreState,{once:true});
  else restoreState();
})();
