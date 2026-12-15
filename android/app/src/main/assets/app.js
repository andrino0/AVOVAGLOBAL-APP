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
window.addEventListener("scroll",updateFloatingMenu,{passive:true});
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

// // Autenticação e dados AVOVA são controlados pelos módulos API próprios carregados no HTML.

// Versão instalada e aviso de atualização via manifesto remoto.
const AVOVA_APP_VERSION="1.5.6";
const updateBell=document.getElementById("updateBell");
const updateNotice=document.getElementById("updateNotice");
const updateBellDot=document.getElementById("updateBellDot");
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
    avovaUpdateAvailable=comparison>0;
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
  }catch(error){console.warn("Não foi possível verificar atualizações do AVOVA GLOBAL.",error);}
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
  const closeNotice=()=>{
    updateNotice.hidden=true;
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
  closeUpdateNotice?.addEventListener("click",closeNotice);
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
  checkAvovaUpdate();
  // Fecha somente quando há rolagem efetiva; não confunde arrasto/toque com scroll.
  window.addEventListener("scroll",closeNotice,{passive:true});
  document.addEventListener("scroll",closeNotice,{passive:true,capture:true});
  window.addEventListener("wheel",closeNotice,{passive:true});
}

// AVOVA GLOBAL 1.4.1 — botão flutuante circular acima da navegação Android.

// CI trigger: validate the corrected 1.4.0 Android release pipeline.


// AVOVA GLOBAL 1.4.9 — reposiciona o campo ativo dentro da área realmente visível acima do teclado.
(function(){
  let activeAuthField=null;
  let scheduled=false;
  function keepAuthFieldVisible(){
    if(!activeAuthField || !activeAuthField.isConnected || scheduled)return;
    scheduled=true;
    requestAnimationFrame(()=>{
      scheduled=false;
      if(!activeAuthField || !activeAuthField.isConnected)return;
      const viewport=window.visualViewport;
      const visibleTop=viewport ? viewport.offsetTop : 0;
      const visibleBottom=viewport ? viewport.offsetTop+viewport.height : window.innerHeight;
      const rect=activeAuthField.getBoundingClientRect();
      const margin=24;
      let delta=0;
      if(rect.bottom>visibleBottom-margin)delta=rect.bottom-visibleBottom+margin;
      else if(rect.top<visibleTop+margin)delta=rect.top-visibleTop-margin;
      if(delta!==0)window.scrollBy({top:delta,left:0,behavior:"smooth"});
      // Segunda conferência após o WebView aplicar o recuo do teclado.
      setTimeout(()=>{
        if(!activeAuthField || !activeAuthField.isConnected)return;
        const next=activeAuthField.getBoundingClientRect();
        const bottom=window.visualViewport ? window.visualViewport.offsetTop+window.visualViewport.height : window.innerHeight;
        if(next.bottom>bottom-margin)window.scrollBy({top:next.bottom-bottom+margin,left:0,behavior:"smooth"});
      },180);
    });
  }
  document.addEventListener("focusin",event=>{
    const field=event.target;
    if(!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement))return;
    if(!field.closest("#signupForm,#loginForm,#updatePasswordForm"))return;
    activeAuthField=field;
    [80,180,350,600,900].forEach(delay=>setTimeout(keepAuthFieldVisible,delay));
  },true);
  document.addEventListener("focusout",event=>{
    if(event.target===activeAuthField)setTimeout(()=>{if(document.activeElement!==activeAuthField)activeAuthField=null;},220);
  },true);
  if(window.visualViewport){
    window.visualViewport.addEventListener("resize",()=>setTimeout(keepAuthFieldVisible,80),{passive:true});
    window.visualViewport.addEventListener("scroll",()=>setTimeout(keepAuthFieldVisible,80),{passive:true});
  }
})();
