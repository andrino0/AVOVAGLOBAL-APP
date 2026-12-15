if("serviceWorker"in navigator&&location.protocol!=="file:"){window.addEventListener("load",()=>navigator.serviceWorker.register("./service-worker.js").catch(()=>{}))}

// Menu flutuante igual ao site institucional: aparece após sair do cabeçalho.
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
 floatingMenu.classList.toggle("visible",headerBottom<0);
 if(headerBottom>=0){closeFloatingMenu();}
}
floatingToggle?.addEventListener("click",()=>{
 const open=floatingMenu.classList.toggle("open");
 floatingToggle.setAttribute("aria-expanded",String(open));
});
floatingLinks.forEach(link=>link.addEventListener("click",closeFloatingMenu));
document.addEventListener("pointerdown",event=>{
 if(!floatingMenu?.classList.contains("open"))return;
 if(floatingMenu.contains(event.target))return;
 closeFloatingMenu();
},true);
document.addEventListener("keydown",event=>{
 if(event.key==="Escape")closeFloatingMenu();
});
window.addEventListener("scroll",updateFloatingMenu,{passive:true});
window.addEventListener("resize",updateFloatingMenu);
updateFloatingMenu();

// Autenticação e dados AVOVA são controlados pelos módulos API próprios carregados no HTML.

// Versão instalada e aviso de atualização via manifesto remoto.
const AVOVA_APP_VERSION="1.5.0";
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
    const current=AVOVA_APP_VERSION.split(".").map(part=>Number.parseInt(part,10)||0);
    const latest=String(update.version||AVOVA_APP_VERSION).split(".").map(part=>Number.parseInt(part,10)||0);
    let comparison=0;
    for(let i=0;i<Math.max(current.length,latest.length);i++){
      const difference=(latest[i]||0)-(current[i]||0);
      if(difference!==0){comparison=difference;break;}
    }
    avovaUpdateAvailable=comparison>0;
    if(updateBellDot)updateBellDot.hidden=!avovaUpdateAvailable;
    if(updateDownloadButton){
      updateDownloadButton.hidden=!avovaUpdateAvailable;
      if(avovaUpdateAvailable)updateDownloadButton.href=update.apk_url||"https://github.com/andrino0/AVOVAGLOBAL-APP/releases/latest/download/AVOVAGLOBAL.apk";
    }
    if(avovaUpdateAvailable){
      if(updateNoticeTitle)updateNoticeTitle.textContent=update.title||"Atualização do AVOVA GLOBAL";
      if(updateNoticeText)updateNoticeText.textContent=update.message||"Uma nova versão do aplicativo está disponível.";
    }
  }catch(error){console.warn("Não foi possível verificar atualizações do AVOVA GLOBAL.",error);}
}
if(updateBell&&updateNotice){
  updateBell.addEventListener("click",()=>{updateNotice.hidden=!updateNotice.hidden;updateBell.setAttribute("aria-expanded",String(!updateNotice.hidden));if(!updateNotice.hidden&&!avovaUpdateAvailable){if(updateNoticeTitle)updateNoticeTitle.textContent="AVOVA GLOBAL atualizado";if(updateNoticeText)updateNoticeText.textContent="Você está utilizando a versão "+AVOVA_APP_VERSION+".";if(updateDownloadButton)updateDownloadButton.hidden=true;}});
  closeUpdateNotice?.addEventListener("click",()=>{updateNotice.hidden=true;updateBell.setAttribute("aria-expanded","false");});
  checkAvovaUpdate();
}
