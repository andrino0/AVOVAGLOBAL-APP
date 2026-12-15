const encoder = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8", ...headers}});
const fail = (message, status=400) => json({error:message}, status);
const now = () => new Date().toISOString();
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const randomToken = (n=32) => { const b=new Uint8Array(n); crypto.getRandomValues(b); return b64url(b); };
async function sha256(value) { return b64url(await crypto.subtle.digest("SHA-256", encoder.encode(value))); }
async function passwordHash(password, salt=randomToken(16)) {
  const key=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:encoder.encode(salt),iterations:310000,hash:"SHA-256"},key,256);
  return {salt,hash:b64url(bits)};
}
async function passwordMatches(password,salt,expected) { const actual=await passwordHash(password,salt); return actual.hash===expected; }
function allowedOrigin(request, env) {
  const origin=request.headers.get("Origin")||"";
  const allowed=(env.ALLOWED_ORIGINS||"https://andrino0.github.io").split(",").map(x=>x.trim());
  return allowed.includes(origin) ? origin : allowed[0];
}
function cors(request,env) {
  return {"access-control-allow-origin":allowedOrigin(request,env),"access-control-allow-headers":"content-type,authorization","access-control-allow-methods":"GET,POST,DELETE,OPTIONS","access-control-max-age":"86400","vary":"Origin"};
}
async function body(request) { try { return await request.json(); } catch { return {}; } }
async function auth(request,env) {
  const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");
  if(!token) return null;
  const row=await env.DB.prepare("SELECT s.user_id,u.email,u.display_name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await sha256(token),now()).first();
  return row ? {id:row.user_id,email:row.email,display_name:row.display_name,role:row.role} : null;
}
async function requireUser(request,env) { const user=await auth(request,env); if(!user) throw Object.assign(new Error("Entre novamente na sua conta."),{status:401}); return user; }
async function createSession(userId,env) {
  const token=randomToken(32), expires=new Date(Date.now()+30*86400000).toISOString();
  await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(crypto.randomUUID(),userId,await sha256(token),expires,now()).run();
  return token;
}
async function sendResetEmail(email,token,env) {
  if(!env.RESEND_API_KEY || !env.MAIL_FROM) throw new Error("Recuperação de senha ainda não foi configurada.");
  const link=(env.APP_URL||"https://andrino0.github.io/AVOVAGLOBAL-APP/")+"?reset="+encodeURIComponent(token);
  const response=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"authorization":"Bearer "+env.RESEND_API_KEY,"content-type":"application/json"},body:JSON.stringify({from:env.MAIL_FROM,to:[email],subject:"Redefinição de senha — AVOVA GLOBAL",html:"<p>Recebemos um pedido para redefinir sua senha.</p><p><a href=\""+link+"\">Criar nova senha</a></p><p>O link expira em 30 minutos. Se não foi você, ignore este e-mail.</p>"})});
  if(!response.ok) throw new Error("Não foi possível enviar o e-mail de recuperação.");
}
async function handle(request,env) {
  const url=new URL(request.url), path=url.pathname.replace(/\/$/,"")||"/", method=request.method;
  if(method==="OPTIONS") return new Response(null,{status:204,headers:cors(request,env)});
  if(path==="/health" && method==="GET") return json({ok:true,service:"AVOVA API",time:now()});
  if(path==="/auth/signup" && method==="POST") {
    const b=await body(request), name=String(b.name||"").trim(), email=String(b.email||"").normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g,"").trim().toLowerCase(), password=String(b.password||"");
    if(name.length<2||name.length>100||!/^\S+@\S+\.\S+$/.test(email)||password.length<8||password.length>128) return fail("Informe nome, e-mail válido e senha com pelo menos 8 caracteres.");
    if(await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first()) return fail("Este e-mail já possui cadastro. Tente entrar.",409);
    const id=crypto.randomUUID(), p=await passwordHash(password);
    // Novos cadastros nunca recebem privilégios administrativos automaticamente.
    // O primeiro administrador deve ser provisionado diretamente no D1 por operador autorizado.
    const role="user";
    await env.DB.prepare("INSERT INTO users(id,email,display_name,password_salt,password_hash,role,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,email,name,p.salt,p.hash,role,now()).run();
    const token=await createSession(id,env);
    return json({user:{id,email,display_name:name,role},token},201);
  }
  if(path==="/auth/login" && method==="POST") {
    const b=await body(request), email=String(b.email||"").normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g,"").trim().toLowerCase(), password=String(b.password||"");
    const user=await env.DB.prepare("SELECT id,email,display_name,role,password_salt,password_hash FROM users WHERE email=?").bind(email).first();
    if(!user||!await passwordMatches(password,user.password_salt,user.password_hash)) return fail("E-mail ou senha incorretos.",401);
    const token=await createSession(user.id,env);
    return json({user:{id:user.id,email:user.email,display_name:user.display_name,role:user.role},token});
  }
  if(path==="/auth/me" && method==="GET") { const user=await auth(request,env); return user?json({user}):fail("Não autenticado.",401); }
  if(path==="/auth/logout" && method==="POST") {
    const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");
    if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ok:true});
  }
  if(path==="/auth/forgot-password" && method==="POST") {
    const b=await body(request), email=String(b.email||"").trim().toLowerCase(), user=await env.DB.prepare("SELECT id,email FROM users WHERE email=?").bind(email).first();
    if(user) { const token=randomToken(32); await env.DB.prepare("INSERT INTO password_resets(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(crypto.randomUUID(),user.id,await sha256(token),new Date(Date.now()+1800000).toISOString(),now()).run(); await sendResetEmail(email,token,env); }
    return json({ok:true,message:"Se o e-mail estiver cadastrado, enviaremos as instruções."});
  }
  if(path==="/auth/reset-password" && method==="POST") {
    const b=await body(request), token=String(b.token||""), password=String(b.password||"");
    if(password.length<8||password.length>128) return fail("A nova senha precisa ter pelo menos 8 caracteres.");
    const reset=await env.DB.prepare("SELECT id,user_id FROM password_resets WHERE token_hash=? AND expires_at>?").bind(await sha256(token),now()).first();
    if(!reset) return fail("Link inválido ou expirado.",400);
    const p=await passwordHash(password);
    await env.DB.prepare("UPDATE users SET password_salt=?,password_hash=?,updated_at=? WHERE id=?").bind(p.salt,p.hash,now(),reset.user_id).run();
    await env.DB.prepare("DELETE FROM password_resets WHERE user_id=?").bind(reset.user_id).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(reset.user_id).run();
    return json({ok:true,message:"Senha alterada. Entre novamente."});
  }
  if(path==="/bem/requests" && method==="POST") {
    const user=await requireUser(request,env), form=await request.formData(), file=form.get("file");
    const utilityType=String(form.get("utility_type")||""), amount=Number(form.get("amount")), dueDate=String(form.get("due_date")||""), city=String(form.get("city")||"").trim();
    if(!(file instanceof File)||file.size<1||file.size>8*1024*1024||!["application/pdf","image/jpeg","image/png"].includes(file.type)) return fail("Anexe um PDF, JPG ou PNG de até 8 MB.");
    if(!["agua","energia"].includes(utilityType)||!Number.isFinite(amount)||amount<=0||amount>999999||!/^\d{4}-\d{2}-\d{2}$/.test(dueDate)||!city||city.length>100) return fail("Confira tipo, valor, vencimento e cidade da conta.");
    const id=crypto.randomUUID(), key="bills/"+user.id+"/"+id;
    await env.FILES.put(key,file.stream(),{httpMetadata:{contentType:file.type}});
    try {
      await env.DB.prepare("INSERT INTO bill_requests(id,requester_id,utility_type,amount,due_date,city,description,document_key,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,'pending_review',?,?)").bind(id,user.id,utilityType,amount,dueDate,city,String(form.get("description")||"").slice(0,1000),key,now(),now()).run();
    } catch(error) { await env.FILES.delete(key); throw error; }
    return json({ok:true,id},201);
  }
  if(path==="/bem/requests" && method==="GET") {
    const user=await requireUser(request,env);
    const rows=await env.DB.prepare("SELECT id,utility_type,amount,due_date,status,created_at FROM bill_requests WHERE requester_id=? ORDER BY created_at DESC").bind(user.id).all();
    return json({items:rows.results||[]});
  }
  if(path==="/bem/requests/cancel" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request);
    const r=await env.DB.prepare("UPDATE bill_requests SET status='cancelled',updated_at=? WHERE id=? AND requester_id=? AND status='pending_review'").bind(now(),String(b.id),user.id).run();
    return json({ok:(r.meta?.changes||0)>0});
  }
  if(path==="/bem/volunteers" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request);
    const existing=await env.DB.prepare("SELECT id FROM volunteers WHERE user_id=? AND status IN ('pending_review','approved')").bind(user.id).first();
    if(existing) return fail("Seu cadastro de voluntário já está registrado.",409);
    const id=crypto.randomUUID();
    await env.DB.prepare("INSERT INTO volunteers(id,user_id,city,phone,details,status,created_at) VALUES(?,?,?,?,?,'pending_review',?)").bind(id,user.id,String(b.city||"").slice(0,100),String(b.phone||"").slice(0,30),String(b.details||"").slice(0,800),now()).run();
    return json({ok:true},201);
  }
  if(path==="/bem/volunteers/me" && method==="GET") {
    const user=await requireUser(request,env);
    const item=await env.DB.prepare("SELECT city,status,created_at FROM volunteers WHERE user_id=? ORDER BY created_at DESC LIMIT 1").bind(user.id).first();
    return json({item:item||null});
  }
  if(path==="/bem/available" && method==="GET") {
    const user=await requireUser(request,env);
    const volunteer=await env.DB.prepare("SELECT id FROM volunteers WHERE user_id=? AND status='approved'").bind(user.id).first();
    if(!volunteer) return fail("Cadastro de voluntário ainda não aprovado.",403);
    const rows=await env.DB.prepare("SELECT id,utility_type,amount,due_date,city FROM bill_requests WHERE status='available' AND claimed_by IS NULL ORDER BY created_at").all();
    return json({items:rows.results||[]});
  }
  if(path==="/bem/claimed" && method==="GET") {
    const user=await requireUser(request,env);
    const rows=await env.DB.prepare("SELECT id,utility_type,amount,due_date,city,status FROM bill_requests WHERE claimed_by=? AND status IN ('claimed','paid') ORDER BY claimed_at DESC").bind(user.id).all();
    return json({items:rows.results||[]});
  }
  if(path==="/bem/claim" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request);
    const approved=await env.DB.prepare("SELECT id FROM volunteers WHERE user_id=? AND status='approved'").bind(user.id).first();
    if(!approved) return fail("Somente voluntários aprovados podem assumir contas.",403);
    const r=await env.DB.prepare("UPDATE bill_requests SET status='claimed',claimed_by=?,claimed_at=?,updated_at=? WHERE id=? AND status='available' AND claimed_by IS NULL").bind(user.id,now(),now(),String(b.id)).run();
    return (r.meta?.changes||0)>0?json({ok:true}):fail("Outra pessoa acabou de assumir esta conta. Atualize a lista.",409);
  }
  if(path==="/bem/paid" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request);
    const r=await env.DB.prepare("UPDATE bill_requests SET status='paid',paid_at=?,updated_at=? WHERE id=? AND claimed_by=? AND status='claimed'").bind(now(),now(),String(b.id),user.id).run();
    return (r.meta?.changes||0)>0?json({ok:true}):fail("Não foi possível registrar o pagamento.",409);
  }
  const fileMatch=path.match(/^\/bem\/files\/([a-f0-9-]+)$/i);
  if(fileMatch && method==="GET") {
    const user=await requireUser(request,env), item=await env.DB.prepare("SELECT requester_id,claimed_by,document_key FROM bill_requests WHERE id=?").bind(fileMatch[1]).first();
    if(!item) return fail("Documento não encontrado.",404);
    if(item.requester_id!==user.id && item.claimed_by!==user.id && user.role!=="admin") return fail("Acesso não autorizado.",403);
    const obj=await env.FILES.get(item.document_key);
    if(!obj) return fail("Documento não encontrado.",404);
    return new Response(obj.body,{headers:{"content-type":obj.httpMetadata?.contentType||"application/octet-stream","cache-control":"private, no-store","content-disposition":"inline"}});
  }
  if(path.startsWith("/admin/") && method==="GET") {
    const user=await requireUser(request,env);
    if(user.role!=="admin") return fail("Acesso restrito à administração.",403);
    if(path==="/admin/volunteers") { const r=await env.DB.prepare("SELECT v.id,v.city,v.phone,v.details,v.created_at,v.status,u.email,u.display_name FROM volunteers v JOIN users u ON u.id=v.user_id WHERE v.status='pending_review' ORDER BY v.created_at").all(); return json({items:r.results||[]}); }
    if(path==="/admin/requests") { const r=await env.DB.prepare("SELECT b.id,b.utility_type,b.amount,b.due_date,b.city,b.created_at,u.email,u.display_name FROM bill_requests b JOIN users u ON u.id=b.requester_id WHERE b.status='pending_review' ORDER BY b.created_at").all(); return json({items:r.results||[]}); }
  }
  if(path==="/admin/approve-volunteer" && method==="POST" || path==="/admin/release-request" && method==="POST") {
    const user=await requireUser(request,env); if(user.role!=="admin") return fail("Acesso restrito à administração.",403);
    const b=await body(request), isVolunteer=path.includes("volunteer");
    const sql=isVolunteer?"UPDATE volunteers SET status='approved',updated_at=? WHERE id=? AND status='pending_review'":"UPDATE bill_requests SET status='available',updated_at=? WHERE id=? AND status='pending_review'";
    const r=await env.DB.prepare(sql).bind(now(),String(b.id)).run();
    return json({ok:(r.meta?.changes||0)>0});
  }
  if(path==="/participations" && method==="GET") {
    const user=await requireUser(request,env), r=await env.DB.prepare("SELECT id,module,participation_type,city,status,created_at FROM participations WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();
    return json({items:r.results||[]});
  }
  if(path==="/participations" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request), id=crypto.randomUUID();
    await env.DB.prepare("INSERT INTO participations(id,user_id,module,participation_type,city,details,contact_preference,status,created_at) VALUES(?,?,?,?,?,?,?,'pending_review',?)").bind(id,user.id,String(b.module),String(b.participation_type),String(b.city).slice(0,100),String(b.details).slice(0,1200),String(b.contact_preference),now()).run();
    return json({ok:true,id},201);
  }
  if(path==="/participations/cancel" && method==="POST") {
    const user=await requireUser(request,env), b=await body(request), r=await env.DB.prepare("UPDATE participations SET status='cancelled' WHERE id=? AND user_id=? AND status='pending_review'").bind(String(b.id),user.id).run();
    return json({ok:(r.meta?.changes||0)>0});
  }
  return fail("Rota não encontrada.",404);
}
export default {
  async fetch(request,env) {
    const headers=cors(request,env);
    try {
      const response=await handle(request,env);
      const merged=new Headers(response.headers); for(const [k,v] of Object.entries(headers)) merged.set(k,v);
      return new Response(response.body,{status:response.status,headers:merged});
    } catch(error) {
      return json({error:error.message||"Erro interno."},error.status||500,headers);
    }
  }
};