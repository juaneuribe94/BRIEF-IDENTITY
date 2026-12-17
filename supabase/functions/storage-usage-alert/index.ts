// BRIEF / IDENTITY v5.2.2 — monitor de capacidad de Storage.
// Se programa con Supabase Cron. Solo calcula volumen agregado por bucket.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SERVICE_ROLE = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const CLEANUP_CRON_SECRET = Deno.env.get('CLEANUP_CRON_SECRET') ?? '';
const RESEND_API_KEY = Deno.env.get('RESEND_API_KEY') ?? '';
const RESEND_FROM_EMAIL = Deno.env.get('RESEND_FROM_EMAIL') ?? '';
const ALERT_EMAIL = Deno.env.get('STORAGE_ALERT_EMAIL') ?? '';
const BUCKET = Deno.env.get('STORAGE_BUCKET') ?? 'brief-assets';
const BUDGET_BYTES = Number(Deno.env.get('STORAGE_BUDGET_BYTES') ?? '0');
const THRESHOLDS = (Deno.env.get('STORAGE_ALERT_THRESHOLDS') ?? '0.70,0.85').split(',').map(v => Number(v.trim()));
const COOLDOWN_DAYS_RAW = Number(Deno.env.get('STORAGE_ALERT_COOLDOWN_DAYS') ?? '7');
const COOLDOWN_DAYS = Number.isInteger(COOLDOWN_DAYS_RAW) ? Math.min(30, Math.max(1, COOLDOWN_DAYS_RAW)) : 7;

function json(status:number, body:Record<string,unknown>) {
  return new Response(JSON.stringify(body), {status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}});
}
function sameSecret(a:string,b:string):boolean {
  if (!a || a.length !== b.length) return false;
  let diff=0; for(let i=0;i<a.length;i++) diff |= a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function emailValid(v:string):boolean { return v.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }
async function sendEmail(to:string,subject:string,text:string):Promise<void> {
  const response=await fetch('https://api.resend.com/emails',{
    method:'POST',headers:{'Authorization':`Bearer ${RESEND_API_KEY}`,'Content-Type':'application/json'},
    body:JSON.stringify({from:RESEND_FROM_EMAIL,to:[to],subject,text}),signal:AbortSignal.timeout(12_000)
  });
  const payload=await response.json().catch(()=>({}));
  if(!response.ok)throw new Error(typeof payload?.message==='string'?payload.message.slice(0,400):`Proveedor de correo HTTP ${response.status}`);
}

Deno.serve(async(req:Request)=>{
  if(req.method!=='POST')return json(405,{ok:false,error:'Método no permitido.'});
  const supplied=(req.headers.get('authorization')||'').replace(/^Bearer\s+/i,'')||req.headers.get('x-cleanup-secret')||'';
  if(CLEANUP_CRON_SECRET.length<32||!sameSecret(supplied,CLEANUP_CRON_SECRET))return json(401,{ok:false,error:'No autorizado.'});
  if(!SUPABASE_URL||!SERVICE_ROLE)return json(503,{ok:false,error:'Supabase no está configurado.'});
  if(!Number.isSafeInteger(BUDGET_BYTES)||BUDGET_BYTES<=0)return json(200,{ok:true,disabled:true,message:'STORAGE_BUDGET_BYTES no está configurado; no se emitieron alertas.'});
  if(!RESEND_API_KEY||!RESEND_FROM_EMAIL||!emailValid(RESEND_FROM_EMAIL.replace(/^.*<([^>]+)>.*$/,'$1'))||!emailValid(ALERT_EMAIL))return json(503,{ok:false,error:'Configura Resend, remitente verificado y STORAGE_ALERT_EMAIL.'});
  if(!THRESHOLDS.length||THRESHOLDS.some(t=>!Number.isFinite(t)||t<0.1||t>=1))return json(503,{ok:false,error:'STORAGE_ALERT_THRESHOLDS debe contener porcentajes entre 0.10 y 0.99.'});
  const supabase=createClient(SUPABASE_URL,SERVICE_ROLE,{auth:{persistSession:false,autoRefreshToken:false}});
  const {data,error}=await supabase.rpc('get_brief_storage_usage',{p_bucket_id:BUCKET});
  if(error)return json(503,{ok:false,error:'No se pudo consultar el volumen agregado de Storage.'});
  const result=Array.isArray(data)?data[0]:data;
  const objectCount=Number(result?.object_count||0),usedBytes=Number(result?.total_bytes||0);
  if(!Number.isSafeInteger(usedBytes)||usedBytes<0||!Number.isSafeInteger(objectCount)||objectCount<0)return json(503,{ok:false,error:'El RPC devolvió métricas inválidas.'});
  const ratio=usedBytes/BUDGET_BYTES,now=Date.now(),cooldownMs=COOLDOWN_DAYS*86400000;
  const alerts:Array<{threshold:number;sent:boolean;skipped?:string}> = [],errors:string[]=[];
  for(const threshold of [...new Set(THRESHOLDS)].sort((a,b)=>a-b)){
    if(ratio<threshold){alerts.push({threshold,sent:false,skipped:'Por debajo del umbral'});continue;}
    const {data:prior,error:priorError}=await supabase.from('brief_storage_alert_log').select('last_notified_at').eq('bucket_id',BUCKET).eq('threshold',threshold).maybeSingle();
    if(priorError){errors.push(`Umbral ${threshold}: no se pudo leer la bitácora.`);continue;}
    const last=prior?.last_notified_at?Date.parse(prior.last_notified_at):0;
    if(last&&now-last<cooldownMs){alerts.push({threshold,sent:false,skipped:'En periodo de enfriamiento'});continue;}
    const percent=(ratio*100).toFixed(1),used=(usedBytes/1024**3).toFixed(2),budget=(BUDGET_BYTES/1024**3).toFixed(2);
    try{
      await sendEmail(ALERT_EMAIL,`Alerta de Storage · ${BUCKET} al ${percent}%`,`BRIEF / IDENTITY detectó que el bucket ${BUCKET} está en ${percent}% del presupuesto interno configurado.\n\nUso aproximado: ${used} GiB de ${budget} GiB.\nObjetos: ${objectCount}.\nUmbral: ${(threshold*100).toFixed(0)}%.\n\nEste es un umbral interno de seguimiento, no una lectura del cupo contratado ni una alerta emitida por Supabase. Revisa el panel de uso del proveedor y planifica una ampliación o limpieza aprobada.`);
      const {error:upsertError}=await supabase.from('brief_storage_alert_log').upsert({bucket_id:BUCKET,threshold,last_notified_at:new Date().toISOString()},{onConflict:'bucket_id,threshold'});
      if(upsertError)errors.push(`Umbral ${threshold}: correo enviado, pero no se guardó el cooldown.`);
      alerts.push({threshold,sent:true});
    }catch(e){errors.push(`Umbral ${threshold}: ${String((e as Error)?.message||e).slice(0,400)}`);}
  }
  return json(errors.length?207:200,{ok:errors.length===0,bucket:BUCKET,objectCount,usedBytes,budgetBytes:BUDGET_BYTES,ratio,alerts,errors});
});
