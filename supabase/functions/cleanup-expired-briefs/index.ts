// BRIEF / IDENTITY v5.2.2 — purga controlada de expedientes y objetos Storage.
// Llamada solo programada desde Supabase Cron/operación; requiere secreto independiente.
// Por defecto NO borra nada: RETENTION_DELETE_ENABLED debe ser explícitamente "true".
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SERVICE_ROLE = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const CLEANUP_CRON_SECRET = Deno.env.get('CLEANUP_CRON_SECRET') ?? '';
const BUCKET = Deno.env.get('STORAGE_BUCKET') ?? 'brief-assets';
const DELETE_ENABLED = Deno.env.get('RETENTION_DELETE_ENABLED') === 'true';
const INCOMPLETE_DAYS = Number(Deno.env.get('INCOMPLETE_RETENTION_DAYS') ?? '');
const COMPLETED_DAYS = Number(Deno.env.get('COMPLETED_RETENTION_DAYS') ?? '');
const ARCHIVED_DAYS = Number(Deno.env.get('ARCHIVED_RETENTION_DAYS') ?? '');
const MAX_RECORDS_RAW = Number(Deno.env.get('CLEANUP_MAX_RECORDS') ?? '25');
const MAX_RECORDS = Number.isInteger(MAX_RECORDS_RAW) ? Math.min(100, Math.max(1, MAX_RECORDS_RAW)) : 25;

function json(status:number, body:Record<string,unknown>) {
  return new Response(JSON.stringify(body), { status, headers:{ 'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store' } });
}
function sameSecret(a:string,b:string):boolean {
  if (!a || a.length !== b.length) return false;
  let diff=0; for(let i=0;i<a.length;i++) diff |= a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function validDays(v:number):boolean { return Number.isInteger(v) && v>=30 && v<=3650; }

Deno.serve(async (req:Request) => {
  if (req.method !== 'POST') return json(405,{ok:false,error:'Método no permitido.'});
  const supplied = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i,'') || req.headers.get('x-cleanup-secret') || '';
  if (CLEANUP_CRON_SECRET.length < 32 || !sameSecret(supplied,CLEANUP_CRON_SECRET)) return json(401,{ok:false,error:'No autorizado.'});
  if (!SUPABASE_URL || !SERVICE_ROLE) return json(503,{ok:false,error:'Supabase no está configurado.'});
  if (!DELETE_ENABLED) return json(200,{ok:true,disabled:true,deleted:0,message:'La purga está desactivada. No se borró ningún expediente.'});
  if (!validDays(INCOMPLETE_DAYS) || !validDays(COMPLETED_DAYS) || !validDays(ARCHIVED_DAYS)) {
    return json(503,{ok:false,error:'Define retenciones explícitas de entre 30 y 3650 días para incompletos, completados y archivados.'});
  }
  const supabase = createClient(SUPABASE_URL,SERVICE_ROLE,{auth:{persistSession:false,autoRefreshToken:false}});
  const now=Date.now();
  const date=(days:number)=>new Date(now-days*86400000).toISOString();
  const candidates: Array<{id:string;status:string;sortAt:string}> = [];
  const queries = [
    supabase.from('brief_submissions').select('id,status,created_at,updated_at').in('status',['receiving','received_with_errors']).lt('created_at',date(INCOMPLETE_DAYS)).order('created_at',{ascending:true}).limit(MAX_RECORDS),
    supabase.from('brief_submissions').select('id,status,created_at,updated_at').eq('status','completed').lt('updated_at',date(COMPLETED_DAYS)).order('updated_at',{ascending:true}).limit(MAX_RECORDS),
    supabase.from('brief_submissions').select('id,status,created_at,updated_at').eq('status','archived').lt('updated_at',date(ARCHIVED_DAYS)).order('updated_at',{ascending:true}).limit(MAX_RECORDS),
  ];
  for (const query of queries) {
    const result=await query;
    if(result.error) return json(503,{ok:false,error:'No se pudo seleccionar la cola de retención.'});
    for(const row of (result.data||[])) if(!candidates.some(x=>x.id===row.id)) candidates.push({id:row.id,status:row.status,sortAt:['receiving','received_with_errors'].includes(row.status)?row.created_at:row.updated_at});
  }
  candidates.sort((a,b)=>Date.parse(a.sortAt)-Date.parse(b.sortAt));
  let deleted=0; const failures:Array<{id:string;reason:string}>=[];
  for(const row of candidates.slice(0,MAX_RECORDS)) {
    // Todas las rutas v5.2.1/v5.2.2 son canónicas: <submission_id>/<asset_id>.
    const paths:string[]=[];
    let offset=0;
    while(true) {
      const {data,error}=await supabase.storage.from(BUCKET).list(row.id,{limit:1000,offset,sortBy:{column:'name',order:'asc'}});
      if(error){failures.push({id:row.id,reason:'No se pudo listar Storage; registro conservado.'});break;}
      const files=(data||[]).filter((item:any)=>Boolean(item.id)).map((item:any)=>`${row.id}/${item.name}`);
      paths.push(...files);
      if(!data || data.length<1000) break;
      offset+=1000;
    }
    if(failures.some(f=>f.id===row.id)) continue;
    let storageFailed=false;
    for(let i=0;i<paths.length;i+=100) {
      const {error}=await supabase.storage.from(BUCKET).remove(paths.slice(i,i+100));
      if(error){failures.push({id:row.id,reason:'No se pudieron borrar todos los objetos Storage; registro conservado.'});storageFailed=true;break;}
    }
    if(storageFailed) continue;
    const {error:deleteError}=await supabase.from('brief_submissions').delete().eq('id',row.id);
    if(deleteError){failures.push({id:row.id,reason:'Los objetos se retiraron, pero no se pudo borrar la fila; revisar manualmente.'});continue;}
    deleted++;
  }
  return json(failures.length?207:200,{ok:failures.length===0,disabled:false,considered:candidates.length,deleted,failures});
});
