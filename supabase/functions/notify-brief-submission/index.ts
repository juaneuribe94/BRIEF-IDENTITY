// BRIEF / IDENTITY v5.2.2 — confirmación de recepción por correo.
// Protegida por origen HTTPS exacto + ID y token secreto de expediente.
// El token en claro nunca se almacena ni se envía al proveedor de correo.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SERVICE_ROLE = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const RESEND_API_KEY = Deno.env.get('RESEND_API_KEY') ?? '';
const RESEND_FROM_EMAIL = Deno.env.get('RESEND_FROM_EMAIL') ?? '';
const STUDIO_NOTIFICATION_EMAIL = Deno.env.get('STUDIO_NOTIFICATION_EMAIL') ?? '';
const ALLOWED_ORIGINS = (Deno.env.get('ALLOWED_ORIGINS') ?? '').split(',').map(v => v.trim()).filter(Boolean);
const PUBLIC_SITE_URL = Deno.env.get('PUBLIC_SITE_URL') ?? '';

function cors(origin: string | null): Record<string,string> {
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) return { 'Vary': 'Origin' };
  return { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'content-type, apikey, x-client-info', 'Access-Control-Max-Age': '600', 'Vary': 'Origin' };
}
function json(status: number, body: Record<string, unknown>, origin: string | null) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors(origin) } });
}
async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,'0')).join('');
}
function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i=0;i<a.length;i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function emailValid(value: string): boolean {
  return value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}
async function sendEmail(to: string, subject: string, text: string): Promise<void> {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: RESEND_FROM_EMAIL, to: [to], subject, text }),
    signal: AbortSignal.timeout(12_000),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof payload?.message === 'string' ? payload.message.slice(0,500) : `Proveedor de correo HTTP ${response.status}`);
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin');
  if (req.method === 'OPTIONS') {
    if (!origin || !ALLOWED_ORIGINS.includes(origin)) return new Response(null, { status: 403, headers: { 'Vary':'Origin' } });
    return new Response(null, { status: 204, headers: cors(origin) });
  }
  if (req.method !== 'POST') return json(405, { ok:false, error:'Método no permitido.' }, origin);
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) return json(403, { ok:false, error:'Origen no autorizado.' }, origin);
  if (!SUPABASE_URL || !SERVICE_ROLE || !RESEND_API_KEY || !RESEND_FROM_EMAIL || !STUDIO_NOTIFICATION_EMAIL || !emailValid(RESEND_FROM_EMAIL.replace(/^.*<([^>]+)>.*$/, '$1')) || !emailValid(STUDIO_NOTIFICATION_EMAIL)) {
    return json(503, { ok:false, error:'La notificación de correo aún no está configurada por el estudio.' }, origin);
  }
  const length = Number(req.headers.get('content-length') || '0');
  if (length > 8_192) return json(413, { ok:false, error:'Solicitud demasiado grande.' }, origin);
  let body: Record<string,unknown>;
  try { body = await req.json(); } catch { return json(400, { ok:false, error:'JSON inválido.' }, origin); }
  const id = typeof body.id === 'string' ? body.id : '';
  const token = typeof body.token === 'string' ? body.token : '';
  if (!/^brief_[A-Za-z0-9_-]{8,90}$/.test(id) || !/^tok_[a-f0-9]{64}$/.test(token)) return json(400, { ok:false, error:'Credencial de recepción inválida.' }, origin);

  const supabase = createClient(SUPABASE_URL, SERVICE_ROLE, { auth: { persistSession:false, autoRefreshToken:false } });
  const { data: row, error: readError } = await supabase.from('brief_submissions')
    .select('id,submission_token_hash,status,project_name,contact_name,contact_email,created_at')
    .eq('id', id).maybeSingle();
  if (readError) return json(503, { ok:false, error:'No se pudo consultar la recepción.' }, origin);
  if (!row || !constantTimeEqual(String(row.submission_token_hash || ''), await sha256Hex(token))) {
    return json(403, { ok:false, error:'Credencial no autorizada.' }, origin);
  }
  if (!['received','reviewing','in_progress','completed','archived'].includes(row.status)) {
    return json(409, { ok:false, error:'El expediente todavía no está finalizado.' }, origin);
  }
  if (!emailValid(String(row.contact_email || ''))) return json(422, { ok:false, error:'El correo de contacto registrado no es válido.' }, origin);

  const { data: existing, error: logReadError } = await supabase.from('brief_notification_log')
    .select('studio_sent_at,client_sent_at,attempts').eq('submission_id', id).maybeSingle();
  if (logReadError) return json(503, { ok:false, error:'No se pudo consultar el estado de notificaciones.' }, origin);
  const log = existing || { studio_sent_at:null, client_sent_at:null, attempts:0 };
  let studioSent = Boolean(log.studio_sent_at), clientSent = Boolean(log.client_sent_at);
  const errors: string[] = [];
  const project = String(row.project_name || 'Proyecto sin nombre').slice(0,200);
  const clientName = String(row.contact_name || 'Cliente').slice(0,200);
  const created = new Date(row.created_at).toLocaleString('es-CO', { timeZone:'America/Bogota' });
  const projectUrl = PUBLIC_SITE_URL && /^https:\/\//.test(PUBLIC_SITE_URL) ? `\nFormulario: ${PUBLIC_SITE_URL}` : '';
  const common = `Proyecto: ${project}\nCódigo: ${id}\nContacto: ${clientName}\nFecha de recepción: ${created}${projectUrl}`;

  if (!studioSent) {
    try { await sendEmail(STUDIO_NOTIFICATION_EMAIL, `Nuevo brief recibido · ${project}`, `Se ha recibido un nuevo expediente en BRIEF / IDENTITY.\n\n${common}\n\nConsulta el proyecto desde el panel autenticado del estudio.`); studioSent = true; }
    catch (e) { errors.push(`Estudio: ${String((e as Error)?.message || e).slice(0,400)}`); }
  }
  if (!clientSent) {
    try { await sendEmail(String(row.contact_email), `Hemos recibido tu brief · ${project}`, `Hola ${clientName},\n\nConfirmamos que recibimos tu brief y los archivos que se completaron correctamente. El equipo del estudio revisará la información y se pondrá en contacto contigo por los canales que hayas indicado.\n\nCódigo de seguimiento: ${id}\n\nGracias por confiar en BRIEF / IDENTITY.`); clientSent = true; }
    catch (e) { errors.push(`Cliente: ${String((e as Error)?.message || e).slice(0,400)}`); }
  }
  const upsert = await supabase.from('brief_notification_log').upsert({
    submission_id:id, studio_sent_at: studioSent ? (log.studio_sent_at || new Date().toISOString()) : null,
    client_sent_at: clientSent ? (log.client_sent_at || new Date().toISOString()) : null,
    attempts:Number(log.attempts || 0)+1, last_error:errors.length ? errors.join(' | ').slice(0,1000) : null, updated_at:new Date().toISOString()
  }, { onConflict:'submission_id' });
  if (upsert.error) return json(503, { ok:false, studioSent, clientSent, error:'Se enviaron notificaciones parcialmente, pero no se pudo guardar la bitácora. Revisa el proveedor antes de reintentar.' }, origin);
  return json(errors.length ? 207 : 200, { ok:errors.length===0, studioSent, clientSent, ...(errors.length ? {error:errors.join(' | ')} : {}) }, origin);
});
