// ============================================================================
// SUPABASE EDGE FUNCTION: create-brief-submission
// Despliegue sugerido: supabase/functions/create-brief-submission/index.ts
// Variables de entorno requeridas (Secrets en Supabase Edge Functions):
//   SUPABASE_URL
//   SUPABASE_SERVICE_ROLE_KEY   (NUNCA exponer en el navegador)
//   TURNSTILE_SECRET_KEY        (Cloudflare Turnstile Secret Key)
//   ALLOWED_ORIGINS             (orígenes HTTPS exactos, separados por coma)
//   RATE_LIMIT_SALT             (secreto aleatorio de 32+ caracteres)
//   RATE_LIMIT_MAX              (opcional, default: 5 por ventana)
//   RATE_LIMIT_WINDOW_SECONDS   (opcional, default: 600 = 10 min)
//   EXPECTED_PRIVACY_VERSION    (opcional, default: "2026-12-v5.2.2")
//   TURNSTILE_HOSTNAMES         (obligatorio; dominios exactos del formulario)
//   TURNSTILE_EXPECTED_ACTION   (opcional, default: "brief_submit")
// ============================================================================

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const TURNSTILE_SECRET_KEY = Deno.env.get('TURNSTILE_SECRET_KEY') ?? '';
const RATE_LIMIT_SALT = Deno.env.get('RATE_LIMIT_SALT') ?? '';
const RATE_LIMIT_MAX = Number(Deno.env.get('RATE_LIMIT_MAX') ?? '5');
const RATE_LIMIT_WINDOW_SECONDS = Number(Deno.env.get('RATE_LIMIT_WINDOW_SECONDS') ?? '600');
const EXPECTED_PRIVACY_VERSION = Deno.env.get('EXPECTED_PRIVACY_VERSION') ?? '2026-12-v5.2.2';
const TURNSTILE_EXPECTED_ACTION = Deno.env.get('TURNSTILE_EXPECTED_ACTION') ?? 'brief_submit';
const TURNSTILE_HOSTNAMES = (Deno.env.get('TURNSTILE_HOSTNAMES') ?? '')
  .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const ALLOWED_ORIGINS = (Deno.env.get('ALLOWED_ORIGINS') ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const ALLOWED_PROJECT_TYPES = new Set(['artist', 'business', 'tech', 'personal', 'product']);
const ALLOWED_MIMES = new Set([
  'image/jpeg', 'image/png', 'image/webp', 'image/gif', 'image/svg+xml',
  'application/pdf', 'text/plain', 'application/zip', 'application/x-zip-compressed',
  'application/postscript', 'image/vnd.adobe.photoshop',
  'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-powerpoint', 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

function isExactHttpsOrigin(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' && parsed.origin === value &&
      parsed.pathname === '/' && !parsed.search && !parsed.hash;
  } catch {
    return false;
  }
}

function isValidHostname(value: string): boolean {
  return value.length <= 253 &&
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value);
}

function originAllowed(origin: string | null): boolean {
  return Boolean(origin && ALLOWED_ORIGINS.includes(origin));
}

function corsHeaders(origin: string | null): Record<string, string> {
  if (!originAllowed(origin)) return { 'Vary': 'Origin' };
  return {
    'Access-Control-Allow-Origin': origin!,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'content-type, apikey, x-client-info',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
  };
}

function jsonResponse(status: number, body: Record<string, unknown>, origin: string | null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...corsHeaders(origin) },
  });
}

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const buf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

function getTrustedClientIp(req: Request): string | null {
  // Supabase ingress publica cf-connecting-ip. No se usa X-Forwarded-For:
  // su primer elemento puede haber sido aportado por el cliente.
  const value = req.headers.get('cf-connecting-ip')?.trim() ?? '';
  if (!value || value.length > 64 || !/^[0-9a-fA-F:.]+$/.test(value)) return null;
  return value.toLowerCase();
}

async function verifyTurnstile(token: string, remoteIp: string): Promise<{ok: boolean; hostname?: string; action?: string}> {
  if (!token || token.length < 10 || token.length > 2048) return { ok: false };
  const form = new URLSearchParams();
  form.set('secret', TURNSTILE_SECRET_KEY);
  form.set('response', token);
  form.set('remoteip', remoteIp);

  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form,
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return { ok: false };
    const data = await res.json();
    const hostname = typeof data?.hostname === 'string' ? data.hostname.toLowerCase() : '';
    const action = typeof data?.action === 'string' ? data.action : '';
    return {
      ok: data?.success === true && TURNSTILE_HOSTNAMES.includes(hostname) && action === TURNSTILE_EXPECTED_ACTION,
      hostname,
      action,
    };
  } catch {
    return { ok: false };
  }
}
function validateDeclaredFiles(files: unknown): { ok: boolean; error?: string } {
  if (!Array.isArray(files)) return { ok: false, error: 'declared_files debe ser un arreglo.' };
  if (files.length > 12) return { ok: false, error: 'Máximo 12 archivos permitidos.' };

  const seenIds = new Set<string>();
  let total = 0;

  for (const raw of files) {
    if (!raw || typeof raw !== 'object') return { ok: false, error: 'Entrada de archivo inválida.' };
    const f = raw as Record<string, unknown>;
    const id = typeof f.id === 'string' ? f.id : '';
    const name = typeof f.name === 'string' ? f.name.trim() : '';
    const mime = typeof f.mime === 'string' ? f.mime.toLowerCase().trim() : '';
    const size = f.size;

    if (!/^asset_[a-zA-Z0-9_-]{6,80}$/.test(id)) return { ok: false, error: 'ID de archivo inválido.' };
    if (seenIds.has(id)) return { ok: false, error: 'ID de archivo duplicado.' };
    seenIds.add(id);

    if (name.length < 1 || name.length > 200) return { ok: false, error: 'Nombre de archivo inválido.' };
    if (typeof size !== 'number' || !Number.isInteger(size) || size <= 0 || size > 20_971_520) {
      return { ok: false, error: 'Tamaño de archivo inválido (debe estar entre 1 byte y 20 MB).' };
    }
    if (!ALLOWED_MIMES.has(mime)) return { ok: false, error: `Tipo MIME no permitido: ${mime}` };

    total += size;
    if (total > 94_371_840) return { ok: false, error: 'Cuota total de 90 MB excedida.' };
  }
  return { ok: true };
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin');

  if (!ALLOWED_ORIGINS.length || ALLOWED_ORIGINS.some((value) => !isExactHttpsOrigin(value)) ||
      !TURNSTILE_HOSTNAMES.length || TURNSTILE_HOSTNAMES.some((value) => !isValidHostname(value))) {
    return jsonResponse(500, { ok: false, error: 'La función requiere ALLOWED_ORIGINS HTTPS exactos y TURNSTILE_HOSTNAMES válidos.' }, origin);
  }
  if (req.method === 'OPTIONS') {
    if (!originAllowed(origin)) return new Response(null, { status: 403, headers: { 'Vary': 'Origin' } });
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  if (req.method !== 'POST') {
    return jsonResponse(405, { ok: false, error: 'Método no permitido.' }, origin);
  }
  if (!originAllowed(origin)) {
    return jsonResponse(403, { ok: false, error: 'Origen no autorizado.' }, origin);
  }
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !TURNSTILE_SECRET_KEY || RATE_LIMIT_SALT.length < 32 ||
      !Number.isSafeInteger(RATE_LIMIT_MAX) || RATE_LIMIT_MAX < 1 || RATE_LIMIT_MAX > 100 ||
      !Number.isSafeInteger(RATE_LIMIT_WINDOW_SECONDS) || RATE_LIMIT_WINDOW_SECONDS < 30 || RATE_LIMIT_WINDOW_SECONDS > 3_600) {
    return jsonResponse(500, { ok: false, error: 'Función sin configurar en variables de entorno.' }, origin);
  }

  let body: Record<string, unknown>;
  try {
    const MAX_BODY_BYTES = 350_000;
    const contentLength = req.headers.get('content-length');
    if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > MAX_BODY_BYTES) {
      return jsonResponse(413, { ok: false, error: 'Carga útil demasiado grande.' }, origin);
    }

    // Limitar bytes mientras se lee el stream evita cargar primero un cuerpo ilimitado en memoria.
    const reader = req.body?.getReader();
    if (!reader) return jsonResponse(400, { ok: false, error: 'Cuerpo de solicitud vacío.' }, origin);
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel();
        return jsonResponse(413, { ok: false, error: 'Carga útil demasiado grande.' }, origin);
      }
      chunks.push(value);
    }
    const bodyBytes = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      bodyBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const rawText = new TextDecoder('utf-8', { fatal: true }).decode(bodyBytes);
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return jsonResponse(400, { ok: false, error: 'El cuerpo debe ser un objeto JSON.' }, origin);
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return jsonResponse(400, { ok: false, error: 'JSON inválido.' }, origin);
  }

  // 1. Honeypot
  if (typeof body.hp_website === 'string' && body.hp_website.trim() !== '') {
    return jsonResponse(400, { ok: false, error: 'Solicitud rechazada.' }, origin);
  }

  // 2. Verificar Cloudflare Turnstile antes de tocar la base de datos
  const clientIp = getTrustedClientIp(req);
  if (!clientIp) {
    return jsonResponse(503, { ok: false, error: 'No se pudo obtener una IP de cliente confiable desde el gateway.' }, origin);
  }
  const turnstileToken = typeof body.turnstile_token === 'string' ? body.turnstile_token : '';
  const turnstile = await verifyTurnstile(turnstileToken, clientIp);
  if (!turnstile.ok) {
    return jsonResponse(403, { ok: false, error: 'Verificación antiautomatización fallida. Recarga el captcha e inténtalo de nuevo.' }, origin);
  }

  // 3. Cliente admin exclusivamente en servidor
  const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // 4. Rate limit atómico por hash de IP (sin guardar IP en texto plano)
  const ipHash = await sha256Hex(`${RATE_LIMIT_SALT}:${clientIp}`);
  const { data: allowed, error: rlError } = await supabaseAdmin.rpc('consume_ip_rate_limit', {
    p_ip_hash: ipHash,
    p_max_requests: RATE_LIMIT_MAX,
    p_window_seconds: RATE_LIMIT_WINDOW_SECONDS,
  });
  if (rlError) {
    // Fallo de infraestructura/SQL: denegar por seguridad, pero no etiquetarlo como exceso de tráfico.
    return jsonResponse(503, { ok: false, error: 'El control de frecuencia no está disponible temporalmente.' }, origin);
  }
  if (!allowed) {
    return jsonResponse(429, { ok: false, error: 'Demasiados intentos desde esta conexión. Inténtalo más tarde.' }, origin);
  }

  // 5. Validación de campos obligatorios y cuotas
  const id = typeof body.id === 'string' ? body.id.trim() : '';
  const tokenHash = typeof body.submission_token_hash === 'string' ? body.submission_token_hash.trim() : '';
  const projectName = typeof body.project_name === 'string' ? body.project_name.trim() : '';
  const projectType = typeof body.project_type === 'string' ? body.project_type.trim() : '';
  const contactName = typeof body.contact_name === 'string' ? body.contact_name.trim() : '';
  const contactEmail = typeof body.contact_email === 'string' ? body.contact_email.trim() : '';
  const summary = typeof body.summary === 'string' ? body.summary : '';
  const payload = body.payload && typeof body.payload === 'object' ? body.payload : null;
  const declaredFiles = body.declared_files;
  const privacyVersion = typeof body.privacy_notice_version === 'string' ? body.privacy_notice_version.trim() : '';
  const privacyAcceptedAt = typeof body.privacy_accepted_at === 'string' ? body.privacy_accepted_at.trim() : '';

  if (!/^brief_[a-zA-Z0-9_-]{8,90}$/.test(id)) {
    return jsonResponse(400, { ok: false, error: 'ID de expediente inválido.' }, origin);
  }
  if (!/^[0-9a-f]{64}$/.test(tokenHash)) {
    return jsonResponse(400, { ok: false, error: 'Hash de token inválido.' }, origin);
  }
  if (projectName.length < 1 || projectName.length > 200) {
    return jsonResponse(400, { ok: false, error: 'Nombre de proyecto inválido.' }, origin);
  }
  if (!ALLOWED_PROJECT_TYPES.has(projectType)) {
    return jsonResponse(400, { ok: false, error: 'Tipo de proyecto inválido.' }, origin);
  }
  if (contactName.length < 1 || contactName.length > 200) {
    return jsonResponse(400, { ok: false, error: 'Nombre de contacto inválido.' }, origin);
  }
  if (
    contactEmail.length < 5 || contactEmail.length > 254 ||
    !/^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/.test(contactEmail)
  ) {
    return jsonResponse(400, { ok: false, error: 'Correo electrónico inválido.' }, origin);
  }
  if (summary.length > 60_000 || !payload || Array.isArray(payload)) {
    return jsonResponse(400, { ok: false, error: 'Resumen o carga útil inválidos.' }, origin);
  }
  if (new TextEncoder().encode(JSON.stringify(payload)).length > 250_000) {
    return jsonResponse(413, { ok: false, error: 'El payload estratégico supera el límite de 250 KB.' }, origin);
  }
  const privacyPayload = (payload as Record<string, unknown>).privacy;
  const privacyObject = privacyPayload && typeof privacyPayload === 'object' && !Array.isArray(privacyPayload)
    ? privacyPayload as Record<string, unknown> : null;
  if (privacyVersion !== EXPECTED_PRIVACY_VERSION || !privacyObject ||
      privacyObject.accepted !== true || privacyObject.noticeVersion !== EXPECTED_PRIVACY_VERSION ||
      Number.isNaN(Date.parse(privacyAcceptedAt))) {
    return jsonResponse(400, { ok: false, error: 'Debe aceptarse expresamente la versión vigente del aviso de privacidad.' }, origin);
  }

  const filesCheck = validateDeclaredFiles(declaredFiles);
  if (!filesCheck.ok) {
    return jsonResponse(400, { ok: false, error: filesCheck.error }, origin);
  }

  // 6. Inserción idempotente
  const { error: insertError } = await supabaseAdmin.from('brief_submissions').insert({
    id,
    submission_token_hash: tokenHash,
    project_name: projectName,
    project_type: projectType,
    contact_name: contactName,
    contact_email: contactEmail,
    summary,
    payload,
    declared_files: declaredFiles,
    asset_manifest: [],
    privacy_notice_version: privacyVersion,
    // Marca temporal del servidor; no se confía en el reloj del navegador.
    privacy_accepted_at: new Date().toISOString(),
    privacy_legacy: false,
    status: 'receiving',
  });

  if (insertError) {
    if (String(insertError.code) === '23505') {
      const { data: existing } = await supabaseAdmin
        .from('brief_submissions')
        .select('id, submission_token_hash, status')
        .eq('id', id)
        .maybeSingle();
      if (existing && existing.status !== 'legacy_archived' && existing.submission_token_hash === tokenHash) {
        return jsonResponse(200, { ok: true, id, status: existing.status, idempotent: true }, origin);
      }
      return jsonResponse(409, { ok: false, error: 'Conflicto de identificador de expediente.' }, origin);
    }
    return jsonResponse(500, { ok: false, error: 'Error al registrar el expediente.' }, origin);
  }

  return jsonResponse(201, { ok: true, id, status: 'receiving' }, origin);
});
