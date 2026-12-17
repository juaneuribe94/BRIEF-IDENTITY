-- ============================================================================
-- RECEPCIÓN CENTRAL SEGURA v5.2.1 (SUPABASE POSTGRES + STORAGE + RLS + CUOTAS)
-- Para: Brief_Identidad_Recepcion_Central_v5_2_1.html
--       + supabase_edge_function_create_brief.ts
-- ============================================================================
-- Cambios de seguridad v5.2:
-- 1. Storage restringido con storage.allow_only_operation('storage.object.upload')
--    en SELECT, INSERT y UPDATE anónimos (imposibilita listado, descarga o firma
--    de URLs por anon incluso mientras el expediente está abierto).
-- 2. Validación estricta anti-NULL y unicidad de IDs en declared_files
--    (máx. 12 archivos, 20 MB c/u, 90 MB totales, MIME alineado con bucket).
-- 3. Rutas físicas estrictamente canónicas en Storage: <submission_id>/<asset_id>.
--    El nombre original se conserva solo en declared_files y asset_manifest.
-- 4. finalize_brief_submission valida:
--    - token SHA-256 con IS DISTINCT FROM y rechazo de NULL / legacy_archived;
--    - unicidad de IDs y rutas en el manifiesto;
--    - correspondencia exacta de tamaño real vs. declarado y MIME en Storage;
--    - correspondencia 1-a-1 (sin faltantes ni objetos huérfanos) para 'received'.
-- 5. Migración segura de tablas v5/v5.1 sin inventar tokens para filas antiguas
--    (se archivan como 'legacy_archived').
-- 6. Eliminado el límite global de 15/10min: reemplazado por tabla privada de
--    rate limit por hash de IP + Cloudflare Turnstile validados en Edge Function.
--    anon ya NO tiene INSERT directo en public.brief_submissions.
-- 7. Limpieza segura de políticas previas en public.brief_submissions y en
--    storage.objects (acotada a políticas relacionadas con 'brief'/'brief-assets').
--
-- NOTA CRÍTICA: Mantén el esquema `private` FUERA de los esquemas expuestos en
-- PostgREST (API Settings -> Exposed schemas en Supabase Dashboard).
-- ============================================================================

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

-- Asegurar que extensions.digest exista también en proyectos que instalaron
-- pgcrypto previamente en public (p. ej. migraciones anteriores del sistema).
do $$
declare
  v_extension_schema text;
begin
  select n.nspname
    into v_extension_schema
  from pg_extension e
  join pg_namespace n on n.oid = e.extnamespace
  where e.extname = 'pgcrypto';

  if v_extension_schema is null then
    raise exception 'No fue posible localizar la extensión pgcrypto';
  end if;

  if v_extension_schema <> 'extensions' then
    execute 'alter extension pgcrypto set schema extensions';
  end if;
end $$;

-- 1. Esquema interno no expuesto por PostgREST
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to anon, authenticated, service_role;

-- 2. Funciones utilitarias inmutables
create or replace function private.safe_bigint(p_text text)
returns bigint
language sql
immutable
set search_path = ''
as $$
  select case
    -- Los tamaños legítimos de este sistema son <= 20 MB; se limita la longitud
    -- antes del cast para que un entero JSON gigantesco no lance overflow.
    when p_text is not null and length(p_text) between 1 and 18 and p_text ~ '^[0-9]+$' then p_text::bigint
    else null
  end;
$$;

create or replace function private.allowed_brief_mimes()
returns text[]
language sql
immutable
set search_path = ''
as $$
  select array[
    'image/jpeg','image/png','image/webp','image/gif','image/svg+xml',
    'application/pdf','text/plain','application/zip','application/x-zip-compressed',
    'application/postscript','image/vnd.adobe.photoshop',
    'application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-powerpoint','application/vnd.openxmlformats-officedocument.presentationml.presentation'
  ]::text[];
$$;

create or replace function private.mime_equivalent(p_actual text, p_declared text)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select case
    when p_actual is null or trim(p_actual) = '' then false
    when p_declared is null or trim(p_declared) = '' then false
    when lower(trim(p_actual)) = lower(trim(p_declared)) then true
    when lower(trim(p_actual)) in ('application/zip','application/x-zip-compressed')
     and lower(trim(p_declared)) in ('application/zip','application/x-zip-compressed') then true
    else false
  end;
$$;

create or replace function private.validate_declared_files(p_files jsonb)
returns boolean
language plpgsql
immutable
set search_path = ''
as $$
declare
  elem jsonb;
  v_total bigint := 0;
  v_size bigint;
  v_id text;
  v_name text;
  v_mime text;
  v_allowed text[] := private.allowed_brief_mimes();
begin
  if p_files is null or jsonb_typeof(p_files) <> 'array' then
    return false;
  end if;

  if jsonb_array_length(p_files) > 12 then
    return false;
  end if;

  -- Unicidad obligatoria de identificadores de adjuntos
  if exists (
    select 1
    from jsonb_array_elements(p_files) f
    group by coalesce(f->>'id', '')
    having count(*) > 1
  ) then
    return false;
  end if;

  for elem in select * from jsonb_array_elements(p_files)
  loop
    if elem is null or jsonb_typeof(elem) <> 'object' then
      return false;
    end if;

    if jsonb_typeof(elem->'id') <> 'string' or jsonb_typeof(elem->'name') <> 'string' then
      return false;
    end if;

    v_id := elem->>'id';
    v_name := elem->>'name';
    if v_id is null or v_id !~ '^asset_[a-zA-Z0-9_-]{6,80}$' then
      return false;
    end if;

    if v_name is null or length(trim(v_name)) not between 1 and 200 then
      return false;
    end if;

    -- Validación estricta de tamaño (bloquea NULL, texto, decimales, <= 0 y > 20 MB)
    if elem->'size' is null or jsonb_typeof(elem->'size') <> 'number' then
      return false;
    end if;

    if (elem->>'size') is null or (elem->>'size') !~ '^[0-9]+$' then
      return false;
    end if;

    v_size := private.safe_bigint(elem->>'size');
    if v_size is null or v_size <= 0 or v_size > 20971520 then
      return false;
    end if;

    -- Validación de MIME alineada con el bucket
    if elem->'mime' is null or jsonb_typeof(elem->'mime') <> 'string' then
      return false;
    end if;
    v_mime := lower(trim(elem->>'mime'));
    if not (v_mime = any(v_allowed)) then
      return false;
    end if;

    v_total := v_total + v_size;
    if v_total is null or v_total > 94371840 then
      return false;
    end if;
  end loop;

  return true;
end;
$$;

create or replace function private.is_canonical_brief_object_path(p_object_name text)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select p_object_name is not null
     and p_object_name ~ '^brief_[a-zA-Z0-9_-]{8,90}/asset_[a-zA-Z0-9_-]{6,80}$'
     and array_length(storage.foldername(p_object_name), 1) = 1;
$$;

-- 3. Tabla principal + migración segura desde v5 / v5.1
create table if not exists public.brief_submissions (
  id text primary key check (id ~ '^brief_[a-zA-Z0-9_-]{8,90}$'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  finalized_at timestamptz,
  submission_token_hash text,
  project_name text not null check (length(trim(project_name)) between 1 and 200),
  project_type text not null check (project_type in ('artist','business','tech','personal','product')),
  contact_name text not null check (length(trim(contact_name)) between 1 and 200),
  contact_email text not null check (
    length(trim(contact_email)) between 5 and 254
    and contact_email ~* '^[a-zA-Z0-9.!#$%&''*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$'
  ),
  summary text not null default '' check (length(summary) <= 60000),
  payload jsonb not null default '{}'::jsonb,
  declared_files jsonb not null default '[]'::jsonb,
  asset_manifest jsonb not null default '[]'::jsonb,
  privacy_notice_version text,
  privacy_accepted_at timestamptz,
  status text not null default 'receiving'
);

alter table public.brief_submissions
  add column if not exists updated_at timestamptz not null default now(),
  add column if not exists finalized_at timestamptz,
  add column if not exists submission_token_hash text,
  add column if not exists declared_files jsonb not null default '[]'::jsonb,
  add column if not exists privacy_notice_version text,
  add column if not exists privacy_accepted_at timestamptz,
  add column if not exists privacy_legacy boolean not null default false;

-- Eliminar restricciones CHECK previas sobre status/submission_token_hash/declared_files antes de migrar
do $$
declare
  c record;
begin
  for c in
    select conname
    from pg_constraint
    where conrelid = 'public.brief_submissions'::regclass
      and contype = 'c'
      and (
        conname in (
          'brief_submissions_status_chk',
          'brief_submissions_token_required_chk',
          'brief_submissions_declared_files_chk',
          'brief_submissions_privacy_chk'
        )
        or position('status' in pg_get_constraintdef(oid)) > 0
        or position('submission_token_hash' in pg_get_constraintdef(oid)) > 0
        or position('declared_files' in pg_get_constraintdef(oid)) > 0
        or position('privacy_legacy' in pg_get_constraintdef(oid)) > 0
      )
  loop
    execute format('alter table public.brief_submissions drop constraint if exists %I', c.conname);
  end loop;
end $$;

-- Preservar la trazabilidad de expedientes históricos sin simular un consentimiento.
-- privacy_legacy solo se activa para filas previas que no contienen evidencia de la versión/fecha actual.
update public.brief_submissions
set privacy_legacy = true, updated_at = now()
where privacy_notice_version is null
   or length(trim(privacy_notice_version)) not between 3 and 60
   or privacy_accepted_at is null;

-- Expedientes sin credencial íntegra o con declaraciones de archivos inválidas quedan de solo lectura.
update public.brief_submissions
set status = 'legacy_archived', updated_at = now()
where (
  submission_token_hash is null
  or submission_token_hash !~ '^[0-9a-f]{64}$'
  or not private.validate_declared_files(declared_files)
)
and status <> 'legacy_archived';

-- Imponer restricciones endurecidas en v5.2.1
alter table public.brief_submissions
  add constraint brief_submissions_status_chk
    check (status in ('receiving','received','received_with_errors','reviewing','in_progress','completed','archived','legacy_archived')) ;

alter table public.brief_submissions
  add constraint brief_submissions_token_required_chk
    check (
      status = 'legacy_archived'
      or (submission_token_hash is not null and submission_token_hash ~ '^[0-9a-f]{64}$')
    );

alter table public.brief_submissions
  add constraint brief_submissions_declared_files_chk
    check (
      status = 'legacy_archived'
      or private.validate_declared_files(declared_files)
    );

-- Los registros históricos quedan explícitamente marcados privacy_legacy=true.
-- No se inventan consentimientos; las nuevas inserciones mantienen privacy_legacy=false
-- y deben incluir versión y fecha registrada por el servidor.
alter table public.brief_submissions
  add constraint brief_submissions_privacy_chk
    check (
      privacy_legacy = true
      or (
        privacy_notice_version is not null
        and length(trim(privacy_notice_version)) between 3 and 60
        and privacy_accepted_at is not null
      )
    );

create index if not exists brief_submissions_created_at_idx
  on public.brief_submissions (created_at desc);
create index if not exists brief_submissions_status_created_at_idx
  on public.brief_submissions (status, created_at desc);

alter table public.brief_submissions enable row level security;

create or replace function private.touch_brief_submission_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;
revoke all on function private.touch_brief_submission_updated_at() from public, anon, authenticated;
drop trigger if exists trg_brief_submissions_updated_at on public.brief_submissions;
create trigger trg_brief_submissions_updated_at
before update on public.brief_submissions
for each row execute function private.touch_brief_submission_updated_at();

-- Impide que una sesión autenticada use el panel para simular una recepción ya finalizada,
-- reabrir expedientes o alterar el estado reservado a la RPC de recepción.
create or replace function private.guard_brief_status_transition()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.status is distinct from old.status and auth.uid() is not null then
    if old.status in ('receiving', 'received_with_errors', 'legacy_archived') then
      raise exception 'Este estado no puede modificarse desde el panel; la recepción debe cerrarse primero';
    end if;
    if new.status not in ('reviewing', 'in_progress', 'completed', 'archived') then
      raise exception 'Transición de estado no permitida desde el panel';
    end if;
  end if;
  return new;
end;
$$;
revoke all on function private.guard_brief_status_transition() from public, anon, authenticated;
drop trigger if exists trg_brief_status_transition on public.brief_submissions;
create trigger trg_brief_status_transition
before update of status on public.brief_submissions
for each row execute function private.guard_brief_status_transition();

-- 4. Eliminar el antiguo límite global y crear tabla privada de rate limit por hash de IP
drop function if exists private.can_create_submission();

create table if not exists private.submission_rate_limits (
  ip_hash text not null check (ip_hash ~ '^[0-9a-f]{64}$'),
  window_start timestamptz not null,
  request_count integer not null default 1 check (request_count > 0),
  primary key (ip_hash, window_start)
);

revoke all on private.submission_rate_limits from public, anon, authenticated;
grant select, insert, update, delete on private.submission_rate_limits to service_role;
create index if not exists submission_rate_limits_window_idx
  on private.submission_rate_limits (window_start);

create or replace function public.consume_ip_rate_limit(
  p_ip_hash text,
  p_max_requests integer default 5,
  p_window_seconds integer default 600
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_bucket timestamptz;
  v_count integer;
begin
  if p_ip_hash is null or p_ip_hash !~ '^[0-9a-f]{64}$' then
    return false;
  end if;

  if p_max_requests is null or p_max_requests <= 0 or p_window_seconds is null or p_window_seconds <= 0 then
    return false;
  end if;

  delete from private.submission_rate_limits
  where window_start < now() - interval '2 days';

  v_bucket := to_timestamp(
    floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds
  );

  insert into private.submission_rate_limits (ip_hash, window_start, request_count)
  values (p_ip_hash, v_bucket, 1)
  on conflict (ip_hash, window_start) do update
    set request_count = private.submission_rate_limits.request_count + 1
  returning request_count into v_count;

  return v_count <= p_max_requests;
end;
$$;

revoke all on function public.consume_ip_rate_limit(text, integer, integer) from public, anon, authenticated;
grant execute on function public.consume_ip_rate_limit(text, integer, integer) to service_role;

-- 5. Funciones auxiliares de verificación para políticas de Storage (esquema `private`)
create or replace function private.brief_submission_is_open(p_id text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.brief_submissions s
    where s.id = p_id
      and s.status in ('receiving', 'received_with_errors')
      and s.created_at > (now() - interval '7 days')
  );
$$;

-- La sobrecarga antigua de 3 argumentos se elimina DESPUÉS de borrar sus políticas
-- dependientes en la sección de Storage más abajo.
create or replace function private.storage_object_allowed(
  p_submission_id text,
  p_object_name text,
  p_object_size bigint,
  p_object_mime text default null
)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_declared jsonb;
  v_asset_id text;
  v_match jsonb;
  v_declared_size bigint;
  v_declared_mime text;
  v_existing_total bigint;
begin
  if p_submission_id is null or p_submission_id !~ '^brief_[a-zA-Z0-9_-]{8,90}$' then
    return false;
  end if;

  if not private.is_canonical_brief_object_path(p_object_name) then
    return false;
  end if;

  if (storage.foldername(p_object_name))[1] is distinct from p_submission_id then
    return false;
  end if;

  if p_object_size is null or p_object_size <= 0 or p_object_size > 20971520 then
    return false;
  end if;

  select s.declared_files
  into v_declared
  from public.brief_submissions s
  where s.id = p_submission_id
    and s.status in ('receiving', 'received_with_errors')
    and s.created_at > (now() - interval '7 days');

  if v_declared is null then
    return false;
  end if;

  v_asset_id := substring(p_object_name from length(p_submission_id) + 2);

  select elem
  into v_match
  from jsonb_array_elements(v_declared) elem
  where elem->>'id' = v_asset_id
  limit 1;

  if v_match is null then
    return false;
  end if;

  v_declared_size := private.safe_bigint(v_match->>'size');
  if v_declared_size is null or p_object_size is distinct from v_declared_size then
    return false;
  end if;

  v_declared_mime := v_match->>'mime';
  if p_object_mime is null or trim(p_object_mime) = '' then
    return false;
  end if;
  if not (lower(trim(p_object_mime)) = any(private.allowed_brief_mimes())) then
    return false;
  end if;
  if not private.mime_equivalent(p_object_mime, v_declared_mime) then
    return false;
  end if;

  select coalesce(sum(private.safe_bigint(o.metadata->>'size')), 0)
  into v_existing_total
  from storage.objects o
  where o.bucket_id = 'brief-assets'
    and (storage.foldername(o.name))[1] = p_submission_id
    and o.name <> p_object_name;

  if v_existing_total is null or (v_existing_total + p_object_size) > 94371840 then
    return false;
  end if;

  return true;
end;
$$;

revoke all on function private.safe_bigint(text) from public;
revoke all on function private.allowed_brief_mimes() from public;
revoke all on function private.mime_equivalent(text, text) from public;
revoke all on function private.validate_declared_files(jsonb) from public;
revoke all on function private.is_canonical_brief_object_path(text) from public;
revoke all on function private.brief_submission_is_open(text) from public;
revoke all on function private.storage_object_allowed(text, text, bigint, text) from public;

grant execute on function private.safe_bigint(text) to anon, authenticated, service_role;
grant execute on function private.allowed_brief_mimes() to anon, authenticated, service_role;
grant execute on function private.mime_equivalent(text, text) to anon, authenticated, service_role;
grant execute on function private.validate_declared_files(jsonb) to anon, authenticated, service_role;
grant execute on function private.is_canonical_brief_object_path(text) to anon, authenticated, service_role;
grant execute on function private.brief_submission_is_open(text) to anon, authenticated, service_role;
grant execute on function private.storage_object_allowed(text, text, bigint, text) to anon, authenticated, service_role;

-- 6. Limpieza de TODAS las políticas previas en public.brief_submissions y privilegios mínimos
do $$
declare
  pol record;
begin
  for pol in
    select policyname
    from pg_policies
    where schemaname = 'public'
      and tablename = 'brief_submissions'
  loop
    execute format('drop policy if exists %I on public.brief_submissions', pol.policyname);
  end loop;
end $$;

revoke all on public.brief_submissions from public, anon, authenticated;
revoke select (submission_token_hash) on public.brief_submissions from authenticated;
-- El panel recibe solo las columnas operativas; el hash del token nunca se expone por PostgREST.
grant select (id, created_at, updated_at, finalized_at, project_name, project_type, contact_name, contact_email, summary, payload, declared_files, asset_manifest, privacy_notice_version, privacy_accepted_at, privacy_legacy, status) on public.brief_submissions to authenticated;
-- El panel solo puede cambiar el estado; no puede reescribir respuestas, token ni consentimiento.
grant update (status) on public.brief_submissions to authenticated;
grant select, insert, update on public.brief_submissions to service_role;

-- NOTA: En modo producción v5.2, anon NO tiene INSERT directo en public.brief_submissions.
-- Las altas se crean exclusivamente desde la Edge Function `create-brief-submission`
-- (previa verificación de Cloudflare Turnstile + rate limit por IP).

create policy "studio_admin_select_submissions"
on public.brief_submissions
for select
to authenticated
using (
  coalesce((auth.jwt()->'app_metadata'->>'role') = 'studio_admin', false)
);

create policy "studio_admin_update_submissions"
on public.brief_submissions
for update
to authenticated
using (
  coalesce((auth.jwt()->'app_metadata'->>'role') = 'studio_admin', false)
)
with check (
  coalesce((auth.jwt()->'app_metadata'->>'role') = 'studio_admin', false)
);

-- 7. RPC de finalización idempotente con token SHA-256 + validación 1-a-1 de manifiesto y Storage
create or replace function public.finalize_brief_submission(
  p_id text,
  p_token text,
  p_asset_manifest jsonb,
  p_status text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row public.brief_submissions%rowtype;
  v_computed_hash text;
  v_elem jsonb;
  v_declared_item jsonb;
  v_path text;
  v_asset_id text;
  v_declared_size bigint;
  v_declared_mime text;
  v_obj_size bigint;
  v_obj_mime text;
  v_total_bytes bigint := 0;
  v_verified_count integer := 0;
  v_storage_count integer := 0;
  v_verified_manifest jsonb := '[]'::jsonb;
begin
  if p_status is null or p_status not in ('received', 'received_with_errors') then
    raise exception 'Estado de finalización no permitido';
  end if;

  if p_id is null or p_id !~ '^brief_[a-zA-Z0-9_-]{8,90}$' then
    raise exception 'Identificador de expediente inválido';
  end if;

  if p_token is null or length(p_token) < 20 or length(p_token) > 200 then
    raise exception 'Token de autorización inválido';
  end if;

  if p_asset_manifest is null or jsonb_typeof(p_asset_manifest) <> 'array' or jsonb_array_length(p_asset_manifest) > 12 then
    raise exception 'Manifiesto de archivos inválido';
  end if;

  -- Unicidad obligatoria por ID y por ruta en el manifiesto
  if exists (
    select 1
    from jsonb_array_elements(p_asset_manifest) f
    group by coalesce(f->>'id', '')
    having count(*) > 1
  ) then
    raise exception 'El manifiesto contiene identificadores de archivo duplicados';
  end if;

  if exists (
    select 1
    from jsonb_array_elements(p_asset_manifest) f
    group by coalesce(f->>'path', '')
    having count(*) > 1
  ) then
    raise exception 'El manifiesto contiene rutas de archivo duplicadas';
  end if;

  select *
  into v_row
  from public.brief_submissions
  where id = p_id
  for update;

  if not found then
    raise exception 'Expediente no encontrado';
  end if;

  if v_row.status = 'legacy_archived' then
    raise exception 'Expediente archivado de versión anterior; no admite modificaciones';
  end if;

  v_computed_hash := encode(extensions.digest(convert_to(p_token, 'UTF8'), 'sha256'), 'hex');
  if v_row.submission_token_hash is null
     or v_computed_hash is distinct from v_row.submission_token_hash then
    raise exception 'No autorizado para modificar este expediente';
  end if;

  -- Una repetición posterior a la recepción no debe intentar re-subir archivos
  -- ni romperse porque el estudio ya cambió el estado operativo.
  if v_row.status in ('received','reviewing','in_progress','completed','archived') then
    return jsonb_build_object(
      'ok', true,
      'id', p_id,
      'status', v_row.status,
      'idempotent', true
    );
  end if;

  if v_row.status not in ('receiving','received_with_errors') then
    raise exception 'Estado de expediente no admite finalización';
  end if;

  if v_row.created_at <= now() - interval '7 days' then
    raise exception 'El plazo de recepción de este expediente ha vencido';
  end if;

  if not private.validate_declared_files(v_row.declared_files) then
    raise exception 'Los archivos declarados del expediente no cumplen las cuotas válidas';
  end if;

  for v_elem in select * from jsonb_array_elements(p_asset_manifest)
  loop
    if v_elem is null or jsonb_typeof(v_elem) <> 'object' then
      raise exception 'Entrada de manifiesto inválida';
    end if;

    v_asset_id := coalesce(v_elem->>'id', '');
    v_path := coalesce(v_elem->>'path', '');

    if v_asset_id !~ '^asset_[a-zA-Z0-9_-]{6,80}$' then
      raise exception 'Identificador de archivo inválido: %', v_asset_id;
    end if;

    -- Ruta física canónica exacta: <submission_id>/<asset_id>
    if v_path is distinct from (p_id || '/' || v_asset_id) then
      raise exception 'Ruta de archivo no canónica o fuera de ámbito: %', v_path;
    end if;

    select d
    into v_declared_item
    from jsonb_array_elements(v_row.declared_files) d
    where d->>'id' = v_asset_id
    limit 1;

    if v_declared_item is null then
      raise exception 'Archivo no declarado previamente en el expediente: %', v_asset_id;
    end if;

    v_declared_size := private.safe_bigint(v_declared_item->>'size');
    v_declared_mime := v_declared_item->>'mime';

    if v_declared_size is null or v_declared_size <= 0 or v_declared_size > 20971520 then
      raise exception 'Tamaño declarado inválido para el archivo: %', v_asset_id;
    end if;

    select
      private.safe_bigint(o.metadata->>'size'),
      o.metadata->>'mimetype'
    into v_obj_size, v_obj_mime
    from storage.objects o
    where o.bucket_id = 'brief-assets'
      and o.name = v_path;

    if not found or v_obj_size is null or v_obj_size <= 0 or v_obj_size > 20971520 then
      raise exception 'El archivo declarado no existe o tiene tamaño inválido en Storage: %', v_path;
    end if;

    if v_obj_size is distinct from v_declared_size then
      raise exception 'El tamaño real en Storage (%) no coincide con el declarado (%) para %',
        v_obj_size, v_declared_size, v_asset_id;
    end if;

    if not private.mime_equivalent(v_obj_mime, v_declared_mime) then
      raise exception 'El tipo MIME real (%) no coincide con el declarado (%) para %',
        v_obj_mime, v_declared_mime, v_asset_id;
    end if;

    v_total_bytes := v_total_bytes + v_obj_size;
    if v_total_bytes is null or v_total_bytes > 94371840 then
      raise exception 'Cuota total de 90 MB excedida en Storage';
    end if;

    v_verified_count := v_verified_count + 1;
    v_verified_manifest := v_verified_manifest || jsonb_build_array(
      jsonb_build_object(
        'id', v_asset_id,
        'name', coalesce(v_declared_item->>'name', ''),
        'path', v_path,
        'category', coalesce(v_declared_item->>'category', 'other'),
        'size', v_obj_size,
        'mime', coalesce(v_declared_mime, 'application/octet-stream')
      )
    );
  end loop;

  if p_status = 'received' then
    if v_verified_count <> jsonb_array_length(v_row.declared_files) then
      raise exception 'No se puede cerrar como received: faltan archivos declarados (% de %)',
        v_verified_count, jsonb_array_length(v_row.declared_files);
    end if;

    -- Correspondencia 1-a-1: cada ID declarado debe estar presente en el manifiesto verificado
    if exists (
      select 1
      from jsonb_array_elements(v_row.declared_files) d
      where not exists (
        select 1
        from jsonb_array_elements(v_verified_manifest) m
        where m->>'id' = d->>'id'
      )
    ) then
      raise exception 'Faltan archivos declarados por verificar en el manifiesto';
    end if;

    -- Comprobar que no existan objetos extra/no declarados bajo el prefijo del expediente
    select count(*)
    into v_storage_count
    from storage.objects o
    where o.bucket_id = 'brief-assets'
      and (storage.foldername(o.name))[1] = p_id;

    if v_storage_count <> v_verified_count then
      raise exception 'Discrepancia entre objetos en Storage (%) y archivos verificados (%)',
        v_storage_count, v_verified_count;
    end if;
  end if;

  update public.brief_submissions
  set
    asset_manifest = v_verified_manifest,
    status = p_status,
    updated_at = now(),
    finalized_at = case when p_status = 'received' then now() else finalized_at end
  where id = p_id;

  return jsonb_build_object(
    'ok', true,
    'id', p_id,
    'status', p_status,
    'verified_files', v_verified_count
  );
end;
$$;

revoke all on function public.finalize_brief_submission(text, text, jsonb, text) from public, anon, authenticated;
grant execute on function public.finalize_brief_submission(text, text, jsonb, text) to anon;

-- 8. Bucket privado de Storage con actualización completa en ON CONFLICT
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'brief-assets',
  'brief-assets',
  false,
  20971520,
  private.allowed_brief_mimes()
)
on conflict (id) do update
set public = false,
    file_size_limit = 20971520,
    allowed_mime_types = excluded.allowed_mime_types;

-- 9. Limpieza segura de TODAS las políticas previas de storage.objects asociadas a brief / brief-assets
do $$
declare
  pol record;
begin
  for pol in
    select policyname
    from pg_policies
    where schemaname = 'storage'
      and tablename = 'objects'
      and (
        policyname ilike '%brief%'
        or coalesce(qual, '') ilike '%brief-assets%'
        or coalesce(with_check, '') ilike '%brief-assets%'
      )
  loop
    execute format('drop policy if exists %I on storage.objects', pol.policyname);
  end loop;
end $$;

-- Las políticas antiguas ya se eliminaron; ahora puede retirarse la sobrecarga v5.1.
drop function if exists private.storage_object_allowed(text, text, bigint);

-- Políticas estrictas para upsert idempotente limitadas a la operación de carga:
-- storage.allow_only_operation('storage.object.upload') impide listado, descarga o signed URLs por anon.
create policy "anon_select_open_brief_assets"
on storage.objects
for select
to anon
using (
  storage.allow_only_operation('storage.object.upload')
  and bucket_id = 'brief-assets'
  and private.is_canonical_brief_object_path(name)
  and private.brief_submission_is_open((storage.foldername(name))[1])
);

create policy "anon_upload_brief_assets"
on storage.objects
for insert
to anon
with check (
  storage.allow_only_operation('storage.object.upload')
  and bucket_id = 'brief-assets'
  and private.is_canonical_brief_object_path(name)
  and private.storage_object_allowed(
    (storage.foldername(name))[1],
    name,
    private.safe_bigint(metadata->>'size'),
    metadata->>'mimetype'
  )
);

create policy "anon_update_open_brief_assets"
on storage.objects
for update
to anon
using (
  storage.allow_only_operation('storage.object.upload')
  and bucket_id = 'brief-assets'
  and private.is_canonical_brief_object_path(name)
  and private.brief_submission_is_open((storage.foldername(name))[1])
)
with check (
  storage.allow_only_operation('storage.object.upload')
  and bucket_id = 'brief-assets'
  and private.is_canonical_brief_object_path(name)
  and private.storage_object_allowed(
    (storage.foldername(name))[1],
    name,
    private.safe_bigint(metadata->>'size'),
    metadata->>'mimetype'
  )
);

-- Lectura privada de archivos para administradores autenticados del estudio
create policy "studio_admin_select_brief_assets"
on storage.objects
for select
to authenticated
using (
  bucket_id = 'brief-assets'
  and coalesce((auth.jwt()->'app_metadata'->>'role') = 'studio_admin', false)
);

-- Consulta de auditoría opcional (ejecutar aparte tras aplicar el script):
-- select schemaname, tablename, policyname, cmd, roles, qual, with_check
-- from pg_policies
-- where (schemaname = 'public' and tablename = 'brief_submissions')
--    or (schemaname = 'storage' and tablename = 'objects');
