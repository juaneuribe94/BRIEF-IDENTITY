-- BRIEF / IDENTITY v5.2.2 — registros de notificaciones y permisos de limpieza.
-- Ejecutar después de 20261217000100_recepcion_brief_v5_2_1.sql.
-- La purga permanece INACTIVA hasta configurar RETENTION_DELETE_ENABLED=true
-- y definir explícitamente días de retención aprobados por el responsable.

create table if not exists public.brief_notification_log (
  submission_id text primary key
    references public.brief_submissions(id) on delete cascade,
  studio_sent_at timestamptz,
  client_sent_at timestamptz,
  attempts integer not null default 0 check (attempts >= 0),
  last_error text,
  updated_at timestamptz not null default now()
);

alter table public.brief_notification_log enable row level security;
revoke all on public.brief_notification_log from public, anon, authenticated;
grant select, insert, update on public.brief_notification_log to service_role;

-- La Edge Function cleanup-expired-briefs borra primero los objetos mediante
-- Storage API (remove) y solo después elimina la fila de expediente.
grant delete on public.brief_submissions to service_role;

create index if not exists brief_submissions_cleanup_status_updated_idx
  on public.brief_submissions (status, updated_at);
create index if not exists brief_submissions_cleanup_status_created_idx
  on public.brief_submissions (status, created_at);


create table if not exists public.brief_storage_alert_log (
  bucket_id text not null,
  threshold numeric(4,3) not null check (threshold > 0 and threshold < 1),
  last_notified_at timestamptz not null,
  primary key (bucket_id, threshold)
);
alter table public.brief_storage_alert_log enable row level security;
revoke all on public.brief_storage_alert_log from public, anon, authenticated;
grant select, insert, update on public.brief_storage_alert_log to service_role;

-- Solo service_role puede ejecutar este resumen agregado; no devuelve nombres,
-- rutas ni metadatos individuales de objetos.
create or replace function public.get_brief_storage_usage(p_bucket_id text)
returns table(object_count bigint, total_bytes bigint)
language sql
security definer
set search_path = ''
as $$
  select
    count(*)::bigint,
    coalesce(sum(
      case
        when (o.metadata->>'size') ~ '^[0-9]+$' then (o.metadata->>'size')::bigint
        else 0
      end
    ), 0)::bigint
  from storage.objects o
  where o.bucket_id = p_bucket_id;
$$;
revoke all on function public.get_brief_storage_usage(text) from public, anon, authenticated;
grant execute on function public.get_brief_storage_usage(text) to service_role;
