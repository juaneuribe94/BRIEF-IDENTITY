# BRIEF / IDENTITY v5.2.1 — pruebas reales en Supabase

Este protocolo se ejecuta en un proyecto **staging** separado. Las pruebas locales no sustituyen a PostgreSQL, Storage, Edge Functions ni pruebas de navegador.

## A. Preparación

1. Aplicar la migración SQL v5.2.1 una sola vez mediante CLI o SQL Editor.
2. Confirmar en API Settings → Exposed schemas que `private` NO está expuesto.
3. Ejecutar:

```sql
select schemaname, tablename, policyname, cmd, roles, qual, with_check
from pg_policies
where (schemaname = 'public' and tablename = 'brief_submissions')
   or (schemaname = 'storage' and tablename = 'objects')
order by schemaname, tablename, policyname;
```

4. Revisar que no existan policies heredadas/permisivas para `brief-assets` que no estén en el script v5.2.1.
5. Desplegar `create-brief-submission` con las variables descritas en `README_DESPLIEGUE.md`.
6. Configurar los dos HTML con datos de staging y publicar en HTTPS.
7. Crear una cuenta admin y asignar `app_metadata.role = studio_admin` desde el lado administrativo.

## B. SQL: privilegios y validación de declaración

Ejecutar como `postgres` en SQL Editor. Las tres comprobaciones de privilegios deben devolver `false` para `anon`:

```sql
select
  has_table_privilege('anon', 'public.brief_submissions', 'SELECT') as anon_can_select,
  has_table_privilege('anon', 'public.brief_submissions', 'INSERT') as anon_can_insert,
  has_function_privilege('anon', 'public.consume_ip_rate_limit(text,integer,integer)', 'EXECUTE') as anon_can_rate_limit;
```

Para las siguientes pruebas, cada resultado debe ser `false`:

```sql
select private.validate_declared_files('[{"id":"asset_123456","name":"a.pdf"}]'::jsonb) as missing_size;
select private.validate_declared_files('[{"id":"asset_123456","name":"a.pdf","size":null,"mime":"application/pdf"}]'::jsonb) as null_size;
select private.validate_declared_files('[{"id":"asset_123456","name":"a.pdf","size":10,"mime":"application/pdf"},{"id":"asset_123456","name":"b.pdf","size":10,"mime":"application/pdf"}]'::jsonb) as duplicate_id;
select private.validate_declared_files('[{"id":"asset_123456","name":"a.exe","size":10,"mime":"application/x-msdownload"}]'::jsonb) as invalid_mime;
select private.validate_declared_files('[{"id":"asset_123456","name":"a.pdf","size":0,"mime":"application/pdf"}]'::jsonb) as zero_size;
```

Prueba válida debe devolver `true`:

```sql
select private.validate_declared_files('[{"id":"asset_123456","name":"a.pdf","size":10,"mime":"application/pdf"}]'::jsonb) as valid_file;
```

Para verificar RLS de lectura/escritura, no agrupes sentencias que esperas que fallen dentro de la misma transacción. Una sentencia con `permission denied` aborta esa transacción. Ejecuta cada operación negativa por separado y haz `ROLLBACK` después de cada una.

## C. Edge Function: origen y Turnstile

Desde el dominio HTTPS autorizado:

1. POST con Turnstile válido y payload completo → debe crear registro y devolver `201 {ok:true, status:"receiving"}`.
2. POST con token Turnstile ausente → `403`.
3. POST con token inválido, vencido o ya utilizado → `403`.
4. POST desde un `Origin` no listado → `403` y sin `Access-Control-Allow-Origin`.
5. OPTIONS desde origen autorizado → `204` con CORS exacto.
6. POST con cuerpo mayor de 350.000 bytes → `413`.
7. POST con consentimiento false, versión distinta o payload sin `privacy.accepted=true` → `400`.
8. Confirmar en la fila que `privacy_accepted_at` es generado por servidor y que `privacy_legacy=false`.
9. Confirmar en los logs/observabilidad que llega `cf-connecting-ip`. Si no llega, la función debe rechazar con `503`; no añadir fallback al primer valor de `X-Forwarded-For` sin verificar el proxy.

### Límite por IP

Con tokens Turnstile nuevos para cada petición (cada token es de un solo uso):

1. Ejecutar más de `RATE_LIMIT_MAX` altas válidas desde una misma IP dentro de la misma ventana fija → al exceder el máximo, `429`.
2. Repetir desde una segunda IP real → no debe heredar el bloqueo de la primera.
3. Simular una caída de `consume_ip_rate_limit` (solo en staging) → debe responder `503`, no `429`.

No simules una IP distinta enviando `X-Forwarded-For` desde el navegador: la función no confía en ese header. Usa redes de prueba diferentes o herramientas que permitan verificar la IP de salida real.

## D. Storage anónimo y finalización

Crea un expediente desde la Edge Function con dos adjuntos declarados: `asset_aaa111` y `asset_bbb222`. Usa el mismo tamaño y MIME que declaraste.

| Prueba | Resultado esperado |
|---|---|
| Upload `${id}/asset_aaa111` con `upsert:true` | OK |
| Repetir la misma carga canónica | OK; un solo objeto |
| `.list(id)` como `anon` | Error o lista vacía; nunca revelar objetos |
| `.download(path)` como `anon` | Rechazado |
| `.createSignedUrl(path, 60)` como `anon` | Rechazado |
| Subir `${id}/asset_aaa111_nombre.pdf` | Rechazado; ruta no canónica |
| Subir `${id}/asset_no_declarado` | Rechazado |
| Subir bytes de tamaño distinto del declarado | Rechazado |
| Llamar RPC con token incorrecto | Rechazado como no autorizado |
| Finalizar `received` con manifiesto duplicado | Rechazado |
| Finalizar `received` con manifiesto incompleto | Rechazado |
| Subir segundo archivo y finalizar manifiesto completo | OK; status `received` |
| Repetir finalización con el mismo token | OK, `idempotent:true` |
| Intentar upload tras `received` | Rechazado |

El tamaño en la prueba de carga debe corresponder con los bytes reales y con `declared_files`. Storage usa MIME declarado por el cliente como metadata; MIME no demuestra por sí solo que el contenido binario sea seguro.

## E. Panel y control de acceso

### Cuenta `studio_admin`

- Inicia sesión.
- Puede consultar expedientes, listar el bucket privado, generar un signed URL y descargar archivos.
- Puede cambiar el estado de un expediente cuya recepción ya terminó a `reviewing`, `in_progress`, `completed` o `archived`.
- No puede convertir manualmente un expediente `receiving`, `received_with_errors` o `legacy_archived` en un estado final desde el panel.

### Cuenta `authenticated` sin `studio_admin`

- Inicia sesión, pero el panel debe cerrar su sesión y mostrar acceso no autorizado.
- Una llamada directa a `brief_submissions` no debe devolver filas (RLS).
- Listado y signed URL de `brief-assets` no deben permitir lectura.

El panel consulta hasta 5.000 expedientes más recientes por páginas de 200; si el estudio crece más allá de ese volumen, debe añadirse paginación visible/filtros de servidor antes de depender de historiales mayores.

## F. Aislamiento y persistencia de pestaña

1. Abrir el formulario en Pestaña A, escribir respuestas parciales y recargar A → debe reanudar ese borrador.
2. Abrir una pestaña nueva desde la URL original → debe comenzar vacía.
3. Duplicar la pestaña A desde el navegador → la comprobación BroadcastChannel debe evitar que ambas sigan usando el mismo expediente; confirmar que la nueva crea un ID nuevo.
4. Abrir `?cliente=alemont` en dos pestañas no duplicadas → IDs diferentes `exp_alemont_<uuid>`.
5. Cerrar pestaña y abrir una nueva → debe comenzar vacía. Repite en un perfil/incógnito independiente para descartar restauración automática de sesión del navegador.
6. Confirmar que `localStorage` no contiene `submission.secretToken` ni `tabResumeToken`; las credenciales de reanudación se conservan en `sessionStorage`.
7. Confirmar borrado de borrador y adjuntos locales al pulsar «Borrar este borrador y sus archivos locales».

`sessionStorage` puede recuperarse por funciones de restauración de sesión del navegador y puede copiarse inicialmente al duplicar pestañas; por eso el test de duplicación y el de cierre deben repetirse en los navegadores objetivo.

## G. Reintentos y recuperación de archivos

1. Crear expediente con dos adjuntos y cortar la conexión después del primer upload.
2. Confirmar que el estado queda `received_with_errors` y que el panel lo identifica como archivos pendientes.
3. Reabrir o recargar la pestaña original y comprobar que conserva ID/token si sessionStorage/IndexedDB sobreviven.
4. Simular un adjunto local perdido y seleccionar el reemplazo con mismo nombre, tamaño y MIME. Debe reponer la declaración existente, no crear un ID nuevo.
5. Confirmar que no se pueden cambiar respuestas, añadir nuevos adjuntos ni eliminar declaraciones tras crearse el registro.
6. Reintentar y verificar que la fila sigue siendo una sola y que el manifiesto final se corresponde uno a uno con los objetos.

La reposición en la UI comprueba nombre, tamaño y MIME, no un hash criptográfico del contenido. El sistema no debe presentarlo como verificación byte a byte. Si se requiere esa garantía, se debe añadir un flujo de hashing/verificación del lado servidor antes de producción.

## H. Criterios de aprobación

Marcar como aprobado solo cuando todos los casos anteriores se hayan ejecutado y se hayan guardado evidencias (respuestas HTTP, logs, resultados SQL y capturas de los dos perfiles de navegador). Un caso no ejecutado se registra como **pendiente**, nunca como aprobado.

No habilitar tráfico de clientes hasta resolver los fallos y completar la revisión del aviso legal, del dominio, de backups, y de la política de retención/eliminación.
