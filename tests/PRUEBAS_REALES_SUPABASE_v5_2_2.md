# BRIEF / IDENTITY v5.2.2 — pruebas reales de staging

**No usar en producción como primer ensayo.** Hacer backup, usar expedientes ficticios y registrar resultados/fecha/responsable.

## A. Migración y permisos

1. Aplicar `20261217000100_recepcion_brief_v5_2_1.sql` si aún no existe esa base.
2. Aplicar `20261217000200_v5_2_2_operations.sql` después de la anterior.
3. Verificar que `brief_notification_log` no puede ser leída/escrita por `anon` ni por una cuenta `authenticated` sin permisos administrativos.
4. Confirmar que `service_role` tiene DELETE sobre `brief_submissions` y que la eliminación de fila ocurre solo después de `Storage.remove` en la Edge Function.
5. Confirmar que el bucket `brief-assets` continúa privado y que `anon` no lista, descarga ni genera URLs firmadas.

## B. Reposición de adjuntos

1. Crear un borrador con dos archivos y esperar a que IndexedDB confirme persistencia.
2. Completar la recepción de modo que el registro exista.
3. Abrir en un navegador/perfil distinto sin el blob local: el estado de los archivos debe marcarse `missingBlob`.
4. Seleccionar un archivo con nombre, tamaño y MIME coincidentes: solo se debe reponer una declaración faltante y se debe conservar el mismo `asset_id`.
5. Seleccionar archivo con nombre diferente, tamaño distinto o MIME distinto: rechazo sin crear una nueva declaración.
6. Intentar reponer un archivo que no tiene `missingBlob === true`: rechazo.
7. Seleccionar inmediatamente al iniciar la página durante restauración de IndexedDB: el flujo espera la promesa de restauración y no debe crear un adjunto nuevo.
8. Reintentar cierre; verificar que los binarios ya subidos no se duplican y que el manifiesto coincide 1:1.

Limitación: la coincidencia usa nombre saneado, tamaño y MIME, no hash criptográfico del contenido; la persona podría reemplazarlo por bytes diferentes con iguales metadatos. Para mayor garantía se requiere hash por archivo declarado y verificación del lado servidor.

## C. Brand context desde panel

1. Crear un expediente nuevo en v5.2.2 con respuestas representativas de cada categoría.
2. Consultar fila: `payload.schemaVersion` debe ser `5.2.2` y `payload.brandContextMarkdown` debe contener el Markdown completo.
3. Iniciar sesión en panel con `app_metadata.role=studio_admin`; descargar `brand-context.md`.
4. Confirmar que UTF-8, acentos, listas y saltos de línea se conservan.
5. Consultar un expediente antiguo v5.2.1; el botón Markdown no debe producir un archivo vacío ni romper JSON/TXT.

## D. Notificación Resend

1. Desplegar `notify-brief-submission` en staging y definir `RESEND_API_KEY`, remitente verificado, email de estudio, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` y `ALLOWED_ORIGINS` exactos.
2. Finalizar expediente completo; debe llegar aviso al equipo y acuse al email capturado.
3. Repetir la llamada con el mismo ID/token: los destinatarios que ya tienen timestamp en `brief_notification_log` no deben recibir una segunda copia.
4. Cambiar un email destino inválido en un expediente ficticio: verificar envío parcial, error registrado y estado de recepción sin revertirse.
5. Llamar desde origen distinto: `403`, sin revelar contenido.
6. Enviar ID/token incorrectos: `403`.
7. Llamar antes de `received`: `409`.
8. Deshabilitar Resend: el formulario debe mantener la recepción confirmada; no debe confundir fallo de correo con fallo de recepción.

Límite: el proveedor y la base no comparten transacción. Si el proceso cae tras aceptar un correo pero antes de escribir su timestamp, podría repetirse en un reintento. Revisar logs del proveedor y `brief_notification_log`.

## E. Limpieza/retención — solo con fixtures en staging

1. Mantener `RETENTION_DELETE_ENABLED=false`: invocar la función con secreto correcto; debe responder `disabled=true` y borrar cero registros/objetos.
2. Sin secreto o secreto incorrecto: `401`.
3. Confirmar que la configuración de días vacía, menor de 30 o mayor de 3650 falla cerrada.
4. Con aprobación explícita y `RETENTION_DELETE_ENABLED=true`, crear expedientes ficticios antiguos en cada estado:
   - `receiving` viejo y `received_with_errors` viejo: elegibles por retención incompleta.
   - `completed` y `archived` anteriores al umbral: elegibles.
   - `received`, `reviewing`, `in_progress`, `legacy_archived`: deben conservarse.
5. Confirmar que los objetos Storage se eliminan primero. Si falla el listado o la eliminación Storage, la fila debe conservarse.
6. Confirmar que al borrar la fila `brief_notification_log` se elimina por FK cascade.
7. Confirmar límite por ejecución y repetir hasta agotar fixtures.
8. Revisar los errores/huérfanos manualmente; la función no busca objetos sin fila asociada.

No probar la purga en producción hasta que el plazo real esté aprobado, publicado y documentado; realizar copia y restauración verificadas.

## F. Panel y publicación

- [ ] `/` sirve `public/index.html` por HTTPS.
- [ ] favicon, `og:image` y `og:url` apuntan al dominio real.
- [ ] `robots.txt` y `X-Robots-Tag` noindex se aplican al panel.
- [ ] `/studio/` está protegido también por hosting/Cloudflare Access si se requiere ocultar el HTML.
- [ ] MFA habilitado, signups públicos desactivados, rol `app_metadata.role=studio_admin` asignado desde entorno confiable.
- [ ] Cuenta autenticada sin rol studio_admin no ve proyectos ni archivos.
- [ ] Signed URLs descargan como adjunto y expiran según lo esperado.
- [ ] No se exponen claves de servicio, token hash ni datos privados en el HTML público.
- [ ] La política publicada coincide con el flujo real y `noticeVersion=2026-12-v5.2.2`.

## G. Gateway y límites existentes v5.2.1

Repetir el protocolo anterior `PRUEBAS_REALES_SUPABASE_v5_2_1.md`: Turnstile con hostname/action, CORS exacto, rate limit, `cf-connecting-ip`, RPC de finalización, aislamiento IndexedDB/sessionStorage, RLS y signed URLs. La actualización no sustituye esas pruebas.


## H. Monitor de capacidad y alertas

1. Aplicar la ampliación SQL que crea `get_brief_storage_usage` y `brief_storage_alert_log`.
2. Comprobar que `anon`/`authenticated` no pueden ejecutar el RPC ni leer la bitácora; `service_role` sí.
3. Invocar sin `CLEANUP_CRON_SECRET`: `401`.
4. Sin `STORAGE_BUDGET_BYTES`: `disabled=true`, ningún correo.
5. En staging, definir un presupuesto pequeño y umbrales `0.70,0.85`; crear objetos ficticios para estar por encima del 70% y confirmar correo.
6. Volver a invocar dentro del periodo de enfriamiento: no debe enviar una segunda alerta al mismo umbral.
7. Forzar consumo superior al 85%: debe enviar el aviso del siguiente umbral.
8. Confirmar contenido, destino, timestamps en la bitácora y errores de proveedor.

Estas alertas monitorizan el presupuesto interno configurado, no reemplazan el panel de límites, facturación, egress o notificaciones del proveedor.
