# BRIEF / IDENTITY v5.2.2 — estado y límites

## Implementado en el código

- Reposición de adjuntos registrada con condición estricta `missingBlob === true`, sin introducir nuevos archivos tras la creación; el selector espera la restauración de IndexedDB.
- Payload estratégico incluye el documento Markdown de contexto de marca.
- Panel incluye botón de descarga independiente para `brand-context.md` cuando existe en el payload.
- Imagen ALEMONT ya no viaja incrustada en el formulario. El original queda bajo `private-assets/`, fuera de `public/`.
- `index.html`, favicon SVG, tarjeta social Open Graph, robots y cabeceras con `noindex` para panel.
- Contactos directos configurables y ausencia de WhatsApp genérico/inventado.
- Edge Function opcional de notificaciones con Resend y log idempotente parcial por destinatario.
- Edge Function de limpieza de Storage mediante API, seguida de borrado de fila. Desactivada por defecto y con lista de estados limitada.
- Función de monitor de Storage: mide bytes agregados y envía avisos en 70%/85% del presupuesto interno configurado, con cooldown.
- Plantilla legal de privacidad, guía de retención y checklist móvil.

## No realizado / requiere datos y acciones del responsable

- No hay dominio, DNS ni hosting desplegados.
- No se han rellenado Supabase URL/anon key, Cloudflare Turnstile, secretos, cuentas de correo, remitente Resend, mailboxes ni soporte.
- No se ha creado ni aprobado legalmente una política de privacidad; el formulario seguirá bloqueando envíos cloud hasta que la configuración legal sea real.
- No se ha activado la purga y no se conoce la retención legal aprobada.
- No se ha protegido `/studio/` con Cloudflare Access o capa del hosting.
- No se ha ejecutado ninguna migración contra Postgres real ni Edge Function contra Supabase del estudio.
- Las alertas de Storage no se han configurado; dependen de un presupuesto interno en bytes, correo y Resend. No detectan automáticamente el cupo comercial del plan Supabase.
- No se ha verificado la entrega real de email, el dominio remitente, los avisos/alertas de Storage, la IP del gateway ni el comportamiento en móviles físicos.
- La función de limpieza no borra carpetas huérfanas sin fila de expediente.
- Los reintentos de notificación evitan repetir cada destinatario que ya tiene timestamp registrado, pero no constituyen una cola transaccional exactamente-una-vez frente a caídas en el intervalo entre proveedor y base de datos. Monitorizar logs y proveedor de correo.
- La referencia ALEMONT se conserva en el ZIP fuera del directorio público; no se sirve por URL privada desde el formulario. Se muestra un recuadro de referencia tipográfica sin exponer el original.

**Estado de entrega: paquete v5.2.2 preparado para revisión y staging; no certificado para producción.**
