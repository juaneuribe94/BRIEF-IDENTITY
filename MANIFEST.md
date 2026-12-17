# BRIEF / IDENTITY v5.2.2 — contenido del paquete

## Aplicación pública
- `public/index.html`: formulario de recepción.
- `public/favicon.svg`, `public/og-brief-identity.png`, `public/robots.txt`, `public/_headers`.
- `public/studio/index.html`: panel privado de administración; añade protección de ruta a nivel hosting si se requiere ocultar el HTML.

## Supabase
- Migración base v5.2.1 y migración operativa v5.2.2.
- Funciones de alta, notificación, limpieza y alerta de capacidad.
- `config.toml` y `secrets.example.env` con valores ficticios/documentados.

## Operación y legal
- `README_DESPLIEGUE.md`, `README_ESTADO_Y_LIMITES.md`, `VALIDACION_ESTATICA.md`.
- `tests/` con pruebas de staging y matriz para dispositivos físicos.
- `ops/cron_cleanup.sql.example` como ejemplo no ejecutado.
- `legal/POLITICA_DE_PRIVACIDAD_PLANTILLA.md` como borrador no publicable.
- `private-assets/ALEMONT_REFERENCE.webp`: recurso original fuera de `public/`; no publicarlo ni copiarlo al hosting público.

## Antes de publicar
No contiene credenciales reales ni parámetros del entorno. Sustituye todos los marcadores, completa la política legal y configura Supabase, Turnstile, hosting, remitentes, MFA y protección del panel. No habilites purga de datos hasta aprobar y probar los plazos de conservación.
