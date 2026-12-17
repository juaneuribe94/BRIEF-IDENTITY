# BRIEF / IDENTITY v5.2.2 — matriz de dispositivos físicos

Registrar navegador, sistema operativo, modelo genérico, fecha, resultado, captura/error y responsable. Probar en HTTPS desde el dominio staging real.

| Escenario | iPhone Safari | Android Chrome | Escritorio Chrome/Edge | Resultado esperado |
|---|---|---|---|---|
| Inicio limpio del formulario | ☐ | ☐ | ☐ | Se carga sin errores, raíz `/` y cinco etapas disponibles. |
| Navegación y controles adaptativos | ☐ | ☐ | ☐ | Categorías y madurez cambian las preguntas sin perder datos. |
| Guardado local de respuestas | ☐ | ☐ | ☐ | Recarga conserva borrador en la pestaña correspondiente. |
| IndexedDB con adjunto pequeño | ☐ | ☐ | ☐ | Preview, persistencia y recuperación correctas. |
| Límite de tamaño/tipo de archivo | ☐ | ☐ | ☐ | Rechazo temprano y mensaje legible. |
| Cambio de orientación / viewport | ☐ | ☐ | ☐ | Sin desbordamiento horizontal ni botones inaccesibles. |
| Turnstile | ☐ | ☐ | ☐ | Widget aparece al final, recibe token y caduca correctamente. |
| Pérdida de conexión durante carga | ☐ | ☐ | ☐ | Estado parcial visible; reintento no duplica registro ni objeto. |
| Restauración tras cerrar/abrir pestaña | ☐ | ☐ | ☐ | Solo reanuda si corresponde a la misma sesión/token de pestaña. |
| Pestaña duplicada | ☐ | ☐ | ☐ | No hay edición concurrente de la misma sesión. |
| Adjuntos faltantes en navegador alterno | ☐ | ☐ | ☐ | Solo reposición de declaración marcada missingBlob. |
| Exportaciones ZIP/TXT/JSON/MD | ☐ | ☐ | ☐ | UTF-8 y adjuntos se descargan completos. |
| Privacidad y enlaces de soporte | ☐ | ☐ | ☐ | URL HTTPS válida y contacto correcto. |

## Casos especiales

- Safari con “Prevent Cross-Site Tracking” y limpieza de datos de sitio.
- Almacenamiento lleno / IndexedDB denegado.
- Navegación privada y límites reducidos de almacenamiento.
- Archivo SVG y PDF se descargan, no se interpretan en el panel.
- Teclado móvil abierto en inputs; botones de navegación no quedan ocultos.
- Rotación durante carga, interrupción de red y regreso desde background.
- Verificar que el formulario no promete recepción si Edge Function o Storage no finalizaron.

No marcar una columna como aprobada sin ejecutar físicamente cada escenario prioritario.
