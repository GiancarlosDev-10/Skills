---
name: web-security-audit
description: >
  Auditoría de seguridad web y checklist pre-deploy. Usa este skill cada vez que el usuario
  esté creando, revisando, o desplegando un proyecto web — incluyendo APIs, backends, frontends,
  o full-stack apps. También actívalo cuando el usuario mencione: seguridad, vulnerabilidades,
  hardening, deploy, producción, "está listo para subir", checklist, auditoría de código,
  pentest, OWASP, o cualquier frase que implique evaluar la calidad de seguridad de un proyecto.
  Cubre cualquier stack: Astro, Next.js, TypeScript, Node.js, C#/.NET, Angular, React, Express,
  NestJS, y frameworks generales. No esperes a que el usuario pida seguridad explícitamente —
  si está construyendo algo para producción, ofrece la revisión proactivamente.
---

# Web Security Audit & Pre-Deploy Checklist

Skill de auditoría de seguridad para proyectos web. Opera en dos modos:

1. **Modo Auditoría** — Revisa código existente, señala vulnerabilidades concretas con ubicación y fix.
2. **Modo Checklist** — Genera una lista de verificación pre-deploy adaptada al stack del proyecto.

Ambos modos pueden combinarse en una sola ejecución.

---

## Cuándo activarse

- El usuario pide revisar seguridad, auditar, o hacer checklist pre-deploy
- El usuario dice que un proyecto "está listo", quiere hacer deploy, o mover a producción
- El usuario está construyendo una API, backend, o app web y no ha mencionado seguridad
- El usuario menciona OWASP, vulnerabilidades, hardening, pentest, o "buenas prácticas"

En los casos proactivos (el usuario no pidió seguridad explícitamente), sugerir la auditoría
sin imponerla: "¿Quieres que le pase una revisión de seguridad antes de que lo subas?"

---

## Reglas de seguridad — Las 30 verificaciones

Cada regla tiene: número, nombre, por qué importa, qué buscar, y cómo arreglarlo.
Las primeras 20 vienen de la base del usuario; las 21-30 son complementarias críticas.

### Secretos y credenciales

**1. Archivos .env en el repositorio**
- Riesgo: Exposición de API keys, contraseñas de DB, tokens de terceros.
- Buscar: `.env` en el tree de git, ausencia de `.env` en `.gitignore`.
- Fix: Agregar `.env*` a `.gitignore`. Rotar cualquier secreto que haya sido commiteado. Usar `git filter-branch` o BFG Repo Cleaner para limpiar historial.

**2. APIs expuestas (keys hardcodeadas en código)**
- Riesgo: Cualquiera puede extraer las keys del código fuente o bundle.
- Buscar: Strings que parezcan API keys en archivos `.ts`, `.js`, `.cs`, `.env.example` con valores reales, keys en `next.config`, `angular.json`, o archivos de configuración del cliente.
- Fix: Mover a variables de entorno del servidor. En Next.js, usar solo `NEXT_PUBLIC_` para lo que realmente deba ser público. En .NET, usar User Secrets o Azure Key Vault. Nunca exponer keys de servicios de pago en el frontend.

**9. Contraseñas en texto plano**
- Riesgo: Una brecha en la DB expone todas las contraseñas directamente.
- Buscar: Columnas de password sin hashing, uso de MD5/SHA1 para passwords (insuficiente), comparaciones directas de strings de password.
- Fix: Usar bcrypt, scrypt, o Argon2id con salt. En .NET usar `PasswordHasher<T>`. Nunca SHA-256 solo — necesita key stretching.

**10. Tokens en localStorage**
- Riesgo: Vulnerable a XSS — cualquier script inyectado puede leer localStorage.
- Buscar: `localStorage.setItem('token'`, `localStorage.getItem('token'`, tokens JWT guardados en localStorage o sessionStorage.
- Fix: Guardar tokens en cookies HttpOnly + Secure + SameSite=Strict. Si es obligatorio usar localStorage (SPAs sin backend), implementar token rotation y corta expiración.

**19. Uso de contraseñas filtradas (leaked passwords)**
- Riesgo: Los usuarios reutilizan contraseñas ya comprometidas.
- Buscar: Ausencia de validación contra listas de passwords filtrados en el registro.
- Fix: Integrar la API de Have I Been Pwned (k-Anonymity model) en el registro y cambio de contraseña. Rechazar passwords que aparezcan en breaches conocidos.

**25. Secrets hardcodeados en código fuente**
- Riesgo: Credenciales de DB, JWT secrets, API keys directamente en archivos fuente.
- Buscar: Strings sospechosos en código (connection strings, `jwt_secret = "..."`, `password = "..."`), archivos de configuración con valores reales.
- Fix: Variables de entorno + gestor de secretos (Vault, AWS Secrets Manager, Azure Key Vault). En desarrollo local, `.env` + dotenv.

### Inyección y validación de entrada

**6. SQL Injection (Mal SQL)**
- Riesgo: Acceso, modificación o eliminación no autorizada de datos.
- Buscar: Concatenación de strings en queries SQL, template literals con input de usuario directamente en queries, queries raw sin parametrizar.
- Fix: Usar siempre queries parametrizadas o prepared statements. ORMs como Prisma, TypeORM, Entity Framework parametrizan por defecto. Si se necesita raw SQL, usar `$queryRaw` con tagged templates (Prisma) o `SqlParameter` (.NET).

**7. Cero validación en servidor**
- Riesgo: El frontend es bypasseable — cualquier request fabricado entra sin control.
- Buscar: Endpoints que confían en datos del body/query sin validar, ausencia de schemas de validación server-side.
- Fix: Validar con Zod (TypeScript), FluentValidation (.NET), class-validator (NestJS), o Joi (Express). Cada endpoint debe validar tipo, rango, formato, y longitud de cada campo.

**8. Output de usuario renderizado como HTML puro (XSS)**
- Riesgo: Cross-Site Scripting — ejecución de JavaScript malicioso en el navegador de otros usuarios.
- Buscar: `dangerouslySetInnerHTML` (React/Next.js), `innerHTML` (vanilla JS/Angular), `@Html.Raw()` (.NET Razor), interpolación directa de datos de usuario en templates.
- Fix: Escapar todo output por defecto (React ya lo hace con JSX). Sanitizar con DOMPurify si es necesario renderizar HTML. En Angular, confiar en el sanitizer built-in y evitar `bypassSecurityTrust*`.

**13. No validar email**
- Riesgo: Cuentas falsas, spam, suplantación de identidad.
- Buscar: Registro sin confirmación por email, validación solo en frontend (regex), ausencia de verificación de dominio MX.
- Fix: Implementar flujo de verificación por email con token temporal. Validar formato + existencia del dominio server-side. Considerar rate limiting en el endpoint de registro.

**26. No sanitizar nombres de archivos subidos**
- Riesgo: Path traversal, sobrescritura de archivos, ejecución de código.
- Buscar: Uso directo de `file.originalname` o `file.name` para guardar archivos, sin filtrar caracteres como `../`, sin generar nombres únicos.
- Fix: Generar nombres con UUID/nanoid + extensión validada. Nunca usar el nombre original del usuario directamente en el filesystem.

### Autenticación y autorización

**3. No RLS (Row Level Security)**
- Riesgo: Un usuario puede acceder a datos de otros usuarios. Especialmente crítico con Supabase/PostgreSQL.
- Buscar: Queries que filtran por user_id solo en código de aplicación sin políticas RLS en la DB, tablas de Supabase sin policies.
- Fix: Activar RLS en todas las tablas con datos de usuario. Crear policies que filtren por `auth.uid()`. Testear intentando acceder con un user_id diferente.

**4. Validar permisos solo en frontend**
- Riesgo: Cualquiera puede bypassear el frontend y hacer requests directos con permisos elevados.
- Buscar: Checks de rol/permiso solo en componentes UI (mostrar/ocultar botones), ausencia de middleware de autorización en rutas del servidor.
- Fix: Implementar middleware de autorización en cada ruta protegida del servidor. En Next.js, usar middleware.ts o checks en API routes. En .NET, usar `[Authorize(Roles = "...")]`. En Express, middleware personalizado.

**11. Panel admin sin autenticación**
- Riesgo: Acceso completo al sistema sin ninguna barrera.
- Buscar: Rutas `/admin`, `/dashboard`, `/panel` sin middleware de auth, pages de admin sin verificación de sesión/rol.
- Fix: Proteger todas las rutas admin con autenticación + autorización por rol. Considerar 2FA para acceso admin. Mover paneles admin a subdominios separados.

**14. IDs numéricos secuenciales (IDOR)**
- Riesgo: Insecure Direct Object Reference — un usuario puede enumerar y acceder a recursos de otros incrementando el ID.
- Buscar: URLs como `/api/users/1`, `/api/orders/42`, IDs autoincrement expuestos en la API.
- Fix: Usar UUIDs o nanoids como IDs públicos. Si se usan IDs numéricos internamente, agregar verificación de ownership en cada endpoint. Nunca confiar en que el usuario solo accederá a sus propios recursos.

**27. Falta de protección CSRF**
- Riesgo: Un sitio malicioso puede hacer requests autenticados en nombre del usuario.
- Buscar: Forms y API endpoints que mutan datos sin token CSRF, cookies sin `SameSite`, ausencia de header `Origin`/`Referer` checking.
- Fix: Cookies con `SameSite=Strict` o `SameSite=Lax`. En .NET usar `[ValidateAntiForgeryToken]`. En Express, usar `csurf` o double-submit cookie pattern. SPAs con APIs REST pueden usar custom headers como defensa.

### Configuración del servidor y red

**5. Endpoints sin rate limiting**
- Riesgo: Brute force en login, abuso de APIs, DDoS a nivel de aplicación, costos por consumo excesivo de APIs de pago.
- Buscar: Endpoints de login/registro/password-reset sin límite de intentos, API endpoints públicos sin throttling.
- Fix: Implementar rate limiting con `express-rate-limit` (Node), `AspNetCoreRateLimit` (.NET), o a nivel de infraestructura (Cloudflare, Nginx). Mínimo: 5-10 intentos/minuto en login, 100 req/min en APIs generales.

**12. CORS con wildcard (*)**
- Riesgo: Cualquier sitio puede hacer requests autenticados a tu API.
- Buscar: `Access-Control-Allow-Origin: *` con `credentials: true`, configuración CORS que permite todos los orígenes.
- Fix: Whitelist explícita de dominios permitidos. Nunca `*` con credentials. En desarrollo usar `localhost:PORT` específico, en producción solo el dominio de la app.

**17. Stack traces expuestos en producción**
- Riesgo: Revelan estructura interna, rutas de archivos, versiones de librerías, queries SQL.
- Buscar: `app.use(errorHandler)` que muestra el stack completo, `ASPNETCORE_ENVIRONMENT=Development` en prod, `DEBUG=true` en producción.
- Fix: En producción, retornar errores genéricos al cliente (código + mensaje amigable). Loggear el stack trace internamente (Sentry, CloudWatch, Application Insights). Asegurar que el flag de environment sea `production`.

**28. Falta de headers de seguridad**
- Riesgo: Clickjacking, MIME sniffing, ataques de protocolo downgrade.
- Buscar: Ausencia de `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`.
- Fix: Agregar headers con `helmet` (Express), middleware personalizado (.NET), o configuración en el hosting (Vercel/Netlify headers file, Nginx config). CSP es la más poderosa pero requiere configuración cuidadosa.

**29. No forzar HTTPS / mixed content**
- Riesgo: Datos transmitidos en texto plano, interceptables en redes públicas.
- Buscar: URLs `http://` en código de producción, ausencia de redirect HTTP→HTTPS, imágenes o scripts cargados por HTTP en páginas HTTPS.
- Fix: Configurar redirect 301 de HTTP a HTTPS. Usar `Strict-Transport-Security` header con `max-age` alto. Asegurar que todos los recursos se carguen por HTTPS.

### Datos y logging

**15. Guardar Request Body completo en logs**
- Riesgo: Passwords, tokens, datos personales quedan en archivos de log accesibles.
- Buscar: Middleware de logging que guarda el body completo sin filtrar, `console.log(req.body)` en producción.
- Fix: Filtrar campos sensibles (password, token, creditCard, ssn) antes de loggear. Usar librerías de logging estructurado (Winston, Pino, Serilog) con redaction integrada.

**30. Logging de datos sensibles**
- Riesgo: PII, tokens, y credenciales en logs accesibles por el equipo o servicios de terceros.
- Buscar: `console.log` con objetos de usuario completos, logging de headers de autorización, error messages que incluyen query parameters con tokens.
- Fix: Implementar una política de redaction en el logger. Nunca loggear: passwords, tokens, números de tarjeta, datos PII sin enmascarar. Usar structured logging con campos explícitos.

### Dependencias y archivos

**18. Dependencias sin actualizar**
- Riesgo: Vulnerabilidades conocidas con exploits públicos (CVEs).
- Buscar: `package.json` con versiones antiguas, `npm audit` con vulnerabilidades high/critical, `.csproj` con NuGet packages desactualizados.
- Fix: Ejecutar `npm audit fix`, `dotnet list package --outdated`. Configurar Dependabot o Renovate Bot. Hacer actualizaciones regularmente, al menos mensualmente.

**20. Subida de archivos sin seguridad**
- Riesgo: Upload de ejecutables, web shells, archivos maliciosos; agotamiento de disco.
- Buscar: Endpoints de upload sin validación de tipo MIME, sin límite de tamaño, que guardan en directorios accesibles públicamente con el nombre original.
- Fix: Validar tipo MIME y extensión server-side (no confiar en el Content-Type del cliente). Limitar tamaño (multer `limits`, .NET `RequestSizeLimit`). Guardar fuera del web root. Escanear con antivirus si es contenido público. Generar nombres aleatorios.

### Webhooks y comunicación externa

**16. Webhooks sin verificación de firma**
- Riesgo: Cualquiera puede enviar payloads falsos a tu endpoint de webhook.
- Buscar: Endpoints de webhook que procesan cualquier POST sin verificar firma HMAC, ausencia de validación de `X-Signature` o headers equivalentes.
- Fix: Verificar la firma HMAC-SHA256 del payload con el secreto compartido. Rechazar requests sin firma válida. Validar timestamp para prevenir replay attacks.

### Adicionales críticas

**21. JWT sin expiración o con secreto débil**
- Riesgo: Tokens que nunca expiran = acceso permanente si se filtra. Secreto débil = tokens falsificables.
- Buscar: JWT sin campo `exp`, secretos como `"secret"`, `"123456"`, o strings cortos/predecibles. Ausencia de refresh token flow.
- Fix: Expiraciones cortas en access tokens (15-30 min). Implementar refresh tokens con rotation. Secretos de al menos 256 bits generados aleatoriamente. Considerar RS256 en vez de HS256.

**22. Open redirects**
- Riesgo: Phishing — el usuario confía en tu dominio pero termina en un sitio malicioso.
- Buscar: Parámetros como `?redirect=`, `?returnUrl=`, `?next=` que aceptan URLs externas sin validar.
- Fix: Whitelist de dominios permitidos para redirect. Validar que el URL sea relativo o pertenezca al mismo dominio. Nunca pasar URLs de redirect directamente del query string al `Location` header.

**23. SSRF (Server-Side Request Forgery)**
- Riesgo: El servidor hace requests a recursos internos (metadata cloud, servicios internos) por instrucción del usuario.
- Buscar: Endpoints que aceptan una URL del usuario y hacen fetch/request server-side (preview links, import by URL, webhooks configurables).
- Fix: Validar y sanitizar URLs de entrada. Bloquear rangos de IP privados (10.x, 172.16-31.x, 192.168.x, 169.254.x). Usar allowlists de dominios cuando sea posible.

**24. Sesiones sin rotación ni invalidación**
- Riesgo: Session fixation, sesiones zombi que persisten después de logout o cambio de password.
- Buscar: Login que no genera nuevo session ID, logout que no invalida la sesión server-side, cambio de password que no cierra otras sesiones.
- Fix: Regenerar session ID al autenticar. Invalidar sesión server-side al logout. Al cambiar password, invalidar todas las sesiones activas excepto la actual.

---

## Modo Auditoría — Cómo ejecutar

Cuando el usuario pida revisar código o el skill detecte un proyecto en construcción:

1. Leer la estructura del proyecto completa (tree del directorio)
2. Identificar el stack (package.json, .csproj, framework config files)
3. Leer los archivos críticos de seguridad:
   - Configuración del servidor/API (middleware, CORS, auth)
   - Rutas/endpoints (especialmente auth, upload, admin)
   - Manejo de base de datos (queries, models, migrations)
   - Archivos de configuración (.env.example, config files, docker-compose)
   - .gitignore
4. Por cada vulnerabilidad encontrada, reportar:
   - **Archivo y línea** donde está el problema
   - **Regla violada** (número y nombre de la lista)
   - **Severidad**: 🔴 Crítica / 🟠 Alta / 🟡 Media / 🔵 Baja
   - **Fix concreto** con código de ejemplo

### Formato de reporte de auditoría

```
## 🔒 Auditoría de Seguridad — [Nombre del Proyecto]

**Stack detectado:** [frameworks y herramientas]
**Archivos analizados:** [cantidad]
**Fecha:** [fecha]

### Hallazgos

🔴 **CRÍTICO** — #9 Contraseñas en texto plano
📍 `src/services/auth.ts:45`
El password se guarda directamente sin hashear.
```ts
// ❌ Actual
await db.user.create({ data: { password: req.body.password } })

// ✅ Fix
const hashed = await bcrypt.hash(req.body.password, 12)
await db.user.create({ data: { password: hashed } })
```

[...más hallazgos...]

### Resumen
| Severidad | Cantidad |
|-----------|----------|
| 🔴 Crítica | X |
| 🟠 Alta    | X |
| 🟡 Media   | X |
| 🔵 Baja    | X |
```

## Modo Checklist — Cómo ejecutar

Cuando el usuario quiera un checklist pre-deploy:

1. Preguntar por el stack si no es evidente del contexto
2. Generar la checklist adaptada con las 30 reglas
3. Marcar las que ya se verificaron durante la auditoría (si se hizo antes)
4. Priorizar por severidad

### Formato de checklist

```
## ✅ Checklist Pre-Deploy — [Nombre del Proyecto]

### 🔴 Críticos (bloquean deploy)
- [ ] .env está en .gitignore y no hay secretos en el historial de git
- [ ] Passwords hasheados con bcrypt/Argon2id
- [ ] Tokens en cookies HttpOnly, no en localStorage
- [ ] Queries SQL parametrizadas (sin concatenación)
- [ ] Validación server-side en todos los endpoints
- [ ] Panel admin protegido con auth + roles
- [ ] CORS configurado con whitelist (no wildcard *)
- [ ] Rate limiting en login/registro/password-reset

### 🟠 Altos (resolver antes de tráfico real)
- [ ] Headers de seguridad configurados (HSTS, CSP, X-Frame-Options)
- [ ] HTTPS forzado con redirect
- [ ] Protección CSRF implementada
- [ ] Webhooks verifican firma HMAC
- [ ] Upload de archivos validado (tipo, tamaño, nombre)
- [ ] JWT con expiración corta + refresh token rotation
- [ ] IDs públicos no son secuenciales (usar UUID/nanoid)
- [ ] No hay stack traces en respuestas de producción

### 🟡 Medios (resolver en el primer sprint post-launch)
- [ ] Dependencias actualizadas (npm audit / dotnet outdated)
- [ ] Validación de email con confirmación
- [ ] Logs sin datos sensibles (passwords, tokens, PII)
- [ ] Request body filtrado antes de loggear
- [ ] Sesiones se invalidan al logout/cambio de password
- [ ] Open redirects bloqueados
- [ ] Protección contra SSRF en endpoints que aceptan URLs

### 🔵 Buenas prácticas (mejora continua)
- [ ] Passwords checkeados contra HaveIBeenPwned
- [ ] Dependabot o Renovate configurado
- [ ] RLS activado si se usa Supabase/PostgreSQL
- [ ] Nombres de archivos subidos sanitizados
- [ ] 2FA disponible para cuentas admin
- [ ] Monitoreo de errores configurado (Sentry o similar)
- [ ] Política de rotación de secretos documentada
```

---

## Adaptaciones por stack

### Astro / Next.js / TypeScript
- Verificar que API routes en `pages/api/` o `app/api/` tengan validación
- Confirmar que `NEXT_PUBLIC_` solo expone lo necesario
- Verificar middleware.ts para protección de rutas
- En Astro SSR, verificar que los endpoints server tengan auth

### C# / .NET
- Verificar `[Authorize]` en controllers
- Confirmar `[ValidateAntiForgeryToken]` en forms
- Revisar `appsettings.json` vs User Secrets / Azure Key Vault
- Verificar que `ASPNETCORE_ENVIRONMENT` no sea `Development` en prod

### Angular
- Verificar que `HttpInterceptor` maneje tokens correctamente
- Confirmar que no se use `bypassSecurityTrustHtml/Script/Url` sin necesidad
- Verificar que las guards de ruta NO sean la única protección (debe haber server-side)

### Node.js / Express
- Verificar uso de `helmet` para headers de seguridad
- Confirmar `express-rate-limit` en rutas sensibles
- Verificar configuración CORS con `cors()` options
- Confirmar que error handler no envíe stack al cliente

---

## Notas importantes

- Este skill es preventivo y educativo. No reemplaza un pentest profesional.
- Las 30 reglas cubren las vulnerabilidades más comunes en desarrollo web moderno.
- Siempre priorizar los hallazgos críticos — un solo 🔴 debería bloquear un deploy.
- Cuando haya duda sobre si algo es seguro, asumir que no lo es y recomendar el fix.
