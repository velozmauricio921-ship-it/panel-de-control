# Guia general del sistema DM / Dariel y Railway

## Objetivo

Este sistema mantiene las credenciales de KeyAuth fuera de las IPA y permite administrar varias configuraciones KeyAuth desde una sola pagina. Las variantes DM, Dariel y futuras apps se autentican con perfiles separados, pero consultan el mismo catalogo de parches `.dm` y `.3105`.

La pagina de administracion es `/admin`. La API y la pagina se sirven desde el mismo servicio Railway.

## Componentes

| Componente | Funcion |
| --- | --- |
| `servidor para dm` | API Node.js, pagina de administracion, perfiles KeyAuth cifrados y almacenamiento de parches. |
| Proyecto DM (`dm-files--main(1)/dm-files--main`) | IPA BAIJ STORE. Su workflow permite elegir el perfil al compilar. |
| Proyecto Dariel (`Filza-Dariel-...`) | IPA Dariel. Su workflow permite elegir el perfil al compilar. |
| Railway Volume `/data` | Conserva los parches y el almacen cifrado de perfiles entre despliegues. |

## Flujo de autenticacion

1. Cada workflow compila una IPA con dos valores publicos: `WQ_AUTH_API_URL` y `WQ_AUTH_PROFILE_ID`.
2. El perfil se selecciona al ejecutar manualmente `Build IPA` en GitHub Actions. Ejemplos: `dm` o `dariel`.
3. La app envia el ID del perfil, la licencia y el identificador de dispositivo a `POST /api/v1/auth/validate` por HTTPS.
4. Railway busca el perfil, descifra sus credenciales en memoria y valida la licencia con KeyAuth.
5. Railway devuelve un token de sesion corto, ligado al perfil y al dispositivo. El token se guarda en el Keychain del dispositivo.

`WQ_AUTH_API_URL` y `WQ_AUTH_PROFILE_ID` no son secretos. Las credenciales de KeyAuth nunca deben ir en `Info.plist`, el codigo fuente, los workflows o GitHub Actions.

## Configuracion de Railway

Despliega el contenido de `servidor para dm` como un servicio Node.js 20 o posterior. En el plan Free, Railway permite un volumen persistente de hasta 0.5 GB por proyecto y $5 mensuales de credito de uso; el servicio puede dormir cuando esta inactivo y los recursos consumidos usan ese credito. El almacenamiento se cobra por uso, asi que el total depende tambien del consumo del servidor. Comprueba que 0.5 GB basten para todos los parches: el limite de subida de 512 MB no significa que quepa un archivo de ese tamano junto con los demas datos.

Crea y adjunta el volumen desde la configuracion del servicio Railway (Volumes); `railway.toml` no crea ese recurso. Usa `/data` como ruta de montaje y configura `DATA_DIR=/data` en las variables del servicio. Railway expone `RAILWAY_VOLUME_MOUNT_PATH`; el servidor se negara a arrancar en Railway si no hay un volumen adjunto o `DATA_DIR` no coincide con su ruta, para evitar guardar silenciosamente en el disco efimero.

Un volumen nuevo esta vacio. Cambiar `DATA_DIR` de `./data` a `/data` no copia los archivos existentes. Antes de cambiarlo, respalda y migra los datos que aun esten disponibles; si ya desaparecieron en un despliegue anterior y no hay copia, el volumen no puede recuperarlos. Railway provee `PORT`; el servicio escucha en `0.0.0.0` y su health check es `/health`.

Configura estas variables privadas del servicio:

| Variable | Uso |
| --- | --- |
| `ADMIN_UPLOAD_TOKEN` | Token privado del propietario; permite administrar perfiles y paquetes. Minimo 24 caracteres. |
| `PATCH_MANAGER_TOKEN` | Opcional. Token distinto, minimo 24 caracteres; permite administrar paquetes en ambos catalogos, pero no ver ni modificar perfiles. Compartelo con quien subira patches. |
| `AUTH_TOKEN_SECRET` | Firma los tokens de sesion de la API. Minimo 32 caracteres. Debe ser distinto del token admin. |
| `PROFILE_ENCRYPTION_KEY` | Cifra el almacen de perfiles KeyAuth. Minimo 32 caracteres, aleatorio y distinto de las otras claves. |
| `DATA_DIR` | `/data`, que debe coincidir con el punto de montaje del volumen. |

Genera una sola vez `PROFILE_ENCRYPTION_KEY`, guardala en un gestor de contrasenas y conserva una copia de seguridad. No la cambies ni la pierdas: el servidor no podra descifrar los perfiles existentes con otra clave. Si se restaura una copia del volumen, tambien se necesita la misma clave.

El archivo `.env.example` solo es una plantilla con valores vacios. Nunca subas un `.env` real, `data/` ni `node_modules/` a GitHub.

### Migracion de credenciales antiguas

Si en el primer arranque el volumen aun no contiene `auth-profiles.enc`, el servidor puede importar tripletas completas de variables antiguas `KEYAUTH_APP_NAME`, `KEYAUTH_OWNER_ID`, `KEYAUTH_SECRET` como perfil `dm`, o variables `KEYAUTH_PROFILE_<ID>_APP_NAME`, `_OWNER_ID` y `_SECRET` como perfiles con esos IDs. Las cifra en el volumen.

Tras el despliegue, comprueba en `/admin` que los perfiles aparezcan y que una validacion funcione. Solo entonces elimina las variables KeyAuth antiguas de Railway. Si el almacen cifrado ya existe, la pagina es la fuente de verdad; cambiar variables antiguas no modifica esos perfiles.

## Administrar perfiles

Abre `https://<dominio-railway>/admin` y escribe un token de acceso. Usa `ADMIN_UPLOAD_TOKEN` para administrar todo. Para que otra persona solo gestione patches, crea un `PATCH_MANAGER_TOKEN` distinto, de al menos 24 caracteres, y comparte unicamente ese valor. Con ese token el panel oculta **Perfiles de KeyAuth** y la API deniega sus rutas de administración. El token de paquetes permite consultar la lista limitada de IDs, subir y eliminar paquetes, pero no ver credenciales ni cambiar GIF. Nunca compartas `ADMIN_UPLOAD_TOKEN` ni secretos de KeyAuth.

En **Perfiles de KeyAuth**, crea un perfil por cada IPA con su ID estable: DM (`dm`), Dariel (`dariel`), GIAN (`gian`), GUSZ (`gusz`) y TREM BALA (`trem-bala`). Para cada app nueva, crea primero su perfil; ese mismo ID se usa en el build y aparecerá como destino al subir paquetes o GIF. Los tres proyectos nuevos usan actualmente el mismo App Name y Owner ID que aparece en sus repositorios; introduce el secreto correspondiente directamente en el panel, nunca en el chat.

La lista muestra **dispositivos activos (5 min)** por perfil: cuenta cada dispositivo que validó una licencia o usó una ruta protegida durante los últimos cinco minutos. Es una cuenta aproximada de dispositivos, no de personas ni una consulta al panel de KeyAuth; se conserva solo en memoria y vuelve a cero al reiniciar el servidor. El panel del propietario actualiza la cifra cada 30 segundos.

- **ID del perfil:** corto y estable, solo letras minusculas, numeros, guion o guion bajo; por ejemplo `dm`, `dariel`, `gian`.
- **Nombre visible:** etiqueta que aparece en el panel.
- **App Name:** nombre exacto de la aplicacion en KeyAuth.
- **Owner ID:** Owner ID de esa aplicacion.
- **Secret:** secreto de esa aplicacion.
- **Paquetes y GIF:** se asignan por el ID de la IPA, no por una categoría alta/baja.

El ID debe coincidir con el valor que se introduzca al lanzar el build de la IPA. Editar un perfil conserva el secreto anterior si se deja el campo de secreto vacio. La pagina nunca devuelve el secreto guardado. **Pausar** un perfil bloquea nuevas validaciones y rechaza inmediatamente los tokens existentes en las rutas de paquetes, pero conserva todos sus datos cifrados; **Reactivar** restaura el acceso con la configuracion existente. Eliminar un perfil borra sus datos y tambien bloquea validaciones y solicitudes de paquetes.

Los datos se guardan en `auth-profiles.enc` con cifrado AES-256-GCM. Mantener el volumen y `PROFILE_ENCRYPTION_KEY` es necesario para conservarlos y descifrarlos.

## Catalogos de parches

En **Paquetes por IPA**, selecciona el ID de destino, la categoría (`Aim`, `Holos` o `Texturas`) y sube un archivo `.dm` o `.3105`. Holos y Texturas requieren también una foto PNG, JPEG o WebP de hasta 8 MB en ese formulario; Aim no la necesita. El servidor entrega el paquete y la foto solo a la IPA compilada con el mismo ID. En cada archivo puedes usar **Descargar** para recuperar el original o **Editar clasificación** para moverlo entre categorías; Holos/Texturas solo se guardan si el paquete ya tiene una foto. El gestor con `PATCH_MANAGER_TOKEN` ve la lista segura de IDs y puede descargar, clasificar, subir o eliminar paquetes, pero no ve ni modifica credenciales de perfiles.

En **GIF por IPA**, selecciona el mismo ID y sube un `.gif` de hasta 20 MB para el banner principal. En **GIF de fondo de los patches**, el GIF es el respaldo común: cada paquete de Holos/Texturas muestra su foto individual cuando tiene una; Aim y los paquetes antiguos sin foto muestran el GIF. La IPA descarga las fotos con sesión autenticada y las guarda en `Library/Caches`. El servidor no reescribe una IPA instalada; los cambios aparecen en la siguiente sincronización.

Los paquetes antiguos sin ID siguen disponibles con las reglas `high/low` guardadas en sus metadatos: `dm` y `dariel` se tratan como high; perfiles configurados low conservan sus paquetes antiguos. Los paquetes nuevos no usan esa clasificación. Los paquetes antiguos marcados como `Visuals` se muestran como **Texturas**.
- Formatos aceptados para paquetes nuevos: `.dm` y `.3105` para cualquier ID configurado.

- Tamano maximo actual: 512 MB.
- `Nombre visible` es el nombre que la IPA muestra en **Patches**; el nombre original del archivo queda como dato de referencia.
- La API calcula SHA-256; la app vuelve a comprobarlo antes de importar.
- Los paquetes antiguos sin un ID se mantienen bajo sus reglas high/low anteriores; vuelve a subirlos seleccionando un ID para convertirlos a la asignación nueva.
- Archivos protegidos siguen pidiendo su contrasena al importarse.
- La app descarga cada ID de paquete una vez y lo agrega a **Patches**. Descargar/importar no activa el parche: el usuario lo aplica desde la lista.
- Borrar un paquete del servidor evita futuras descargas, pero no borra las copias ya importadas en los dispositivos. Para quitarlas, usa la lista **Patches** de cada dispositivo; desactivalas primero si estan aplicadas.

## Generar las IPA

En los repositorios GitHub de DM, Dariel, GIAN, GUSZ y TREM BALA, crea una variable de Actions llamada `WQ_AUTH_API_URL` con el dominio base de Railway, por ejemplo `https://mi-servicio.up.railway.app`. No incluyas `/admin` ni una barra final.

Luego ejecuta el workflow manual de cada repositorio y escribe en `auth_profile_id` el ID de su perfil: DM `dm`, Dariel `dariel`, GIAN `gian`, GUSZ `gusz` y TREM BALA `trem-bala`.

Descarga el artefacto `WQFiles-ipa`, instala la IPA nueva y prueba el inicio de sesion con una licencia de ese perfil. Una IPA creada antes de esta integracion conserva su configuracion anterior; hay que reemplazarla por la nueva.

## Vencimiento, eliminacion y cierre de sesion

El servidor responde `401` cuando KeyAuth rechaza o vence una licencia, o cuando el perfil enviado ya no existe o esta pausado. Tambien rechaza tokens de perfiles eliminados o pausados y bloquea descargas fuera del catalogo asignado. Las apps limpian la sesion y regresan a la pantalla de login ante un `401`.
El servidor responde `401` cuando KeyAuth rechaza o vence una licencia, o cuando el perfil enviado ya no existe o esta pausado. Tambien rechaza tokens de perfiles eliminados o pausados y bloquea descargas de paquetes o GIF de otro ID. Las apps limpian la sesion y regresan a la pantalla de login ante un `401`.

No hay notificacion push de revocacion. Una app abierta revalida cada dos minutos y al volver a primer plano; por tanto, el cambio visual al login puede tardar hasta dos minutos si la app permanece activa. Al iniciar, una licencia guardada debe validarse con el servidor antes de abrir la app. Una app suspendida comprobara al reactivarse. El servidor deja de aceptar sus tokens en cuanto el perfil se elimina.

Reactivar un perfil pausado permite volver a autenticar sin volver a cargar sus credenciales. Restaurar un perfil eliminado permite autenticar de nuevo; el usuario puede necesitar escribir su licencia otra vez.

## Pruebas y diagnostico

Desde `servidor para dm`:

```powershell
npm install
npm test
```

Para validar sintaxis JavaScript:

```powershell
node --check src/server.js
node --check src/app.js
node --check public/admin.js
```

En cada proyecto IPA, las comprobaciones estaticas son `python tests/browser_ui_regressions.py`. La compilacion completa de iOS requiere macOS/Xcode; el workflow de GitHub Actions usa `macos-latest`.

- `Missing required environment variable: PROFILE_ENCRYPTION_KEY`: agrega la variable maestra en Railway.
- `Could not decrypt KeyAuth profiles`: verifica que `PROFILE_ENCRYPTION_KEY` sea exactamente la original; no generes otra al editar perfiles.
- `Missing KeyAuth profile`: crea ese ID en `/admin`, o revisa que el ID pasado a `auth_profile_id` coincida exactamente.
- `401` despues de eliminar un perfil: es el comportamiento de revocacion esperado.
- Perfil visible pero login falla: verifica App Name, Owner ID y Secret dentro del perfil, y que el ultimo deploy de Railway este activo.
- IPA no sincroniza paquetes: confirma que se instalo una IPA nueva, que `WQ_AUTH_API_URL` apunta al dominio base correcto, que el perfil elegido existe y que el volumen sigue montado en `/data`.

No compartas en chat ni en capturas valores de `ADMIN_UPLOAD_TOKEN`, `AUTH_TOKEN_SECRET`, `PROFILE_ENCRYPTION_KEY` o secretos de KeyAuth.
