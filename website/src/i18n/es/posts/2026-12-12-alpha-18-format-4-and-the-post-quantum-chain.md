---
title: Alpha.18: formato 4, la cadena poscuántica y cartas para cualquiera
date: 2026-12-12
summary: Un formato de registros nuevo con claves poscuánticas más grandes, actualizaciones firmadas que necesitan dos firmas, conexiones híbridas entre dispositivos, rotación de claves, cartas para cualquier usuario de Varsto, uso compartido de almacenamientos entre dispositivos y un protocolo de punto de encuentro nuevo. Las bóvedas de alpha.17 y anteriores no se pueden leer, así que creas una bóveda nueva.
---
Esta es la versión en la que debes leer la sección siguiente antes de actualizar. Alpha.18 escribe los registros en un formato nuevo, el formato 4, y no puede leer lo que escribieron las alfas anteriores. No hay migración. Los cambios que hay detrás son los que describimos en [nuestra entrada del 8 de diciembre](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html): el mismo trabajo, ahora en una versión con etiqueta.

## Antes de actualizar

- **Una bóveda creada con alpha.17 o anterior no se puede abrir.** Crea una bóveda nueva (`varsto reset --yes`, y después `varsto init`), añade tus carpetas de nuevo y vuelve a emparejar tus dispositivos. Los archivos de tus almacenamientos no se tocan, y no tienes que borrar ni descargar nada a mano. Simplemente no hay ruta de actualización en una alfa. Esta sigue sin ser una versión para datos que no puedas permitirte perder.
- **Los clientes de alpha.17 y anteriores no pueden hablar con el nuevo servicio de punto de encuentro**, y alpha.18 no puede usar un servidor de punto de encuentro antiguo. El protocolo de punto de encuentro es ahora la versión 3. Si ejecutas tu propio servidor de punto de encuentro, actualízalo junto con los clientes.
- **Las actualizaciones necesitan dos firmas.** Se rechaza una versión o un archivo diario que lleve solo una de las dos.
- **El actualizador antiguo puede instalarte esta versión.** En Windows, una copia instalada con el programa de instalación comprueba si hay una versión nueva una vez al día y la instala en silencio, a menos que lo hayas desactivado. Alpha.17 hace eso también, y verá alpha.18 como una actualización normal. Tras instalarse, la versión nueva encuentra una bóveda de alpha.17, la rechaza con un mensaje y se queda bloqueada. Tus archivos y la bóveda en disco no se tocan, pero tienes que crear una bóveda nueva antes de que se sincronice nada. Si no estás listo para eso, ejecuta `varsto config auto-update off` (o desmarca la comprobación diaria en Ajustes) antes de que alpha.18 te llegue. En el resto de casos actualizas a mano, y nada cambia hasta que lo hagas.

Si abres una bóveda antigua con alpha.18 de todos modos, recibes un único mensaje claro en lugar de un error por registro. No pide frase de contraseña y no cambia nada. La línea de comandos, `varsto join`, el servicio en segundo plano, la interfaz, la bandeja y la barra de menús de macOS dicen todos lo mismo, y la interfaz ofrece un botón para empezar de nuevo. El servicio sigue en marcha, bloqueado, y deja en paz las copias en carpetas de la bóveda antigua.

## Formato 4

Los registros firmados llevan dos firmas, Ed25519 y ML-DSA-87, y ambas deben verificarse. Las claves se sellan para los dispositivos con X25519 y ML-KEM-1024. Las alfas anteriores usaban los conjuntos más pequeños, ML-DSA-65 y ML-KEM-768. El formato 4 pasa a los más grandes, que es lo que recomendaba el consejo posterior a los artículos sobre retículos. Cada firma y cada clave sellada nombra su algoritmo, y la firma cubre ese nombre. Un lector acepta exactamente un conjunto. Se rechazan una firma solo clásica, un registro del formato 3 y cualquier clave, firma o texto cifrado de los tamaños antiguos.

El número del diseño de almacenamiento sigue siendo 3. El formato de los registros es 4. `varsto status` ahora dice ambos: `storage layout 3 records format 4`. Los archivos de claves nuevos usan Argon2id con 256 MiB de memoria en ordenadores y servidores. Los teléfonos y los archivos existentes mantienen el mínimo de 64 MiB. Las [notas del formato](../../docs/alpha-0-format.html) tienen los detalles.

## Actualizaciones que necesitan dos firmas

Cada versión y cada lista diaria de sumas de verificación se firma dos veces: con Ed25519 (minisign) y con SLH-DSA-SHAKE-256s, un esquema basado en hashes que no depende de curvas elípticas ni de retículos. `varsto update` no instala nada a menos que ambas se verifiquen con claves incorporadas en el programa, y el actualizador de la aplicación para Android hace lo mismo. Las claves de versiones y las diarias son distintas. Una compilación anterior a alpha.18 comprueba solo la firma Ed25519, así que el paso desde una compilación así hasta esta está protegido por una sola firma.

## De dispositivo a dispositivo

Los dispositivos hablan entre sí solo con un intercambio de claves híbrido de X25519 y ML-KEM-1024. No hay retroceso a un intercambio clásico: un dispositivo que no pueda hacerlo no se conecta. Además, cada conexión queda ligada a las claves híbridas de los dispositivos, así que una clave de certificado robada no basta por sí sola. El intercambio de claves usa un code point TLS privado, así que solo lo hablan los dispositivos Varsto.

Las conexiones con los almacenamientos y con el servicio de punto de encuentro son distintas. Varsto ofrece primero el estándar X25519MLKEM768 y retrocede a un intercambio clásico si el servidor no puede hacerlo. El contenido de los archivos se cifra antes de salir de tu dispositivo, pero esa conexión es tan fuerte como lo permita el servidor.

El emparejamiento mantiene el intercambio basado en el código (SPAKE2) y añade un intercambio único de X25519 y ML-KEM-1024, de modo que un emparejamiento grabado más el código ya no abre nada. El dispositivo que se une muestra seis palabras que cubren su nombre y sus claves. Las escribes en el dispositivo que ofrece el emparejamiento, y este no envía nada hasta que coinciden. Por eso `varsto pair offer --yes` ya no existe.

Un dispositivo puede ahora sustituir sus claves sin cambiar su identidad (`varsto device rotate-keys --yes`). Un registro nuevo, firmado por la clave nueva y por la antigua, lleva las claves nuevas. Los demás dispositivos siguen la cadena, y el historial firmado con la clave antigua se sigue verificando. En una bóveda con otros dispositivos, la rotación solo cuenta cuando otro dispositivo la ha avalado. La rotación no es una recuperación tras el robo de una clave, porque un ladrón que tenga la clave actual puede rotarla primero. El remedio es retirar el dispositivo.

## Cartas para cualquier usuario de Varsto

Hasta ahora una carta solo podía ir a tus propios dispositivos o a alguien que comparte una carpeta contigo. En alpha.18 le das a una persona un código de contacto (`varsto contact card`) y os escribís a través del servidor de punto de encuentro que nombra el código. No hace falta ninguna bóveda, carpeta ni almacenamiento compartidos. El servidor guarda las cartas solo en memoria, y el remitente vuelve a colocar una carta hasta que llega un acuse de recibo firmado.

Un contacto no está verificado hasta que has comparado seis palabras con la persona. El primer mensaje de un desconocido espera en una cuarentena de 20 como máximo hasta que lo aceptes, y puedes elegir quién puede escribirte con `varsto letter policy contacts|quarantine|nobody`. Una carta es texto sin formato o un pequeño subconjunto con formato, que el receptor vuelve a sanear: se eliminan los scripts, los controladores de eventos, las imágenes y los enlaces inseguros. En el teléfono, Cartas tiene ahora su propio lugar en la barra inferior, con el recuento de no leídas.

## Ceder un almacenamiento a otro dispositivo

Un almacenamiento S3 ahora se puede ceder a otro dispositivo de la bóveda sin volver a escribir las credenciales. Puede empezar cualquiera de las dos partes: un dispositivo que no tiene el almacenamiento lo solicita (`varsto storage request`), o el dispositivo que lo tiene lo ofrece (`varsto storage share`). La solicitud lleva una clave de un solo uso y seis palabras que muestra el dispositivo solicitante. El dispositivo que guarda las credenciales las envía solo después de que su persona escriba esas seis palabras, y a él nunca se le muestran las palabras esperadas, de modo que aprobar significa comparar, no pulsar sin más. Una solicitud dura 30 minutos por defecto y una cesión funciona una sola vez. Solo se pueden ceder almacenamientos S3. Cuando se retira un dispositivo, todos los dispositivos restantes marcan sus almacenamientos que tienen credenciales, porque el dispositivo retirado puede haber tenido credenciales que solo conocía otro dispositivo. Sustitúyelas en el proveedor y después pulsa «I have replaced them».

## Compilaciones diarias, también en el teléfono

La aplicación para Android puede actualizarse sola. En Ajustes, Actualizaciones eliges **Release** o **Daily**, compruebas ahora e instalas. La aplicación descarga el paquete en una red sin límite de datos, comprueba la lista firmada, el nombre del paquete, la versión y el certificado de firma, espera a que termine una sincronización en curso y deja que el instalador del sistema haga el resto. Linux arm64 ahora también tiene compilaciones diarias, para la aplicación y para el servidor de punto de encuentro. Las compilaciones diarias son de desarrollo. Están firmadas, pero no sirven para datos que no puedas permitirte perder.

## Protocolo de punto de encuentro 3

Cada consulta, borrado y reclamación nombra ahora el tipo de espacio al que se refiere. Antes, un espacio de un tipo bajo una etiqueta podía ocultar a otro o hacerse pasar por él: una presentación escrita bajo la etiqueta de una tarjeta de contacto podía ocultar la tarjeta y ofrecer una falsa para confirmar. El servidor mantiene separadas las tarjetas, las cartas y los espacios de dispositivo, ordena todo por orden de llegada en lugar de por la hora que declara un cliente, y reparte cada reserva por dirección de cliente y red, de modo que unas pocas direcciones no puedan ocupar todos los lugares. Un espacio pertenece a una clave híbrida Ed25519 y ML-DSA-87, y escribir o borrar requiere ambas firmas. Las balizas de descubrimiento usan un MAC con clave en lugar de una firma Ed25519. Esto no es compatible con clientes ni servidores antiguos.

## Sincronización, teléfonos y el resto

El registro de cambios tiene la lista larga. Lo que vas a notar:

- Un dispositivo que no llega a ningún almacenamiento puede sincronizar de par a par a través de un dispositivo completo de la bóveda, y sube sus propios cambios cuando un almacenamiento vuelve a responder.
- Los teléfonos mantienen sincronizados los nombres de archivo y los cambios en cualquier red, y siguen el ajuste de cada carpeta para los bloques (solo Wi-Fi por defecto). La regla de red de una carpeta puede enumerar las redes Wi-Fi que se deben usar o evitar.
- Un teléfono puede poner en cola una importación de YouTube o de torrent para un ordenador de la bóveda. `varsto import gopro` copia una cámara GoPro por su propio Wi-Fi y omite los archivos que ya tienes.
- Las sincronizaciones largas dejan pasar otras peticiones entre archivos, así que la subida de la cámara del teléfono y los botones ya no esperan con «Varsto is busy». Vaciar un almacenamiento descarga lo mínimo posible.
- Las páginas muestran sus últimos datos mientras una sincronización ocupa el motor, y los registros se pueden compartir en Android aunque Varsto se cuelgue.
- Varsto es ahora de código abierto bajo la AGPL versión 3 únicamente, como escribimos el 30 de noviembre. Las versiones hasta alpha.17 conservan la licencia con la que se publicaron.

## Límites honestos

- Nada de esto ha sido auditado de forma independiente, ni Varsto ni las bibliotecas que usa. `slh-dsa` y `spake2` son crates preliminares. El crate `ml-kem` se compila sin su característica `zeroize`, así que el material de claves secretas no se borra de la memoria cuando se descarta.
- El protocolo de enlace entre dispositivos con ML-KEM-1024 está escrito en Rust sobre rustls con un code point privado. No se ha verificado de forma independiente.
- HTTPS con los almacenamientos y con el servicio de punto de encuentro tiene un retroceso clásico. El protocolo de enlace híbrido con Cloudflare R2 no se ha comprobado contra el punto de conexión real.
- La clave de las balizas es compartida por toda la bóveda, no por dispositivo. `letterbox.json` se guarda en texto sin cifrar mientras la bóveda está bloqueada.
- Si la lectura del aviso de la NSA de nuestra entrada anterior es correcta, la mitad clásica de cada híbrido aporta poco, y la protección descansa en la mitad poscuántica. Nadie puede decir qué encontrarán las matemáticas dentro de diez años.
- La rotación de claves solo se prueba para claves nuevas de los mismos algoritmos. No afirmamos que un futuro cambio de algoritmo funcione sin volver a configurar los dispositivos.

## Qué puedes hacer

1. Decide si desactivas las actualizaciones automáticas en los ordenadores con Windows que todavía tengan una bóveda de alpha.17, como se describe arriba.
2. Instala alpha.18 desde la [página de descargas](https://varsto.net/downloads/) y crea una bóveda nueva.
3. Vuelve a emparejar tus dispositivos, y actualiza tu propio servidor de punto de encuentro si ejecutas uno.
4. Cuéntanos si encuentras algún problema. Los errores corrientes van a la [página de incidencias](https://github.com/janttsu/varsto/issues). Para un problema de seguridad, sigue la [política de seguridad](../../docs/security-policy.html) y no abras una incidencia pública.
