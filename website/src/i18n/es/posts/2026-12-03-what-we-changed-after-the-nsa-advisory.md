---
title: Qué hemos cambiado tras el aviso de la NSA y los artículos sobre retículos
date: 2026-12-03
summary: Qué se publicó a principios de diciembre, qué está confirmado y qué no, qué partes de Varsto dependían solo de criptografía clásica y qué contienen ahora las compilaciones diarias.
---
Los primeros días de diciembre de 2026 trajeron dos conjuntos de noticias sobre criptografía. En [nuestra entrada anterior](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) explicamos por qué Varsto usa algoritmos poscuánticos. Esta entrada cuenta qué encontramos al revisar el resto del sistema y qué hemos cambiado. Los cambios están en la compilación diaria 20261206 y en las posteriores. Todavía no los contiene ninguna versión con etiqueta. La próxima versión con etiqueta sí los tendrá. Es una precaución, no una reacción a una ruptura conocida.

## Qué se publicó

- El 30 de noviembre de 2026, Anthropic publicó [cuatro artículos sobre problemas de retículos](https://github.com/anthropics/formal-math/tree/main/lattices). El primero describe un algoritmo cuántico para algunos problemas de retículos estructurados. Su título llama «galáctico» al algoritmo. El repositorio dice que los resultados son asintóticos y que los algoritmos no son prácticos para los conjuntos de parámetros de ML-KEM y ML-DSA.
- Ese mismo día, el Cryptography Incident Review Group publicó [su primera valoración](https://cirg.org/statements/1/) de estos resultados. Dice que Anthropic no encontró ninguna mejora en los ataques clásicos contra los criptosistemas de retículos más extendidos. Recomienda continuar la transición poscuántica, elegir el nivel de seguridad más alto que cada aplicación pueda soportar, usar híbridos basados en matemáticas distintas y diseñar los sistemas de modo que se pueda reemplazar un esquema con rapidez.
- El 2 de diciembre de 2026, la Oficina del Director Nacional de Ciberseguridad (ONCD), la NSA y la CISA publicaron una [declaración conjunta](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Dice que empresas estadounidenses de IA han revelado descubrimientos que afectan a la seguridad de parte de la criptografía en uso y que, según la valoración de las agencias, no suponen una amenaza inmediata y generalizada. No nombra ningún algoritmo.
- La NSA publicó además [un aviso](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). No pudimos leer el documento en sí. Lo que decimos sobre él se apoya en los pasajes que Filippo Valsorda cita en la entrada enlazada más abajo. Según ellos, la NSA aconseja a los propietarios, operadores y proveedores de sistemas de seguridad nacional que aceleren de inmediato el paso a la criptografía poscuántica.
- Nada de lo que leímos nombra las firmas basadas en hashes ni las primitivas simétricas como XChaCha20-Poly1305, BLAKE3 y Argon2id. Los artículos tratan de retículos, y la interpretación que se describe a continuación trata de curvas elípticas.

## Qué no está confirmado

El criptógrafo Filippo Valsorda [interpreta el aviso](https://words.filippo.io/nsa-advisory/) en el sentido de que las curvas elípticas de 256 bits (P-256, X25519 y Ed25519) probablemente están rotas o son considerablemente más débiles de lo que se creía. Es una deducción suya. La llama leer entre líneas. Se basa en una lista que cita del aviso: entre los algoritmos que, según el aviso, los operadores deben buscar por no estar aprobados figuran EdDSA y las curvas elípticas distintas de P-384 y P-521. La declaración conjunta no nombra ningún algoritmo y no conocemos ninguna agencia que haya confirmado su interpretación. No sabemos si tiene razón. La mencionamos porque es el motivo por el que no quisimos que ninguna parte de Varsto dependiera solo de esas curvas.

El 5 de diciembre de 2026, OpenSSH cambió dos valores por defecto en su árbol de desarrollo. `ssh-keygen` ahora crea por defecto claves ECDSA P-384 en lugar de claves Ed25519 ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). El híbrido de ML-DSA-44 y Ed25519 pasa a ir primero en el orden por defecto de los algoritmos de firma, seguido de ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Los mensajes de los commits no dan ninguna razón. Los citamos solo como un cambio de valores por defecto.

## Qué tenía ya Varsto

Los datos almacenados y la cadena de registros firmados ya exigían tanto un algoritmo clásico como uno poscuántico: Ed25519 junto con ML-DSA-65, y X25519 junto con ML-KEM-768. Un atacante tenía que romper ambos. Por lo tanto, no se sabe que haya datos almacenados en riesgo en ninguno de los dos casos.

## Qué encontramos

Al revisar el sistema con la pregunta «qué depende todavía solo de curvas clásicas», encontramos cinco lugares:

- las firmas de las actualizaciones
- el transporte entre pares (peer-to-peer)
- el intercambio de emparejamiento
- las balizas de descubrimiento
- la propiedad de los espacios del punto de encuentro (rendezvous)

Ninguno de ellos contiene datos de archivos almacenados. Deciden si puedes confiar en una actualización, en un par o en un dispositivo nuevo, y eso basta para tratarlos del mismo modo.

## Qué hemos cambiado

Todo lo que sigue está integrado y se encuentra en la compilación diaria 20261206 y en las posteriores, salvo que una línea diga otra cosa. Nada antiguo se puede leer. Las bóvedas se crean de nuevo y no hay migración desde un formato anterior.

- **Actualizaciones.** La lista de sumas de verificación de cada versión y de cada compilación diaria necesita dos firmas: una firma Ed25519 en formato minisign y la firma basada en hashes SLH-DSA-SHAKE-256s. `varsto update` no instala nada si no se verifican ambas con claves incorporadas en el programa. Las versiones y las compilaciones diarias tienen claves distintas. El actualizador de la aplicación para Android también comprueba ambas firmas. Se integró después de la compilación 20261206, así que llega con las compilaciones posteriores a ella. Una compilación anterior a estos cambios sigue comprobando solo Ed25519, de modo que la primera actualización desde una compilación así está protegida por una sola firma.
- **Conexiones entre pares.** Los dispositivos hablan entre sí solo con un intercambio de claves híbrido de X25519 y ML-KEM-1024, en Rust puro y sin una nueva dependencia nativa. No hay retroceso a un intercambio clásico. Además, cada conexión queda ligada a las claves híbridas de los dispositivos: cada parte firma un valor que es único para la conexión, y no se sirve nada hasta que la firma se verifica. Así, una clave de certificado robada no basta por sí sola.
- **Parámetros mayores.** El formato 4 usa ML-KEM-1024 y ML-DSA-87 en lugar de ML-KEM-768 y ML-DSA-65. Esto sigue el consejo de elegir el nivel de seguridad más alto.
- **Etiquetas de algoritmo.** Cada firma y cada clave sellada nombra su algoritmo, y la firma cubre ese nombre. Hoy un lector acepta exactamente un conjunto: Ed25519 con ML-DSA-87, y X25519 con ML-KEM-1024. Todo lo demás se rechaza, incluidos los algoritmos solo clásicos y el conjunto del formato 3.
- **Rotación de claves.** Un dispositivo puede sustituir sus claves y conservar su identidad. En una bóveda con otros dispositivos, la rotación solo cuenta cuando otro dispositivo la ha avalado. Solo se prueba la rotación a claves nuevas de los mismos algoritmos. No afirmamos que un futuro cambio de algoritmo funcione sin volver a configurar los dispositivos.
- **Emparejamiento.** El emparejamiento mantiene el intercambio basado en el código (SPAKE2) y añade un intercambio único de X25519 y ML-KEM-1024. El dispositivo que se une muestra seis palabras. Debes escribirlas en el dispositivo que ofrece el emparejamiento antes de que envíe nada.
- **Punto de encuentro.** Un espacio pertenece a una clave híbrida, Ed25519 con ML-DSA-87. Escribir y borrar requieren ambas firmas. Es el protocolo 2 del punto de encuentro. Los clientes y servidores antiguos no funcionan con él.
- **Balizas de descubrimiento.** Llevan un MAC simétrico (BLAKE3 con clave) bajo una clave derivada de la clave de la bóveda, en lugar de una firma Ed25519.
- **Frases de contraseña.** Los archivos de claves nuevos en escritorios y servidores usan Argon2id con 256 MiB de memoria y tres pasadas. Los teléfonos usan 64 MiB, que es también el valor más bajo que Varsto acepta.
- **Dependencias.** `ed25519-dalek` es ahora la versión 3 y `curve25519-dalek` la 5.1. Con ello se resuelve el aviso [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Límites honestos

- Si Valsorda tiene razón, la mitad clásica de cada híbrido aporta poco. La protección descansa entonces en la mitad poscuántica: ML-KEM-1024, ML-DSA-87 y, para las actualizaciones, SLH-DSA.
- Las bibliotecas poscuánticas que usamos no han sido auditadas de forma independiente: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 y `slh-dsa` 0.2.0-rc.5. Dos de nuestras dependencias criptográficas son versiones preliminares: `slh-dsa` 0.2.0-rc.5 y `spake2` 0.5.0-pre.0, que usa el emparejamiento.
- Varsto es software alfa. No existe ninguna auditoría externa de Varsto.
- La criptografía simétrica no cambia: XChaCha20-Poly1305, BLAKE3 y Argon2id.
- La rotación de claves no es una recuperación tras el robo de una clave. Un ladrón que tenga la clave actual puede rotarla primero. El remedio es retirar el dispositivo. Una bóveda con un solo dispositivo no tiene otro que avale una rotación, así que el aval no la protege.
- El intercambio de claves entre pares usa un code point TLS privado. No es un grupo estándar y solo lo hablan los dispositivos Varsto.
- En las conexiones HTTPS con los proveedores de almacenamiento y con el servicio de punto de encuentro, Varsto ofrece primero el grupo híbrido estándar X25519MLKEM768. Si el servidor no lo admite, la conexión retrocede a un intercambio de claves clásico. El contenido de los archivos se cifra antes de salir de tu dispositivo, pero la conexión en sí es tan fuerte como lo permita el servidor.
- Nadie puede decir qué encontrarán las matemáticas dentro de diez años. Este cambio reduce lo mucho que dependemos de una sola hipótesis. No es una garantía.

## Qué puedes hacer

1. Instala la compilación diaria 20261206 o una posterior desde la [página de compilaciones diarias](../daily/index.html), o espera a la próxima versión con etiqueta. Las compilaciones diarias son de desarrollo y no sirven para datos que no puedas permitirte perder.
2. Crea tu bóveda de nuevo. Las bóvedas de un formato anterior no se pueden leer y no se migran.
3. Cuéntanos si encuentras algún problema. Los errores corrientes van a la [página de incidencias](https://github.com/janttsu/varsto/issues). Para un problema de seguridad, sigue la [política de seguridad](../../docs/security-policy.html) y no abras una incidencia pública.

Seguiremos el aviso, la revisión de los artículos y las recomendaciones del NIST, y volveremos a escribir si el consejo cambia.
