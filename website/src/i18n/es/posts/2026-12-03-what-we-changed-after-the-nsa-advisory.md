---
title: Qué hemos cambiado tras el aviso de la NSA y los artículos sobre retículos
date: 2026-12-03
summary: Qué se ha publicado esta semana, qué está confirmado y qué no, qué partes de Varsto dependían solo de criptografía clásica y qué cambia el formato 4.
---
Esta semana ha traído dos conjuntos de noticias sobre criptografía. En [nuestra entrada anterior](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) explicamos por qué Varsto usa algoritmos poscuánticos. Esta entrada cuenta qué encontramos al revisar el resto del sistema y qué cambia esta versión. Es una precaución, no una reacción a una ruptura conocida.

## Qué se publicó

- El 2 de diciembre de 2026, la ONCD (el director nacional de ciberseguridad de Estados Unidos), la NSA y la CISA publicaron una declaración conjunta. Dice que los descubrimientos de empresas de IA afectan a la seguridad de parte de la criptografía en uso y que, según la valoración de las agencias, no suponen una amenaza inmediata y generalizada. No nombra ningún algoritmo.
- La NSA publicó además un aviso titulado «Immediate Actions to Push Toward Post-Quantum». Insta a pasar a algoritmos poscuánticos y no fija ningún plazo nuevo. No pudimos leer el documento en sí. Nuestro relato se apoya en la declaración conjunta y en análisis públicos.
- El 30 de noviembre de 2026, Anthropic publicó cuatro artículos teóricos sobre criptografía de retículos. El resultado principal es un algoritmo cuántico para algunos problemas de retículos estructurados. Los autores lo describen como asintótico («galáctico») y no práctico para los conjuntos de parámetros de ML-KEM y ML-DSA. No se informó de ninguna mejora clásica. El Cryptography Incident Review Group aconseja continuar la transición poscuántica, usar los conjuntos de parámetros más altos y diseñar pensando en algoritmos reemplazables.
- Las firmas basadas en hashes y las primitivas simétricas, entre ellas XChaCha20-Poly1305, BLAKE3 y Argon2id, no se ven afectadas por nada de lo publicado.

## Qué no está confirmado

El criptógrafo Filippo Valsorda interpreta la redacción del aviso como una pista de que las curvas elípticas de 256 bits (P-256, X25519 y Ed25519) podrían ser más débiles de lo que se cree. La NSA no lo ha confirmado y ninguna agencia lo afirma. No sabemos si tiene razón. Lo mencionamos porque es el motivo por el que no quisimos que ninguna parte de Varsto dependiera solo de esas curvas.

## Qué tenía ya Varsto

Los datos almacenados y la cadena de registros firmados ya exigían tanto un algoritmo clásico como uno poscuántico: Ed25519 junto con ML-DSA, y X25519 junto con ML-KEM. Un atacante tenía que romper ambos. Por lo tanto, no se sabe que haya datos almacenados en riesgo en ninguno de los dos casos.

## Qué encontramos

Al revisar el sistema con la pregunta «qué depende todavía solo de curvas clásicas», encontramos cinco lugares:

- las firmas de las actualizaciones
- el transporte entre pares (peer-to-peer)
- el intercambio de emparejamiento
- las balizas de descubrimiento
- la propiedad de los espacios del punto de encuentro (rendezvous)

Ninguno de ellos contiene archivos almacenados. Deciden si puedes confiar en una actualización, en un par o en un dispositivo nuevo, y eso basta para tratarlos del mismo modo.

## Qué cambia el formato 4

Esto describe lo que contiene la versión. Las bóvedas alfa deben crearse de nuevo, porque no hay compatibilidad con versiones anteriores.

- **Actualizaciones.** Las versiones y las compilaciones diarias llevan dos firmas: Ed25519 y SLH-DSA-SHAKE-256s, basada en hashes. El actualizador no instala nada si no se verifican ambas.
- **Conexiones entre pares.** Usan un intercambio de claves híbrido de X25519 y ML-KEM-1024, en Rust puro y sin una nueva dependencia nativa. Además, cada conexión queda ligada a la clave híbrida del dispositivo, de modo que un certificado TLS robado no basta por sí solo.
- **Parámetros mayores.** ML-KEM-1024 y ML-DSA-87 sustituyen a ML-KEM-768 y ML-DSA-65.
- **Algoritmos reemplazables.** Los algoritmos se etiquetan en los registros y las claves de dispositivo se pueden rotar, de modo que un futuro cambio de algoritmo no requiere dispositivos nuevos.
- **Emparejamiento.** Añade un intercambio ML-KEM y exige confirmar seis palabras.
- **Punto de encuentro.** Los propietarios de los espacios se firman de forma híbrida.
- **Balizas de descubrimiento.** Usan un MAC simétrico.
- **Frase de contraseña.** El coste de memoria por defecto de Argon2id en el escritorio sube a 256 MiB.
- **Dependencias.** Se ha resuelto un aviso de seguridad de una dependencia.

## Límites honestos

- Las bibliotecas poscuánticas que usamos (RustCrypto ml-kem, ml-dsa y slh-dsa) no han sido auditadas de forma independiente.
- Varsto es software alfa y no ha sido auditado de forma independiente.
- Las conexiones HTTPS con los proveedores de almacenamiento dependen de los servidores de estos, no de Varsto. El contenido de los archivos se cifra antes de salir de tu dispositivo, pero proteger la conexión corresponde al proveedor.
- Nadie puede decir qué encontrarán las matemáticas dentro de diez años. Este cambio reduce lo mucho que dependemos de una sola hipótesis. No es una garantía.

## Qué puedes hacer

1. Actualiza a la versión que contiene el formato 4.
2. Crea tu bóveda de nuevo. Las bóvedas alfa de un formato anterior no se migran.
3. Cuéntanos si encuentras algún problema. Los errores corrientes van a la [página de incidencias](https://github.com/janttsu/varsto/issues). Para un problema de seguridad, sigue la [política de seguridad](../../docs/security-policy.html) y no abras una incidencia pública.

Seguiremos el aviso, la revisión de los artículos y las recomendaciones del NIST, y volveremos a escribir si el consejo cambia.
