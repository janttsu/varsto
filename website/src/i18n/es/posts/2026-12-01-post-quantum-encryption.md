---
title: Cifrado poscuántico: por qué ahora, qué usa Varsto y si sigue siendo seguro
date: 2026-12-01
summary: Por qué los archivos que se guardan durante décadas ya deberían protegerse contra los ordenadores cuánticos, qué algoritmos usa Varsto y qué significan para ellos los resultados sobre retículos que Anthropic publicó ayer.
---
Ayer Anthropic publicó cuatro artículos de investigación sobre criptografía de retículos, las matemáticas en las que se basan los nuevos estándares de cifrado poscuántico. Uno de ellos describe un algoritmo cuántico contra esas matemáticas. Varsto usa esos estándares, así que hoy es un buen día para explicar qué hace Varsto, por qué, y si algo ha cambiado.

La respuesta corta: por lo que se sabe hoy, los datos cifrados con Varsto son seguros, y Varsto no se apoya solo en los retículos.

## Por qué pasar ya al cifrado poscuántico

Un ordenador cuántico suficientemente grande rompería los algoritmos de clave pública que usa hoy casi todo: RSA y las curvas elípticas, entre ellos X25519 y Ed25519. Todavía nadie tiene una máquina así, y nadie sabe cuándo existirá. Aun así, hay tres razones para no esperar.

- **Recopilar ahora, descifrar después (harvest now, decrypt later).** Los datos cifrados se pueden copiar hoy y guardar hasta que se puedan abrir. Lo que guardas en el disco o en la nube de otra persona es justo el tipo de datos que se puede copiar.
- **Los archivos se conservan mucho tiempo.** Las fotos, los documentos y las copias de seguridad se guardan durante décadas. El cifrado tiene que resistir mientras los datos importen, no solo hasta el año que viene.
- **La migración es lenta.** Cambiar los algoritmos en formatos, dispositivos y software lleva años. Empezar cuando la amenaza ya es real es demasiado tarde.

Los estándares están listos. En agosto de 2024 el NIST finalizó ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) para el intercambio de claves, y ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) y SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) para las firmas.

## Qué usa Varsto

Varsto tiene tres capas de criptografía. Los detalles están en la [especificación del formato](../../docs/alpha-0-format.html) y en la [jerarquía de claves](../../docs/key-hierarchy.html).

- **El contenido de los archivos, los nombres de archivo y los metadatos** se cifran con XChaCha20-Poly1305 con claves de 256 bits. Las claves se derivan unas de otras con BLAKE3, y una frase de contraseña se refuerza con Argon2id. Esta capa es simétrica. Los ordenadores cuánticos debilitan el cifrado simétrico mucho menos que el de clave pública, y las claves de 256 bits dejan un amplio margen.
- **Las claves que viajan a otro dispositivo**, cuando emparejas un dispositivo nuevo o das a alguien acceso a una carpeta, se sellan con un híbrido de X25519 y ML-KEM-768. Ambos producen un secreto, y los dos secretos se combinan mediante un hash para obtener la clave que se usa.
- **Las firmas** de los registros de dispositivos y de los registros firmados de la bóveda son un híbrido de Ed25519 y ML-DSA-65. Una firma solo se acepta si las dos partes son válidas.

El motivo de los híbridos es sencillo. ML-KEM y ML-DSA son nuevos, y X25519 y Ed25519 llevan mucho tiempo siendo atacados sin éxito, pero un ordenador cuántico los rompería. Con ambos juntos, un atacante tiene que romper los dos: la parte clásica, para lo que hace falta un ordenador cuántico grande, y la parte poscuántica, para lo que hace falta un ataque a los retículos que nadie tiene.

Todavía no todo es híbrido. Por ejemplo, las conexiones directas entre tus dispositivos usan TLS 1.3 con un intercambio de claves clásico, y las descargas de las versiones se firman con Ed25519. El contenido de los archivos viaja por esas conexiones como los mismos bloques cifrados que están en tus almacenamientos, así que una conexión grabada hoy no revela el contenido de los archivos más adelante.

## Qué publicó Anthropic

Según los informes ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)), uno de los cuatro artículos presenta un algoritmo cuántico que resuelve ciertos problemas sobre retículos estructurados, el tipo en el que se basan ML-KEM y ML-DSA, más rápido que cualquier método conocido antes. Los otros tres refuerzan el argumento teórico a favor de los retículos no estructurados.

La aceleración es teórica. Aparece cuando la dimensión del retículo crece mucho más allá de los tamaños que se usan en la práctica. En los tamaños que usan ML-KEM y ML-DSA, el nuevo algoritmo cuesta mucho más que los ataques ya conocidos, y esos estaban fuera de alcance. Los criptógrafos que revisaron el trabajo antes de su publicación calificaron el ataque de «galáctico». Esto vale incluso para los conjuntos de parámetros más pequeños, ML-KEM-512 y ML-DSA-44. Varsto usa los intermedios, ML-KEM-768 y ML-DSA-65.

La propia Anthropic dice que los resultados no tienen consecuencias prácticas para los sistemas de seguridad actuales, y sigue considerando ambos estándares entre los algoritmos de clave pública más fuertes disponibles. También dice que su confianza a largo plazo en los retículos estructurados es menor que antes. Es un resumen justo: nada está roto, pero existe un nuevo tipo de ataque donde antes no había ninguno, y los ataques suelen mejorar. Las demostraciones son nuevas y todavía tienen que ser comprobadas por otros criptógrafos.

## ¿Son seguros los datos cifrados con Varsto?

Por lo que se sabe hoy, sí.

- **Los datos de los archivos no se ven afectados en absoluto.** El resultado trata de los retículos. XChaCha20-Poly1305, BLAKE3 y Argon2id no tienen nada que ver con ellos.
- **ML-KEM-768 y ML-DSA-65 no están rotos**, y el nuevo algoritmo no se acerca a romperlos.
- **Ni siquiera una ruptura completa de los retículos bastaría.** Un atacante aún tendría que romper X25519 o Ed25519, y para eso hace falta un ordenador cuántico grande que no existe. Este es el caso para el que se crearon los híbridos.

Dos límites honestos. Varsto es software alfa y su diseño criptográfico todavía no lo ha revisado ninguna parte externa, así que este artículo trata de la elección de algoritmos, no es una garantía sobre la implementación. Y nadie puede prometer lo que descubrirán las matemáticas dentro de diez años.

## Qué haremos

Seguimos la revisión de los artículos y lo que recomienda el NIST. Si el consejo pasa a ser parámetros más grandes u otros fundamentos, como HQC, el intercambio de claves basado en códigos que el NIST eligió en 2025, o SLH-DSA, basado en hashes, para las firmas, Varsto cambiará.

El formato está pensado con eso en mente: cada bóveda tiene una versión de formato, y los objetos cifrados, las firmas y las claves selladas están ligados a los algoritmos que usan, de modo que un formato posterior puede usar otros. Hoy Varsto no puede cambiar de algoritmos en una bóveda existente. Un cambio llegaría como una nueva versión de formato, y durante la alfa una nueva versión de formato ha significado crear la bóveda de nuevo.

El consejo de los criptógrafos es el mismo que antes de la publicación de ayer: seguir avanzando hacia el cifrado poscuántico, usar híbridos y estar preparados para cambiar de algoritmos. Un ordenador cuántico rompe RSA y las curvas elípticas con mucha más facilidad que los retículos.
