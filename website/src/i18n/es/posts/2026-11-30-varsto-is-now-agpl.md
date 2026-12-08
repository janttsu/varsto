---
title: Varsto ahora es código abierto, bajo la AGPL
date: 2026-11-30
summary: Desde hoy el código de Varsto tiene licencia GNU AGPL-3.0, con unas pocas condiciones adicionales. Las versiones anteriores siguen bajo la licencia PolyForm Shield con la que salieron.
---
Hasta ahora Varsto era de código visible. Podías leer el código, compilarlo y usarlo, pero la licencia PolyForm Shield que usaba no es una licencia de código abierto: no permitía crear un producto que compita con Varsto. Desde hoy el código tiene licencia [GNU Affero General Public License, versión 3](../../docs/licence.html) (`AGPL-3.0-only`), con unas pocas condiciones adicionales que se describen abajo.

Esto se aplica al código a partir de este cambio. Las versiones publicadas antes, alpha.17 y anteriores, siguen bajo la PolyForm Shield License 1.0.0 con la que salieron.

## Por qué

Varsto guarda los archivos de las personas. Un software así debería ser abierto: cualquiera debería poder leerlo, revisarlo, cambiarlo y mantenerlo vivo, sin pedir permiso antes al proyecto. Una licencia de código abierto lo dice con más claridad que una de código visible.

La AGPL también mantiene las mejoras abiertas. Quien construye sobre Varsto y entrega el resultado a otros tiene que entregarles también el código fuente. Así, una corrección hecha en un fork puede volver a todos los demás.

## Qué significa la AGPL para ti

- **Usar Varsto** es gratis, para lo que sea, a título personal o en una empresa. Si solo lo usas, para ti no cambia nada.
- **Modificarlo para ti** también es gratis. No tienes que publicar los cambios que te quedes para ti.
- **Dar una versión modificada a otros**, como descarga o como aplicación, significa que también les das su código fuente, con la misma licencia.
- **Ejecutar una versión modificada como servicio de red** para otras personas, por ejemplo un servicio alojado de sincronización o de rendezvous, significa que ofreces a esos usuarios el código fuente de lo que ejecutas. Esta es la parte que distingue a la AGPL de la GPL normal.

## Las condiciones adicionales

La AGPL permite a un proyecto añadir algunos tipos de condiciones propias (sección 7). Varsto añade cuatro, en [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **Una mención de atribución.** Una versión modificada conserva la línea "Based on Varsto, https://github.com/janttsu/varsto" entre sus avisos legales, por ejemplo en `--version` o en una página de Acerca de. Una línea de texto, sin logotipo.
- **Marcada como modificada.** Una versión modificada debe marcarse como distinta del original, para que nadie la confunda con Varsto.
- **La App Store.** Las condiciones de la App Store de Apple son difíciles de conciliar con la familia GPL. Siguiendo el ejemplo que Signal dio en 2016, Varsto concede un permiso explícito para distribuirlo a través de la App Store, siempre que se cumpla todo lo demás de la AGPL, incluido el código fuente. Eso permite que la aplicación de iOS salga allí, y los forks también.
- **Sin derechos de marca.** La licencia cubre el código, no el nombre ni el logotipo. La [política de marca](../../docs/trademark.html) explica cómo se puede usar el nombre.

Estas condiciones las escribió el proyecto, no un abogado. Todavía no las ha revisado ninguno y aún pueden perfilarse.

## Contribuciones

Las contribuciones son bienvenidas, bajo la AGPL y las condiciones adicionales. Con una pull request también aceptas un breve [acuerdo de licencia de colaborador](../../docs/cla.html): conservas los derechos de autor de lo que escribiste y das al proyecto una licencia para usarlo, también bajo otras condiciones, para que pueda, por ejemplo, publicar las aplicaciones en la App Store. Basta con escribir "I agree to CLA.md" en la pull request.

## Envíalo de vuelta

La licencia exige que el código fuente esté disponible. No puede exigirte que envíes tus mejoras de vuelta, así que esto es una petición: si arreglas algo o mejoras Varsto, abre una pull request o una incidencia en [GitHub](https://github.com/janttsu/varsto). Todos los que usan Varsto se benefician, tú también, la próxima vez que actualices.
