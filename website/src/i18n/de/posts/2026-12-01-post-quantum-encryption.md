---
title: Post-Quanten-Verschlüsselung: warum jetzt, was Varsto nutzt und ob sie noch sicher ist
date: 2026-12-01
summary: Warum Dateien, die Jahrzehnte aufbewahrt werden, schon heute gegen Quantencomputer geschützt sein sollten, welche Algorithmen Varsto nutzt und was die gestern von Anthropic veröffentlichten Ergebnisse zu Gittern für sie bedeuten.
---
Gestern hat Anthropic vier Forschungsarbeiten zur Gitterkryptografie veröffentlicht, der Mathematik hinter den neuen Standards für Post-Quanten-Verschlüsselung. Eine davon beschreibt einen Quantenalgorithmus gegen diese Mathematik. Varsto nutzt diese Standards, deshalb ist heute ein guter Tag, um zu erklären, was Varsto tut, warum, und ob sich etwas geändert hat.

Die kurze Antwort: Nach allem, was heute bekannt ist, sind Daten, die mit Varsto verschlüsselt wurden, sicher, und Varsto verlässt sich nicht allein auf Gitter.

## Warum schon jetzt auf Post-Quanten-Verschlüsselung umstellen

Ein ausreichend großer Quantencomputer würde die Public-Key-Verfahren brechen, die heute fast überall im Einsatz sind: RSA und elliptische Kurven, darunter X25519 und Ed25519. Eine solche Maschine gibt es noch nicht, und niemand weiß, wann es sie geben wird. Es gibt trotzdem drei Gründe, nicht zu warten.

- **Jetzt sammeln, später entschlüsseln (harvest now, decrypt later).** Verschlüsselte Daten können heute kopiert und aufbewahrt werden, bis man sie öffnen kann. Was du auf dem Datenträger oder in der Cloud eines anderen speicherst, ist genau die Art von Daten, die kopiert werden kann.
- **Archive leben lange.** Fotos, Dokumente und Sicherungen werden Jahrzehnte aufbewahrt. Die Verschlüsselung muss so lange halten, wie die Daten wichtig sind, nicht nur bis nächstes Jahr.
- **Die Umstellung ist langsam.** Die Algorithmen in Formaten, Geräten und Software zu ändern dauert Jahre. Erst anzufangen, wenn die Bedrohung real ist, ist zu spät.

Die Standards sind fertig. Im August 2024 hat NIST ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) für den Schlüsselaustausch sowie ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) und SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) für Signaturen verabschiedet.

## Was Varsto nutzt

Varsto hat drei Schichten der Kryptografie. Die Einzelheiten stehen in der [Formatspezifikation](../../docs/alpha-0-format.html) und der [Schlüsselhierarchie](../../docs/key-hierarchy.html).

- **Dateiinhalte, Dateinamen und Metadaten** werden mit XChaCha20-Poly1305 unter 256-Bit-Schlüsseln verschlüsselt. Die Schlüssel werden mit BLAKE3 voneinander abgeleitet, und eine Passphrase wird mit Argon2id gedehnt. Diese Schicht ist symmetrisch. Quantencomputer schwächen die symmetrische Verschlüsselung weit weniger als Public-Key-Verfahren, und 256-Bit-Schlüssel lassen einen großen Spielraum.
- **Schlüssel, die zu einem anderen Gerät übertragen werden**, wenn du ein neues Gerät koppelst oder jemandem Zugriff auf einen Ordner gibst, werden mit einem Hybrid aus X25519 und ML-KEM-768 versiegelt. Beide erzeugen ein Geheimnis, und die beiden Geheimnisse werden zusammen zu dem Schlüssel gehasht, der verwendet wird.
- **Signaturen** auf Geräteeinträgen und auf den signierten Einträgen des Tresors sind ein Hybrid aus Ed25519 und ML-DSA-65. Eine Signatur wird nur akzeptiert, wenn beide Teile gültig sind.

Der Grund für die Hybride ist einfach. ML-KEM und ML-DSA sind neu, und X25519 und Ed25519 werden seit langer Zeit ohne Erfolg angegriffen, aber ein Quantencomputer würde sie brechen. Mit beiden zusammen muss ein Angreifer beide brechen: den klassischen Teil, wofür ein großer Quantencomputer nötig ist, und den Post-Quanten-Teil, wofür ein Angriff auf Gitter nötig ist, den niemand hat.

Noch ist nicht alles hybrid. Zum Beispiel nutzen direkte Verbindungen zwischen deinen Geräten TLS 1.3 mit einem klassischen Schlüsselaustausch, und die Downloads der Veröffentlichungen sind mit Ed25519 signiert. Dateiinhalte laufen durch diese Verbindungen als dieselben verschlüsselten Blöcke, die auf deinen Speichern liegen. Eine heute aufgezeichnete Verbindung legt also später keine Dateiinhalte offen.

## Was Anthropic veröffentlicht hat

Laut den Berichten ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)) enthält eine der vier Arbeiten einen Quantenalgorithmus, der bestimmte Probleme auf strukturierten Gittern löst, der Art, auf der ML-KEM und ML-DSA aufbauen, und zwar schneller als jede zuvor bekannte Methode. Die anderen drei stärken die theoretische Grundlage für unstrukturierte Gitter.

Die Beschleunigung ist theoretisch. Sie zeigt sich, wenn die Dimension des Gitters weit über die in der Praxis verwendeten Größen hinauswächst. Bei den Größen, die ML-KEM und ML-DSA verwenden, kostet der neue Algorithmus weit mehr als die bereits bekannten Angriffe, und diese waren außer Reichweite. Die Kryptografen, die die Arbeit vor der Veröffentlichung geprüft haben, nannten den Angriff „galaktisch“. Das gilt selbst für die kleinsten Parametersätze, ML-KEM-512 und ML-DSA-44. Varsto nutzt die mittleren, ML-KEM-768 und ML-DSA-65.

Anthropic selbst sagt, die Ergebnisse hätten keine praktischen Folgen für heutige Sicherheitssysteme, und zählt beide Standards weiterhin zu den stärksten verfügbaren Public-Key-Algorithmen. Es sagt auch, sein langfristiges Vertrauen in strukturierte Gitter sei geringer als zuvor. Das ist eine faire Zusammenfassung: Nichts ist gebrochen, aber es gibt nun eine neue Art von Angriff, wo es vorher keine gab, und Angriffe werden tendenziell besser. Die Beweise sind neu und müssen noch von anderen Kryptografen geprüft werden.

## Sind Daten, die mit Varsto verschlüsselt wurden, sicher?

Nach allem, was heute bekannt ist, ja.

- **Die Dateidaten sind überhaupt nicht betroffen.** Das Ergebnis betrifft Gitter. XChaCha20-Poly1305, BLAKE3 und Argon2id haben damit nichts zu tun.
- **ML-KEM-768 und ML-DSA-65 sind nicht gebrochen**, und der neue Algorithmus ist weit davon entfernt, sie zu brechen.
- **Selbst ein vollständiger Bruch der Gitter würde nicht genügen.** Ein Angreifer müsste trotzdem X25519 oder Ed25519 brechen, und dafür ist ein großer Quantencomputer nötig, den es nicht gibt. Hybride sind genau für diesen Fall gedacht.

Zwei ehrliche Einschränkungen. Varsto ist Alpha-Software, und ihr kryptografisches Design wurde noch nicht von Außenstehenden geprüft. Dieser Beitrag betrifft also die Wahl der Algorithmen und ist keine Garantie für die Implementierung. Und niemand kann versprechen, was die Mathematik in zehn Jahren findet.

## Was wir tun werden

Wir verfolgen die Prüfung der Arbeiten und die Empfehlungen von NIST. Sollte der Rat auf größere Parameter oder andere Grundlagen hinauslaufen, etwa HQC, den codebasierten Schlüsselaustausch, den NIST 2025 gewählt hat, oder das hashbasierte SLH-DSA für Signaturen, wird Varsto sich ändern.

Das Format ist mit Blick darauf gebaut: Jeder Tresor hat eine Formatversion, und verschlüsselte Objekte, Signaturen und versiegelte Schlüssel sind an die Algorithmen gebunden, die sie verwenden, sodass ein späteres Format andere nutzen kann. Varsto kann die Algorithmen in einem bestehenden Tresor heute nicht wechseln. Eine Änderung käme als neue Formatversion, und während der Alpha hat eine neue Formatversion bedeutet, den Tresor neu anzulegen.

Der Rat der Kryptografen ist derselbe wie vor der gestrigen Veröffentlichung: weiter auf Post-Quanten-Verschlüsselung umstellen, Hybride nutzen und bereit sein, Algorithmen zu wechseln. Ein Quantencomputer bricht RSA und elliptische Kurven weit leichter, als er Gitter bricht.
