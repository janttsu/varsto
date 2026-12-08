---
title: Varsto ist jetzt Open Source, unter der AGPL
date: 2026-11-30
summary: Ab heute steht der Varsto-Code unter der GNU AGPL-3.0, mit einigen zusätzlichen Bedingungen. Ältere Versionen bleiben unter der PolyForm-Shield-Lizenz, mit der sie erschienen sind.
---
Bisher war Varsto „source-available“. Du konntest den Code lesen, bauen und nutzen, aber die verwendete PolyForm-Shield-Lizenz ist keine Open-Source-Lizenz: Sie erlaubte nicht, ein Produkt zu bauen, das mit Varsto konkurriert. Ab heute steht der Code unter der [GNU Affero General Public License, Version 3](../../docs/licence.html) (`AGPL-3.0-only`), mit einigen zusätzlichen Bedingungen, die unten beschrieben sind.

Das gilt für den Code ab dieser Änderung. Versionen, die davor veröffentlicht wurden, alpha.17 und älter, bleiben unter der PolyForm Shield License 1.0.0, unter der sie erschienen sind.

## Warum

Varsto verwahrt die Dateien von Menschen. Solche Software sollte offen sein: Jeder soll sie lesen, prüfen, ändern und am Leben halten können, ohne vorher das Projekt zu fragen. Eine Open-Source-Lizenz sagt das klarer als eine Lizenz, die nur den Quellcode einsehbar macht.

Die AGPL hält außerdem Verbesserungen offen. Wer auf Varsto aufbaut und das Ergebnis weitergibt, muss auch den Quellcode weitergeben. So kann eine Korrektur aus einem Fork zu allen anderen zurückfinden.

## Was die AGPL für dich bedeutet

- **Varsto nutzen** ist kostenlos, für jeden Zweck, privat oder in einer Firma. Wenn du es nur nutzt, ändert sich für dich nichts.
- **Für dich selbst ändern** ist ebenfalls kostenlos. Änderungen, die du für dich behältst, musst du nicht veröffentlichen.
- **Eine geänderte Version an andere weitergeben**, als Download oder als App, heißt, dass du ihnen auch den Quellcode gibst, unter derselben Lizenz.
- **Eine geänderte Version als Netzwerkdienst betreiben** für andere, zum Beispiel einen gehosteten Synchronisierungs- oder Rendezvous-Dienst, heißt, dass du diesen Nutzern den Quellcode dessen anbietest, was du betreibst. Das ist der Teil, der die AGPL von der normalen GPL unterscheidet.

## Die zusätzlichen Bedingungen

Die AGPL erlaubt einem Projekt, einige Arten eigener Bedingungen hinzuzufügen (Abschnitt 7). Varsto fügt vier hinzu, in [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **Ein Herkunftshinweis.** Eine geänderte Version behält die Zeile „Based on Varsto, https://github.com/janttsu/varsto“ unter ihren rechtlichen Hinweisen, zum Beispiel in `--version` oder auf einer Info-Seite. Eine Zeile Text, kein Logo.
- **Als geändert gekennzeichnet.** Eine geänderte Version muss als vom Original abweichend gekennzeichnet sein, damit sie niemand für Varsto hält.
- **Der App Store.** Die Bedingungen von Apples App Store lassen sich schwer mit der GPL-Familie vereinbaren. Nach dem Vorbild von Signal aus dem Jahr 2016 erteilt Varsto die ausdrückliche Erlaubnis, es über den App Store zu vertreiben, solange alles andere in der AGPL eingehalten wird, einschließlich des Quellcodes. So kann die iOS-App dort erscheinen, und Forks auch.
- **Keine Markenrechte.** Die Lizenz deckt den Code ab, nicht den Namen oder das Logo. Die [Markenrichtlinie](../../docs/trademark.html) sagt, wie der Name verwendet werden darf.

Diese Bedingungen hat das Projekt selbst geschrieben, kein Anwalt. Ein Anwalt hat sie noch nicht geprüft, und sie können noch verfeinert werden.

## Beiträge

Beiträge sind willkommen, unter der AGPL und den zusätzlichen Bedingungen. Mit einem Pull Request stimmst du außerdem einer kurzen [Contributor-Lizenzvereinbarung](../../docs/cla.html) zu: Das Urheberrecht an dem, was du geschrieben hast, bleibt bei dir, und du gibst dem Projekt eine Lizenz, es zu nutzen, auch unter anderen Bedingungen, damit es zum Beispiel die Apps im App Store veröffentlichen kann. Es genügt, im Pull Request „I agree to CLA.md“ zu schreiben.

## Schick es zurück

Die Lizenz verlangt, dass der Quellcode verfügbar ist. Sie kann nicht verlangen, dass du deine Verbesserungen zurückschickst, also ist das hier eine Bitte: Wenn du etwas behebst oder Varsto besser machst, öffne bitte einen Pull Request oder ein Issue auf [GitHub](https://github.com/janttsu/varsto). Alle, die Varsto nutzen, profitieren davon, du auch, beim nächsten Update.
