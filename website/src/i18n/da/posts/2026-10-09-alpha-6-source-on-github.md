---
title: Alpha.6: kildekoden er offentlig, og alle platforme bygges i skyen
date: 2026-10-09
summary: Repositoryet er nu offentligt på GitHub under licensen PolyForm Shield, de native apps til macOS og iOS bygges på GitHub Actions, Linux, Windows og Android bygges på kortlivede skymaskiner, og brugerfladen er lavet om med en filvisning i centrum.
---
Siden alpha-0 har alfaversionerne fået det meste af det, planen kalder kernen: lagringspladser på S3 og via rclone, deling med en anden bruger ved hjælp af en forseglet nøgle, hybride signaturer og hybrid nøgleudveksling med postkvantekryptografi, lagringsregler, der advarer i tide, peer-to-peer-overførsel mellem dine egne enheder, komprimering før kryptering, Strongroom-mapper bag en FIDO2-sikkerhedsnøgle, et gendannelsessæt, der kan udskrives, og en MCP-server, så en assistent kan læse og omorganisere netop de mapper, du giver den adgang til. Alpha.6 handler om projektet omkring den kode.

## Kildekoden er offentlig

Repositoryet ligger på [github.com/janttsu/varsto](https://github.com/janttsu/varsto) under [PolyForm Shield License 1.0.0](../../docs/licence.html). Koden er source-available, ikke open source. Læs den, byg den, og skriv i issue-trackeren, hvad der går i stykker. Historikken blev skrevet om før offentliggørelsen, så den ikke indeholder personlige stier eller adresser. Har du klonet en tidligere, privat kopi, skal du klone igen.

## Alle platforme bygges af en maskine, der ikke fandtes en time før

- **macOS og iOS** bygges på GitHub Actions på runnere med Apple Silicon: testsuiten, den native Varsto.app med eget vindue, ikon i menulinjen og indbygget kommandolinje samt iOS-skallen til Simulator, som bliver startet og fotograferet der. En udgivelse med tag får automatisk zip-filen til macOS vedhæftet.
- **Linux, Windows og Android** bygges og testes på kortlivede skymaskiner, som et script opretter, bruger én gang og sletter igen: hele testsuiten på en rigtig Ubuntu, zip-filen til Windows installeret og afprøvet på en rigtig Windows Server, og Android-APK'en bygget med SDK og NDK og derefter kørt i en emulator.

Ingen build afhænger længere af en udviklers bærbare. Det betyder også, at alle pakker på downloadsiden er blevet til på en dokumenteret måde, der kan gentages.

## Filvisningen først

Brugerfladen er lavet om. Den har nu en sidebjælke med et mappetræ, visningen Filer med brødkrummesti, statusfirkanter og et detaljepanel samt en telefontilstand, hvor tabeller bliver til kort, og navigationen flytter ned i bunden. På en telefon tilføjer du en mappe ved blot at give den et navn. Enheden vælger, hvor mappen ligger, så du skal aldrig skrive en sti. Til alfaversionen er der også et beskyttet »Start forfra på denne enhed« under Indstillinger, og oversigten foreslår, hvor inaktive filer ville være billigere at opbevare, ud fra Varstos egen fortegnelse over, hvornår filerne sidst er brugt, og åbne prisdata.

## Stadig en alfaversion

Det ændrer ikke på advarslen, der står på hver side: kryptografien er ikke gennemgået af uafhængige, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, hav dine egne sikkerhedskopier, og læs [fejlmodellen](../../docs/failure-model.html), før du betror Varsto andet.
