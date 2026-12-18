---
title: Alpha.6: kildekoden er offentlig, og alle platforme bygges i skyen
date: 2026-10-09
summary: Repositoriet er nu offentligt på GitHub under licensen PolyForm Shield, de native macOS- og iOS-apps bygges på GitHub Actions, Linux, Windows og Android bygges på kortlivede skymaskiner, og brugerfladen er lavet om omkring en filvisning.
---
Siden alpha-0 har alpha-versionerne tilføjet det meste af det, planen kalder kernen: S3- og rclone-lagringspladser, deling med en anden bruger via en forseglet nøgle, hybride post-kvante-signaturer og nøgleudveksling, lagringsregler, der advarer i god tid, peer-to-peer-overførsel mellem dine egne enheder, komprimering før kryptering, Strongroom-mapper bag en FIDO2-sikkerhedsnøgle, et printbart gendannelsessæt og en MCP-server, så en assistent kan læse og omorganisere præcis de mapper, du giver adgang til. Alpha.6 handler om projektet omkring den kode.

## Kildekoden er offentlig

Repositoriet ligger på [github.com/janttsu/varsto](https://github.com/janttsu/varsto) under [PolyForm Shield License 1.0.0](../../docs/licence.html): kildekode, der kan læses, ikke open source. Læs den, byg den, og meld i issue-trackeren, hvad der går i stykker. Historikken blev omskrevet før offentliggørelsen, så den ikke indeholder personlige stier eller adresser; hvis du har klonet en tidligere privat kopi, så klon igen.

## Hver platform bygges af en maskine, der ikke fandtes en time tidligere

- **macOS og iOS** bygges på GitHub Actions på Apple Silicon-runnere: testsuiten, den native Varsto.app med eget vindue, menulinjeikon og medfølgende kommandolinje samt iOS-skallen til Simulator, som startes der og fotograferes. En udgivelse med tag får automatisk macOS-zippen vedhæftet.
- **Linux, Windows og Android** bygges og testes på kortlivede skymaskiner, som et script opretter, bruger én gang og sletter: den fulde testsuite på en rigtig Ubuntu, Windows-zippen installeret og afprøvet på en rigtig Windows Server, Android-APK'en bygget med SDK og NDK og derefter kørt i en emulator.

Ingen build afhænger længere af en udviklers bærbare, og det betyder også, at hver pakke på downloadsiden kommer fra en dokumenteret, reproducerbar proces.

## Først en filvisning

Brugerfladen er lavet om: en sidebjælke med et mappetræ, en filvisning med brødkrummesti, tilstandsfirkanter og et detaljepanel, og en telefontilstand, hvor tabeller bliver til kort, og navigationen flytter ned i bunden. På en telefon tilføjes en mappe alene med et navn; enheden vælger, hvor den ligger, så du aldrig skriver en mappesti. Der er også et beskyttet «start forfra på denne enhed» i Indstillinger til alpha-versionen, og oversigten foreslår, hvor ubrugte filer ville være billigere at opbevare, ud fra Varstos egen optegnelse over sidste brug og åbne prisdata.

## Stadig alpha

Intet her ændrer advarslen på hver side: kryptografien er ikke auditeret, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, behold dine egne sikkerhedskopier, og læs [fejlmodellen](../../docs/failure-model.html), før du stoler på den med andet.
