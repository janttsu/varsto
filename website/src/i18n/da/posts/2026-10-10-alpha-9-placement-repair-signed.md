---
title: Alpha.9: data, hvor du vil have dem, automatisk reparation, signerede opdateringer og alle platforme bygget i fuld offentlighed
date: 2026-10-10
summary: Mapper kan placeres på udvalgte lagringspladser og flyttes mellem dem, mistede kopier repareres automatisk, opdateringer signeres med en nøgle, der holdes offline, peer-to-peer-downloads henter mange blokke ad gangen, og alle pakker bygges, testes og fotograferes nu på GitHubs runnere.
---
Alpha.9 (en build, der aldrig fik sit eget tag; ændringerne udkom i alpha.10) handler om det lange løb: at bestemme, hvor data ligger, at få dem tilbage på de kopier, din lagringsregel kræver, uden at du skal bede om det, og at kunne stole på den opdatering, der leverer den næste version.

## Data, hvor du vil have dem

Hver mappe kan nu have en placering, altså de lagringspladser, dens blokke gemmes på. Data kan flyttes fra én lagringsplads til en anden (en hel mappe eller kun filer, der har været inaktive i et antal dage). Det sker blok for blok: hver blok gemmes på den nye lagringsplads og læses tilbage derfra, før den gamle kopi slettes, og en afbrudt flytning fortsætter bare, næste gang den køres. En pulje af flytbare diske kan kræve kopier på diske, der opbevares forskellige steder, for eksempel én derhjemme og én på arbejdet, og Varsto fylder hver disk med det, der stadig mangler på dens sted.

## Automatisk reparation

Når en kopi forsvinder, en lagringsplads fjernes, eller en verificering mislykkes, lægger den enhed, der har dataene, blokken tilbage, hvor mappens lagringsregel og placering kræver den. Blokken hentes fra enhedens egne filer, den krypterede blokcache, en anden lagringsplads eller en peer. Reparationskøen kan ses i brugerfladen og med `varsto repair`.

## Signerede opdateringer

Listen med kontrolsummer for hver udgivelse er nu signeret med projektets udgivelsesnøgle, som aldrig forlader vedligeholderens maskine, og opdateringsprogrammet afviser en udgivelse, der ikke er signeret med den. Det sammenligner også kontrolsummen med den, der er vedhæftet udgivelsen på GitHub, altså gennem en anden kanal. Med `varsto verify-release` kan du kontrollere en download manuelt, og det kan du også med `minisign`. [RELEASING.md](https://github.com/janttsu/varsto/blob/main/RELEASING.md) forklarer ordningen.

## Hurtigere peer-to-peer

Downloads har op til otte blokke undervejs ad gangen (på det tidspunkt), henter små filer i en mappe på forhånd og deler én forbindelse pr. peer. En enhed, der leverer blokke, starter ikke længere selv en fuld synkronisering med få sekunders mellemrum. [Benchmarks](../benchmarks/) sammenligner Paris, Amsterdam og Warszawa, peer-to-peer over for en S3-bucket.

## Bygget i fuld offentlighed

Alle platforme bygges og testes nu på GitHubs runnere ved hver ændring: pakkerne til Linux og Windows (Windows-pakken er testet på Windows Server 2025, også menupunkterne i Stifinder), Android-appen i emulatoren, diskbilledet til macOS og iOS-appen på Apple Silicon. De samme kørsler tager [skærmbillederne](../screenshots/), så billederne her på webstedet følger den nyeste build.

## Og mere

Ved deling registreres det med fingeraftryk, hvem der har bedt om adgang. Når et medlem fjernes, skifter delingen til nye nøgler, og en Strongroom kan få nye nøgler. Filer kan hentes eller frigøres fra filhåndteringen på Linux (Nautilus, Dolphin, Nemo) og Windows (Stifinder). Mapperækkerne beholder deres to vigtigste knapper og samler resten i en menu. macOS-appen og telefonappsene fortæller, når der ligger en nyere version på downloadsiden, i stedet for at melde, at de er opdaterede. Og store hovedbogsbatches fejler ikke længere på S3.

## Opdater alle enheder, før du flytter data

Når data flyttes, skrives der en ny slags hovedbogspost, som alpha.8 og tidligere ikke kan læse. Deres synkroniseringer ville fejle fra og med den første flytning. Opdater alle dine enheder først. Fra og med denne version springes ukendte poster over, så senere tilføjelser ikke får den til at fejle. Klienter til og med alpha.8 kontrollerer kun kontrolsummen, når de opdaterer. Denne udgivelse er den første, hvor opdateringsprogrammet kræver signaturen.

## Stadig en alfaversion

Kryptografien er ikke gennemgået af uafhængige, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og hav dine egne sikkerhedskopier.
