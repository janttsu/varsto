---
title: Alpha.9: data, hvor du vil have dem, reparation helt af sig selv, signerede opdateringer og alle platforme bygget i det åbne
date: 2026-10-10
summary: Mapper kan placeres på udvalgte lagringspladser og flyttes mellem dem, tabte kopier repareres automatisk, opdateringer signeres med en offline nøgle, peer-to-peer-downloads henter mange blokke ad gangen, og hver pakke bygges, testes og fotograferes nu på GitHubs runnere.
---
Alpha.9 (en build, der aldrig blev tagget for sig; dens ændringer udkom i alpha.10) handler om det lange løb: at bestemme, hvor data ligger, at få dem tilbage til de kopier, din lagringsregel kræver, uden at du skal bede om det, og at kunne stole på den opdatering, der bringer den næste version.

## Data, hvor du vil have dem

Hver mappe kan nu have en placering: de lagringspladser, dens blokke går til. Data kan flyttes fra én lagringsplads til en anden (en hel mappe eller kun filer, der har været ubrugt i et antal dage), blok for blok, hvor hver blok skrives og læses tilbage på den nye lagringsplads, før den gamle kopi slettes, og en afbrudt flytning fortsætter blot, når den køres igen. En pulje af flytbare diske kan bede om kopier på diske, der opbevares forskellige steder, for eksempel én derhjemme og én på arbejdet, og Varsto fylder hver disk med det, dens sted stadig mangler.

## Reparation helt af sig selv

Når en kopi forsvinder, en lagringsplads fjernes, eller en kontrol mislykkes, lægger den enhed, der har dataene, blokken tilbage, hvor mappens lagringsregel og placering vil have den, fra sine egne filer, den krypterede blokcache, en anden lagringsplads eller en peer. Reparationskøen er synlig i brugerfladen og med `varsto repair`.

## Signerede opdateringer

Hver udgivelses liste over kontrolsummer er nu signeret med projektets udgivelsesnøgle, som aldrig forlader vedligeholderens maskine, og opdateringsprogrammet afviser en udgivelse, der ikke er signeret med den. Det sammenligner også kontrolsummen med den, der er vedhæftet GitHub-udgivelsen, en anden kanal. `varsto verify-release` kontrollerer en download manuelt, og det gør `minisign` også. [RELEASING.md](https://github.com/janttsu/varsto/blob/main/RELEASING.md) forklarer ordningen.

## Hurtigere peer-to-peer

Downloads holder op til otte blokke undervejs (dengang), henter små filer i forvejen på tværs af en mappe og deler én forbindelse pr. peer; en enhed, der leverer blokke, starter ikke længere sin egen fulde synkronisering med få sekunders mellemrum. [Benchmarks](../benchmarks/) sammenligner Paris, Amsterdam og Warszawa, peer-to-peer over for en S3-bucket.

## Bygget i det åbne

Alle platforme bygges og testes nu på GitHubs runnere ved hver ændring: Linux- og Windows-pakkerne (Windows-pakken testet på Windows Server 2025, inklusive menupunkterne i Stifinder), Android-appen i emulatoren, macOS-diskbilledet og iOS-appen på Apple Silicon. De samme kørsler tager [skærmbillederne](../screenshots/), så billederne på dette websted følger den nyeste build.

## Og mere

Deling registrerer med fingeraftryk, hvem der bad om adgang, fjernelse af et medlem flytter delingen til nye nøgler, og en Strongroom kan få nye nøgler; filer kan hentes eller frigøres fra filhåndteringen på Linux (Nautilus, Dolphin, Nemo) og Windows (Stifinder); mapperækker beholder deres to hovedknapper og lægger resten i en menu; macOS-appen og telefonappsene siger til, når en nyere version venter på downloadsiden, i stedet for at kalde sig selv opdaterede; og store hovedbogs-batches fejler ikke længere på S3.

## Opdater hver enhed, før du flytter data

Flytning af data skriver en ny slags hovedbogspost, som alpha.8 og tidligere ikke kan læse: deres synkroniseringer ville fejle fra den første flytning. Opdater først alle dine enheder. Fra og med denne version springes ukendte poster over, så senere tilføjelser ikke ødelægger den. Klienter til og med alpha.8 kontrollerer kun kontrolsummen, når de opdaterer; denne udgivelse er den første, hvis opdateringsprogram insisterer på signaturen.

## Stadig alpha

Kryptografien er ikke auditeret, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og behold dine egne sikkerhedskopier.
