---
title: Alpha.12: små filer i pakker og Varsto på finsk og svensk
date: 2026-10-12
summary: Små krypterede blokke gemmes nu i pakker, så en mappe med 20.000 små filer bliver til 79 objekter i en bucket i stedet for 20.000. Brugerfladen, systembakken, menulinjen, mobilskallerne og dette websted findes nu på finsk og svensk ud over engelsk.
---
Alpha.12 har to temaer: færre objekter på din lagringsplads og en brugerflade på flere sprog.

## Små blokke i pakker

Indtil nu har hver krypteret blok været sit eget objekt på lagringspladsen. Det er enkelt og robust, men en mappe med mange små filer, for eksempel noter, kildekode eller sidecar-filerne i et fotobibliotek, bliver til titusindvis af bittesmå objekter. Mange udbydere tager betaling pr. forespørgsel, nogle pr. objekt, og det går langsomt at liste og kontrollere dem alle.

Fra og med denne version samles blokke på op til 128 KiB i pakker på omkring 4 MiB eller 256 medlemmer. En pakke gemmes med et indeks, der fortæller, hvilke medlemmer den har, og hvor hvert af dem begynder. Et medlem læses med en forespørgsel på et byteområde, så det stadig kun er den lille fils egne bytes, der hentes, når filen læses. Store blokke gemmes stadig én ad gangen. Pakker bruges i S3-buckets, på rclone-remotes og i mapper. Kolde lagringspladser, diskpuljer og overførselsdiske beholder enkeltobjekter.

I laboratoriet blev en mappe med 20.000 små filer til 79 pakker i bucketten i stedet for 20.000 objekter. Efter kørslen blev hvert medlem kontrolleret mod sit navn.

Når en blok, der ligger i en pakke, slettes, skrives der en lille sletningsmarkør, og selve pakken forsvinder, når alle medlemmer er væk. Reparation, verificering, replikaer, flytning af data og fjernelse af lagringspladser kan alle håndtere pakker. Lagringsformatet er beskrevet i afsnit 30 i [formatspecifikationen](../../docs/alpha-0-format.html).

Der er ingen kompatibilitet med ældre versioner. En enhed med alpha.11 eller tidligere kan ikke se blokke i pakker. Opdater alle enheder.

## Fejl, vi fandt undervejs

Kørslerne i laboratoriet afslørede problemer, som enhedstestene ikke havde fanget:

- `rclone serve s3` svarer på en læsning af et byteområde med status 200 og kun de bytes, der blev bedt om. Det accepterer Varsto nu på lige fod med det sædvanlige 206, så pakker læses korrekt fra den slags servere.
- En enhed, der lige havde læst pakkeindekserne, kiggede ikke igen efter pakker, som en anden enhed gemte et øjeblik senere. Når en læsning ikke finder blokken, indlæses indekserne nu igen med det samme.
- En enhed kunne stole på et pakkeindeks, efter at en anden enhed havde slettet medlemmer fra det. Før Varsto afgør, at en blok allerede findes og ikke behøver at blive gemt, kontrollerer den nu, at blokken stadig ligger i sin pakke.
- Diskpuljer og andre lagringspladser uden pakker gemmer igen deres blokke én ad gangen, så en fuld eller manglende disk bliver meldt som netop det, i stedet for at hele pushet mislykkes.
- Hvis uret på en S3-server går mere end et par minutter forkert, korrigeres der nu for det i begge retninger, også når serveren svarer med status 400 i stedet for 403.

## Finsk og svensk

Brugerfladen på computeren, systembakken og menulinjen på macOS, Android- og iOS-skallerne og dette websted findes nu på finsk og svensk. Engelsk er stadig standardsproget. Du vælger sprog i brugerfladens indstillinger eller nederst i sidebjælken, og systembakken og appsene følger det samme valg. Kommandolinjen, dokumentationen og alt i repositoryet er fortsat på engelsk.

Oversættelserne af de sikkerhedskritiske tekster, for eksempel dem om sletning, tilbagekaldelse af enheder og gendannelsesord, er markeret til gennemgang af folk, der har sproget som modersmål. Rettelser er velkomne.

## Vær med til at bygge Varsto

Den nye side [Bidrag](../contribute/) beskriver, hvordan Varsto bliver bygget, og hvor der er brug for hjælp: en gennemgang af kryptografien og lagringsformatet, Windows, iOS og Android, NAT-traversering på andre netværk end vedligeholderens, flere S3-udbydere, installationspakker og oversættelser.
