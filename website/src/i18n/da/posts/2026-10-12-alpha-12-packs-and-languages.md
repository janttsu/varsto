---
title: Alpha.12: små filer i pakker, og Varsto på finsk og svensk
date: 2026-10-12
summary: Små krypterede blokke skrives nu i pakker, så en mappe med 20.000 små filer bliver til 79 objekter på en bucket i stedet for 20.000. Brugerfladen, systembakken, menulinjen, de mobile skaller og dette websted fås på finsk og svensk ud over engelsk.
---
Alpha.12 har to temaer: færre objekter på din lagringsplads og brugerfladen på flere sprog.

## Små blokke i pakker

Indtil nu var hver krypteret blok sit eget objekt på lagringspladsen. Det er enkelt og robust, men en mappe med mange små filer, som noter, kildekode eller et fotobiblioteks sidecar-filer, bliver til titusindvis af bittesmå objekter. Mange udbydere tager betaling pr. forespørgsel, nogle pr. objekt, og det er langsomt at liste og kontrollere dem alle.

Fra denne version samles blokke på op til 128 KiB i pakker på omkring 4 MiB eller 256 medlemmer. En pakke skrives med et indeks, der angiver dens medlemmer, og hvor hvert enkelt begynder, og et medlem læses med en områdeforespørgsel, så læsning af en lille fil stadig kun henter dens egne bytes. Store blokke skrives stadig én ad gangen. Pakker bruges på S3-buckets, rclone-remotes og mapper; kold lagring, diskpuljer og transferrer-diske beholder enkeltobjekter.

I laboratoriet gik en mappe med 20.000 små filer til bucketen som 79 pakker i stedet for 20.000 objekter. Hvert medlem blev kontrolleret mod sit navn efter kørslen.

Sletning af en blok, der ligger i en pakke, skriver en lille sletningsmarkør, og selve pakken forsvinder, når alle medlemmer er væk. Reparation, kontrol, replikaer, dataflytninger og fjernelse af lagringspladser forstår alle pakker. Lagringsformatet er beskrevet i afsnit 30 i [formatspecifikationen](../../docs/alpha-0-format.html).

Der er ingen kompatibilitet med ældre versioner: en enhed på alpha.11 eller tidligere ser ikke blokke i pakker. Opdater hver enhed.

## Fejl fundet undervejs

Laboratoriekørslerne fandt problemer, som enhedstestene havde overset:

- `rclone serve s3` svarer på en områdelæsning med status 200 og kun de forespurgte bytes. Varsto accepterer nu det såvel som det sædvanlige 206, så pakker læses korrekt fra sådanne servere.
- En enhed, der lige havde læst pakkeindeksene, kiggede ikke igen efter pakker, som en anden enhed skrev få øjeblikke senere. En læsning, der ikke finder blokken, genindlæser nu straks indeksene.
- En enhed kunne stole på et pakkeindeks, efter at en anden enhed havde slettet medlemmer fra det. Før Varsto afgør, at en blok allerede findes og ikke behøver at skrives, kontrollerer det nu, at den stadig ligger i sin pakke.
- Diskpuljer og andre lagringspladser uden pakker skriver igen deres blokke én ad gangen, så en fuld eller manglende disk meldes som sådan i stedet for at få hele pushet til at mislykkes.
- En S3-server, hvis ur går mere end et par minutter forkert, rettes nu i begge retninger, også når den svarer med status 400 i stedet for 403.

## Finsk og svensk

Skrivebordsfladen, systembakken og macOS-menulinjen, Android- og iOS-skallerne og dette websted fås nu på finsk og svensk. Engelsk er stadig standard. Sproget vælges i brugerfladens indstillinger eller nederst i sidebjælken, og systembakken og appsene følger det samme valg. Kommandolinjen, dokumentationen og alt i repositoriet forbliver på engelsk.

Oversættelser af de sikkerhedskritiske tekster, som dem om sletning, tilbagekaldelse af enheder og gendannelsesord, er markeret til gennemgang af modersmålstalende. Rettelser er velkomne.

## Byg Varsto sammen med os

Den nye side [Bidrag](../contribute/) beskriver, hvordan Varsto bygges, og hvor der er brug for hjælp: en gennemgang af kryptografien og lagringsformatet, Windows, iOS og Android, NAT-gennembrud på andre netværk end vedligeholderens, flere S3-udbydere, pakketering og oversættelser.
