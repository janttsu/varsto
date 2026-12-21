---
title: Varsto er nu open source under AGPL
date: 2026-11-30
summary: Fra i dag er koden til Varsto udgivet under GNU AGPL-3.0 med nogle få tillægsvilkår. Ældre udgivelser bliver under den PolyForm Shield-licens, de udkom med.
---
Indtil nu har Varsto været source-available. Du kunne læse koden, bygge den og bruge den, men den PolyForm Shield-licens, koden var udgivet under, er ikke en open source-licens. Den tillod ikke, at du lavede et produkt, der konkurrerer med Varsto. Fra i dag er koden udgivet under [GNU Affero General Public License, version 3](../../docs/licence.html) (`AGPL-3.0-only`) med nogle få tillægsvilkår, som er beskrevet nedenfor.

Det gælder koden fra og med denne ændring. Udgivelser fra før ændringen, alpha.17 og tidligere, bliver under PolyForm Shield License 1.0.0, som de blev udgivet under.

## Hvorfor

Varsto opbevarer folks filer. Den slags software bør være åben. Alle bør kunne læse den, kontrollere den, ændre den og holde den i live uden først at spørge projektet. Det siger en open source-licens tydeligere end en source-available-licens.

AGPL sørger også for, at forbedringer bliver ved med at være åbne. Den, der bygger videre på Varsto og giver resultatet til andre, skal også give dem kildekoden. På den måde kan en rettelse, der er lavet i én fork, finde vej tilbage til alle andre.

## Hvad AGPL betyder for dig

- **At bruge Varsto** må du frit, uanset formål, privat eller i en virksomhed. Hvis du bare bruger den, ændrer der sig ikke noget for dig.
- **At ændre den til eget brug** må du også frit. Du behøver ikke offentliggøre ændringer, du beholder for dig selv.
- **At give en ændret version til andre**, som download eller som app, betyder, at du også skal give dem kildekoden til den under den samme licens.
- **At køre en ændret version som netværkstjeneste** for andre, for eksempel en hostet synkroniserings- eller rendezvous-tjeneste, betyder, at du skal tilbyde de brugere kildekoden til det, du kører. Det er det, der adskiller AGPL fra den almindelige GPL.

## Tillægsvilkårene

AGPL giver et projekt lov til at tilføje nogle få slags egne vilkår (afsnit 7). Varsto tilføjer fire, som står i [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **En kreditlinje.** En ændret version beholder linjen «Based on Varsto, https://github.com/janttsu/varsto» blandt sine juridiske oplysninger, for eksempel i `--version` eller på en Om-side. Én linje tekst, intet logo.
- **Markeret som ændret.** En ændret version skal være markeret, så den kan kendes fra originalen, og ingen forveksler den med Varsto.
- **App Store.** Vilkårene for Apples App Store er svære at forene med GPL-familien. Efter det eksempel, Signal satte i 2016, giver Varsto udtrykkelig tilladelse til at distribuere den gennem App Store, så længe alt andet i AGPL overholdes, også kravet om kildekoden. Dermed kan iOS-appen udkomme der, og det kan forks også.
- **Ingen varemærkerettigheder.** Licensen dækker koden, ikke navnet eller logoet. I [varemærkepolitikken](../../docs/trademark.html) står der, hvordan navnet må bruges.

Vilkårene kan stadig blive justeret.

## Bidrag

Bidrag er velkomne under AGPL og tillægsvilkårene. Med en pull request accepterer du også en kort [bidragsaftale](../../docs/cla.html). Du beholder ophavsretten til det, du har skrevet, og du giver projektet en licens til at bruge det, også på andre vilkår, så projektet for eksempel kan udgive appsene i App Store. Det er nok at skrive »I agree to CLA.md« i pull requesten.

## Send det tilbage

Licensen kræver, at kildekoden er tilgængelig. Den kan ikke kræve, at du sender dine forbedringer tilbage, så det her er i stedet en opfordring. Hvis du retter noget eller gør Varsto bedre, så opret en pull request eller et issue på [GitHub](https://github.com/janttsu/varsto). Det får alle, der bruger Varsto, gavn af, også dig selv, næste gang du opdaterer.
