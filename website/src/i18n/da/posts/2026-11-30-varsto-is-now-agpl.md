---
title: Varsto er nu open source under AGPL
date: 2026-11-30
summary: Fra i dag er Varsto-koden licenseret under GNU AGPL-3.0 med nogle få yderligere vilkår. Ældre udgivelser forbliver under den PolyForm Shield-licens, de udkom med.
---
Indtil nu var Varsto source-available. Du kunne læse koden, bygge den og bruge den, men PolyForm Shield-licensen, den brugte, er ikke en open source-licens: den tillod dig ikke at lave et produkt, der konkurrerer med Varsto. Fra i dag er koden licenseret under [GNU Affero General Public License, version 3](../../docs/licence.html) (`AGPL-3.0-only`) med nogle få yderligere vilkår, der beskrives nedenfor.

Det gælder koden fra denne ændring og frem. Udgivelser offentliggjort før den, alpha.17 og tidligere, forbliver under den PolyForm Shield License 1.0.0, de blev udgivet under.

## Hvorfor

Varsto opbevarer folks filer. Sådan software bør være åben: alle bør kunne læse den, kontrollere den, ændre den og holde den i live uden først at spørge projektet. En open source-licens siger det tydeligere end en source-available-licens.

AGPL holder også forbedringer i det åbne. Enhver, der bygger videre på Varsto og giver resultatet til andre, skal også give dem kildekoden. På den måde kan en rettelse, der er lavet i én fork, finde vej tilbage til alle andre.

## Hvad AGPL betyder for dig

- **At bruge Varsto** er gratis, til hvad som helst, privat eller i en virksomhed. Intet ændrer sig for dig, hvis du bare bruger det.
- **At ændre det til eget brug** er også gratis. Du behøver ikke offentliggøre ændringer, du beholder for dig selv.
- **At give en ændret version til andre**, som download eller app, betyder, at du også giver dem dens kildekode under den samme licens.
- **At køre en ændret version som netværkstjeneste** for andre, for eksempel en hostet synkroniserings- eller rendezvous-tjeneste, betyder, at du tilbyder de brugere kildekoden til det, du kører. Det er den del, der gør AGPL anderledes end den almindelige GPL.

## De yderligere vilkår

AGPL tillader et projekt at tilføje nogle få slags egne vilkår (afsnit 7). Varsto tilføjer fire i [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **En kreditlinje.** En ændret version beholder linjen «Based on Varsto, https://github.com/janttsu/varsto» blandt sine juridiske meddelelser, for eksempel i `--version` eller på en Om-side. Én linje tekst, intet logo.
- **Markeret som ændret.** En ændret version skal være markeret som forskellig fra originalen, så ingen forveksler den med Varsto.
- **App Store.** Apples App Store-vilkår er svære at forene med GPL-familien. Efter Signals eksempel fra 2016 giver Varsto en udtrykkelig tilladelse til at udgive det gennem App Store, så længe alt andet i AGPL overholdes, kildekoden inklusive. Dermed kan iOS-appen udkomme der, og det kan forks også.
- **Ingen varemærkerettigheder.** Licensen dækker koden, ikke navnet eller logoet. [Varemærkepolitikken](../../docs/trademark.html) siger, hvordan navnet må bruges.

Disse vilkår kan stadig blive justeret.

## Bidrag

Bidrag er velkomne, under AGPL og de yderligere vilkår. Med en pull request accepterer du også en kort [bidragsyderlicensaftale](../../docs/cla.html): du beholder ophavsretten til det, du har skrevet, og du giver projektet en licens til at bruge det, også på andre vilkår, så det for eksempel kan udgive apps i App Store. Det er nok at skrive «I agree to CLA.md» i pull requesten.

## Send det tilbage

Licensen kræver, at kildekoden er tilgængelig. Den kan ikke kræve, at du sender dine forbedringer tilbage, så dette er i stedet en anmodning: hvis du retter noget eller gør Varsto bedre, så åbn en pull request eller et issue på [GitHub](https://github.com/janttsu/varsto). Alle, der bruger Varsto, får gavn af det, også du, næste gang du opdaterer.
