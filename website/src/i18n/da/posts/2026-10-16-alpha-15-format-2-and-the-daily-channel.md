---
title: Alpha.15: lagringsformat 2, et Windows-installationsprogram og en daglig kanal
date: 2026-10-16
summary: Et nyt lagringsformat, der retter to fund fra sikkerhedsgennemgangen, så eksisterende bokse skal oprettes igen; Windows får et installationsprogram, et native vindue og automatiske opdateringer; og en signeret kanal med daglige builds.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. [Downloads](https://varsto.net/downloads/) tilbyder alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.15 ændrer lagringsformatet. Det er det vigtigste at vide, før du opdaterer: bokse, der er lavet med alpha.14 eller tidligere, kan ikke åbnes med denne version og skal oprettes igen. Resten af udgivelsen er en lang liste af rettelser og arbejde på brugerfladen, en ordentlig Windows-installation og en kanal med daglige builds til dem, der vil teste den nyeste kode.

## Format 2 og hvad det betyder

Sikkerhedsgennemgangen bag alpha.14 fandt to problemer i den måde, blokke blev gemt på, som ikke kunne rettes uden at ændre formatet. Format 2 retter dem:

- En krypteret bloks nonce udledes nu af præcis de bytes, der krypteres (efter komprimering), ikke af klarteksten. Før afhang noncen af et komprimeringsresultat, som ikke var garanteret ens på tværs af zstd-versioner.
- Opdelingen i bidder bruger en nøgle pr. mappe. Skærepunkterne var før en offentlig funktion af filens indhold, så en lagringsplads, der kendte en fil, kunne genkende den på størrelserne af dens blokke. Nu skæres den samme fil forskellige steder i to mapper.
- Hver blok gemmes i en pakke (64 MiB, 256 MiB på kolde lagringspladser), og ingen blok er et objekt for sig, så en lagringsplads ser pakkestørrelser og ikke størrelsen på eller antallet af blokke indeni. Pakker har krypterede indekser, og slettede blokke spores pr. mappe og skrives væk ved omskrivning.
- Komprimeringen er zstd niveau 3 efter en hurtig prøve: tekst komprimeres næsten lige så godt som før og skrives flere gange hurtigere.

Det, format 2 ikke retter: fillister og delingsepoker accepteres stadig alene på grundlag af mappenøglen, fordi det kræver signerede manifester og delingsepoker for at lukke det, og de hører til postlaget i det næste format. Indtil det findes, kan den, der har en mappes nøgle, stadig ændre, hvad mappen viser, og ikke-betroede replikaer og delte mapper bør behandles derefter. Begge kritiske fund forbliver åbne i alpha.15.

**Sådan opretter du en boks igen.** Der er ingen migrering. Alpha.15 afviser en ældre boks, når den åbnes, eller når en enhed tilslutter sig gennem dens lagringsplads, og meddelelsen siger, hvad du skal gøre. Behold dine filer, hvor de er, og gør så følgende:

1. Gem alpha.14-programmet, hvis du kan få brug for at læse den gamle boks.
2. `varsto reset --yes` på enheden, derefter `varsto init`.
3. Tilføj lagringspladserne igen, og synkroniser mapperne.

Alpha.14 afviser en format 2-boks på samme måde, så de to versioner kan ikke dele en boks i nogen af retningerne.

## Windows: installationsprogrammet, et native vindue og automatiske opdateringer

Den portable zip-fil er væk. Windows har nu én download, `Varsto-<version>-setup.exe`: den opgraderer på stedet, kan reparere en installation, og dens afinstallationsprogram beholder din datamappe. Brugerfladen åbner i et native vindue (WebView2), hvor størrelse og placering huskes, ét vindue pr. bruger, og ikonet i systembakken starter det. Kopier installeret med installationsprogrammet søger efter opdateringer en gang om dagen, kontrollerer det signerede installationsprogram og installerer det lydløst. Hvis du stadig kører en udpakket portabel kopi, beder `varsto update` dig køre installationsprogrammet én gang; derefter fortsætter opdateringerne af sig selv.

## Alt andet siden alpha.14

- En mappeoversigt med en sikkerhedsindikator pr. mappe: 100 % på ekstern lagringsplads, 100 % kun på dine egne diske, delvist beskyttet eller kun på enheder.
- En livevisualisering af enheder, lagringspladser, diske og skyen med animerede strømme og ægte fuld skærm i browseren og i Android-, macOS- og Windows-skallerne (Esc afslutter den).
- Videresendelse: en enhed, der er knyttet til en mappe, også med selektiv synkronisering, kan bære andre enheders blokke til de lagringspladser, den kan skrive til, så en telefons billeder når en bucket, som kun den bærbare har adgangsoplysninger til. Dialogen til tilknytning spørger nu efter fuld eller selektiv synkronisering og retningen.
- Parring tilbyder alle brugbare lokale adresser, de bedste først, og tilslutning prøver dem efter tur og søger på det lokale netværk, med synlig fremdrift og en fejl, der nævner, hvad der blev prøvet.
- Nye data får en henstandsperiode, før kontrollen melder en overtrædelse: blokke gemt inden for det længste af kontrolvinduet og 24 timer vises som «kontrol afventer».
- Brugerfladen forbliver brugbar under lange synkroniseringer: læsninger besvares fra det sidst gemte svar, når tjenesten er optaget, lister tegnes trinvist, og siden genindlæses aldrig.
- Rettelser: tømning og placering afviser nu modstridende valg, miniaturebilleder for lagringspladser tilføjet senere, telefoner accepterer kun S3- og rclone-lagringspladser, billeder og videoer, der allerede ligger på en telefon, sikkerhedskopieres nyeste først, udskrivning af gendannelsespakken, Dock-ikonet i macOS, Tilbage-knappen og tastaturet i Android, `reset` og genstart af tjenesten samt initialisering af drev med et moderne GPT-layout.
- En usigneret iOS-`.ipa` til AltStore, SideStore og Sideloadly.
- Webstedet har en fransk oversættelse, og de finske og svenske sider viser skærmbilleder af brugerfladen på deres eget sprog.

## Den daglige kanal

`varsto update --daily` installerer den nyeste daglige build af hovedlinjen. Daglige builds laves til alle platforme, hver gang hovedgrenen flytter sig, og udgives på varsto.net/daily/. Kontrolsumlisten er signeret med en daglig nøgle, der er adskilt fra udgivelsesnøglen: opdateringsprogrammet stoler kun på hver nøgle i dens egen kanal, så en daglig signatur validerer aldrig en udgivelse, og omvendt. Det afviser også lister, der er forældede, fra fremtiden eller ældre end den build, du kører. Opdateringsprogrammet i baggrunden og brugerfladen bliver på udgivelser; den daglige kanal startes kun i hånden.

Daglige builds er udviklingsbuilds. De er ikke til produktionsdata, og en daglig build kan indeholde en ændring af lagringsformatet, før nogen udgivelse gør det.

## Kompatibilitet

Alle enheder i en boks skal køre alpha.15. Alpha.14 kan ikke læse en alpha.15-boks, og alpha.15 kan ikke læse en alpha.14-boks, og ingen af dem læser den andens pakker eller lister over sletningsmarkører. Opdater alle enheder samtidig, og opret boksen igen som beskrevet ovenfor.
