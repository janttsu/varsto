---
title: Alpha.15: lagringsformat 2, et installationsprogram til Windows og en daglig kanal
date: 2026-10-16
summary: Et nyt lagringsformat, der retter to fund fra sikkerhedsgennemgangen, så eksisterende bokse skal oprettes igen. Windows får et installationsprogram, et native vindue og automatiske opdateringer. Og der er en signeret kanal med daglige builds.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. Under [Downloads](https://varsto.net/downloads/) ligger alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.15 ændrer lagringsformatet. Det er det vigtigste at vide, før du opdaterer: bokse, der er oprettet med alpha.14 eller tidligere, kan ikke åbnes med denne version og skal oprettes igen. Resten af udgivelsen er en lang række rettelser og arbejde med brugerfladen, en rigtig installation på Windows og en kanal med daglige builds til dem, der vil teste den nyeste kode.

## Format 2, og hvad det betyder

Sikkerhedsgennemgangen bag alpha.14 fandt to problemer i den måde, blokke blev gemt på, og de kunne ikke rettes uden at ændre formatet. Format 2 retter dem:

- Noncen for en krypteret blok udledes nu af netop de bytes, der krypteres (efter komprimering), og ikke af klarteksten. Før afhang noncen af et komprimeringsresultat, som ikke med sikkerhed var det samme i alle zstd-versioner.
- Opdelingen i bidder bruger en nøgle pr. mappe. Før var snitpunkterne en offentlig funktion af filens indhold, så en lagringsplads, der kendte en fil, kunne genkende den på størrelsen af dens blokke. Nu bliver den samme fil skåret forskellige steder i to forskellige mapper.
- Alle blokke gemmes i en pakke (64 MiB, 256 MiB på kolde lagringspladser), og ingen blok er et objekt for sig selv. En lagringsplads ser derfor pakkestørrelser og hverken størrelsen på eller antallet af blokkene i dem. Pakker har krypterede indekser, og slettede blokke registreres pr. mappe og forsvinder, når pakken skrives om.
- Komprimeringen er zstd på niveau 3 efter en hurtig prøve. Tekst komprimeres næsten lige så godt som før, og skrivningen går flere gange hurtigere.

Det retter format 2 ikke: fillister og delingsepoker accepteres stadig alene på grundlag af mappenøglen. At lukke det hul kræver signerede manifester og delingsepoker, og de hører til postlaget i det næste format. Indtil det findes, kan den, der har nøglen til en mappe, stadig ændre, hvad mappen viser, og replikaer uden nøgle og delte mapper bør betragtes derefter. Begge kritiske fund står stadig åbne i alpha.15.

**Sådan opretter du en boks igen.** Der er ingen migrering. Alpha.15 afviser en ældre boks, når den åbner den, eller når en enhed sluttes til boksen gennem dens lagringsplads, og beskeden fortæller, hvad du skal gøre. Lad dine filer blive, hvor de er, og gør så følgende:

1. Behold alpha.14-programmet, hvis du kan få brug for at læse den gamle boks.
2. `varsto reset --yes` på enheden og derefter `varsto init`.
3. Tilføj lagringspladserne igen, og synkroniser mapperne.

Alpha.14 afviser på samme måde en boks i format 2, så de to versioner kan ikke dele en boks, hverken den ene eller den anden vej.

## Windows: installationsprogrammet, et native vindue og automatiske opdateringer

Den portable zip-fil er væk. Til Windows er der nu én download, `Varsto-<version>-setup.exe`. Den opgraderer den eksisterende installation, kan reparere en installation, og afinstallationsprogrammet lader din datamappe ligge. Brugerfladen åbner i et native vindue (WebView2), der husker størrelse og placering, med ét vindue pr. bruger, og det startes fra systembakken. Kopier, der er installeret med installationsprogrammet, søger efter opdateringer én gang om dagen, verificerer det signerede installationsprogram og installerer det i det stille. Kører du stadig en udpakket portabel kopi, beder `varsto update` dig om at køre installationsprogrammet én gang. Derefter fortsætter opdateringerne af sig selv.

## Alt det andet siden alpha.14

- En mappeoversigt med en sikkerhedsindikator for hver mappe: 100 % på eksterne lagringspladser, 100 % kun på dine egne diske, delvist beskyttet eller kun på enheder.
- En livevisualisering af enheder, lagringspladser, diske og skyen med animerede strømme og rigtig fuld skærm i browseren og i skallerne til Android, macOS og Windows (Esc lukker fuld skærm).
- Videresendelse: en enhed, der er knyttet til en mappe, også med selektiv synkronisering, kan bringe andre enheders blokke videre til de lagringspladser, den selv kan skrive til. Dermed når billeder fra en telefon frem til en bucket, som kun den bærbare har adgangsoplysninger til. Dialogen til tilknytning spørger nu, om synkroniseringen skal være fuld eller selektiv, og om retningen.
- Ved parring tilbydes alle brugbare lokale adresser med den bedste først, og den enhed, der sluttes til boksen, prøver dem efter tur og søger på det lokale netværk. Du kan følge med undervejs, og en fejlbesked nævner, hvad der er prøvet.
- Nye data får en frist, før verificeringen melder, at en regel ikke er opfyldt: blokke, der er gemt inden for verificeringsperioden eller 24 timer, alt efter hvad der er længst, vises som »afventer verificering«.
- Brugerfladen kan stadig bruges under lange synkroniseringer: når tjenesten er optaget, besvares læsninger med det senest gemte svar, lister tegnes lidt ad gangen, og siden bliver aldrig genindlæst.
- Rettelser: tømning og placering afviser nu modstridende valg, miniaturebilleder for lagringspladser, der er tilføjet senere, telefoner accepterer kun S3- og rclone-lagringspladser, fotos og videoer, der allerede ligger på en telefon, sikkerhedskopieres med de nyeste først, udskrivning af gendannelsespakken, Dock-ikonet på macOS, Tilbage og tastaturet på Android, `reset` og genstart af tjenesten samt initialisering af drev med et moderne GPT-layout.
- En usigneret `.ipa` til iOS, som kan bruges med AltStore, SideStore og Sideloadly.
- Webstedet har fået en fransk oversættelse, og de finske og svenske sider viser skærmbilleder af brugerfladen på deres eget sprog.

## Den daglige kanal

`varsto update --daily` installerer den nyeste daglige build af hovedlinjen. Daglige builds laves til alle platforme, hver gang der sker noget på hovedgrenen, og udgives på varsto.net/daily/. Listen med kontrolsummer er signeret med en daglig nøgle, der er adskilt fra udgivelsesnøglen. Opdateringsprogrammet stoler kun på hver nøgle i dens egen kanal, så en daglig signatur kan aldrig godkende en udgivelse og omvendt. Det afviser også lister, der er forældede, dateret ude i fremtiden eller ældre end den build, du kører. Baggrundsopdateringen og brugerfladen holder sig til udgivelser. Den daglige kanal bliver kun startet manuelt.

Daglige builds er udviklingsbuilds. De er ikke til produktionsdata, og en daglig build kan indeholde en ændring af lagringsformatet, før nogen udgivelse gør det.

## Kompatibilitet

Alle enheder i en boks skal køre alpha.15. Alpha.14 kan ikke læse en alpha.15-boks, alpha.15 kan ikke læse en alpha.14-boks, og ingen af dem kan læse den andens pakker eller lister over dødmærker. Opdater alle enheder på samme tid, og opret boksen igen som beskrevet ovenfor.
