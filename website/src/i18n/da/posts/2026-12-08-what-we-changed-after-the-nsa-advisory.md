---
title: Hvad vi ændrede efter NSA's advarsel og gitterartiklerne
date: 2026-12-08
summary: Hvad der blev offentliggjort i begyndelsen af december, hvad der er bekræftet, og hvad der ikke er, hvilke dele af Varsto der kun byggede på klassisk kryptografi, og hvad de daglige builds nu indeholder.
---
De første dage af december 2026 bød på to omgange nyheder om kryptografi. I [vores tidligere indlæg](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) forklarede vi, hvorfor Varsto bruger postkvantealgoritmer. Dette indlæg handler om, hvad vi fandt, da vi så på resten af systemet, og hvad vi ændrede. Ændringerne findes i den daglige build 20261208 og senere. Ingen udgivelse med versionstag indeholder dem endnu. Det kommer den næste til at gøre. Det er en forholdsregel, ikke en reaktion på et kendt brud.

## Hvad der blev offentliggjort

- Den 30. november 2026 offentliggjorde Anthropic [fire artikler om gitterproblemer](https://github.com/anthropics/formal-math/tree/main/lattices). Den første beskriver en kvantealgoritme til nogle problemer på strukturerede gitre. I titlen kaldes algoritmen »galaktisk«. I repositoriet står der, at resultaterne er asymptotiske, og at algoritmerne ikke er praktisk anvendelige på parametersættene i ML-KEM og ML-DSA.
- Samme dag offentliggjorde Cryptography Incident Review Group [sin første vurdering](https://cirg.org/statements/1/) af resultaterne. Ifølge den har Anthropic ikke rapporteret nogen forbedring af klassiske angreb på udbredte gitterbaserede kryptosystemer. Gruppen anbefaler at fortsætte overgangen til postkvantekryptografi, at vælge det højeste sikkerhedsniveau, som den enkelte anvendelse kan klare, at bruge hybrider, der bygger på forskellig matematik, og at designe systemer, så et skema hurtigt kan udskiftes.
- Den 2. december 2026 udsendte Office of the National Cyber Director (ONCD), NSA og CISA en [fælles udtalelse](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Ifølge den har amerikanske AI-virksomheder oplyst om opdagelser, der påvirker sikkerheden i en del af den kryptografi, der er i brug, og myndighederne vurderer, at opdagelserne ikke udgør en umiddelbar og udbredt trussel. Udtalelsen nævner ingen algoritme.
- NSA udgav også [en advarsel](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Vi kunne ikke læse selve dokumentet. Det, vi skriver om den, bygger på de passager, som Filippo Valsorda citerer i det indlæg, vi linker til nedenfor. Ifølge dem råder NSA ejere, operatører og leverandører af nationale sikkerhedssystemer til straks at fremskynde overgangen til postkvantekryptografi.
- Intet af det, vi har læst, nævner hashbaserede signaturer eller symmetriske primitiver som XChaCha20-Poly1305, BLAKE3 og Argon2id. Artiklerne handler om gitre, og den læsning, der beskrives nedenfor, handler om elliptiske kurver.

## Hvad der ikke er bekræftet

Kryptografen Filippo Valsorda [læser advarslen](https://words.filippo.io/nsa-advisory/) sådan, at elliptiske kurver på 256 bit (P-256, X25519 og Ed25519) sandsynligvis er brudt eller væsentligt svagere, end man har troet. Det er hans egen slutning. Han kalder det at læse mellem linjerne. Han bygger den på en liste, han citerer fra advarslen: de algoritmer, som operatører får besked på at lede efter, fordi de ikke er godkendt, omfatter EdDSA og andre elliptiske kurver end P-384 og P-521. Den fælles udtalelse nævner ingen algoritme, og vi kender ikke til nogen myndighed, der har bekræftet hans læsning. Vi ved ikke, om han har ret. Vi nævner det, fordi det er grunden til, at vi ikke ville lade nogen del af Varsto afhænge af de kurver alene.

Den 3. december 2026 ændrede OpenSSH to standardindstillinger i sit udviklingstræ. `ssh-keygen` opretter nu som standard ECDSA P-384-nøgler i stedet for Ed25519-nøgler ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). Hybriden af ML-DSA-44 og Ed25519 står nu først i standardrækkefølgen for signaturalgoritmer, efterfulgt af ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Commit-beskederne giver ingen begrundelse. Vi nævner dem kun som en ændring af standardindstillinger.

## Hvad Varsto allerede havde

Gemte data og den signerede kæde af poster krævede allerede både en klassisk algoritme og en postkvantealgoritme: Ed25519 sammen med ML-DSA-65 og X25519 sammen med ML-KEM-768. En angriber skulle bryde begge. Derfor er ingen gemte data så vidt vides i fare, uanset hvad.

## Hvad vi fandt

Vi gennemgik systemet med spørgsmålet »hvad bygger stadig kun på klassiske kurver« og fandt fem steder:

- opdateringssignaturer
- peer-to-peer-transport
- parringsudvekslingen
- opdagelsesbeacons
- ejerskab af rendezvous-pladser

Ingen af dem indeholder gemte fildata. De afgør, om du kan stole på en opdatering, en peer eller en ny enhed, og det er grund nok til at behandle dem på samme måde.

## Hvad vi ændrede

Alt nedenfor er flettet ind og findes i den daglige build 20261208 og senere, medmindre andet står i det enkelte punkt. Intet af det gamle kan læses. Bokse skal oprettes på ny, og der er ingen migrering fra et tidligere format.

- **Opdateringer.** Kontrolsumlisten for hver udgivelse og hver daglig build kræver to signaturer: en Ed25519-signatur i minisign-format og den hashbaserede SLH-DSA-SHAKE-256s. `varsto update` installerer ikke noget, medmindre begge signaturer er gyldige for de nøgler, der er indbygget i programmet. Udgivelser og daglige builds har hver sine nøgler. Opdateringsprogrammet i Android-appen kontrollerer også begge signaturer. En build, der er ældre end disse ændringer, kontrollerer stadig kun Ed25519, så den første opdatering fra sådan en build er beskyttet af én signatur.
- **Peer-to-peer-forbindelser.** Enheder taler kun med hinanden via en hybrid nøgleudveksling med X25519 og ML-KEM-1024, skrevet i ren Rust uden nye native afhængigheder. Der er ingen fallback til en klassisk udveksling. Hver forbindelse er desuden bundet til enhedernes hybride nøgler. Hver side signerer en værdi, der er unik for forbindelsen, og der udleveres ikke noget, før signaturen er verificeret. En stjålet certifikatnøgle alene er derfor ikke nok.
- **Større parametre.** Format 4 bruger ML-KEM-1024 og ML-DSA-87 i stedet for ML-KEM-768 og ML-DSA-65. Det følger rådet om at vælge det højeste sikkerhedsniveau.
- **Algoritmemærker.** Hver signatur og hver forseglet nøgle angiver navnet på sin algoritme, og signaturen dækker navnet. I dag accepteres præcis ét sæt ved læsning: Ed25519 med ML-DSA-87 og X25519 med ML-KEM-1024. Alt andet afvises, også rent klassiske algoritmer og sættet fra format 3.
- **Nøgleskift.** En enhed kan skifte nøgler og beholde sin identitet. I en boks med andre enheder tæller nøgleskiftet først, når en anden enhed har bekræftet det. Kun skift til nye nøgler med de samme algoritmer er testet. Vi påstår ikke, at et fremtidigt skift af algoritme vil virke, uden at enhederne skal sættes op igen.
- **Parring.** Parring beholder den kodebaserede udveksling (SPAKE2) og tilføjer en engangsudveksling med X25519 og ML-KEM-1024. Den enhed, der skal sluttes til boksen, viser seks ord. Du skal skrive dem på den enhed, der tilbyder parringen, før den sender noget.
- **Rendezvous.** En plads ejes af en hybrid nøgle, Ed25519 med ML-DSA-87. Det kræver begge signaturer at skrive eller slette. Ældre klienter og servere virker ikke sammen med den.
- **Opdagelsesbeacons.** De har en symmetrisk MAC (BLAKE3 med nøgle) under en nøgle, der er udledt af boksnøglen, i stedet for en Ed25519-signatur.
- **Adgangssætninger.** Nye nøglefiler på computere og servere bruger Argon2id med 256 MiB hukommelse og tre gennemløb. Telefoner bruger 64 MiB, som også er den laveste værdi, Varsto accepterer.
- **Afhængigheder.** `ed25519-dalek` er nu version 3 og `curve25519-dalek` version 5.1. Dermed er advarslen [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) håndteret.

## Forbehold

- Hvis Valsorda har ret, bidrager den klassiske halvdel af hver hybrid kun lidt. Beskyttelsen hviler så på postkvantedelen: ML-KEM-1024, ML-DSA-87 og, for opdateringer, SLH-DSA.
- De postkvantebiblioteker, vi bruger, er ikke gennemgået af uafhængige: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 og `slh-dsa` 0.2.0-rc.5. To af vores kryptografiske afhængigheder er forhåndsversioner: `slh-dsa` 0.2.0-rc.5 og `spake2` 0.5.0-pre.0, som bruges til parring.
- Varsto er selv alfasoftware. Der findes ingen uafhængig gennemgang af Varsto.
- Den symmetriske kryptografi er uændret: XChaCha20-Poly1305, BLAKE3 og Argon2id.
- Et nøgleskift retter ikke op på en stjålet nøgle. En tyv, der har den aktuelle nøgle, kan skifte først. Løsningen er at fjerne enheden. En boks med kun én enhed har ingen anden enhed, der kan bekræfte et nøgleskift, så bekræftelsen beskytter den ikke.
- Nøgleudvekslingen mellem peers bruger et privat TLS-kodepunkt. Det er ikke en standardgruppe, og det er kun Varsto-enheder, der kan den.
- Til HTTPS-forbindelser til lagringsudbydere og til rendezvous-tjenesten tilbyder Varsto først den hybride standardgruppe X25519MLKEM768. Hvis serveren ikke understøtter den, falder forbindelsen tilbage til en klassisk nøgleudveksling. Filindhold krypteres, før det forlader din enhed, men selve forbindelsen er kun så stærk, som serveren tillader.
- Ingen kan sige, hvad matematikken finder ud af om ti år. Denne ændring gør os mindre afhængige af en enkelt antagelse. Den er ikke en garanti.

## Hvad du kan gøre

1. Installer den daglige build 20261208 eller en senere fra [siden Daglige builds](../daily/index.html), eller vent på den næste udgivelse med versionstag. Daglige builds er udviklingsbuilds og er ikke til data, du ikke har råd til at miste.
2. Opret din boks på ny. Bokse i et tidligere format kan ikke læses og bliver ikke migreret.
3. Sig til, hvis du finder et problem. Almindelige fejl hører hjemme på [issues-siden](https://github.com/janttsu/varsto/issues). Ved et sikkerhedsproblem skal du følge [sikkerhedspolitikken](../../docs/security-policy.html) og ikke oprette et offentligt issue.

Vi følger fortsat advarslen, gennemgangen af artiklerne og NIST's anbefalinger, og vi skriver igen, hvis rådene ændrer sig.
