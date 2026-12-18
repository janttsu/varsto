---
title: Hvad vi ændrede efter NSA's advarsel og gitterartiklerne
date: 2026-12-08
summary: Hvad der blev offentliggjort i begyndelsen af december, hvad der er bekræftet og hvad ikke, hvilke dele af Varsto alene hvilede på klassisk kryptografi, og hvad de daglige builds nu indeholder.
---
De første dage af december 2026 bragte to omgange nyheder om kryptografi. I [vores tidligere indlæg](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) forklarede vi, hvorfor Varsto bruger post-kvantealgoritmer. Dette indlæg handler om, hvad vi fandt, da vi så på resten af systemet, og hvad vi ændrede. Ændringerne findes i den daglige build 20261208 og senere. Ingen udgivelse med tag indeholder dem endnu. Det kommer den næste udgivelse med tag til. Det er en forholdsregel, ikke en reaktion på et kendt brud.

## Hvad der blev offentliggjort

- Den 30. november 2026 offentliggjorde Anthropic [fire artikler om gitterproblemer](https://github.com/anthropics/formal-math/tree/main/lattices). Den første beskriver en kvantealgoritme til nogle problemer på strukturerede gitre. Dens titel kalder algoritmen «galaktisk». Repositoriet siger, at resultaterne er asymptotiske, og at algoritmerne ikke er praktiske for parametersættene i ML-KEM og ML-DSA.
- Samme dag offentliggjorde Cryptography Incident Review Group [sin første vurdering](https://cirg.org/statements/1/) af disse resultater. Den siger, at Anthropic ikke har rapporteret nogen forbedring af klassiske angreb på gængse gitterbaserede kryptosystemer. Den anbefaler at fortsætte overgangen til post-kvantekryptering, at vælge det højeste sikkerhedsniveau, hver anvendelse kan understøtte, at bruge hybrider bygget på forskellig matematik og at designe systemer, så et skema hurtigt kan udskiftes.
- Den 2. december 2026 udsendte Office of the National Cyber Director (ONCD), NSA og CISA en [fælles udtalelse](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Den siger, at amerikanske AI-virksomheder har oplyst om opdagelser, der påvirker sikkerheden i noget af den kryptografi, der er i brug, og at myndighederne vurderer, at de ikke udgør en umiddelbar og udbredt trussel. Den nævner ingen algoritme.
- NSA udgav også [en advarsel](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Vi kunne ikke læse selve dokumentet. Det, vi siger om den, bygger på de passager, som Filippo Valsorda citerer i indlægget, der er linket til nedenfor. Ifølge dem råder NSA ejere, operatører og leverandører af nationale sikkerhedssystemer til straks at fremskynde overgangen til post-kvantekryptografi.
- Intet af det, vi har læst, nævner hashbaserede signaturer eller symmetriske primitiver som XChaCha20-Poly1305, BLAKE3 og Argon2id. Artiklerne handler om gitre, og den læsning, der beskrives nedenfor, handler om elliptiske kurver.

## Hvad der ikke er bekræftet

Kryptografen Filippo Valsorda [læser advarslen](https://words.filippo.io/nsa-advisory/) som et udsagn om, at 256-bit elliptiske kurver (P-256, X25519 og Ed25519) sandsynligvis er brudt eller væsentligt svagere, end man troede. Det er hans slutning. Han kalder det at læse mellem linjerne. Han bygger på en liste, han citerer fra advarslen: de algoritmer, den pålægger operatører at lede efter som ikke-godkendte, omfatter EdDSA og andre elliptiske kurver end P-384 og P-521. Den fælles udtalelse nævner ingen algoritme, og vi kender ingen myndighed, der har bekræftet hans læsning. Vi ved ikke, om han har ret. Vi nævner det, fordi det er grunden til, at vi ikke ville have nogen del af Varsto til at afhænge af de kurver alene.

Den 3. december 2026 ændrede OpenSSH to standardindstillinger i sit udviklingstræ. `ssh-keygen` laver nu som standard ECDSA P-384-nøgler i stedet for Ed25519-nøgler ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). Hybriden af ML-DSA-44 og Ed25519 står nu først i standardrækkefølgen af signaturalgoritmer, efterfulgt af ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Commit-meddelelserne giver ingen begrundelse. Vi citerer dem kun som en ændring af standardindstillinger.

## Hvad Varsto allerede havde

Gemte data og den signerede postkæde krævede allerede både en klassisk og en post-kvantealgoritme: Ed25519 sammen med ML-DSA-65 og X25519 sammen med ML-KEM-768. En angriber skulle bryde begge. Så ingen gemte data vides at være i fare, uanset hvad.

## Hvad vi fandt

Da vi gennemgik systemet med spørgsmålet «hvad hviler stadig alene på klassiske kurver», fandt vi fem steder:

- opdateringssignaturer
- peer-to-peer-transport
- parringsudvekslingen
- opdagelsesbeacons
- ejerskab af rendezvous-pladser

Ingen af disse rummer gemte fildata. De afgør, om du kan stole på en opdatering, en peer eller en ny enhed, og det er grund nok til at behandle dem på samme måde.

## Hvad vi ændrede

Alt nedenfor er flettet ind og findes i den daglige build 20261208 og senere, medmindre en linje siger andet. Intet gammelt kan læses. Bokse oprettes igen, og der er ingen migrering fra et tidligere format.

- **Opdateringer.** Kontrolsumlisten for hver udgivelse og daglig build kræver to signaturer: en Ed25519-signatur i minisign-format og den hashbaserede SLH-DSA-SHAKE-256s. `varsto update` installerer intet, medmindre begge kan verificeres mod nøgler, der er indbygget i programmet. Udgivelser og daglige builds har hver sin nøgle. Opdateringsprogrammet i Android-appen kontrollerer også begge signaturer. En build, der er ældre end disse ændringer, kontrollerer stadig kun Ed25519, så den første opdatering fra sådan en build er beskyttet af én signatur.
- **Peer-to-peer-forbindelser.** Enheder taler kun med hinanden med en hybrid nøgleudveksling af X25519 og ML-KEM-1024, i ren Rust uden ny native afhængighed. Der er ingen fallback til en klassisk udveksling. Hver forbindelse er også bundet til enhedernes hybride nøgler: hver side signerer en værdi, der er unik for forbindelsen, og intet leveres, før signaturen er verificeret. Så en stjålet certifikatnøgle alene er ikke nok.
- **Større parametre.** Format 4 bruger ML-KEM-1024 og ML-DSA-87 i stedet for ML-KEM-768 og ML-DSA-65. Det følger rådet om at vælge det højeste sikkerhedsniveau.
- **Algoritmemærker.** Hver signatur og hver forseglet nøgle navngiver sin algoritme, og signaturen dækker navnet. I dag accepterer en læser præcis ét sæt: Ed25519 med ML-DSA-87 og X25519 med ML-KEM-1024. Alt andet afvises, også rent klassiske algoritmer og sættet fra format 3.
- **Nøglerotation.** En enhed kan skifte sine nøgler og beholde sin identitet. I en boks med andre enheder tæller rotationen først, når en anden enhed har bekræftet den. Kun rotation til nye nøgler med de samme algoritmer er testet. Vi påstår ikke, at et fremtidigt skifte af algoritme vil virke uden at sætte enhederne op igen.
- **Parring.** Parring beholder den kodebaserede udveksling (SPAKE2) og tilføjer en engangsudveksling af X25519 og ML-KEM-1024. Den tilsluttende enhed viser seks ord. Du skal skrive dem på den tilbydende enhed, før den sender noget.
- **Rendezvous.** En plads ejes af en hybrid nøgle, Ed25519 med ML-DSA-87. Skrivning og sletning kræver begge signaturer. Ældre klienter og servere virker ikke med den.
- **Opdagelsesbeacons.** De bærer en symmetrisk MAC (BLAKE3 med nøgle) under en nøgle udledt af boksnøglen i stedet for en Ed25519-signatur.
- **Adgangssætninger.** Nye nøglefiler på skrivebordsmaskiner og servere bruger Argon2id med 256 MiB hukommelse og tre gennemløb. Telefoner bruger 64 MiB, som også er den laveste værdi, Varsto accepterer.
- **Afhængigheder.** `ed25519-dalek` er nu version 3 og `curve25519-dalek` version 5.1. Det løser advarslen [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Ærlige begrænsninger

- Hvis Valsorda har ret, tilfører den klassiske halvdel af hver hybrid kun lidt. Beskyttelsen hviler så på post-kvante-halvdelen: ML-KEM-1024, ML-DSA-87 og, for opdateringer, SLH-DSA.
- De post-kvantebiblioteker, vi bruger, er ikke uafhængigt auditeret: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 og `slh-dsa` 0.2.0-rc.5. To af vores kryptografiske afhængigheder er førudgivelsesversioner: `slh-dsa` 0.2.0-rc.5 og `spake2` 0.5.0-pre.0, som parring bruger.
- Varsto selv er alpha-software. Der findes ingen ekstern audit af Varsto.
- Symmetrisk kryptografi er uændret: XChaCha20-Poly1305, BLAKE3 og Argon2id.
- Nøglerotation er ikke gendannelse efter en stjålet nøgle. En tyv, der har den nuværende nøgle, kan rotere først. Midlet er at fjerne enheden. En boks med kun én enhed har ingen anden enhed til at bekræfte en rotation, så bekræftelse beskytter den ikke.
- Peer-to-peer-nøgleudvekslingen bruger et privat TLS-kodepunkt. Det er ikke en standardgruppe, og kun Varsto-enheder taler den.
- Til HTTPS-forbindelser til lagringsudbydere og til rendezvous-tjenesten tilbyder Varsto først standardhybridgruppen X25519MLKEM768. Hvis serveren ikke understøtter den, falder forbindelsen tilbage til en klassisk nøgleudveksling. Filindhold krypteres, før det forlader din enhed, men selve forbindelsen er kun så stærk, som serveren tillader.
- Ingen kan sige, hvad matematikken finder om ti år. Denne ændring mindsker, hvor meget vi afhænger af en enkelt antagelse. Den er ikke en garanti.

## Hvad du kan gøre

1. Installer den daglige build 20261208 eller en senere fra [siden med daglige builds](../daily/index.html), eller vent på den næste udgivelse med tag. Daglige builds er udviklingsbuilds og er ikke til data, du ikke har råd til at miste.
2. Opret din boks igen. Bokse i et tidligere format kan ikke læses og migreres ikke.
3. Fortæl os, hvis du finder et problem. Almindelige fejl hører hjemme på [siden med issues](https://github.com/janttsu/varsto/issues). Ved et sikkerhedsproblem skal du følge [sikkerhedspolitikken](../../docs/security-policy.html) og ikke åbne et offentligt issue.

Vi vil fortsat følge advarslen, gennemgangen af artiklerne og det, NIST anbefaler, og vi skriver igen, hvis rådet ændrer sig.
