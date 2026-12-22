---
title: Alpha.17: boksen består, de stille fejl forsvinder
date: 2026-11-22
summary: Intet nyt lagringsformat og ingen nye ord at skrive ned. Alpha.17 er den udgivelse, der forhindrer en mislykket synkronisering i at slette filer, bevarer den seneste sikkerhedskopi og giver din telefon besked, når noget faktisk er galt.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. Under [Downloads](https://varsto.net/downloads/) ligger alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Denne udgivelse kan du opdatere til uden videre. Alpha.17 åbner en alpha.16-boks, som den er. Der er ikke noget nyt format, ikke noget ekstra sæt ord og ikke noget, du skal oprette igen. Det, der ændrer sig, er den slags fejl, der før skete, mens du kiggede på noget andet.

En hentning (pull), der aldrig blev færdig, kunne alligevel sende sletninger af filer, som denne enhed ikke havde læst. Det nyeste øjebliksbillede i en sikkerhedskopi kunne blive for gammelt og tage den eneste kopi, der kunne gendannes, med sig. Det første møde med en anden enhed kunne se dødt ud i et kvarter. Det er den slags, denne udgivelse retter. Den er stadig en alfaversion, og den er stadig ikke til data, du ikke har råd til at miste. Den lange liste står i ændringsloggen. Herunder står det, du faktisk kommer til at lægge mærke til.

## Din telefon får besked

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/notify-dark.webp"><img src="../assets/img/blog/notify-dark.png" alt="En bærbar sender en advarsel om for lidt plads i mappen Dokumenter til en telefon. Selve boksen bliver på computeren." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/notify.webp"><img src="../assets/img/blog/notify.png" alt="En bærbar sender en advarsel om for lidt plads i mappen Dokumenter til en telefon. Selve boksen bliver på computeren." width="640" height="320"></picture>
</figure>

En enhed kan nu give din telefon besked via ntfy, Pushover eller Telegram, når noget kræver, at et menneske tager stilling. Tilføj en kanal under Indstillinger eller med `varsto notify`. Til hver tjeneste er der en kort vejledning og en testbesked, og du vælger, hvad beskederne må indeholde. Navne på mapper, lagringspladser og enheder kan udelades af teksten.

De vigtige advarsler er slået til, medmindre du slår dem fra: en lagringsplads med problemer, en disk, der er ved at løbe tør for plads, færre kopier, end en lagringsregel kræver, beskadigede data, en sikkerhedskopi, der er mislykket eller forsinket, og en anmodning, der venter på dig. Færdige sikkerhedskopier, nye filer og en daglig oversigt får du kun besked om, hvis du beder om det. Tokens ligger på enheden i `notify.json` og synkroniseres aldrig. Selve beskeden er ikke ende-til-ende-krypteret på vejen gennem ntfy, Pushover eller Telegram, og det er værd at vide, før du lader den nævne en mappe. En besked, der ikke kunne sendes, venter og sendes igen, også efter en genstart. Den samme advarsel gentages ikke inden for seks timer, og en kanal får højst tyve beskeder i timen. Du kan sætte det hele op, mens boksen er låst.

## En hentning, der allerede har dataene

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/reuse-dark.webp"><img src="../assets/img/blog/reuse-dark.png" alt="Chiffertekstblokke bliver på den bærbare. En enkelt forbindelse bærer kun de manglende blokke til en låst sky." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/reuse.webp"><img src="../assets/img/blog/reuse.png" alt="Chiffertekstblokke bliver på den bærbare. En enkelt forbindelse bærer kun de manglende blokke til en låst sky." width="640" height="320"></picture>
</figure>

Det meste af en ændret fil lå her allerede. Alpha.17 henter ikke længere de blokke en gang til. De uændrede dele af en ændret fil tages fra den forrige version på disken. En fil, der er omdøbt eller flyttet, tages fra den gamle sti eller fra papirkurven, hvis det er dér, den er endt. Er der to kopier af den samme fil, hentes hver unik blok kun én gang. Alt, der læses lokalt, kontrolleres mod sit bid-id, og en blok, der ikke passer, hentes alligevel.

Den anden halvdel handler om den enhed, der lige har gemt filen. Den stiller hver fil, den har lagt på plads, til rådighed for de andre med det samme og ikke først, når dens egen synkronisering er slut. Anmodningerne fordeles mellem de peers, der faktisk har blokkene.

Første gang denne enhed møder en anden, før den anden enhed har læst denne enheds certifikat, vises forbindelsen som »opretter forbindelse«, og der forsøges igen med det samme. Efter en senere afvisning ventes der nogle sekunder, og forbindelsen vises som »kan ikke nås«. En enhed, der aldrig har svaret, koster ikke længere et minut og derefter op til femten før det første rigtige forsøg. Mens den første synkronisering stadig kører, vises en mappe, der endnu ikke har nogen filer, som »henter«. Den vises ikke som en tom mappe, der allerede er færdig.

En peer, der har svaret og derefter fejler, hviler et sekund, og hviletiden fordobles, i stedet for et fast minut. En blok, som ingen andre har, bliver den peer spurgt om en gang til. Hvis peeren genstarter, slutter hviletiden ved den næste synkronisering, en nyere peerpost eller et LAN-beacon, i stedet for at hver fil meldes som utilgængelig. Enheder, der helt er væk, hviler længere, og op til otte af dem spørges samtidig, så de koster én timeout i stedet for otte.

## Hvad en fejl ikke længere får lov til

En hentning, der mislykkes, sender ikke længere sletninger af filer, som denne enhed ikke har læst. Det, du har tilføjet eller redigeret her, bliver stadig sendt. Den næste hentning henter de kopier, som de andre enheder stadig har, før en manglende fil kan erklæres for slettet.

Hvis en anden enheds version vinder en konflikt, flyttes filen her først til side, når vinderen faktisk er kommet frem. Tidligere efterlod en vinder, der ikke kunne hentes, stien tom, og den næste afsendelse (push) sendte så en sletning af den. En fil, der vokser eller skrumper, mens scanningen læser den, venter til næste scanning. Den sendes ikke med en størrelse, der ikke svarer til dens blokke. Tidligere fik det alle andre enheder til at afvise hele mappens liste.

Pakker, som ingen har gjort krav på, slettes efter 48 timer, eller efter 24, når en lokal lagringsplads har under 10 % ledig plads. Før var det syv dage. En afsendelse, en import eller en sikkerhedskopi, hvis kortpost aldrig blev sendt, sletter de pakker, den lige har skrevet, og det samme gør en reparation, hvis batch ikke blev forseglet. Hvis forseglingen mislykkes, efter at kortposten er sendt, bliver pakkerne liggende, fordi kravet allerede står i hovedbogen. `varsto gc orphans` sletter med det samme pakker, som ingen har gjort krav på, hvis du ikke vil vente.

Det nyeste øjebliksbillede i en sikkerhedskopi slettes ikke længere efter opbevaringstiden, bare fordi det er gammelt. Før kunne en forsvundet kildemappe eller en enhed, der aldrig tog et nyere øjebliksbillede, få det til at udløbe efter planen. Derefter blev dets blokke ryddet væk, og så var der ikke noget tilbage at gendanne. Hvis du stopper sikkerhedskopieringen, kan det sidste øjebliksbillede stadig udløbe. Den del er uændret, og det er sådan, du viser, at du er færdig med den.

## Ure, navne og en nøgle, der overlevede enheden

To processer på samme maskine, kommandolinjen og baggrundstjenesten, kan ikke længere reservere den samme Lamport-værdi og derefter begge udlevere den. Reservationen holder en lås, mens værdien læses, hæves og erstattes.

To enheder, der skriver det samme epokenummer for en boks eller en mappe, holder ikke længere op med at signere, indtil et menneske vælger. Den enhed, der ser begge poster, beholder den med det højeste udsteder-id. Med `varsto device resolve-epoch` og `varsto folder resolve-epoch` kan du stadig træffe et andet valg.

På en disk, der ikke skelner mellem store og små bogstaver, får to stier, der kun adskiller sig ved store og små bogstaver eller ved Unicode-normalisering, forskellige lokale navne, uanset hvilken der kommer først. Står de lige, vinder NFC-stavemåden. Derefter beholder den mindste oprindelige sti det almindelige navn, og den anden får tilføjet ` (2)`.

Når du fjerner en enhed, ændres adgangskoden hos lagringsudbyderen ikke af sig selv. Det nye er, at Varsto ikke lader dig glemme det. `varsto status` og `varsto device list` viser alle de lagringspladser, hvis adgangsoplysninger den fjernede enhed stadig kunne bruge til at slette chiffertekst. Når du har udskiftet dem hos udbyderen, fjerner `varsto storage mark-rotated <name>` advarslen. Varsto udskifter ikke hemmeligheden for dig.

## Ordene på papir og nøglerne, der før lå i en fil

`varsto recovery kit` udskriver gendannelsessættet i format 3: boksordene og gendannelsesordene. Før udskrev kommandoen teksten fra format 2, hvor der stod, at de 24 boksord giver adgang til alt i boksen. I format 3 åbner de enhedsnavne, mappenavne og lagringshovedbogen. Indholdet kræver gendannelsesordene. En udskrift, der er lavet uden dem, siger det nu med store bogstaver i stedet for at se komplet ud. `--shares` opdeler begge sæt i andele.

Tidligere gemte en delingsanmodning og en organisationsanmodning deres private nøgler i en JSON-fil i klartekst. Med en kopi af enhedsmappen, taget mens anmodningen ventede, kunne man læse dem og, når ejeren havde godkendt, åbne mappen helt uden adgangssætning. Nu er nøglerne forseglet med enhedens adgangssætning. Den skal bruges for at vise anmodningskoden og igen for at acceptere anmodningen. En anmodning, som alpha.16 efterlod i klartekst, bliver forseglet, næste gang en kommando læser den.

Logfilerne får samme behandling, når det gælder den måde, en debug-udskrift skriver en valgfri værdi på. En linje som `password: Some("…")` blev før skåret over ved anførselstegnet, så hemmeligheden blev stående i resten af linjen. Adgangssætningen registreres hos rensefunktionen, uanset hvordan der låses op, også når tjenesten låser op igen via nøgleringen. Før kunne den tjeneste køre i dagevis, uden at noget var registreret.

## En pause, der betyder pause

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/pause-dark.webp"><img src="../assets/img/blog/pause-dark.png" alt="En telefon på pause mellem en bærbar derhjemme og en NAS på kontoret. Begge forbindelser er markeret som afbrudt." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/pause.webp"><img src="../assets/img/blog/pause.png" alt="En telefon på pause mellem en bærbar derhjemme og en NAS på kontoret. Begge forbindelser er markeret som afbrudt." width="640" height="320"></picture>
</figure>

Tidligere stoppede synkroniseringen, når baggrundstjenesten blev sat på pause, mens resten af enheden blev ved med at snakke. Nu stopper lytteren, LAN-beaconet, rendezvous, relæet og portmappingen i routeren også, og de er stoppet, indtil du genoptager. En pause, du selv har sat, overlever en genstart, og det betyder noget på en telefon, der stopper og starter tjenesten hele dagen. Den korte pause, som `varsto disk` eller en import holder for sin egen skyld, gemmes ikke. Den slutter, når kommandoen slutter.

Miniaturebilleder i fillisten vises igen på telefoner. Tidligere svarede tjenesten »intet miniaturebillede«, når motoren var optaget, og siden troede på det. Nu svarer den »optaget«, og siden prøver igen.

Med standardlagringsreglen vises en mappe ikke længere som »ikke opfyldt« i en boks, der hverken har en diskpulje eller en mappelagringsplads. I stedet kommer der én advarsel om, at der ikke ligger noget på en disk, du selv ejer, og om, hvordan du tilføjer en. En regel, du selv har sat, og som virkelig kræver en kopi derhjemme, gælder stadig fuldt ud. Samme skel gælder, når en import afgør, om kilden må fjernes, så en mappe i sådan en boks ikke længere venter for evigt på en kopi på en disk, du ikke har.

En kommando og baggrundstjenesten bruger den samme lås, når en fil hentes, frigøres, skrives eller flyttes, så de ikke længere ophæver hinandens ændringer af mappens tilstand. En download eller en skrivning, der mislykkes, efterlader ikke længere en `.varsto-tmp-…`- eller `.varsto-upload-…`-fil med en del af indholdet. Filer, der kommer fra en anden enhed, beholder det ændringstidspunkt, som den enhed, der skrev dem, registrerede, i stedet for at få det tidspunkt, de blev hentet. Værktøjer, der stoler på datoen, for eksempel et byggesystem, et fotobibliotek eller et andet sikkerhedskopieringsprogram, ser ikke længere hver hentet fil som ny.

## En fjernet enhed er og bliver fjernet

En fjernet enheds mappeposter, tildelinger og gendannelsesdepot tæller kun frem til det første sekvensnummer, den efterlod tomt. Den kan ikke komme tilbage senere og fylde hullet med en tilbagedateret post. Et medlem af en anden boks overtager en fjernelse, som det læser i mappens epoke. En mappe, som den, der fjernede enheden, ikke kunne skifte nøgle på, får ny nøgle ved næste synkronisering hos en ejer, der stadig har nøglen. Det, den fjernede enhed allerede har på sin egen disk, beholder den. Sådan har det altid været, og sådan er det stadig.

Når en enhed sluttes til en organisation, læser den organisationens manifest og tager kun boksepoker og tilbagekaldelser fra organisationens administratorer. En tilbagekaldelse, der er skrevet af et almindeligt medlem på medlemslisten, åbner ikke længere boksen for en enhed, der er ved at blive tilsluttet.

Linjen »har ingen nøgle« i aktivitetsloggen har samme knap som mappens række, så en telefon kan bede om adgang direkte fra linjen i stedet for at skulle finde mappen. Restic-spejlet og de mapper, der er tilknyttet under det, oprettes, så kun denne bruger kan læse dem.

## Navnet på ikonet

Applikations-id'erne er nu `net.varsto.app` på Android og macOS, `net.varsto.app.ios` på iOS og `net.varsto.app.alpha` for den usignerede macOS-build. En app, der allerede er installeret, beholder sit tidligere id, og dens boks flyttes ikke, før du installerer appen igen. Hvis du installerer den nye pakke ved siden af den gamle, erstatter den ikke den gamle.

## Hvis du bruger alpha.16

Opdater, når det passer dig. De to versioner kan dele en boks imens. Denne udgivelse kræver ikke, at du nulstiller, udskriver et nyt gendannelsessæt eller afinstallerer en Android-build, der allerede er den udgivelsessignerede fra alpha.16. Hvis en delingsanmodning eller en organisationsanmodning stadig ligger i en klartekstfil fra alpha.16, bliver den forseglet af den næste kommando, der læser den. Det er stadig en alfaversion.
