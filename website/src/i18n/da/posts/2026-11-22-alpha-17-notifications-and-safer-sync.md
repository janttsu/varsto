---
title: Alpha.17: boksen består, de stille fejl forsvinder
date: 2026-11-22
summary: Intet nyt lagringsformat og ingen nye ord at skrive ned. Alpha.17 er udgivelsen, der forhindrer en mislykket synkronisering i at slette filer, beholder den seneste sikkerhedskopi og fortæller din telefon, når noget faktisk er galt.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. [Downloads](https://varsto.net/downloads/) tilbyder alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Du kan opdatere til denne uden ceremoni. Alpha.17 åbner en alpha.16-boks, som den er. Der er intet nyt format, intet andet sæt ord og intet, du skal oprette igen. Det, der ændrer sig, er den slags fejl, der før skete, mens du kiggede på noget andet.

Et pull, der aldrig blev færdigt, kunne stadig udgive sletninger af filer, som denne enhed ikke havde læst. Det nyeste øjebliksbillede af en sikkerhedskopi kunne blive for gammelt og tage den eneste gendannelige kopi med sig. Det første møde med en anden enhed kunne stå og se dødt ud i et kvarter. Det er de ting, denne udgivelse handler om. Den er stadig en alpha, og den er stadig ikke til data, du ikke har råd til at miste. Den lange liste står i ændringsloggen. Det, du faktisk kommer til at lægge mærke til, står herunder.

## Din telefon hører om det

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/notify-dark.webp"><img src="../assets/img/blog/notify-dark.png" alt="En bærbar sender en advarsel om for lidt plads i mappen Dokumenter til en telefon. Selve boksen bliver på computeren." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/notify.webp"><img src="../assets/img/blog/notify.png" alt="En bærbar sender en advarsel om for lidt plads i mappen Dokumenter til en telefon. Selve boksen bliver på computeren." width="640" height="320"></picture>
</figure>

En enhed kan nu give din telefon besked via ntfy, Pushover eller Telegram, når noget kræver et menneske. Tilføj en kanal under Indstillinger eller med `varsto notify`. Hver tjeneste har en kort vejledning og en testbesked, og du vælger, hvad den må sige. Mappenavne, navne på lagringspladser og enhedsnavne kan holdes ude af teksten.

De vigtige alarmer er slået til, medmindre du slår dem fra: en lagringsplads med problemer, en disk, der er ved at løbe tør for plads, færre kopier, end en lagringsregel kræver, beskadigede data, en sikkerhedskopi, der mislykkedes eller er forsinket, en anmodning, der venter på dig. Færdige sikkerhedskopier, nye filer og en daglig oversigt forbliver stille, indtil du beder om dem. Tokens ligger på enheden, i `notify.json`, og synkroniseres aldrig. Selve beskeden er ikke ende-til-ende-krypteret på vejen gennem ntfy, Pushover eller Telegram, og det er værd at vide, før du lader den nævne en mappe. En mislykket afsendelse venter og forsøges igen, også efter en genstart. Den samme alarm gentages ikke i seks timer, og en kanal får højst tyve beskeder i timen. Du kan sætte det op, mens boksen er låst.

## Et pull, der allerede har bytene

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/reuse-dark.webp"><img src="../assets/img/blog/reuse-dark.png" alt="Chiffertekstblokke bliver på den bærbare. En enkelt forbindelse bærer kun de manglende blokke til en låst sky." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/reuse.webp"><img src="../assets/img/blog/reuse.png" alt="Chiffertekstblokke bliver på den bærbare. En enkelt forbindelse bærer kun de manglende blokke til en låst sky." width="640" height="320"></picture>
</figure>

Det meste af en ændret fil var allerede her. Alpha.17 holder op med at hente de blokke igen. De uændrede stykker af en ændret fil kommer fra den forrige version på disken. En omdøbning eller en flytning kommer fra den gamle sti, eller fra papirkurven, hvis det er dér, filen endte. To kopier af den samme fil henter hver unik blok én gang. Alt, der læses lokalt, kontrolleres mod sit chunk-id, og en blok, der ikke passer, hentes alligevel.

Den anden halvdel er den enhed, der netop har skrevet filen. Den leverer hver fil, den har lagt på plads, til de andre med det samme, ikke først når dens egen synkronisering er slut, og anmodningerne fordeles mellem de peers, der faktisk har blokkene.

Første gang denne enhed møder en anden, før den anden enhed har læst dette certifikat, vises vejen som ved at oprette forbindelse og forsøges igen med det samme. En senere afvisning venter nogle sekunder og vises som utilgængelig. En enhed, der aldrig har svaret, bruger ikke længere et minut og derefter op til femten før det første rigtige forsøg. Mens den første synkronisering stadig kører, vises en mappe, der endnu ikke har nogen filer, som under hentning. Den er ikke en tom mappe, der allerede er færdig.

En peer, der svarede og derefter fejler, hviler et sekund, og hvilen fordobles, i stedet for et fast minut. En blok, som ingen andre har, spørges der om hos den peer endnu en gang. Hvis peeren genstarter, afslutter den næste synkronisering, en nyere peerpost eller en LAN-beacon hvilen i stedet for at melde hver fil som utilgængelig. Enheder, der simpelthen er væk, hviler længere, og op til otte af dem spørges samtidig, så de koster én timeout i stedet for otte.

## Hvad en fejl ikke længere må

Et pull, der mislykkes, udgiver ikke længere sletninger af filer, som denne enhed ikke har læst. Det, du har tilføjet eller redigeret her, bliver stadig sendt. Det næste pull henter de kopier, de andre enheder stadig har, før en manglende fil kan erklæres væk.

Hvis en anden enheds version vinder en konflikt, flyttes filen her først til side, når vinderen faktisk er nået frem. En vinder, der ikke kunne hentes, efterlod før stien tom, og det næste push udgav så en sletning af den. En fil, der vokser eller skrumper, mens scanningen læser den, venter til næste scanning. Den udgives ikke med en størrelse, som dens blokke ikke rummer, hvilket før fik alle andre enheder til at afvise hele mappens liste.

Pakker uden ejer slettes efter 48 timer, eller efter 24, når en lokal lagringsplads har under 10 procent ledig plads. Det var syv dage. Et push, en import eller en sikkerhedskopi, hvis kortpost aldrig blev udgivet, sletter de pakker, den lige har skrevet, og det gør en reparation også, hvis batch ikke blev forseglet. Hvis forseglingen mislykkes, efter kortposten er udgivet, bliver pakkerne, fordi kravet allerede ligger i hovedbogen. `varsto gc orphans` sletter pakker uden ejer nu, hvis du hellere vil slippe for at vente.

Opbevaringstiden for en sikkerhedskopi æder ikke længere det nyeste øjebliksbillede, bare fordi det er gammelt. En tabt kildemappe eller en enhed, der aldrig tog et nyere, fik før det øjebliksbillede til at udløbe efter planen, hvorefter dets blokke blev ryddet væk, og så var der intet tilbage at gendanne. Hvis du stopper sikkerhedskopieringen, kan det sidste øjebliksbillede stadig udløbe. Den del er uændret, og det er sådan, du siger, at du er færdig med den.

## Ure, navne og en nøgle, der overlevede enheden

To processer på samme maskine, kommandolinjen og baggrundstjenesten, kan ikke længere reservere den samme Lamport-værdi og så begge udlevere den. Reservationen holder en lås gennem læsningen, hævningen og udskiftningen.

To enheder, der skriver det samme epokenummer for boks eller mappe, holder ikke længere op med at signere, før en person vælger. Den enhed, der ser begge poster, beholder den med det største udsteder-id. `varsto device resolve-epoch` og `varsto folder resolve-epoch` tilsidesætter stadig det valg, når du vil have et andet.

På en disk, der ignorerer store og små bogstaver, får to stier, der kun adskiller sig i store/små bogstaver eller i Unicode-normalisering, forskellige lokale navne, uanset hvilken der kommer først. NFC-stavemåden vinder ved uafgjort. Derefter beholder den mindste oprindelige sti det almindelige navn, og den anden bliver ` (2)`.

At fjerne en enhed ændrer ikke i sig selv adgangskoden hos lagringsudbyderen. Det, der nu sker, er, at Varsto nægter at glemme det. `varsto status` og `varsto device list` nævner hver lagringsplads, hvis adgangsoplysninger den enhed stadig kunne bruge til at slette chiffertekst. Når du har udskiftet dem hos udbyderen, fjerner `varsto storage mark-rotated <name>` advarslen. Varsto skifter ikke hemmeligheden for dig.

## Ordene på papir og nøglerne, der før lå i en fil

`varsto recovery kit` udskriver gendannelsessættet i format 3: boksordene og gendannelsesordene. Det udskrev før teksten fra format 2, som fortalte dig, at de 24 boksord læser alt i boksen. I format 3 åbner de enhedsnavne, mappenavne og lagringshovedbogen. Indhold kræver gendannelsesordene. En udskrift, der er lavet uden dem, siger det nu med versaler i stedet for at se komplet ud. `--shares` deler begge sæt.

En delingsanmodning og en organisationsanmodning plejede at gemme deres private nøgler i en JSON-fil i klartekst. En kopi af enhedsmappen, taget mens anmodningen ventede, kunne læse dem, og når ejeren havde godkendt, åbne mappen helt uden adgangssætning. Nøglerne er nu forseglet under enhedens adgangssætning. At vise anmodningskoden kræver den, og at acceptere anmodningen kræver den igen. En anmodning, som alpha.16 efterlod i klartekst, forsegles næste gang en kommando læser den.

Logfiler får den samme behandling for den måde, en debug-printer skriver en valgfri værdi på. En linje som `password: Some("…")` blev før skåret over ved citationstegnet og efterlod hemmeligheden i resten af linjen. Adgangssætningen registreres hos renseren på alle oplåsningsveje, også når tjenesten kommer tilbage fra nøgleringen. Før kunne den tjeneste køre i dagevis uden noget registreret.

## En pause, der betyder pause

<figure class="shot">
<picture class="theme-dark"><source type="image/webp" srcset="../assets/img/blog/pause-dark.webp"><img src="../assets/img/blog/pause-dark.png" alt="En telefon på pause mellem en bærbar derhjemme og en NAS på kontoret. Begge forbindelser er markeret som afbrudt." width="640" height="320"></picture>
<picture class="theme-light"><source type="image/webp" srcset="../assets/img/blog/pause.webp"><img src="../assets/img/blog/pause.png" alt="En telefon på pause mellem en bærbar derhjemme og en NAS på kontoret. Begge forbindelser er markeret som afbrudt." width="640" height="320"></picture>
</figure>

At sætte baggrundstjenesten på pause stoppede før synkroniseringen, men lod resten af enheden være snakkesalig. Lytteren, LAN-beaconen, rendezvous, relæet og routerens portmapping stopper nu sammen med den og forbliver stoppet, til du genoptager. En pause, du selv har sat, overlever en genstart, hvilket betyder noget på en telefon, der stopper og starter tjenesten hele dagen. Den korte pause, som `varsto disk` eller en import selv tager, gemmes ikke. Den slutter, når kommandoen slutter.

Miniaturebilleder i fillisten vises igen på telefoner. Når motoren var optaget, svarede tjenesten før «intet miniaturebillede», og siden troede på det. Nu svarer den «optaget», og siden prøver igen.

Standardlagringsreglen kalder ikke længere en mappe overtrådt i en boks, der hverken har en diskpulje eller en lagringsplads i en mappe. Der er én advarsel om, at intet ligger på en disk, du selv ejer, og hvordan du tilføjer en. En regel, du har sat med vilje, og som virkelig kræver en kopi derhjemme, holdes stadig op på det. Det samme skel gælder, når en import afgør, om dens kilde må fjernes, så en mappe i den boks ikke længere venter for evigt på en kopi på en disk, du ikke har.

En kommando og baggrundstjenesten tager den samme lås til at hente, frigøre, skrive og flytte en fil, så de ikke længere ophæver hinandens ændringer i mappens tilstand. En download eller en skrivning, der mislykkes, efterlader ikke længere en `.varsto-tmp-…`- eller `.varsto-upload-…`-fil med en del af indholdet. Filer, der kommer fra en anden enhed, beholder det ændringstidspunkt, som den skrivende enhed registrerede, i stedet for at blive stemplet med det tidspunkt, de blev hentet. Værktøjer, der stoler på datoen, en build, et fotobibliotek, en anden sikkerhedskopi, holder op med at se hver hentet fil som ny.

## En fjernet enhed forbliver fjernet

En fjernet enheds mappeposter, tildelinger og escrow tæller kun op til det første sekvensnummer, den efterlod tomt. Den kan ikke senere komme tilbage og fylde det hul med en tilbagedateret post. Et medlem af en anden boks anvender en fjernelse, det læser fra mappens epoke. En mappe, som den, der fjernede, ikke kunne skifte nøgle på, får nye nøgler ved næste synkronisering hos en ejer, der stadig har nøglen. Det, den fjernede enhed allerede har på sin egen disk, beholder den. Det har altid været sådan, og det er det stadig.

Tilslutning læser organisationens manifest og tager boksens epoker og tilbagekaldelser kun fra dens administratorer. En tilbagekaldelse, skrevet af et almindeligt medlem af listen, åbner ikke længere boksen for en enhed, der tilsluttes.

Aktivitetsloggens linje «har ingen nøgle» har den samme knap som mappens række, så en telefon kan bede om adgang fra den linje i stedet for at lede efter mappen. restic-spejlet og de mapper, der er knyttet under det, oprettes, så kun denne bruger kan læse dem.

## Navnet på ikonet

Applikations-id'erne er nu `net.varsto.app` på Android og macOS, `net.varsto.app.ios` på iOS og `net.varsto.app.alpha` til den usignerede macOS-build. En app, der allerede er installeret, beholder sit tidligere id, og dens boks flyttes ikke, før du installerer den igen. At installere den nye pakke ved siden af den gamle erstatter den ikke.

## Hvis du er på alpha.16

Opdater, når du vil. De to versioner kan dele en boks, mens du gør det. Intet i denne udgivelse beder dig om at nulstille, udskrive et nyt sæt eller afinstallere en Android-build, der allerede er den udgivelsessignerede fra alpha.16. Hvis en delingsanmodning eller en organisationsanmodning stadig ligger i en klartekstfil fra alpha.16, bliver den forseglet af den næste kommando, der læser den. Det er stadig en alpha.
