---
title: Alpha.18: format 4, den kvantsäkra kedjan och brev till vem som helst
date: 2026-12-12
summary: Ett nytt postformat med större kvantsäkra nycklar, signerade uppdateringar som kräver två signaturer, hybridanslutningar mellan enheter, nyckelrotation, brev till vilken Varsto-användare som helst, delning av lagringsplatser mellan enheter och ett nytt mötespunktsprotokoll. Valv från alpha.17 och äldre kan inte läsas, så du skapar ett nytt valv.
---
Det här är versionen där du måste läsa nästa avsnitt innan du uppdaterar. Alpha.18 skriver poster i ett nytt format, format 4, och kan inte läsa det som tidigare alfaversioner skrev. Det finns ingen migrering. Ändringarna bakom detta är de som vi beskrev i [vårt inlägg från den 8 december](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html): samma arbete, nu i en taggad version.

## Innan du uppdaterar

- **Ett valv som skapats med alpha.17 eller äldre kan inte öppnas.** Skapa ett nytt valv (`varsto reset --yes`, sedan `varsto init`), lägg till dina mappar igen och parkoppla dina enheter igen. Filerna på dina lagringsplatser berörs inte, och du behöver inte radera eller hämta något för hand. Det finns helt enkelt ingen uppgraderingsväg i en alfa. Det här är fortfarande ingen version för data du inte har råd att förlora.
- **Klienter i alpha.17 och äldre kan inte tala med den nya mötespunktstjänsten**, och alpha.18 kan inte använda en gammal mötespunktsserver. Mötespunktsprotokollet är nu version 3. Om du kör din egen mötespunktsserver ska du uppdatera den tillsammans med klienterna.
- **Uppdateringar kräver två signaturer.** En version eller en daglig fil som bara har en av de två avvisas.
- **Den gamla uppdateraren kan installera den här versionen åt dig.** I Windows kontrollerar en kopia som installerats med installationsprogrammet en gång om dagen om det finns en ny version och installerar den tyst, om du inte har stängt av det. Det gör alpha.17 också, och den ser alpha.18 som en vanlig uppdatering. När den har installerats hittar den nya versionen ett valv från alpha.17, avvisar det med ett meddelande och förblir låst. Dina filer och valvet på disken berörs inte, men du måste skapa ett nytt valv innan något synkroniseras. Om du inte är redo för det ska du köra `varsto config auto-update off` (eller avmarkera den dagliga kontrollen i Inställningar) innan alpha.18 når dig. På andra system uppdaterar du för hand, och ingenting ändras förrän du gör det.

Om du ändå öppnar ett gammalt valv med alpha.18 får du ett tydligt meddelande i stället för ett fel per post. Det kräver ingen lösenfras och ändrar ingenting. Kommandoraden, `varsto join`, bakgrundstjänsten, gränssnittet, systemfältet och macOS menyrad säger alla samma sak, och gränssnittet erbjuder en knapp för att börja om. Tjänsten fortsätter att köra, låst, och lämnar det gamla valvets mappkopior ifred.

## Format 4

Signerade poster bär två signaturer, Ed25519 och ML-DSA-87, och båda måste verifieras. Nycklar förseglas till enheter med X25519 och ML-KEM-1024. Tidigare alfaversioner använde de mindre uppsättningarna, ML-DSA-65 och ML-KEM-768. Format 4 går över till de största, vilket är vad rådet efter gitterartiklarna rekommenderade. Varje signatur och varje förseglad nyckel anger sin algoritm, och namnet omfattas av signaturen. En läsare godtar exakt en uppsättning. En enbart klassisk signatur, en post i format 3 och alla nycklar, signaturer och chiffertexter med de gamla storlekarna avvisas.

Lagringslayoutens nummer är fortfarande 3. Postformatet är 4. `varsto status` anger nu båda: `storage layout 3 records format 4`. Nya nyckelfiler använder Argon2id med 256 MiB minne på datorer och servrar. Telefoner och befintliga filer behåller golvet på 64 MiB. [Formatanteckningarna](../../docs/alpha-0-format.html) har detaljerna.

## Uppdateringar som kräver två signaturer

Varje version och varje daglig kontrollsummelista signeras två gånger: med Ed25519 (minisign) och med SLH-DSA-SHAKE-256s, ett hashbaserat schema som inte beror på elliptiska kurvor eller gitter. `varsto update` installerar ingenting om inte båda kan verifieras mot nycklar som är inbyggda i programmet, och Android-appens uppdaterare gör detsamma. Versioner och dagliga byggen har separata nycklar. Ett bygge som är äldre än alpha.18 kontrollerar bara Ed25519-signaturen, så steget från ett sådant bygge till det här skyddas av en enda signatur.

## Enhet till enhet

Enheter talar med varandra bara med ett hybrid nyckelutbyte med X25519 och ML-KEM-1024. Det finns ingen reservväg till ett klassiskt utbyte: en enhet som inte klarar det ansluter inte. Varje anslutning binds dessutom till enheternas hybridnycklar, så en stulen certifikatnyckel räcker inte ensam. Nyckelutbytet använder en privat TLS-kodpunkt, så bara Varsto-enheter talar det.

Anslutningar till lagringsplatser och till mötespunktstjänsten är annorlunda. Varsto erbjuder först standardgruppen X25519MLKEM768 och faller tillbaka på ett klassiskt utbyte om servern inte klarar den. Filernas innehåll krypteras innan det lämnar din enhet, men den anslutningen är bara så stark som servern tillåter.

Parkopplingen behåller det kodbaserade utbytet (SPAKE2) och lägger till ett engångsutbyte med X25519 och ML-KEM-1024, så en inspelad parkoppling plus koden öppnar inte längre något. Den anslutande enheten visar sex ord som omfattar dess namn och nycklar. Du skriver in dem på den enhet som erbjuder parkopplingen, och den skickar ingenting förrän de stämmer. `varsto pair offer --yes` är borta av det skälet.

En enhet kan nu byta sina nycklar utan att byta identitet (`varsto device rotate-keys --yes`). En ny post, signerad med både den nya och den gamla nyckeln, bär de nya nycklarna. De andra enheterna följer kedjan, och historik som signerats med den gamla nyckeln verifieras fortfarande. I ett valv med andra enheter räknas rotationen först när en annan enhet har godkänt den. Rotation är ingen återhämtning från en stulen nyckel, eftersom en tjuv som har den aktuella nyckeln kan rotera först. Botemedlet är att ta bort enheten.

## Brev till vilken Varsto-användare som helst

Hittills kunde ett brev bara gå till dina egna enheter eller till någon som delar en mapp med dig. I alpha.18 ger du en person en kontaktkod (`varsto contact card`) och ni skriver till varandra via den mötespunktsserver som anges i koden. Inget delat valv, ingen delad mapp och ingen delad lagringsplats behövs. Servern håller breven bara i minnet, och avsändaren lägger fram ett brev på nytt tills ett signerat kvitto kommer tillbaka.

En kontakt är overifierad tills du har jämfört sex ord med personen. Det första meddelandet från en okänd person väntar i en karantän på högst 20 tills du godkänner det, och du kan välja vem som får skriva till dig med `varsto letter policy contacts|quarantine|nobody`. Ett brev är ren text eller en liten formaterad delmängd, som mottagaren sanerar på nytt: skript, händelsehanterare, bilder och osäkra länkar tas bort. På en telefon har Brev nu en egen plats i det nedre fältet med antalet olästa.

## Att ge en lagringsplats till en annan enhet

En S3-lagringsplats kan nu lämnas över till en annan enhet i valvet utan att uppgifterna skrivs in igen. Vilken sida som helst kan börja: en enhet utan lagringsplatsen ber om den (`varsto storage request`), eller så erbjuder den enhet som har den den (`varsto storage share`). Förfrågan bär en engångsnyckel och sex ord som den frågande enheten visar. Den enhet som har uppgifterna skickar dem först när dess person har skrivit in de sex orden, och den får aldrig se de förväntade orden själv, så att godkänna betyder att jämföra, inte att klicka sig förbi. En förfrågan gäller i 30 minuter som standard och ett medgivande fungerar en gång. Bara S3-lagringsplatser kan ges bort. När en enhet har tagits bort markerar varje kvarvarande enhet de av sina lagringsplatser som har uppgifter, eftersom den borttagna enheten kan ha haft uppgifter som bara en annan enhet kände till. Byt ut dem hos leverantören och tryck sedan på "I have replaced them".

## Dagliga byggen, också på telefonen

Android-appen kan uppdatera sig själv. Under Inställningar, Uppdateringar väljer du **Release** eller **Daily**, kontrollerar nu och installerar. Appen hämtar paketet på ett nätverk utan datagräns, kontrollerar den signerade listan, paketnamnet, versionen och signeringscertifikatet, väntar tills en pågående synkronisering är klar och låter systemets installerare sköta resten. Linux arm64 har nu också dagliga byggen, för appen och för mötespunktsservern. Dagliga byggen är utvecklingsbyggen. De är signerade, men de är inte till för data du inte har råd att förlora.

## Mötespunktsprotokoll 3

Varje uppslagning, radering och anspråk anger nu vilken sorts plats det avser. Tidigare kunde en plats av ett slag under en tagg dölja eller ersätta en annan: en introduktion som skrevs under ett kontaktkorts tagg kunde dölja kortet och erbjuda ett förfalskat kort för bekräftelse. Servern håller kort, brev och enhetsplatser isär, ordnar allt efter ankomst i stället för efter den tid en klient uppger, och delar varje pool efter klientadress och nätverk, så att några få adresser inte kan hålla alla platser. En plats ägs av en hybridnyckel, Ed25519 och ML-DSA-87, och skrivning eller radering kräver båda signaturerna. Upptäcktssignaler använder en nyckelad MAC i stället för en Ed25519-signatur. Detta är inte kompatibelt med äldre klienter eller servrar.

## Synkronisering, telefoner och resten

Ändringsloggen har den långa listan. Det du kommer att märka:

- En enhet som inte når någon lagringsplats kan synkronisera peer-to-peer via en full enhet i valvet, och laddar upp sina egna ändringar när en lagringsplats svarar igen.
- Telefoner håller filnamn och ändringar synkroniserade på vilket nätverk som helst och följer varje mapps inställning för block (bara Wi-Fi som standard). Ett nätverksvillkor för en mapp kan lista de Wi-Fi-nätverk som ska användas eller undvikas.
- En telefon kan köa en YouTube- eller torrentimport åt en dator i valvet. `varsto import gopro` kopierar en GoPro-kamera över dess eget Wi-Fi och hoppar över filer du redan har.
- Långa synkroniseringar släpper in andra förfrågningar mellan filerna, så att telefonens kameraöverföring och knapparna inte längre väntar med "Varsto is busy". Tömning av en lagringsplats hämtar så lite som möjligt.
- Sidor visar sina senaste data medan en synkronisering håller motorn, och loggarna kan delas på Android även om Varsto hänger sig.
- Varsto är nu öppen källkod under AGPL version 3 enbart, som vi skrev den 30 november. Versioner till och med alpha.17 behåller den licens de gavs ut under.

## Ärliga gränser

- Ingenting här har granskats oberoende, varken Varsto eller biblioteken det använder. `slh-dsa` och `spake2` är förhandsversioner. Paketet `ml-kem` byggs utan sin funktion `zeroize`, så hemligt nyckelmaterial rensas inte ur minnet när det släpps.
- Handskakningen mellan enheter med ML-KEM-1024 är skriven i Rust ovanpå rustls med en privat kodpunkt. Den har inte verifierats oberoende.
- HTTPS till lagringsplatser och mötespunktstjänsten har en klassisk reservväg. Hybridhandskakningen mot Cloudflare R2 har inte kontrollerats mot den verkliga slutpunkten.
- Upptäcktsnyckeln delas av hela valvet, inte per enhet. `letterbox.json` lagras som vanlig text medan valvet är låst.
- Om läsningen av NSA:s rådgivning i vårt tidigare inlägg stämmer tillför den klassiska halvan av varje hybrid inte mycket, och skyddet vilar på den kvantsäkra halvan. Ingen kan säga vad matematiken hittar om tio år.
- Nyckelrotation är bara testad för nya nycklar med samma algoritmer. Vi påstår inte att en framtida algoritmändring fungerar utan att enheterna sätts upp på nytt.

## Vad du kan göra

1. Bestäm om du ska stänga av automatiska uppdateringar på Windows-datorer som fortfarande har ett valv från alpha.17, som beskrivs ovan.
2. Installera alpha.18 från [nedladdningssidan](https://varsto.net/downloads/) och skapa ett nytt valv.
3. Parkoppla dina enheter igen och uppdatera din egen mötespunktsserver om du kör en.
4. Berätta för oss om du hittar ett problem. Vanliga fel hör hemma på [issues-sidan](https://github.com/janttsu/varsto/issues). För säkerhetsproblem, följ [säkerhetspolicyn](../../docs/security-policy.html) och öppna inte ett offentligt ärende.
