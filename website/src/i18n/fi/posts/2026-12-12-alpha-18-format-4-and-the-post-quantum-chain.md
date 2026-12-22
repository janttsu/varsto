---
title: Alpha.18: formaatti 4, kvanttiturvallinen ketju ja kirjeet kenelle tahansa
date: 2026-12-12
summary: Uusi tietueformaatti suuremmilla kvanttiturvallisilla avaimilla, päivitykset jotka vaativat kaksi allekirjoitusta, hybridiyhteydet laitteiden välillä, avainten uusiminen, kirjeet kenelle tahansa Varsto-käyttäjälle, tallennuspaikan jakaminen laitteiden kesken ja uusi kohtaamispaikan protokolla. Alpha.17:n ja vanhempien holveja ei voi lukea, joten luot uuden holvin.
---
Tämä on julkaisu, jonka kohdan "Ennen päivitystä" sinun pitää lukea ennen kuin päivität. Alpha.18 kirjoittaa tietueet uudessa formaatissa, formaatissa 4, eikä se pysty lukemaan aiempien alphojen kirjoittamaa. Siirtoa ei ole. Taustalla olevat muutokset ovat ne, jotka kuvasimme [8. joulukuuta julkaistussa kirjoituksessamme](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html): sama työ, nyt versiomerkityssä julkaisussa.

## Ennen päivitystä

- **Alpha.17:n tai vanhemman tekemää holvia ei voi avata.** Luo uusi holvi (`varsto reset --yes`, sitten `varsto init`), lisää kansiosi uudelleen ja muodosta laiteparit uudelleen. Tallennuspaikoissasi olevia tiedostoja ei kosketa, eikä sinun tarvitse poistaa tai ladata mitään käsin. Alphassa ei yksinkertaisesti ole päivityspolkua. Tämä ei silti ole versio datalle, jota et voi menettää.
- **Alpha.17:n ja vanhemmat asiakkaat eivät voi puhua uuden kohtaamispaikkapalvelun kanssa**, eikä alpha.18 voi käyttää vanhaa kohtaamispaikkapalvelinta. Kohtaamispaikan protokolla on nyt versio 3. Jos ylläpidät omaa kohtaamispaikkapalvelinta, päivitä se asiakkaiden kanssa yhtä aikaa.
- **Päivitykset vaativat kaksi allekirjoitusta.** Julkaisu tai päivittäinen tiedosto, jossa on vain toinen kahdesta, hylätään.
- **Vanha päivittäjä saattaa asentaa tämän version puolestasi.** Windowsissa asennusohjelmalla asennettu kopio tarkistaa uuden version kerran päivässä ja asentaa sen hiljaa, ellet ole kytkenyt sitä pois. Alpha.17 tekee näin myös, ja se näkee alpha.18:n tavallisena päivityksenä. Asennuksen jälkeen uusi versio löytää alpha.17:n holvin, hylkää sen viestillä ja pysyy lukittuna. Tiedostoihisi ja levyllä olevaan holviin ei kosketa, mutta sinun on luotava uusi holvi ennen kuin mikään synkronoituu. Jos et ole valmis siihen, aja `varsto config auto-update off` (tai poista päivittäinen tarkistus Asetuksista) ennen kuin alpha.18 ehtii luoksesi. Muualla päivität käsin, eikä mikään muutu ennen kuin teet sen.

Jos avaat vanhan holvin alpha.18:lla silti, saat yhden selkeän viestin virheen sijaan jokaisesta tietueesta. Se ei tarvitse salasanalausetta eikä muuta mitään. Komentorivi, `varsto join`, taustapalvelu, käyttöliittymä, ilmaisinalueen kuvake ja macOS:n valikkorivi kertovat kaikki saman asian, ja käyttöliittymä tarjoaa painikkeen, jolla aloitat alusta. Palvelu jää käyntiin lukittuna ja jättää vanhan holvin kansiokopiot rauhaan.

## Formaatti 4

Allekirjoitetuissa tietueissa on kaksi allekirjoitusta, Ed25519 ja ML-DSA-87, ja molemmat on todennettava. Avaimet sinetöidään laitteille X25519:llä ja ML-KEM-1024:llä. Aiemmat alphat käyttivät pienempiä joukkoja, ML-DSA-65:tä ja ML-KEM-768:aa. Formaatti 4 siirtyy suurimpiin, mitä hilapaperien jälkeinen neuvo suositteli. Jokainen allekirjoitus ja sinetöity avain nimeää algoritminsa, ja allekirjoitus kattaa nimen. Lukija hyväksyy täsmälleen yhden joukon. Pelkästään klassinen allekirjoitus, formaatin 3 tietue sekä kaikki vanhan kokoiset avaimet, allekirjoitukset ja salatekstit hylätään.

Tallennusrakenteen numero pysyy 3:na. Tietueformaatti on 4. `varsto status` kertoo nyt molemmat: `storage layout 3 records format 4`. Uudet avaintiedostot käyttävät Argon2id:tä 256 MiB:n muistilla tietokoneilla ja palvelimilla. Puhelimet ja olemassa olevat tiedostot pitävät 64 MiB:n alarajan. [Formaattimuistiinpanoissa](../../docs/alpha-0-format.html) on yksityiskohdat.

## Päivitykset, jotka vaativat kaksi allekirjoitusta

Jokainen julkaisun ja päivittäisen tarkistussummaluettelon allekirjoitetaan kahdesti: Ed25519:llä (minisign) ja SLH-DSA-SHAKE-256s:llä, tiivistepohjaisella menetelmällä, joka ei nojaa elliptisiin käyriin eikä hiloihin. `varsto update` ei asenna mitään, ellei molempia voida todentaa ohjelmaan sisäänrakennetuilla avaimilla, ja Android-sovelluksen päivittäjä tekee saman. Julkaisu- ja päivittäisavaimet ovat erilliset. Alpha.18:aa vanhempi versio tarkistaa vain Ed25519-allekirjoituksen, joten siirtymää sellaisesta versiosta tähän suojaa yksi allekirjoitus.

## Laitteesta laitteeseen

Laitteet puhuvat keskenään vain hybridiavaimenvaihdolla X25519 ja ML-KEM-1024. Paluuta klassiseen avaimenvaihtoon ei ole: laite, joka ei siihen pysty, ei yhdistä. Lisäksi jokainen yhteys sidotaan laitteiden hybridiavaimiin, joten varastettu varmenneavain ei yksin riitä. Avaimenvaihto käyttää yksityistä TLS-koodipistettä, joten vain Varston laitteet puhuvat sitä.

Yhteydet tallennuspaikkoihin ja kohtaamispaikkapalveluun ovat erilaisia. Varsto tarjoaa ensin standardia X25519MLKEM768:aa ja palaa klassiseen avaimenvaihtoon, jos palvelin ei siihen pysty. Tiedostojen sisältö salataan ennen kuin se poistuu laitteeltasi, mutta itse yhteys on vain niin vahva kuin palvelin sallii.

Laiteparin muodostus säilyttää koodiin perustuvan avaintenvaihdon (SPAKE2) ja lisää kertaluonteisen X25519:n ja ML-KEM-1024:n avaintenvaihdon, joten tallennettu laiteparin muodostus yhdessä koodin kanssa ei enää avaa mitään. Liittyvä laite näyttää kuusi sanaa, jotka kattavat sen nimen ja avaimet. Kirjoitat ne tarjoavalla laitteella, eikä se lähetä mitään ennen kuin ne täsmäävät. `varsto pair offer --yes` on poistettu siksi.

Laite voi nyt uusia avaimensa muuttamatta identiteettiään (`varsto device rotate-keys --yes`). Uusi tietue, jonka allekirjoittavat uusi ja vanha avain, kantaa uudet avaimet. Muut laitteet seuraavat ketjua, ja vanhan avaimen alla allekirjoitettu historia todentuu yhä. Holvissa, jossa on muita laitteita, uusiminen lasketaan vasta, kun toinen laite on vahvistanut sen. Uusiminen ei ole palautumista varastetusta avaimesta, koska varas, jolla on nykyinen avain, voi uusia avaimet ensin. Korjaus on poistaa laite.

## Kirjeet kenelle tahansa Varsto-käyttäjälle

Tähän asti kirje saattoi mennä vain omille laitteillesi tai jollekulle, joka jakaa kanssasi kansion. Alpha.18:ssa annat henkilölle yhteyskoodin (`varsto contact card`), ja kirjoitatte toisillenne koodissa mainitun kohtaamispaikkapalvelimen kautta. Yhteistä holvia, kansiota tai tallennuspaikkaa ei tarvita. Palvelin pitää kirjeitä vain muistissa, ja lähettäjä asettaa kirjeen uudelleen, kunnes allekirjoitettu kuittaus palaa.

Yhteystieto on varmentamaton, kunnes olet verrannut kuutta sanaa kyseisen henkilön kanssa. Tuntemattoman ensimmäinen viesti odottaa enintään 20 viestin karanteenissa, kunnes hyväksyt sen, ja voit valita, kuka saa kirjoittaa sinulle, komennolla `varsto letter policy contacts|quarantine|nobody`. Kirje on pelkkää tekstiä tai pieni muotoiltu osajoukko, jonka vastaanottaja puhdistaa uudelleen: skriptit, tapahtumankäsittelijät, kuvat ja turvattomat linkit pudotetaan. Puhelimessa Kirjeillä on nyt oma paikkansa alapalkissa lukemattomien määrän kanssa.

## Tallennuspaikan antaminen toiselle laitteelle

S3-tallennuspaikan voi nyt antaa holvin toiselle laitteelle kirjoittamatta tunnuksia uudelleen. Kumpi tahansa osapuoli voi aloittaa: laite, jolla tallennuspaikkaa ei ole, pyytää sitä (`varsto storage request`), tai laite, jolla se on, tarjoaa sitä (`varsto storage share`). Pyynnössä on kertaluonteinen avain ja kuusi sanaa, jotka pyytävä laite näyttää. Tunnukset haltuunsa saanut laite lähettää ne vasta, kun sen ihminen kirjoittaa nuo kuusi sanaa, eikä sille itselleen näytetä odotettuja sanoja, joten hyväksyminen on vertaamista eikä pelkkää klikkaamista. Pyyntö on voimassa oletuksena 30 minuuttia, ja lupa toimii kerran. Vain S3-tallennuspaikkoja voi antaa. Kun laite on poistettu, jokainen jäljellä oleva laite merkitsee tallennuspaikkansa, joilla on tunnukset, koska poistetulla laitteella on voinut olla tunnuksia, jotka tiesi vain toinen laite. Vaihda ne palveluntarjoajalla ja paina sitten "I have replaced them".

## Päivittäiset koosteet myös puhelimessa

Android-sovellus voi päivittää itsensä. Asetuksissa, Päivitykset-kohdassa valitset **Release** tai **Daily**, tarkistat nyt ja asennat. Sovellus lataa paketin verkossa, jonka käytöstä ei veloiteta, tarkistaa allekirjoitetun luettelon, paketin nimen, version ja allekirjoitusvarmenteen, odottaa käynnissä olevan synkronoinnin päättymistä ja jättää lopun järjestelmän asennusohjelmalle. Linux arm64:llä on nyt myös päivittäiset koosteet sekä sovellukselle että kohtaamispaikkapalvelimelle. Päivittäiset koosteet ovat kehitysversioita. Ne on allekirjoitettu, mutta ne eivät sovi datalle, jota et voi menettää.

## Kohtaamispaikan protokolla 3

Jokainen haku, poisto ja varaus nimeää nyt sen paikan lajin, jota tarkoittaa. Aiemmin tunnisteen alla oleva yhden lajin paikka saattoi kätkeä toisen tai esiintyä sen tilalla: yhteyskortin tunnisteen alle kirjoitettu esittely saattoi kätkeä kortin ja tarjota vahvistettavaksi väärennetyn. Palvelin pitää kortit, kirjeet ja laitepaikat erillään, järjestää kaiken saapumisjärjestykseen asiakkaan ilmoittaman ajan sijaan ja jakaa kunkin varannon asiakkaan osoitteen ja verkon mukaan, joten muutama osoite ei voi viedä kaikkia paikkoja. Paikan omistaa hybridiavain Ed25519 ja ML-DSA-87, ja kirjoittaminen tai poistaminen vaatii molemmat allekirjoitukset. Löytämisviestit käyttävät avaimellista MAC:ia Ed25519-allekirjoituksen sijaan. Tämä ei ole yhteensopiva vanhempien asiakkaiden tai palvelimien kanssa.

## Synkronointi, puhelimet ja muu

Pitkä lista on muutoslokissa. Huomaat nämä:

- Laite, joka ei tavoita yhtään tallennuspaikkaa, voi synkronoida vertaisyhteydellä holvin täyden laitteen kautta ja lähettää omat muutoksensa, kun tallennuspaikka vastaa taas.
- Puhelimet pitävät tiedostonimet ja muutokset synkronoituina missä tahansa verkossa ja noudattavat kunkin kansion lohkoasetusta (oletuksena vain Wi-Fi). Kansion verkkosääntö voi luetella käytettävät tai vältettävät Wi-Fi-verkot.
- Puhelin voi jonottaa YouTube- tai torrent-tuonnin holvin tietokoneelle. `varsto import gopro` kopioi GoPro-kameran sisällön sen omalla Wi-Fi-yhteydellä ja ohittaa tiedostot, jotka sinulla jo on.
- Pitkät synkronoinnit päästävät muut pyynnöt läpi tiedostojen välillä, joten puhelimen kameralataus ja painikkeet eivät enää odota viestillä "Varsto is busy". Tallennuspaikan tyhjentäminen lataa mahdollisimman vähän.
- Sivut näyttävät viimeisimmän datansa, kun synkronointi pitää moottoria, ja lokit voi jakaa Androidilla, vaikka Varsto jumittuisi.
- Varsto on nyt avointa lähdekoodia vain AGPL-version 3 alaisena, kuten kirjoitimme 30. marraskuuta. Alpha.17:ään asti julkaistut versiot säilyttävät lisenssin, jonka alla ne julkaistiin.

## Rehelliset rajat

- Mitään tässä ei ole auditoinut ulkopuolinen taho, ei Varstoa eikä sen käyttämiä kirjastoja. `slh-dsa` ja `spake2` ovat esiversiokirjastoja. `ml-kem`-kirjasto käännetään ilman `zeroize`-ominaisuuttaan, joten salaista avainmateriaalia ei pyyhitä muistista, kun se vapautetaan.
- Laitteiden välinen ML-KEM-1024:ää käyttävä kättely on kirjoitettu Rustilla rustlsin päälle yksityisellä koodipisteellä. Sitä ei ole todennettu itsenäisesti.
- HTTPS tallennuspaikkoihin ja kohtaamispaikkapalveluun voi palata klassiseen avaimenvaihtoon. Hybridikättelyä Cloudflare R2:een ei ole tarkistettu oikeaa päätepistettä vasten.
- Majakka-avain on koko holvin yhteinen, ei laitekohtainen. `letterbox.json` tallennetaan selkotekstinä, kun holvi on lukittu.
- Jos aiemman kirjoituksemme tulkinta NSA:n tiedotteesta on oikea, kunkin hybridin klassinen puoli lisää vain vähän, ja suoja nojaa kvanttiturvalliseen puoleen. Kukaan ei voi sanoa, mitä matematiikka löytää kymmenen vuoden päästä.
- Avainten uusiminen on testattu vain samojen algoritmien uusille avaimille. Emme väitä, että tuleva algoritmin vaihto toimisi ilman laitteiden asettamista uudelleen.

## Mitä voit tehdä

1. Päätä, kytketäänkö automaattiset päivitykset pois Windows-tietokoneilta, joilla on yhä alpha.17:n holvi, kuten yllä kuvattiin.
2. Asenna alpha.18 [lataussivulta](https://varsto.net/downloads/) ja luo uusi holvi.
3. Muodosta laiteparit uudelleen ja päivitä oma kohtaamispaikkapalvelimesi, jos sellaista ylläpidät.
4. Kerro meille, jos löydät ongelman. Tavalliset viat kuuluvat [issues-sivulle](https://github.com/janttsu/varsto/issues). Tietoturvaongelmissa noudata [tietoturvakäytäntöä](../../docs/security-policy.html) äläkä avaa julkista issuea.
