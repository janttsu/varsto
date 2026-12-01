---
title: Kvanttiturvallinen salaus: miksi nyt, mitä Varsto käyttää ja onko se yhä turvallista
date: 2026-12-01
summary: Miksi vuosikymmeniä säilytettävät tiedostot kannattaa suojata kvanttitietokoneilta jo nyt, mitä algoritmeja Varsto käyttää ja mitä Anthropicin eilen julkaisemat hilatulokset niille merkitsevät.
---
Anthropic julkaisi eilen neljä tutkimusartikkelia hilapohjaisesta kryptografiasta eli matematiikasta, johon uudet kvanttiturvalliset salausstandardit perustuvat. Yksi artikkeleista kuvaa kvanttialgoritmin tätä matematiikkaa vastaan. Varsto käyttää näitä standardeja, joten tänään on hyvä päivä selittää, mitä Varsto tekee, miksi, ja onko jokin muuttunut.

Lyhyt vastaus: tämänhetkisen tiedon mukaan Varstolla salattu data on turvassa, eikä Varsto nojaa pelkkiin hiloihin.

## Miksi siirtyä kvanttiturvalliseen salaukseen jo nyt

Riittävän suuri kvanttitietokone rikkoisi julkisen avaimen algoritmit, joita lähes kaikki käyttävät nykyään: RSA:n ja elliptiset käyrät, niiden joukossa X25519:n ja Ed25519:n. Tällaista konetta ei ole vielä kenelläkään, eikä kukaan tiedä, milloin sellainen on olemassa. Silti on kolme syytä olla odottamatta.

- **Kerää nyt, pura myöhemmin (harvest now, decrypt later).** Salatun datan voi kopioida jo tänään ja säilyttää, kunnes sen saa avattua. Se, mitä tallennat jonkun toisen levylle tai pilveen, on juuri sellaista dataa, joka voidaan kopioida.
- **Arkistot elävät pitkään.** Valokuvia, asiakirjoja ja varmuuskopioita säilytetään vuosikymmeniä. Salauksen on kestettävä niin kauan kuin data on tärkeää, ei vain ensi vuoteen.
- **Siirtymä on hidas.** Algoritmien vaihtaminen tallennusmuodoissa, laitteissa ja ohjelmistoissa vie vuosia. Aloittaminen vasta uhan toteuduttua on liian myöhäistä.

Standardit ovat valmiita. NIST viimeisteli elokuussa 2024 avaimenvaihtoon tarkoitetun ML-KEM:n ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) sekä allekirjoituksiin tarkoitetut ML-DSA:n ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) ja SLH-DSA:n ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)).

## Mitä Varsto käyttää

Varstossa on kolme salauskerrosta. Yksityiskohdat ovat [tallennusmuodon määrittelyssä](../../docs/alpha-0-format.html) ja [avainhierarkiassa](../../docs/key-hierarchy.html).

- **Tiedostojen sisältö, tiedostonimet ja metatiedot** salataan XChaCha20-Poly1305:llä 256-bittisillä avaimilla. Avaimet johdetaan toisistaan BLAKE3:lla, ja salalause venytetään Argon2id:llä. Tämä kerros on symmetrinen. Kvanttitietokoneet heikentävät symmetristä salausta paljon vähemmän kuin julkisen avaimen salausta, ja 256-bittiset avaimet jättävät reilun turvamarginaalin.
- **Toiselle laitteelle kulkevat avaimet**, kun yhdistät uuden laitteen tai annat jollekulle pääsyn kansioon, sinetöidään X25519:n ja ML-KEM-768:n hybridillä. Molemmat tuottavat salaisuuden, ja kaksi salaisuutta tiivistetään yhteen käytettäväksi avaimeksi.
- **Allekirjoitukset** laitetietueissa ja holvin allekirjoitetuissa tietueissa ovat Ed25519:n ja ML-DSA-65:n hybridi. Allekirjoitus hyväksytään vain, jos molemmat osat läpäisevät tarkistuksen.

Hybridien syy on yksinkertainen. ML-KEM ja ML-DSA ovat uusia, ja X25519:ää ja Ed25519:ää on yritetty murtaa pitkään tuloksetta, mutta kvanttitietokone rikkoisi ne. Kun molemmat ovat mukana, hyökkääjän on murrettava molemmat: klassinen osa, johon tarvitaan suuri kvanttitietokone, ja kvanttiturvallinen osa, johon tarvitaan hiloihin kohdistuva hyökkäys, jota kenelläkään ei ole.

Kaikki ei ole vielä hybridiä. Esimerkiksi laitteidesi väliset suorat yhteydet käyttävät TLS 1.3:a klassisella avaimenvaihdolla, ja julkaisulataukset allekirjoitetaan Ed25519:llä. Tiedostojen sisältö kulkee näissä yhteyksissä samoina salattuina lohkoina, jotka ovat tallennuspaikoissasi, joten tänään tallennettu yhteys ei paljasta tiedostojen sisältöä myöhemmin.

## Mitä Anthropic julkaisi

Uutisten ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)) mukaan yksi neljästä artikkelista esittää kvanttialgoritmin, joka ratkaisee tiettyjä rakenteellisten hilojen ongelmia, siis sellaisten, joihin ML-KEM ja ML-DSA perustuvat, nopeammin kuin mikään aiemmin tunnettu menetelmä. Muut kolme vahvistavat teoreettisia perusteita rakenteettomille hiloille.

Nopeutus on teoreettinen. Se tulee esiin, kun hilan dimensio kasvaa selvästi käytännössä käytettyjä kokoja suuremmaksi. ML-KEM:n ja ML-DSA:n käyttämillä kooilla uusi algoritmi on paljon kalliimpi kuin jo tunnetut hyökkäykset, ja ne olivat ulottumattomissa. Työn ennen julkaisua tarkastaneet kryptografit kutsuivat hyökkäystä "galaktiseksi". Tämä pätee jopa pienimpiin parametrijoukkoihin, ML-KEM-512:een ja ML-DSA-44:ään. Varsto käyttää keskimmäisiä, ML-KEM-768:aa ja ML-DSA-65:tä.

Anthropic itse sanoo, ettei tuloksilla ole käytännön seurauksia nykyisille tietoturvajärjestelmille, ja se pitää molempia standardeja yhä vahvimpien saatavilla olevien julkisen avaimen algoritmien joukossa. Se sanoo myös, että sen pitkän aikavälin luottamus rakenteellisiin hiloihin on aiempaa pienempi. Se on reilu tiivistys: mikään ei ole rikki, mutta nyt on olemassa uudenlainen hyökkäys siellä, missä sellaista ei ollut, ja hyökkäykset yleensä paranevat. Todistukset ovat uusia, ja muiden kryptografien on vielä tarkistettava ne.

## Onko Varstolla salattu data turvassa?

Tämänhetkisen tiedon mukaan on.

- **Tiedostodataan tämä ei vaikuta lainkaan.** Tulos koskee hiloja. XChaCha20-Poly1305:llä, BLAKE3:lla ja Argon2id:llä ei ole niiden kanssa mitään tekemistä.
- **ML-KEM-768 ja ML-DSA-65 eivät ole rikki**, eikä uusi algoritmi ole lähelläkään niiden rikkomista.
- **Hilojen täydellinenkään murtuminen ei riittäisi.** Hyökkääjän pitäisi silti murtaa X25519 tai Ed25519, ja siihen tarvitaan suuri kvanttitietokone, jota ei ole. Juuri tätä tilannetta varten hybridit on tehty.

Kaksi rehellistä varausta. Varsto on alpha-vaiheen ohjelmisto, eikä sen kryptografista suunnittelua ole vielä tarkistanut ulkopuolinen taho, joten tämä kirjoitus koskee algoritmien valintaa eikä anna takuuta toteutuksesta. Eikä kukaan voi luvata, mitä matematiikka löytää kymmenen vuoden kuluttua.

## Mitä teemme

Seuraamme artikkelien arviointia ja sitä, mitä NIST suosittaa. Jos neuvoksi tulee suuremmat parametrit tai muut perustat, kuten HQC, koodipohjainen avaimenvaihto, jonka NIST valitsi vuonna 2025, tai tiivistepohjainen SLH-DSA allekirjoituksiin, Varsto muuttuu.

Tallennusmuoto on tehty tätä silmällä pitäen: jokaisella holvilla on formaattiversio, ja salatut objektit, allekirjoitukset ja sinetöidyt avaimet on sidottu käyttämiinsä algoritmeihin, joten myöhempi formaatti voi käyttää muita. Tällä hetkellä Varsto ei pysty vaihtamaan algoritmeja olemassa olevassa holvissa. Muutos tulisi uutena formaattiversiona, ja alpha-vaiheessa uusi formaattiversio on tarkoittanut holvin luomista uudelleen.

Kryptografien neuvo on sama kuin ennen eilistä julkaisua: jatka siirtymistä kvanttiturvalliseen salaukseen, käytä hybridejä ja ole valmis vaihtamaan algoritmeja. Kvanttitietokone rikkoo RSA:n ja elliptiset käyrät paljon helpommin kuin hilat.
