---
title: Varsto on nyt avointa lähdekoodia, AGPL-lisenssillä
date: 2026-11-30
summary: Tästä päivästä alkaen Varston koodi on GNU AGPL-3.0 -lisenssillä, muutamalla lisäehdolla. Vanhemmat julkaisut pysyvät PolyForm Shield -lisenssillä, jolla ne julkaistiin.
---
Tähän asti Varsto oli lähdekoodiltaan nähtävillä. Koodin sai lukea, kääntää ja käyttää, mutta käytetty PolyForm Shield -lisenssi ei ole avoimen lähdekoodin lisenssi: sen mukaan et saanut tehdä Varstolle kilpailevaa tuotetta. Tästä päivästä alkaen koodi on lisensoitu [GNU Affero General Public License, version 3](../../docs/licence.html) -lisenssillä (`AGPL-3.0-only`) ja alla kuvatuilla lisäehdoilla.

Tämä koskee koodia tästä muutoksesta alkaen. Sitä ennen julkaistut versiot, alpha.17 ja aiemmat, pysyvät PolyForm Shield License 1.0.0 -lisenssillä, jolla ne julkaistiin.

## Miksi

Varsto säilyttää ihmisten tiedostoja. Tällaisen ohjelmiston pitää olla avoin: jokaisen pitää voida lukea se, tarkistaa se, muuttaa sitä ja pitää se hengissä kysymättä lupaa hankkeelta. Avoimen lähdekoodin lisenssi sanoo sen selvemmin kuin pelkkä nähtävillä oleva lähdekoodi.

AGPL pitää myös parannukset avoimina. Jos rakennat Varston päälle ja annat tuloksen muille, sinun on annettava myös lähdekoodi. Näin yhdessä haarassa tehty korjaus voi päätyä kaikille muillekin.

## Mitä AGPL tarkoittaa sinulle

- **Varston käyttö** on ilmaista, mihin tahansa, yksityisesti tai yrityksessä. Jos vain käytät sitä, mikään ei muutu.
- **Muokkaus omaan käyttöön** on myös ilmaista. Omaksi jättämiäsi muutoksia sinun ei tarvitse julkaista.
- **Muokatun version antaminen muille**, latauksena tai sovelluksena, tarkoittaa, että annat heille myös sen lähdekoodin samalla lisenssillä.
- **Muokatun version ajaminen verkkopalveluna** muille, esimerkiksi isännöitynä synkronointi- tai kohtaamispalveluna, tarkoittaa, että tarjoat käyttäjille ajamasi ohjelman lähdekoodin. Tämä on se osa, joka erottaa AGPL:n tavallisesta GPL:stä.

## Lisäehdot

AGPL sallii hankkeen lisätä muutamanlaisia omia ehtoja (kohta 7). Varsto lisää neljä, tiedostossa [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **Maininta alkuperästä.** Muokattu versio säilyttää rivin "Based on Varsto, https://github.com/janttsu/varsto" oikeudellisten ilmoitustensa joukossa, esimerkiksi `--version`-tulosteessa tai tietoja-sivulla. Yksi tekstirivi, ei logoa.
- **Merkitty muutetuksi.** Muokattu versio on merkittävä erilaiseksi kuin alkuperäinen, jottei sitä sekoiteta Varstoon.
- **App Store.** Applen App Storen ehdot sopivat huonosti GPL-perheen lisensseihin. Signalin vuonna 2016 antaman esimerkin mukaan Varsto antaa nimenomaisen luvan jakaa sitä App Storen kautta, kunhan kaikkia muita AGPL:n ehtoja noudatetaan, lähdekoodi mukaan lukien. Näin iOS-sovellus voidaan julkaista siellä, samoin haarat.
- **Ei tavaramerkkioikeuksia.** Lisenssi kattaa koodin, ei nimeä eikä logoa. [Tavaramerkkikäytäntö](../../docs/trademark.html) kertoo, miten nimeä saa käyttää.

Nämä ehdot on kirjoittanut hanke itse, ei lakimies. Lakimies ei ole vielä tarkistanut niitä, ja niitä voidaan vielä hioa.

## Osallistuminen

Kontribuutiot ovat tervetulleita AGPL:n ja lisäehtojen mukaisesti. Pull requestin yhteydessä hyväksyt myös lyhyen [osallistujan lisenssisopimuksen](../../docs/cla.html): tekijänoikeus kirjoittamaasi pysyy sinulla, ja annat hankkeelle lisenssin käyttää sitä, myös muilla ehdoilla, jotta se voi esimerkiksi julkaista sovellukset App Storessa. Riittää, että kirjoitat pull requestiin "I agree to CLA.md".

## Lähetä se takaisin

Lisenssi vaatii, että lähdekoodi on saatavilla. Se ei voi vaatia sinua lähettämään parannuksiasi takaisin, joten tämä on pyyntö: jos korjaat jotain tai teet Varstosta paremman, avaa pull request tai issue [GitHubissa](https://github.com/janttsu/varsto). Hyödyn saavat kaikki Varston käyttäjät, myös sinä, seuraavalla päivityksellä.
