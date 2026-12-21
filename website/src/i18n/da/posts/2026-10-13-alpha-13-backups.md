---
title: Alpha.13: sikkerhedskopier, som intet kan ændre
date: 2026-10-13
summary: Vælg en mappe på en af dine enheder, så gemmer Varsto krypterede, skrivebeskyttede øjebliksbilleder af den på dine eksterne lagringspladser, aldrig på dine enheder, i så mange dage, du vælger (90 som standard). Du gendanner til en mappe, du selv angiver, fra appen eller kommandolinjen.
---
Synkronisering sørger for, at alle kopier er ens. Det er netop det, du ikke ønsker, når en fil bliver slettet ved en fejl eller krypteret af ransomware, for så når skaden ud på alle enheder. Alpha.13 tilføjer sikkerhedskopier, som virker omvendt.

## Sådan virker det

Du vælger en mappe på én enhed og giver sikkerhedskopien et navn. Varsto tager et øjebliksbillede af mappen: fillisten og hver blok, krypteret ligesom alt andet, Varsto gemmer. Øjebliksbilleder gemmes kun på eksterne lagringspladser (S3-buckets, rclone-remotes, netværksdrev på en NAS, mapper og kolde lagringspladser), aldrig på overførselsdiske og aldrig på dine andre enheder. Dine andre enheder kan se, at sikkerhedskopien findes, og hvilke øjebliksbilleder den har, men de henter ikke indholdet.

```
varsto backup add accounting ~/Accounting --retention-days 90
varsto backup list
varsto backup snapshots accounting
varsto backup restore accounting 2026-10-01 --to ~/restored
```

Øjebliksbilleder tages som standard dagligt, men kan også tages ugentligt eller kun, når du beder om det (`varsto backup take`). Blokke, der ikke har ændret sig, gemmes kun én gang, uanset hvor mange øjebliksbilleder der bruger dem.

## Skrivebeskyttet og gemt i en fastsat tid

Et øjebliksbillede bliver aldrig ændret, efter at det er taget. Udløbsdatoen forsegles i øjebliksbilledet, når det gemmes, så hvis du senere ændrer opbevaringstiden, gælder det kun for nye øjebliksbilleder. Når et øjebliksbillede er udløbet, sletter den enhed, der lavede sikkerhedskopien, det fra lagringspladserne. Kun blokke, som ingen af de tilbageværende øjebliksbilleder har brug for, slettes, og et døgns margin tager højde for ure, der går lidt forkert. Er den enhed væk, gør en af boksens andre enheder det lidt senere. Hvis du stopper en sikkerhedskopi, tages der ikke nye øjebliksbilleder, men der slettes ikke noget før tid.

## Gendannelse

En gendannelse sker altid til en mappe, du selv angiver, og mappen skal være tom, medmindre du tillader overskrivning. Du kan vælge det nyeste øjebliksbillede, et bestemt nummer eller det nyeste fra en given dato eller før, og du kan gendanne alt eller kun nogle stier. I appen kan du det samme på siden Sikkerhedskopier.

## Detaljer og begrænsninger

Formatet er beskrevet i afsnit 31 i [specifikationen](../../docs/alpha-0-format.html). I denne første version følger udløbet hver enheds eget ur, lagringsregler dækker endnu ikke sikkerhedskopier, og visningen »Hvor dine data ligger« viser dem ikke.

Ældre versioner forstår ikke sikkerhedskopier. Opdater alle enheder i en boks til alpha.13, før du tilføjer en.
