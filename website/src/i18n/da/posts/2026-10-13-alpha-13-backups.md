---
title: Alpha.13: sikkerhedskopier, som intet kan ændre
date: 2026-10-13
summary: Vælg en mappe på en vilkårlig enhed, og Varsto holder krypterede, skrivebeskyttede øjebliksbilleder af den på dine eksterne lagringspladser, aldrig på dine enheder, i så mange dage, som du vælger (90 som standard). Gendannelser går til en mappe, du angiver, fra appen eller kommandolinjen.
---
Synkronisering holder alle kopier ens, og det er præcis det, du ikke vil have, når en fil slettes ved en fejl eller krypteres af ransomware: skaden når hver enhed. Alpha.13 tilføjer sikkerhedskopier, som virker den modsatte vej.

## Sådan virker det

Du vælger en mappe på én enhed og giver sikkerhedskopien et navn. Varsto tager et øjebliksbillede af den: fillisten og hver blok, krypteret som alt andet, det gemmer. Øjebliksbilleder går kun til eksterne lagringspladser (S3-buckets, rclone-fjernlagre, NAS-delinger, mapper og kold lagring), aldrig til overførselsdiske og aldrig til dine andre enheder. Dine andre enheder ser, at sikkerhedskopien findes, og hvilke øjebliksbilleder den har, men de henter ikke dens indhold.

```
varsto backup add accounting ~/Accounting --retention-days 90
varsto backup list
varsto backup snapshots accounting
varsto backup restore accounting 2026-10-01 --to ~/restored
```

Øjebliksbilleder tages som standard dagligt, ugentligt eller kun når du beder om det (`varsto backup take`). Blokke, der ikke har ændret sig, gemmes én gang, uanset hvor mange øjebliksbilleder der bruger dem.

## Skrivebeskyttet og opbevaret i en fastsat tid

Et øjebliksbillede redigeres aldrig, efter det er taget. Dets udløbsdato forsegles i det, når det skrives, så en senere ændring af opbevaringstiden kun påvirker nye øjebliksbilleder. Når et øjebliksbillede er udløbet, sletter den enhed, der lavede sikkerhedskopien, det fra lagringspladserne. Kun blokke, som intet tilbageværende øjebliksbillede har brug for, slettes, og en dags henstand tager højde for ure, der går lidt forkert. Hvis den enhed er væk, gør en anden af boksens enheder det lidt senere. Hvis du stopper en sikkerhedskopi, tages der ingen nye øjebliksbilleder, men intet slettes for tidligt.

## Gendannelse

En gendannelse går altid til en mappe, du angiver, og den mappe skal være tom, medmindre du tillader overskrivning. Du kan vælge det nyeste øjebliksbillede, et nummereret eller det nyeste på eller før en dato og gendanne alt eller kun nogle stier. Appen har en side Sikkerhedskopier, der gør det samme.

## Detaljer og begrænsninger

Formatet står i afsnit 31 i [specifikationen](../../docs/alpha-0-format.html). I denne første version følger udløb hver enheds eget ur, lagringsregler dækker endnu ikke sikkerhedskopier, og visningen af datasteder viser dem ikke.

Ældre versioner forstår ikke sikkerhedskopier: opdater hver enhed i en boks til alpha.13, før du tilføjer en.
