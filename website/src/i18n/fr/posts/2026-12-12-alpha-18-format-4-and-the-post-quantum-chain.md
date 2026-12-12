---
title: Alpha.18 : format 4, la chaîne post-quantique et des lettres pour tout le monde
date: 2026-12-12
summary: Un nouveau format d’enregistrements avec des clés post-quantiques plus grandes, des mises à jour qui exigent deux signatures, des connexions hybrides entre appareils, le renouvellement des clés, des lettres à tout utilisateur de Varsto, le partage d’un stockage entre appareils et un nouveau protocole de rendez-vous. Les coffres d’alpha.17 et antérieurs ne sont pas lisibles ; vous créez donc un nouveau coffre.
---
C’est la version pour laquelle il faut lire la section suivante avant de mettre à jour. Alpha.18 écrit les enregistrements dans un nouveau format, le format 4, et ne peut pas lire ce que les alphas précédentes ont écrit. Il n’y a aucune migration. Les changements qui sont derrière sont ceux que nous avons décrits dans [notre article du 8 décembre](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html) : le même travail, désormais dans une version étiquetée.

## Avant de mettre à jour

- **Un coffre créé par alpha.17 ou une version antérieure ne peut pas être ouvert.** Créez un nouveau coffre (`varsto reset --yes`, puis `varsto init`), ajoutez de nouveau vos dossiers et appairez de nouveau vos appareils. Les fichiers de vos stockages ne sont pas touchés, et vous n’avez rien à supprimer ni à télécharger à la main. Il n’y a simplement aucun chemin de mise à niveau dans une alpha. Ce n’est toujours pas une version pour des données que vous ne pouvez pas vous permettre de perdre.
- **Les clients alpha.17 et antérieurs ne peuvent pas parler au nouveau service de rendez-vous**, et alpha.18 ne peut pas utiliser un ancien serveur de rendez-vous. Le protocole de rendez-vous est maintenant en version 3. Si vous exploitez votre propre serveur de rendez-vous, mettez-le à jour en même temps que les clients.
- **Les mises à jour exigent deux signatures.** Un fichier de version ou un fichier quotidien qui n’en porte qu’une sur les deux est refusé.
- **L’ancien programme de mise à jour peut installer cette version pour vous.** Sous Windows, une copie installée avec le programme d’installation vérifie une fois par jour s’il existe une nouvelle version et l’installe en silence, sauf si vous l’avez désactivé. Alpha.17 fait de même, et verra alpha.18 comme une mise à jour ordinaire. Une fois installée, la nouvelle version trouve un coffre alpha.17, le refuse avec un message et reste verrouillée. Vos fichiers et le coffre sur le disque ne sont pas touchés, mais vous devez créer un nouveau coffre avant que quoi que ce soit se synchronise. Si vous n’êtes pas prêt, exécutez `varsto config auto-update off` (ou décochez la vérification quotidienne dans les Paramètres) avant qu’alpha.18 ne vous parvienne. Ailleurs, vous mettez à jour à la main, et rien ne change tant que vous ne le faites pas.

Si vous ouvrez tout de même un ancien coffre avec alpha.18, vous obtenez un seul message clair au lieu d’une erreur par enregistrement. Il ne demande aucune phrase secrète et ne change rien. La ligne de commande, `varsto join`, le service d’arrière-plan, l’interface, la zone de notification et la barre de menus de macOS disent tous la même chose, et l’interface propose un bouton pour repartir de zéro. Le service continue de tourner, verrouillé, et laisse tranquilles les copies de dossier de l’ancien coffre.

## Format 4

Les enregistrements signés portent deux signatures, Ed25519 et ML-DSA-87, et les deux doivent être vérifiées. Les clés sont scellées pour les appareils avec X25519 et ML-KEM-1024. Les alphas précédentes utilisaient les ensembles plus petits, ML-DSA-65 et ML-KEM-768. Le format 4 passe aux plus grands, ce que recommandait le conseil publié après les articles sur les réseaux euclidiens. Chaque signature et chaque clé scellée nomme son algorithme, et la signature couvre ce nom. Un lecteur n’accepte qu’un seul ensemble. Une signature uniquement classique, un enregistrement du format 3, et toute clé, signature ou texte chiffré des anciennes tailles sont refusés.

Le numéro de la disposition de stockage reste 3. Le format des enregistrements est 4. `varsto status` indique désormais les deux : `storage layout 3 records format 4`. Les nouveaux fichiers de clés utilisent Argon2id avec 256 MiB de mémoire sur les ordinateurs et les serveurs. Les téléphones et les fichiers existants gardent le plancher de 64 MiB. Les [notes sur le format](../../docs/alpha-0-format.html) donnent les détails.

## Des mises à jour qui exigent deux signatures

Chaque version et chaque liste quotidienne de sommes de contrôle est signée deux fois : avec Ed25519 (minisign) et avec SLH-DSA-SHAKE-256s, un schéma fondé sur le hachage qui ne dépend ni des courbes elliptiques ni des réseaux euclidiens. `varsto update` n’installe rien si les deux ne sont pas vérifiées avec des clés intégrées au programme, et le programme de mise à jour de l’application Android fait de même. Les clés des versions et celles des builds quotidiens sont distinctes. Un build antérieur à alpha.18 ne vérifie que la signature Ed25519 ; le passage d’un tel build à celui-ci n’est donc protégé que par une signature.

## D’appareil à appareil

Les appareils ne communiquent entre eux qu’avec un échange de clés hybride X25519 et ML-KEM-1024. Il n’y a aucun repli vers un échange classique : un appareil qui ne peut pas le faire ne se connecte pas. Chaque connexion est en outre liée aux clés hybrides des appareils, si bien qu’une clé de certificat volée ne suffit pas à elle seule. L’échange de clés utilise un point de code TLS privé, de sorte que seuls les appareils Varsto le parlent.

Les connexions vers les stockages et vers le service de rendez-vous sont différentes. Varsto propose en premier le groupe standard X25519MLKEM768 et se replie sur un échange classique si le serveur ne le prend pas en charge. Le contenu des fichiers est chiffré avant de quitter votre appareil, mais cette connexion n’est qu’aussi solide que le serveur le permet.

L’appairage garde l’échange fondé sur le code (SPAKE2) et ajoute un échange unique X25519 et ML-KEM-1024, si bien qu’un appairage enregistré avec le code n’ouvre plus rien. L’appareil qui se joint affiche six mots qui couvrent son nom et ses clés. Vous les saisissez sur l’appareil qui propose l’appairage, et celui-ci n’envoie rien tant qu’ils ne correspondent pas. `varsto pair offer --yes` a disparu pour cette raison.

Un appareil peut maintenant remplacer ses clés sans changer d’identité (`varsto device rotate-keys --yes`). Un nouvel enregistrement, signé par la nouvelle et l’ancienne clé, porte les nouvelles clés. Les autres appareils suivent la chaîne, et l’historique signé sous l’ancienne clé reste vérifiable. Dans un coffre qui compte d’autres appareils, le renouvellement ne compte qu’après avoir été approuvé par un autre appareil. Le renouvellement n’est pas une récupération après un vol de clé, car un voleur qui détient la clé actuelle peut la renouveler le premier. Le remède est de retirer l’appareil.

## Des lettres à tout utilisateur de Varsto

Jusqu’ici, une lettre ne pouvait aller qu’à vos propres appareils ou à quelqu’un qui partage un dossier avec vous. Dans alpha.18, vous donnez à une personne un code de contact (`varsto contact card`) et vous vous écrivez par le serveur de rendez-vous nommé dans le code. Aucun coffre, dossier ou stockage partagé n’est nécessaire. Le serveur ne garde les lettres qu’en mémoire, et l’expéditeur dépose de nouveau une lettre jusqu’à ce qu’un accusé de réception signé revienne.

Un contact n’est pas vérifié tant que vous n’avez pas comparé six mots avec la personne. Le premier message d’un inconnu attend dans une quarantaine de 20 au plus jusqu’à ce que vous l’acceptiez, et vous choisissez qui peut vous écrire avec `varsto letter policy contacts|quarantine|nobody`. Une lettre est du texte brut ou un petit sous-ensemble mis en forme, que le destinataire assainit de nouveau : les scripts, les gestionnaires d’événements, les images et les liens dangereux sont supprimés. Sur un téléphone, Lettres a maintenant sa propre place dans la barre du bas avec le nombre de messages non lus.

## Donner un stockage à un autre appareil

Un stockage S3 peut maintenant être confié à un autre appareil du coffre sans ressaisir les identifiants. L’un ou l’autre côté commence : un appareil qui n’a pas le stockage le demande (`varsto storage request`), ou l’appareil qui l’a le propose (`varsto storage share`). La demande porte une clé à usage unique et six mots que l’appareil demandeur affiche. L’appareil qui détient les identifiants ne les envoie qu’après que sa personne a saisi ces six mots, et on ne lui montre jamais les mots attendus ; approuver, c’est donc comparer, pas cliquer sans regarder. Une demande dure 30 minutes par défaut et une autorisation ne sert qu’une fois. Seuls les stockages S3 peuvent être donnés. Après le retrait d’un appareil, chaque appareil restant marque ses stockages qui ont des identifiants, car l’appareil retiré a pu détenir des identifiants que seul un autre appareil connaissait. Remplacez-les chez le fournisseur, puis appuyez sur « Je les ai remplacés ».

## Des builds quotidiens, sur le téléphone aussi

L’application Android peut se mettre à jour elle-même. Dans Paramètres, Mises à jour, vous choisissez **Release** ou **Daily**, vérifiez maintenant et installez. L’application télécharge le paquet sur un réseau non facturé à l’usage, vérifie la liste signée, le nom du paquet, la version et le certificat de signature, attend la fin d’une synchronisation en cours, et laisse l’installateur du système faire le reste. Linux arm64 a maintenant lui aussi des builds quotidiens, pour l’application et pour le serveur de rendez-vous. Les builds quotidiens sont des versions de développement. Ils sont signés, mais ne conviennent pas à des données que vous ne pouvez pas vous permettre de perdre.

## Protocole de rendez-vous 3

Chaque recherche, suppression et réclamation nomme désormais le type d’emplacement visé. Auparavant, un emplacement d’un type sous une étiquette pouvait en cacher un autre ou se faire passer pour lui : une introduction écrite sous l’étiquette d’une carte de contact pouvait cacher la carte et en proposer une fausse à confirmer. Le serveur sépare les cartes, les lettres et les emplacements d’appareils, ordonne tout selon l’arrivée plutôt que selon l’heure indiquée par un client, et partage chaque réserve par adresse et réseau de client, si bien que quelques adresses ne peuvent pas occuper toutes les places. Un emplacement appartient à une clé hybride Ed25519 et ML-DSA-87, et l’écriture ou la suppression exige les deux signatures. Les balises de découverte utilisent un MAC à clé au lieu d’une signature Ed25519. Ce n’est pas compatible avec les anciens clients ni les anciens serveurs.

## Synchronisation, téléphones et le reste

Le journal des changements donne la longue liste. Ce que vous remarquerez :

- Un appareil qui n’atteint aucun stockage peut se synchroniser de pair à pair par un appareil complet du coffre, et envoie ses propres changements quand un stockage répond de nouveau.
- Les téléphones gardent les noms de fichiers et les changements synchronisés sur n’importe quel réseau et suivent le réglage de chaque dossier pour les blocs (Wi-Fi uniquement par défaut). La règle réseau d’un dossier peut lister les réseaux Wi-Fi à utiliser ou à éviter.
- Un téléphone peut mettre en file d’attente un import YouTube ou torrent pour un ordinateur du coffre. `varsto import gopro` copie une caméra GoPro par son propre Wi-Fi et saute les fichiers que vous avez déjà.
- Les longues synchronisations laissent passer d’autres requêtes entre les fichiers, si bien que l’envoi des photos du téléphone et les boutons n’attendent plus avec « Varsto est occupé ». Vider un stockage télécharge le moins possible.
- Les pages affichent leurs dernières données pendant qu’une synchronisation tient le moteur, et les journaux peuvent être partagés sur Android même si Varsto se bloque.
- Varsto est désormais open source sous l’AGPL version 3 uniquement, comme nous l’avons écrit le 30 novembre. Les versions jusqu’à alpha.17 gardent la licence sous laquelle elles ont été publiées.

## Limites honnêtes

- Rien de tout cela n’a fait l’objet d’un audit indépendant, ni Varsto ni les bibliothèques qu’il utilise. `slh-dsa` et `spake2` sont des crates préliminaires. Le crate `ml-kem` est compilé sans sa fonctionnalité `zeroize` ; le matériel de clé secrète n’est donc pas effacé de la mémoire quand il est libéré.
- La poignée de main d’appareil à appareil avec ML-KEM-1024 est écrite en Rust au-dessus de rustls avec un point de code privé. Elle n’a pas été vérifiée indépendamment.
- HTTPS vers les stockages et le service de rendez-vous a un repli classique. La poignée de main hybride vers Cloudflare R2 n’a pas été vérifiée sur le véritable point d’accès.
- La clé des balises est partagée par tout le coffre, pas par appareil. `letterbox.json` est stocké en clair tant que le coffre est verrouillé.
- Si notre lecture de l’avis de la NSA dans notre article précédent est juste, la moitié classique de chaque hybride apporte peu, et la protection repose sur la moitié post-quantique. Personne ne peut dire ce que les mathématiques trouveront dans dix ans.
- Le renouvellement des clés n’est testé que pour de nouvelles clés des mêmes algorithmes. Nous ne prétendons pas qu’un futur changement d’algorithme fonctionnera sans reconfigurer les appareils.

## Ce que vous pouvez faire

1. Décidez s’il faut désactiver les mises à jour automatiques sur les ordinateurs Windows qui contiennent encore un coffre alpha.17, comme décrit plus haut.
2. Installez alpha.18 depuis la [page des téléchargements](https://varsto.net/downloads/) et créez un nouveau coffre.
3. Appairez de nouveau vos appareils, et mettez à jour votre propre serveur de rendez-vous si vous en exploitez un.
4. Dites-nous si vous trouvez un problème. Les bogues ordinaires vont sur la [page des tickets](https://github.com/janttsu/varsto/issues). Pour un problème de sécurité, suivez la [politique de sécurité](../../docs/security-policy.html) et n’ouvrez pas de ticket public.
