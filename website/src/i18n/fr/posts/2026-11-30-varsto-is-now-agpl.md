---
title: Varsto est désormais open source, sous AGPL
date: 2026-11-30
summary: À partir d’aujourd’hui, le code de Varsto est sous licence GNU AGPL-3.0, avec quelques conditions supplémentaires. Les versions plus anciennes restent sous la licence PolyForm Shield avec laquelle elles sont sorties.
---
Jusqu’ici, Varsto était à code source disponible. Vous pouviez lire le code, le compiler et l’utiliser, mais la licence PolyForm Shield qu’il utilisait n’est pas une licence open source : elle ne permettait pas de créer un produit concurrent de Varsto. À partir d’aujourd’hui, le code est sous licence [GNU Affero General Public License, version 3](../../docs/licence.html) (`AGPL-3.0-only`), avec quelques conditions supplémentaires décrites ci-dessous.

Cela s’applique au code à partir de ce changement. Les versions publiées avant, alpha.17 et antérieures, restent sous la PolyForm Shield License 1.0.0 avec laquelle elles sont sorties.

## Pourquoi

Varsto garde les fichiers des gens. Un logiciel de ce genre doit être ouvert : chacun doit pouvoir le lire, le vérifier, le modifier et le maintenir en vie, sans demander d’abord au projet. Une licence open source le dit plus clairement qu’une licence à code source disponible.

L’AGPL garde aussi les améliorations ouvertes. Quiconque s’appuie sur Varsto et donne le résultat à d’autres doit leur donner aussi le code source. Ainsi, un correctif fait dans un fork peut revenir à tous les autres.

## Ce que l’AGPL signifie pour vous

- **Utiliser Varsto** est gratuit, pour n’importe quel usage, à titre privé ou en entreprise. Si vous ne faites que l’utiliser, rien ne change pour vous.
- **Le modifier pour vous-même** est gratuit aussi. Vous n’avez pas à publier les modifications que vous gardez pour vous.
- **Donner une version modifiée à d’autres**, en téléchargement ou en application, signifie que vous leur donnez aussi son code source, sous la même licence.
- **Faire tourner une version modifiée comme service réseau** pour d’autres personnes, par exemple un service hébergé de synchronisation ou de rendez-vous, signifie que vous offrez à ces utilisateurs le code source de ce que vous exécutez. C’est cette partie qui distingue l’AGPL de la GPL ordinaire.

## Les conditions supplémentaires

L’AGPL permet à un projet d’ajouter quelques types de conditions propres (section 7). Varsto en ajoute quatre, dans [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html) :

- **Une mention d’attribution.** Une version modifiée conserve la ligne « Based on Varsto, https://github.com/janttsu/varsto » parmi ses mentions légales, par exemple dans `--version` ou sur une page À propos. Une ligne de texte, pas de logo.
- **Signalée comme modifiée.** Une version modifiée doit être marquée comme différente de l’original, pour que personne ne la prenne pour Varsto.
- **L’App Store.** Les conditions de l’App Store d’Apple sont difficiles à concilier avec la famille GPL. Suivant l’exemple donné par Signal en 2016, Varsto accorde une permission explicite de le distribuer via l’App Store, tant que tout le reste de l’AGPL est respecté, code source compris. Cela permet à l’application iOS d’y être publiée, et aux forks aussi.
- **Aucun droit de marque.** La licence couvre le code, pas le nom ni le logo. La [politique de marque](../../docs/trademark.html) explique comment le nom peut être utilisé.

Ces conditions ont été écrites par le projet, pas par un juriste. Aucun juriste ne les a encore relues, et elles peuvent encore être affinées.

## Contributions

Les contributions sont les bienvenues, sous l’AGPL et les conditions supplémentaires. Avec une pull request, vous acceptez aussi un court [accord de licence de contributeur](../../docs/cla.html) : vous gardez le droit d’auteur sur ce que vous avez écrit, et vous donnez au projet une licence pour l’utiliser, y compris sous d’autres conditions, afin qu’il puisse, par exemple, publier les applications sur l’App Store. Il suffit d’écrire « I agree to CLA.md » dans la pull request.

## Renvoyez vos améliorations

La licence exige que le code source soit disponible. Elle ne peut pas exiger que vous renvoyiez vos améliorations, donc c’est ici une demande : si vous corrigez quelque chose ou améliorez Varsto, ouvrez une pull request ou un ticket sur [GitHub](https://github.com/janttsu/varsto). Tous ceux qui utilisent Varsto en profitent, vous aussi, à votre prochaine mise à jour.
