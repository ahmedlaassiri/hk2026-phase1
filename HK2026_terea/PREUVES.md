# Preuves — équipe terea

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé

  Les neuf références locales linux/amd64 correspondent aux empreintes index_digest du kit (preuves/images.txt). Dans une extraction neuve, docker compose build --pull=false sans accès réseau puis docker compose up -d --pull never --wait sur deux réseaux Docker internes ont lancé les 12 services. Le contrôle docker compose ps --services --status running en dénombre 12.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`

  La sonde interne /health de la pile isolée avec les images du kit renvoie healthy.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe

  L’API Grafana /api/health indique database=ok, sans authentification.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents

  La recherche Grafana sans connexion liste la Synthèse, War Room et les épreuves A, B, C, D, F et G.
- [x] les tests de `api/tests` passent

  La commande python -m pytest api/tests -q indique 32 réussites, dont les vecteurs publics, le contrôle octet par octet de la sérialisation signée, les types stricts, les pseudonymes et les règles de création exclusive.
- [x] un lot du générateur arrive sur `/ingest/batch`

  Lot signé frais de 5 événements, HTTP 202.
- [x] chaque membre de l'équipe sait réinitialiser la plateforme

  L’exercice automatisé python3 outils/exercice_reset.py a réussi sur une pile jetable. Les deux démarrages ont pris 35,5 s et 33,5 s avec les images du kit, les quatre dépendances sont saines et le marqueur SQL du premier cycle a disparu au second. L’équipe confirme qu’Ahmed laassiri et Othmane Bouchta connaissent la procédure. La révision par écrit a couvert les commandes de réinitialisation, le redémarrage hors ligne et le contrôle de hot, n1, n2 et n3. Voir preuves/reset.txt.

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)

  Huit envois concurrents d’un même lot signé ont donné un 202 et sept 409.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu

  Les huit fichiers publics ont donné 202, 202, 202, 403, 202, 409, 429 et 422 après actualisation de l’enveloppe de date et conservation du même identifiant pour la paire de rejeu.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté

  Un lot mêlant une structure invalide et une preuve de travail invalide renvoie structure et HTTP 422.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`

  Un lot signé par une nouvelle clé P-256 valide renvoie key et HTTP 403.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`

  Codes constatés pendant le test de bout en bout.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`

  Pour les six causes testées sur des identifiants de lots refusés, SQL confirme zéro événement, garde ou travail de copie et une nouvelle ligne de refus. Un HEAD sur chaque archive confirme l’absence d’objet. Le rejeu conserve le lot précédemment accepté.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6

  Sur 109 lots de 500 événements, GET /metrics a indiqué 8 après 0,285 s pour une fenêtre de 21 000 événements, puis 6 après 1,4 s de repos.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana

  Dans la source Grafana hk-prometheus, sum(changes(...[5m])) donne 32, 33, 40, 33, 38 et 3 changements respectivement pour les reçus, acceptés, lots, observations de latence, validations et difficulté. Les refus et la fenêtre changent 11 et 32 fois.
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

  Les requêtes des cases A, B et D dans Grafana renvoient des valeurs numériques. Le redémarrage de blackbox a fait passer le compteur de 0 à 1. Le premier arrêt et redémarrage de N2 a porté ce total à 2. La charge CPU et la mémoire proviennent des mesures cAdvisor des services persistants.

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`

  Les identifiants synthétiques ne figurent ni dans les lignes Hot, ni dans les journaux de la passerelle, ni dans les objets contrôlés sur les trois archives.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part

  Les fixtures de fuite ont été vérifiées dans Hot, dans les journaux de la passerelle et dans les archives. Les preuves masquées ne révèlent pas ces valeurs.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s

  Après le dernier essai sur volumes neufs avec les neuf images du kit, docker compose exec -T api python - < outils/verifier_copies.py a vérifié les 1 800 maillons et 900 000 lignes, relu 5 400 versions et recalculé les racines des 3 600 manifestes. Le délai maximal entre le début de la transaction SQL et la fin des écritures est de 3,835358 s. Une écriture sur N2 a nécessité une nouvelle tentative. Aucun lot en retard au débit observé de 9 369,2 événements/s. Voir preuves/copies.json.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres

  La racine a été recalculée avec hashlib sur les événements canoniques, puis le maillon custody a été recalculé depuis les champs de l’enveloppe et le parent stocké. Les deux valeurs correspondent.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche

  100 lots parallèles acceptés. SQL confirme l’absence de doublon de parent et la vérification de la chaîne renvoie true.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé

  Sur les deux nœuds froids avec MinIO du kit, le client Python MinIO authentifié en root a testé les données d’un lot signé et les deux manifestes. Sur chaque clé, un PUT classique, un DELETE sans version et un DELETE avec versionId ont renvoyé AccessDenied. Une seconde création conditionnelle a renvoyé PreconditionFailed. Les 16 opérations ont été refusées. Les lectures par clé et par version ont retourné les octets et le versionId initiaux. Rétention COMPLIANCE confirmée. Voir preuves/worm.json.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées

  Le corps JSON passe la validation du schéma officiel. Prometheus renvoie les mesures des trois nœuds, du retard de copie, de la dernière vérification et de la restauration.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0

  Après l’envoi des fixtures de fuite, la série hk_db_secret_scan_suspects utilisée par le panneau G vaut 0.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s

  Un objet de test N1 altéré a été détecté et restauré en 0,5 s sur la copie locale.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit

  Une altération locale a été réparée octet pour octet en 1,8 s. Une entrée restore dans audit_log correspond à l’incident marqué restored.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s

  Après docker compose stop cold-n2, la requête probe_success du panneau F est passée à 0 en 2,38 s. Le lot de cinq événements a obtenu 202, les cinq lignes sont présentes et N3 a reçu la copie. Après redémarrage, N2 a rattrapé ce lot en 1,7 s.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min

  N2 a rattrapé le lot en 1,7 s après redémarrage. Une autre répétition a redémarré l’API avec N2 hors ligne et une tâche en attente. Après reprise, le contrôle des octets par version, des manifestes et des nouvelles tentatives idempotentes a réussi sur les trois nœuds.
- [x] âge de la dernière vérification sous 15 s

  Le dernier horodatage de vérification exposé par l’API avait moins de 15 secondes pendant le contrôle local.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

  Requêtes des panneaux exécutées via les sources Grafana sur 10 min. C affiche les détections, les réparations, zéro incident ouvert, une durée SQL moyenne de 0,071 s, un âge de 3,61 s et une chaîne valide. F indique la disponibilité, le débit, la panne, le retard, les objets en attente et l’écart des nombres d’objets. Les manifestes ajoutent des objets sur N2.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit

  Trois recherches omettant chacune l’un des en-têtes requis ont renvoyé HTTP 403 et ajouté trois refus au journal.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde

  Sur 2 407 555 événements, les recherches par log_id, batch_id, pseudonyme IP source ou destination, empreinte de feuille, de lot, racine ou empreinte d’objet ont renvoyé le contenu masqué et une preuve valide en 18 à 117 ms pour un résultat.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité

  Résultat masqué avec une approbation et contenu déchiffré avec les deux. L’audit est consultable par dossier.
- [x] export massif refusé

  Une demande de 101 résultats sur une page renvoie export et HTTP 429.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides

  Après effacement, wrapped_key vaut NULL, la recherche déchiffrée renvoie [ERASED] et la racine Merkle est inchangée. La chaîne reste valide.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable

  L’effacement avec le seul jeton jury renvoie HTTP 403. Avec les deux approbations, la référence de clé correspond à l’entrée d’audit.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée

  Le recalcul indépendant confirme les 122 maillons. Prometheus renvoie les résultats d’accès forensique et les effacements alimentant la zone 5.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

  Les requêtes de G sur 10 min renvoient environ 7 refus et 2 exports bloqués (increase), 5 sujets effacés et hk_chain_valid pour audit à 1. Le recalcul indépendant a vérifié 122 entrées.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms

  Sur volumes neufs avec les neuf images du kit, le générateur du kit (--rate 15000 --duration 60 --workers 32) a envoyé 1 800 lots de 500 événements. Tous ont reçu 202, sans erreur 500. Les 900 000 événements ont pris 96,059 s, soit 9 369,2 événements/s. Le p99 client vaut 2 574,48 ms. Côté serveur, aucun des 1 800 lots n’est entré dans le compartiment de 50 ms. Le p99 serveur est supérieur à 1 s et inférieur ou égal à 2,5 s. Voir preuves/charge-finale.json et preuves/serveur.txt.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s

  Essai local court de 54 500 événements en 0,746 s. Quatre lots valides à difficulté 8 ont reçu 202 et les 105 lots à PoW invalide ont reçu 429. GET /health en 52 ms. Cet essai ne démontre pas la tenue prolongée à 50 000 événements/s.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles

  Comparaison des lignes TYPE de /metrics aux deux listes du kit, 14/14 et 15/15. Les requêtes War Room exécutées via Grafana ont renvoyé débit et latence, validations PoW, incidents et restaurations, retard des trois copies, accès et effacements.
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)

  Pendant les essais de charge, de refus, de panne et de réparation, 117 requêtes sur 117 des tableaux provisionnés ont fourni des échantillons numériques ou des lignes SQL non nulles sur dix minutes. Le fichier preuves/grafana.json donne les nombres par requête via les sources de Grafana. Les seuils de performance restent dépassés.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS

  Le validateur public a réussi avec les neuf images du kit après la charge (preuves/validation-publique.txt). Le précontrôle final échoue sur preuves_cochees tant que des points restent ouverts.
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min

  La répétition hors ligne à partir du ZIP décompressé a atteint healthy en 36,0 s, construction comprise. Le générateur a utilisé une nouvelle paire de clés. Le lot signé avec cette clé a reçu 202 et celui signé avec la clé de développement a reçu 403. Voir preuves/demarrage.txt.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive

  Le README décrit le démarrage, l’architecture, la protection des données, les limites et l’assistance. L’inspection des entrées ZIP confirme l’absence de .env et de clé privée.

## Répétition locale et limites

Les rapports charge-60s.json et charge-groupee.json concernent les essais antérieurs à la politique de création exclusive. Au premier essai avec cette politique (charge-autorisation.json), 1 572 lots sur 1 800 dépassaient cinq secondes de réplication. La version actuelle utilise un service ASGI dédié à la décision d’accès, limité à 0,20 vCPU, et une API limitée à 1,40 vCPU. Le total reste de 4 vCPU.

Le premier essai utilisait une autre version de MinIO. Le démarrage isolé et les essais de protection des objets ont ensuite été reproduits avec hk2026/minio:2025-04-22. Les versions COMPLIANCE protégées de N2 et N3 ont refusé la suppression ciblée. La politique de création exclusive empêche également de masquer la version protégée avec une nouvelle écriture. Les lectures de restauration utilisent le numéro de version conservé en base.

Le tableau D indique un écart nul entre les refus de la base et ceux de l’API. Le démarrage des conteneurs est mesuré via containerd lorsque la version de l’API Docker est incompatible avec cAdvisor.
