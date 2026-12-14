# Équipe terea — Chronique de confiance

Membres déclarés par l’équipe : Ahmed laassiri et Othmane Bouchta.

## Démarrage

Charger le lot d'images officiel et renseigner les variables de `.env.example` dans l'environnement du jury. En développement, utiliser le fichier `.env` local généré par le kit.

```sh
docker compose build --pull=false
docker compose up -d --pull never
curl --fail http://localhost:19443/health
docker compose down
```

L'API écoute sur le port 19443 et la synthèse Grafana est disponible sur le port 19300, selon la configuration par défaut. `docker compose down` conserve les volumes. La création d'une base neuve applique les migrations dans l'ordre.

## Réinitialisation sur une pile de test

Vérifier le projet avec `docker compose ls` et sauvegarder les données à conserver. Sur une pile jetable uniquement, `docker compose down -v` détruit les volumes du projet, y compris les archives et les clés. Conserver le fichier de configuration local, puis reprendre les commandes de démarrage et vérifier les quatre dépendances dans la réponse de santé. Pour un simple redémarrage, utiliser `docker compose restart`.

Depuis le dossier de l’équipe, lancer `python3 outils/exercice_reset.py` avec la configuration locale. Ce script crée un projet Docker aléatoire sur des ports libres, démarre les services, écrit un marqueur SQL puis supprime uniquement les volumes de ce projet jetable. Au deuxième démarrage, il vérifie la disparition du marqueur, la garde vide et la santé des quatre dépendances, puis nettoie le projet. Chaque membre doit pouvoir expliquer pourquoi `restart` conserve les données et `down -v` efface les volumes du projet.

## Architecture

Le service FastAPI valide le schéma, la preuve de travail, le hash, la clé, la signature, la date et le rejeu. Une transaction TimescaleDB écrit les événements nettoyés, le maillon de garde et le travail de réplication. Les événements arrivent en base via `COPY`. Les transactions copient les événements en parallèle. Un verrou par identifiant de lot protège du rejeu et un verrou court sérialise l’ajout à la chaîne. Les clés effacées restent enregistrées sans valeur chiffrée et ne sont pas recréées. Le WAL utilise la compression LZ4. La réponse d'acceptation suit la validation de la transaction.

La file SQL conserve les octets nettoyés et chiffrés, compressés avec Zstandard. Un cache de 128 Mio évite de relire les mêmes octets trois fois. Si le processus redémarre, il reconstitue le contenu et les manifestes à partir de la base. Les écritures S3 utilisent If-None-Match. En cas de nouvelle tentative sur un objet existant, le service vérifie son empreinte avant d’enregistrer la version.

Trois tâches indépendantes expédient les archives. La limite est de quatre envois simultanés vers N1 et de huit vers chaque nœud froid, où un manifeste accompagne chaque lot. L'état de chaque tâche est durable et une panne de N2 ne bloque pas N1 ou N3. Les objets sont référencés par l'identifiant du lot. Les manifestes de N2 et N3 gardent les feuilles, la racine, le hash du lot signé et le hash de l'archive. Le vérificateur recalcule le hash des octets N1 et, si nécessaire, restaure la version N2 référencée dans l’enregistrement de garde, après vérification de son hash. Les compteurs du service et les mesures des exporteurs alimentent Grafana via Prometheus.

Pour la comparaison du panneau D, Prometheus conserve le compteur SQL par serveur sous `hk_db_rows_rejections_by_server`. La règle `hk_db_rows_rejections` en calcule la somme sans étiquette pour correspondre à la somme des refus de l’API. Les tableaux du jury sont inchangés.

cAdvisor utilise aussi l’espace de noms moby de containerd. Les deux variables HK_OBS_PROJECT et HK_OBS_SERVICE identifient les services lorsque les étiquettes Docker manquent. Pour le débit entrant, la règle Prometheus utilise les compteurs des interfaces réseau de l’API lus dans /proc/net/dev uniquement si cAdvisor ne fournit pas cette mesure.

Après des essais de charge, de panne et de protection des accès, exécuter `python3 outils/verifier_grafana.py` dans les dix minutes. La commande compare les requêtes provisionnées aux fichiers du jury et compte les mesures renvoyées par Grafana. Pour un port personnalisé, exporter HK_GRAFANA_PORT avant la commande.

## Protection des archives froides

Le service interne `storage-init` vérifie les buckets au démarrage puis reste actif sur le réseau de données. N2 et N3 consultent sa politique locale d’autorisation MinIO. Seul le compte propriétaire authentifié peut lire les objets ou créer une clé. Après l’initialisation, chaque écriture doit signer l’en-tête `If-None-Match: *`. MinIO refuse la création si la clé existe déjà. La politique refuse aussi la suppression simple, la suppression de version et les modifications de configuration. La rétention COMPLIANCE reste active indépendamment de ce contrôle. N1 conserve son versionnement et peut recevoir les restaurations.

Les écritures vers N2 et N3 dépendent de ce service. Lors d’une indisponibilité, la file SQL conserve les travaux à réessayer. Les requêtes d’autorisation restent dans le réseau interne et leur contenu est exclu des journaux. Le conteneur reçoit les paramètres des stockages et de rétention. Aucun port supplémentaire n’est publié.

## Vérifier les copies après une charge

Sur des volumes neufs et une fois les files de réplication vidées, exécuter la commande suivante avant toute altération volontaire ou perte d’archive.

```sh
docker compose exec -T api python - < outils/verifier_copies.py
```

Le contrôle compte les événements de chaque maillon, relit les versions des trois objets, compare leurs empreintes et recalcule les racines des deux manifestes. Il indique le maximum des délais entre le début de la transaction SQL et la fin des écritures. Le code de sortie est non nul si une copie manque, si une preuve est incohérente ou si le délai atteint cinq secondes. L’outil attend les métadonnées des lots produits par cette version.

## Protection des données

Les IP, le sujet et l'acteur sont remplacés par des pseudonymes HMAC dans les index. Le texte libre est masqué côté TimescaleDB. Les formes reconnaissables de mots de passe, jetons, cookies et clés sont retirées avant archivage. Le texte des événements signalés comme contenant une fuite est entièrement masqué. Les champs personnels conservés en archive sont chiffrés avec AES-256-GCM par sujet. L'identifiant du lot et la position de l'événement lient chaque contenu chiffré à sa preuve. La clé d'un sujet est elle-même chiffrée par la clé maîtresse. L'effacement détruit la clé du sujet et empêche sa recréation lors d'une ingestion ultérieure.

La recherche nécessite le rôle, le numéro de dossier et un motif. Deux approbations sont nécessaires pour déchiffrer le contenu. La pagination accepte 100 résultats, avec une limite globale de 500 résultats renvoyés sur une minute glissante. Le journal d'audit enregistre les décisions et conserve des pseudonymes des dossiers et motifs.

## Limites constatées

La recherche forensique repose sur l'index des événements Hot et suit sa rétention de 24 heures. Les objets et preuves restent disponibles dans les archives. Le vérificateur parcourt les archives en donnant la priorité aux lots de la dernière minute puis aux lots les moins récemment vérifiés, avec 128 lots au maximum par passage.

Les résultats de la répétition locale figurent dans `PREUVES.md`. Les premiers essais utilisaient une image MinIO de développement. Le démarrage hors ligne du ZIP a été testé avec les neuf images épinglées du kit. L’image MinIO a été récupérée via le miroir ghcr.io/l33tlamer/minio-backup, après vérification des empreintes de l’index et du manifeste linux/amd64 contre images.lock.json. Aucune connexion au miroir n’est nécessaire pour le jury.

## Assistance et licences

OpenAI Codex a été utilisé pour la conception, l'implémentation et la vérification. L'infrastructure, les vecteurs et `hklib.py` proviennent du kit de l'organisation. L'application réutilise les bibliothèques Python fournies par le socle. La roue orjson 3.11.7 est embarquée pour la sérialisation canonique des événements et des archives. La roue contient les textes des licences déclarées par orjson, MPL-2.0 et (Apache-2.0 ou MIT). La roue zstandard 0.26.0 (BSD-3-Clause) est fournie pour la file de réplication. La validation stricte utilise pydantic-core, fourni avec FastAPI. Uvicorn utilise les roues uvloop 0.24.0 (MIT et Apache-2.0) et httptools 0.9.0 (MIT) pour la boucle événementielle et le décodage HTTP. Les textes des licences sont inclus dans les roues. Les licences des images sont dans `KIT/offline-images/IMAGE_LICENSES.txt` dans le kit.
