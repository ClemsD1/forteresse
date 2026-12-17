# L'Atelier — recettes maison & cuisine à partager

Application web de partage de recettes construite avec Flask, PostgreSQL, SQLAlchemy et Docker Compose. L'interface est en français et s'adapte aux mobiles.

## Démarrer avec Docker

Prérequis : Docker Desktop avec le plugin Compose et `mkcert` (sur Windows : `winget install FiloSottile.mkcert`).

1. Copier `.env.example` vers `.env`.
2. Générer les secrets (Python installé suffit ; aucune dépendance du projet n'est requise) :

   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
   python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
   ```

3. Renseigner les résultats, dans l'ordre, comme valeurs distinctes de `SECRET_KEY`, `FERNET_KEY` et `DATA_ENCRYPTION_KEY` dans `.env`, puis définir deux mots de passe PostgreSQL longs et différents : `POSTGRES_PASSWORD` pour l'administrateur d'initialisation et `APP_DB_PASSWORD` pour le compte utilisé par l'application. Garder `PUBLIC_ORIGIN=https://localhost` et `COOKIE_SECURE=true`.

   `FERNET_KEY` est une clé Fernet Base64 URL-safe de 32 octets ; elle reste nécessaire pour lire les anciennes valeurs et préserver l'empreinte HMAC des adresses e-mail. `DATA_ENCRYPTION_KEY` est une clé Base64 URL-safe distincte de 32 octets pour AES-256-GCM. Chaque commande ci-dessus génère une nouvelle valeur indépendante. Gardez toutes les clés hors du dépôt et sauvegardez-les de façon sécurisée.
4. Installer et approuver l'autorité locale de mkcert, puis générer un certificat pour le nom utilisé dans le navigateur :

   ```powershell
   mkcert -install
   New-Item -ItemType Directory -Force .\certs
   mkcert -cert-file .\certs\localhost.pem -key-file .\certs\localhost-key.pem localhost
   ```

   `mkcert -install` ajoute son autorité locale au magasin de certificats de confiance Windows. Les certificats et clés du dossier `certs` sont ignorés par Git : ne les partagez pas.
5. Construire et démarrer les services :

   ```powershell
   docker compose up --build
   ```

6. Ouvrir [https://localhost](https://localhost). `http://localhost` redirige vers HTTPS ; Caddy termine TLS avec le certificat mkcert et relaie les requêtes vers Flask. Le port Flask n'est pas publié sur l'hôte.
7. Dans un second terminal, créer le compte administrateur initial :

   ```powershell
   docker compose exec web flask --app wsgi create-admin
   ```

Les services utilisent des volumes nommés pour PostgreSQL, les avatars et l'état Caddy. Le serveur HTTP du conteneur est Waitress ; `init-db` crée les tables au démarrage. Pour un vrai produit, remplacez cette initialisation par des migrations versionnées. Caddy termine TLS et envoie `Strict-Transport-Security: max-age=31536000` sur les réponses HTTPS. En déploiement avec un autre proxy, configurez `TRUST_PROXY` seulement si l'application n'est accessible qu'à travers ce proxy, puis définissez `PUBLIC_ORIGIN` sur l'origine HTTPS publique.

La connexion limite les échecs à 5 par minute et par compte et 20 par minute et par adresse IP. La vérification TOTP et les codes de secours ont les mêmes limites. Le stockage des compteurs est en mémoire par défaut ; configurez `RATELIMIT_STORAGE_URI` avec un Redis partagé pour les déploiements multi-instance ou pour conserver les compteurs après redémarrage. Les sessions sont stockées dans PostgreSQL, renouvelées à l'authentification et révoquées à la déconnexion ; exécutez régulièrement `flask --app wsgi session_cleanup` pour purger les sessions expirées.

Les erreurs internes renvoient un message générique aux visiteurs. Flask journalise le détail et la trace côté serveur ; le mode debug est désactivé par défaut. N'activez `--debug` que pour le développement local, jamais sur le serveur de production.

Le script [db/init/001-create-app-role.sh](db/init/001-create-app-role.sh) crée au premier démarrage un rôle PostgreSQL applicatif sans droits de super-utilisateur, création de base ou création de rôle. Cette base reçoit uniquement les droits CRUD sur les tables futures et l'utilisation des séquences. La configuration Compose connecte Flask avec ce rôle via `APP_DB_USER` et `APP_DB_PASSWORD`, tandis que `POSTGRES_USER` reste réservé à l'initialisation de PostgreSQL.

## Développement local

Les dépendances directes sont listées dans `requirements.in`. `requirements.txt` est le lockfile généré et commité : il épingle les dépendances directes et transitives, avec leurs empreintes SHA-256. L'installation vérifie ces empreintes. Pour le régénérer après revue d'une modification de `requirements.in` :

```powershell
python -m pip install pip-tools
python -m piptools compile --generate-hashes --strip-extras --output-file=requirements.txt requirements.in
```

Le pipeline vérifie que le lockfile s'installe avec ses empreintes, puis l'audite avec `pip-audit`. Un paquet typosquatté imite le nom d'un paquet légitime pour tromper les personnes qui l'ajoutent. Le lockfile bloque les changements de contenu non approuvés après son établissement, mais ne détecte pas à lui seul un nom malveillant ajouté dès le départ ; il faut vérifier le projet PyPI officiel avant d'accepter une nouvelle dépendance.

Python 3.12+ et PostgreSQL sont recommandés. Sans `DATABASE_URL`, l'application utilise une base SQLite locale (utile pour les essais).

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --require-hashes -r requirements.txt
$env:SECRET_KEY = (py -c "import secrets; print(secrets.token_hex(32))")
$env:FERNET_KEY = (py -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())")
$env:DATA_ENCRYPTION_KEY = (py -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())")
$env:COOKIE_SECURE = "false" # HTTP uniquement pour le développement local
flask --app wsgi init-db
flask --app wsgi run --debug
```

Dans un autre terminal activé, créer un administrateur avec `flask --app wsgi create-admin`.

## Fonctionnalités

- Inscription, connexion, déconnexion par formulaire POST et profil membre.
- Suppression définitive du compte depuis le profil après confirmation du mot de passe : effacement des recettes et commentaires associés, du facteur TOTP, des codes de secours, des sessions actives et de l’avatar.
- Double authentification TOTP activable depuis le profil après confirmation du mot de passe : QR code confirmé avant activation, code à usage unique demandé à la connexion avec une tolérance d'un intervalle de 30 secondes, et dix codes de secours Argon2id à usage unique. Les secrets TOTP sont chiffrés en AES-256-GCM dans `totp_factor`, avec un nonce aléatoire de 12 octets et une donnée associée distincte ; les anciennes valeurs Fernet restent lisibles pendant la migration.
- Rôles `user` et `admin` : les routes d'administration sont regroupées dans un blueprint refusé par défaut aux anonymes et aux membres ; seuls les admins peuvent ouvrir `/auth/admin` ou modérer les recettes.
- Fiches et API de recettes publiques ; modification et suppression réservées à l'auteur ou à l'admin. Les formulaires n'acceptent qu'une liste explicite de champs et fixent l'auteur au compte connecté.
- Commentaires partagés, recherche plein texte simple et filtre par catégorie en base de données.
- Avatar JPEG/PNG/WebP : taille HTTP limitée, vérification du contenu, conversion en WebP et nom de fichier aléatoire.
- API JSON publique : `GET /recettes/api/recipes`, `GET /recettes/api/recipes/<id>`.
- Protection CSRF par jeton sur les méthodes de modification, vérification de l'Origin lorsqu'il est envoyé, cookies de session HttpOnly/SameSite/Secure, HSTS sur HTTPS, requêtes ORM paramétrées, mots de passe de 12 à 128 caractères sans règles de composition, hachés avec Argon2id et un sel aléatoire (les anciens hashes Werkzeug sont mis à niveau à la prochaine connexion réussie), en-têtes de sécurité et contrôle des accès par propriétaire.
- Les e-mails sont chiffrés avec AES-256-GCM dans `email_encrypted`, avec un nonce aléatoire de 12 octets et une donnée associée propre à ce champ. L'empreinte HMAC distincte (`email_lookup`) permet l'unicité et la connexion sans stocker l'adresse en clair. `FERNET_KEY` reste requise pour cette empreinte et la lecture des anciennes valeurs ; `DATA_ENCRYPTION_KEY` chiffre les nouvelles valeurs.
- La commande `flask --app wsgi rotate-data-encryption` re-chiffre en une transaction les e-mails et secrets TOTP avec la clé AES courante, y compris les anciennes valeurs Fernet. Pour une rotation : sauvegardez la base et les clés, générez une nouvelle `DATA_ENCRYPTION_KEY`, placez l'ancienne dans `DATA_ENCRYPTION_OLD_KEY`, déployez les deux clés, exécutez la commande et vérifiez son résultat. Retirez ensuite `DATA_ENCRYPTION_OLD_KEY`, redéployez et conservez la sauvegarde selon votre politique. La perte de la clé courante avant ré-encryptage rendrait les valeurs concernées illisibles.
- Les codes de secours sont affichés une seule fois et stockés uniquement sous forme de hachages Argon2id.
- La page `/confidentialite` décrit les données traitées, leurs finalités, bases légales, durées et droits. Le nom et le contact du responsable sont encore des champs à compléter avant publication.

## Parcours d'essai

1. Depuis `https://localhost`, créer deux comptes membres de démonstration avec les pseudos `alice` et `bruno` et les adresses d'exemple réservées `alice@example.com` et `bruno@example.com`. Choisir deux mots de passe distincts de 12 caractères minimum ; aucun mot de passe de démonstration réutilisable n'est fourni.
2. Publier une recette avec Alice, puis la retrouver sans connexion via la recherche ou l'API. Se connecter avec Bruno et vérifier qu'il reçoit une réponse 403 lorsqu'il tente de modifier ou supprimer la recette d'Alice.
3. Ajouter un commentaire et un avatar avec Bruno. Créer l'administrateur initial avec la commande `docker compose exec web flask --app wsgi create-admin`, puis consulter `/auth/admin` et vérifier qu'un membre ordinaire reçoit 403.

Les routes de modification/suppression et les commentaires utilisent des formulaires POST avec jeton CSRF. Les routes de lecture JSON ne nécessitent pas d'authentification.

## Documentation Swagger

Après le démarrage de l'application, ouvrir [https://localhost/docs/](https://localhost/docs/) pour explorer la spécification OpenAPI interactive. Le document JSON est disponible à [https://localhost/openapi.json](https://localhost/openapi.json). Il décrit les routes HTML, comptes, recettes, paramètres, formulaires, authentification par session et réponses HTTP.

## Utilisation de l'IA

Une aide partielle de Copilot dans VS Code a été utilisée pendant le développement :

- investigation de problèmes et d'échecs CI, puis vérification des corrections ;
- amélioration et exécution des tests de sécurité et de comportement ;
- intégration et durcissement du pipeline GitHub Actions ;
- audit et verrouillage des dépendances ;
- préparation du rapport de tri ZAP et de sa justification.

Les éléments vérifiables sont l'historique Git, les [runs du pipeline](https://github.com/ClemsD1/forteresse/actions) et les tests exécutables avec la commande ci-dessous. Les choix et changements ont été relus par l'équipe ; l'IA a servi d'assistant et ne remplace ni la revue humaine ni la validation de la démonstration.

## Tests

```powershell
python -m unittest discover -s tests
```
