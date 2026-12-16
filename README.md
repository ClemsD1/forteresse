# L'Atelier — recettes maison & cuisine à partager

Application web de partage de recettes construite avec Flask, PostgreSQL, SQLAlchemy et Docker Compose. L'interface est en français et s'adapte aux mobiles.

## Démarrer avec Docker

Prérequis : Docker Desktop avec le plugin Compose.

1. Copier `.env.example` vers `.env`.
2. Générer les secrets (Python installé suffit ; aucune dépendance du projet n'est requise) :

   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
   ```

3. Renseigner les résultats comme valeurs de `SECRET_KEY` et `FERNET_KEY` dans `.env`, puis définir un long `POSTGRES_PASSWORD`.

   La clé Fernet est une valeur Base64 URL-safe aléatoire de 32 octets. Sa génération avec la bibliothèque standard évite d'avoir à installer `cryptography` dans le Python global de votre ordinateur.
4. Installer mkcert et creer un certificat local approuve par votre navigateur :

   ```powershell
   mkcert -install
   New-Item -ItemType Directory -Force certs
   mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost
   ```

   Le dossier `certs/` est ignore par Git ; ne partagez pas la cle privee.
5. Construire et demarrer les services :

   ```powershell
   docker compose up --build
   ```

6. Ouvrir [https://localhost](https://localhost). Caddy redirige HTTP vers HTTPS et envoie `Strict-Transport-Security: max-age=31536000`.
7. Dans un second terminal, créer le compte administrateur initial :

   ```powershell
   docker compose exec web flask --app wsgi create-admin
   ```

Les services utilisent un volume nommé pour la base PostgreSQL et un autre pour les avatars. Le serveur HTTP du conteneur est Waitress ; `init-db` crée les tables au démarrage. Pour un vrai produit, remplacez cette initialisation par des migrations versionnées. `COOKIE_SECURE=true` est activé par défaut ; gardez-le activé derrière HTTPS.

TLS chiffre le trafic entre le navigateur et Caddy, authentifie le serveur via son certificat et detecte les modifications en transit. TLS ne garantit ni que le site est honnete, ni la securite de l application, des comptes ou des donnees apres dechiffrement. HSTS demande au navigateur de n utiliser que HTTPS pendant un an apres reception de l en tete ; il reduit les retours accidentels a HTTP, mais ne protege pas la premiere visite.

## Développement local

Python 3.12+ et PostgreSQL sont recommandés. Sans `DATABASE_URL`, l'application utilise une base SQLite locale (utile pour les essais).

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = (py -c "import secrets; print(secrets.token_hex(32))")
$env:FERNET_KEY = (py -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())")
flask --app wsgi init-db
flask --app wsgi run --debug
```

Dans un autre terminal activé, créer un administrateur avec `flask --app wsgi create-admin`.

## Fonctionnalités

- Inscription, connexion, déconnexion par formulaire POST et profil membre.
- Rôles `user` et `admin`, administration protégée et modération des recettes.
- CRUD des recettes de l'auteur (titre, histoire, catégorie, ingrédients, étapes, durée et portions).
- Commentaires partagés, recherche plein texte simple et filtre par catégorie en base de données.
- Avatar JPEG/PNG/WebP : taille HTTP limitée, vérification du contenu, conversion en WebP et nom de fichier aléatoire.
- API JSON publique : `GET /recettes/api/recipes`, `GET /recettes/api/recipes/<id>`.
- Protection CSRF, requêtes ORM paramétrées, mots de passe hachés, cookies de session HttpOnly/SameSite, en-têtes de sécurité et contrôle des accès par propriétaire.
- Les e-mails sont chiffrés avec Fernet dans la colonne `email_encrypted`. Une empreinte HMAC distincte (`email_lookup`) permet l'unicité et la connexion sans stocker l'adresse en clair. Les deux clés proviennent de variables d'environnement ; sauvegardez `FERNET_KEY` séparément et durablement, car sa perte empêche de déchiffrer les e-mails.

### Stockage des mots de passe

Les mots de passe sont hachés avec Argon2id (`argon2-cffi`) avant l'insertion du compte. Argon2id génère un sel aléatoire propre à chaque mot de passe et utilise un coût mémoire et calcul réglable : cela rend chaque essai de devinette plus cher et les tables précalculées inutiles. SHA-256 est conçu pour être rapide ; un attaquant ayant obtenu la base pourrait donc tester beaucoup plus de mots de passe par seconde. Le hash, qui commence par `$argon2id$`, est stocké dans `user.password_hash` ; le mot de passe en clair n'est ni enregistré ni journalisé.

Pour afficher le hash stocké (sans afficher de mot de passe), ouvrez un shell SQL dans PostgreSQL :

```sql
SELECT username, password_hash FROM "user";
```

Un hash aura une forme semblable à `$argon2id$v=19$m=65536,t=3,p=4$<sel>$<hash>` ; le sel et les paramètres sont inclus dans cette chaîne. Les comptes créés avec l'ancien format Werkzeug sont convertis en Argon2id après leur prochaine connexion réussie.

### Connexion et limitation des tentatives

Un échec de connexion affiche le même message, que l'adresse e-mail n'existe pas ou que le mot de passe soit incorrect : « Adresse e-mail ou mot de passe incorrect. » La connexion est limitée à 5 essais par identifiant de compte et par tranche de 15 minutes, et 20 essais par adresse IP sur la même période. La réponse de limitation a le statut HTTP 429 ; les en-têtes `X-RateLimit-*` et `Retry-After` rendent le quota observable.

Pour le mot de passe, l'inscription demande une longueur de 12 à 128 caractères, sans règles de composition imposant majuscule, chiffre ou symbole. Pour cette application mono-instance, les compteurs sont en mémoire : ils sont réinitialisés au redémarrage et ne sont pas partagés entre plusieurs instances. En production multi-instance, utilisez un stockage partagé comme Redis.

### Gestion de session

Les sessions sont stockées côté serveur dans la table SQLAlchemy `sessions` ; le navigateur ne garde que leur identifiant aléatoire. La connexion et l'inscription régénèrent cet identifiant. À la déconnexion, la session authentifiée est supprimée côté serveur. Les cookies sont `HttpOnly`, `Secure`, `SameSite=Lax` et expirent après 7 jours d'inactivité ; les données expirées sont nettoyées périodiquement.

Dans les outils développeur du navigateur, inspectez **Application/Storage → Cookies → `http://localhost:5000`**. Le cookie `session` doit afficher `HttpOnly`, `Secure`, `SameSite=Lax` et une date d'expiration. `HttpOnly` empêche JavaScript de lire le cookie, `Secure` le réserve aux connexions sécurisées (les navigateurs traitent `localhost` comme contexte sûr), `SameSite=Lax` limite son envoi dans les requêtes intersites et l'expiration borne sa durée de vie. La valeur du cookie est un identifiant opaque ; les données de session sont stockées dans PostgreSQL.

## Sécurité

### Flux et frontières de confiance

```text
 [Visiteur / membre / admin]
          │ HTTPS en production (HTTP localhost en développement)
          │ formulaires, URL, cookies, fichiers, API JSON
          ▼
 ┌──────────── Frontière : conteneur web Flask / Waitress ────────────┐
 │ CSRF, session Flask-Login, validation, contrôle propriétaire/admin │
 │                                                                   │
 │   ┌──────────────┐       ┌─────────────────────────────────────┐ │
 │   │ Templates,   │──────▶│ Données applicatives : recettes,    │ │
 │   │ routes, API  │       │ comptes, commentaires                │ │
 │   └──────┬───────┘       └──────────────────┬──────────────────┘ │
 │          │ avatars validés et convertis      │ SQLAlchemy         │
 │          ▼                                   ▼                    │
 │   Volume avatars                     Réseau Compose privé         │
 └─────────────────────────────────────────────┬─────────────────────┘
                                               │ SQL
                                               ▼
                               ┌────────────────────────────┐
                               │ Conteneur PostgreSQL +     │
                               │ volume de données         │
                               └────────────────────────────┘

 Dépendances Python et image Docker : chaîne d'approvisionnement externe
 Clés SECRET_KEY / FERNET_KEY et mot de passe PostgreSQL : configuration
 d'exploitation, hors dépôt et hors base de données.
```

Le navigateur et toute requête entrante sont non fiables. Les conteneurs web et base sont des frontières séparées ; les volumes persistants et les secrets doivent être protégés par l'exploitation. L'API publique ne sert que des données de recettes. Les e-mails sont chiffrés en base, mais les recettes et commentaires sont des contenus publics.

### Surfaces d'entrée

- **Formulaires** : inscription et connexion (`/auth/inscription`, `/auth/connexion`), avatar (`/auth/profil`), création/modification/suppression de recette et commentaires (`/recettes/...`), actions admin (`/auth/admin/...`). Données contrôlées par l'utilisateur ; les mutations POST sont protégées par CSRF et les champs sont validés.
- **URL et paramètres** : recherche `q`, catégorie, identifiants de recette et `next` de connexion ; chemins d'avatar. Longueurs/formats sont bornés ou vérifiés, et la redirection `next` est limitée à l'hôte local.
- **Cookies** : session et cookie « se souvenir de moi ». HttpOnly, Secure et SameSite=Lax sont activés ; la session serveur expire après sept jours et est renouvelée à la connexion.
- **Fichiers** : avatar multipart, limité à 4 Mo au niveau HTTP ; seuls JPEG/PNG/WebP sont décodés, réduits et réencodés avec un nom aléatoire.
- **API** : `GET /recettes/api/recipes` et `GET /recettes/api/recipes/<id>`, publiques, avec recherche et filtre. Elles n'acceptent pas de mutation.
- **Dépendances et configuration** : paquets Python installés depuis `requirements.txt`, image Python/PostgreSQL, variables `SECRET_KEY`, `FERNET_KEY`, `POSTGRES_PASSWORD` et configuration du proxy/HTTPS.

### Menaces prioritaires

| Priorité | Menace et impact | Première parade |
| --- | --- | --- |
| 1 | **Vol de compte par essais répétés** sur la connexion : prise de contrôle d'un membre ou d'un admin. Le hachage des mots de passe et le message d'erreur générique sont complétés par des quotas par compte et par adresse IP. | Garder les quotas actifs et passer à un stockage partagé si plusieurs instances sont déployées. |
| 2 | **Vol ou divulgation des secrets** (`SECRET_KEY`, `FERNET_KEY`, mot de passe DB) via `.env`, sauvegarde ou hôte compromis : usurpation de sessions ou déchiffrement des e-mails. | Garder les secrets hors Git, restreindre leur accès et les sauvegardes, puis prévoir leur rotation ; sauvegarder `FERNET_KEY` séparément. |
| 3 | **Abus des avatars** par images malformées ou conçues pour consommer CPU/mémoire lors du décodage : indisponibilité du service. | Conserver les limites de taille/pixels et le réencodage ; ajouter quotas de téléversement et limites de ressources au conteneur, et maintenir Pillow à jour. |
| 4 | **Dépendance vulnérable ou image compromise** : exécution de code dans le conteneur web ou exposition des données accessibles à ce service. | Mettre à jour et auditer régulièrement les dépendances et images, fixer aussi la version de l'image de base et reconstruire depuis des sources fiables. |
| 5 | **Abus des accès ou du contenu public** : défaut futur de contrôle d'accès exposant/modifiant une recette, ou contenu publié utilisé dans une attaque contre d'autres visiteurs. | Garder les vérifications propriétaire/admin côté serveur et l'échappement des templates ; ajouter des tests de contrôle d'accès et limiter le débit des routes publiques. |

Ces priorités sont une première analyse du déploiement décrit ici ; elles devront être révisées si l'API, les rôles, les données ou l'architecture changent.

## Parcours d'essai

1. Créer deux comptes membres et un compte admin.
2. Publier une recette avec le premier compte, puis la retrouver sans connexion via la recherche ou l'API.
3. Modifier la recette avec son auteur ; vérifier qu'un autre membre ne peut ni la modifier ni la supprimer.
4. Ajouter un commentaire et un avatar, puis consulter `/auth/admin` avec l'administrateur.

Les routes de modification/suppression et les commentaires utilisent des formulaires POST avec jeton CSRF. Les routes de lecture JSON ne nécessitent pas d'authentification.

## Tests

```powershell
python -m unittest discover -s tests
```
