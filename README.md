# Compteur de visites — Sortir à Saint-Étienne

Mini-service Node.js (sans dépendance) : GET/POST /api/visit renvoie { "visits": N, "counted": bool }.
Une même IP n'est recomptée qu'après 30 minutes (1800 s). Les IP ne sont jamais stockées en clair :
seul un hash SHA-256 salé (IP_HASH_SALT) est conservé, puis purgé après 30 min.

L'état est persisté dans un dépôt GitHub privé dédié via une deploy key.
Aucun secret dans ce dépôt : IP_HASH_SALT et DATA_DEPLOY_KEY_B64 sont fournis uniquement
par les variables d'environnement du service Render.

Variables : IP_HASH_SALT, DATA_REPO, DATA_DEPLOY_KEY_B64, PORT.

Test : npm test
