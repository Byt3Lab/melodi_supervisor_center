# MELODI Supervisor Center (`melodi_supervisor_center`)

Orchestrateur central sécurisé (Control Plane) pour la gestion multi-serveurs et multi-déploiements d'instances **MELODI ERP centrales** (`type_distribution: "central"`).

## Fonctionnalités clés

- **Registre de flotte centralisé** : enrôlement et suivi en temps réel des instances MELODI centrales (santé, `boot_id`, `boot_ts`, version Core, inventaire des modules et langues).
- **Clusters optionnels & Schémas cibles** : gérez chaque instance individuellement ou regroupez plusieurs instances au sein d'un cluster partageant un même manifeste (Core, modules, langues).
- **Catalogue d'artefacts vérifiés** : téléversement d'archives `.zip` (Core, modules, packs de langues) avec scan **anti-Zip-Slip** et empreinte **SHA-256**, stockées hors webroot (`storage/supervisor_center/artifacts/`).
- **Rolling Update & Circuit Breaker** : déploiement progressif instance par instance (vérification d'un nouveau `boot_ts` strictement supérieur avant de passer au nœud suivant) et arrêt automatique en cas d'échec.
- **Commandes à distance** : `sync`, `soft_reload`, `restart`, suspension et révocation instantanée d'une instance.
- **Journal d'audit sécurité** : traçabilité complète des enrôlements, échecs HMAC, révocations, publications d'artefacts et déploiements.

## Sécurité (Zero-Trust)

- **Enrôlement OTP** : jetons à usage unique (256 bits, TTL 15 min), stockés hachés en **SHA-256**.
- **Authentification Agent** : clé API hachée SHA-256 + signature **HMAC-SHA256** sur chaque requête (`METHOD + PATH + TIMESTAMP + NONCE + SHA256(BODY)`).
- **Anti-Replay** : fenêtre temporelle stricte **±60 secondes** + registre de nonces uniques.
- **Chiffrement au repos** : secrets partagés chiffrés via **Fernet (AES-128-CBC + HMAC-SHA256)**.
- **Manifestes signés** : chaque manifeste servi aux agents est signé en HMAC-SHA256.

## Installation & Accès

1. Placez le module dans `modules/melodi_supervisor_center`.
2. Activez-le depuis l'administration MELODI (`Modules`).
3. Accédez à l'interface SPA : `/admin/melodi_supervisor_center/`.
4. Générez un jeton OTP à usage unique puis configurez `melodi_supervisor_instance` sur chaque instance centrale cible.
