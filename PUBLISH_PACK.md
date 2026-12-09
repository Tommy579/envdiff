# Publish Pack — envdiff (v1.0.0)

## Description GitHub (≤ 350 caractères)

Zero-dependency Python 3.9+ CLI to lint, safely diff (redacted by default), and scan dotenv files for leaked secrets. Pure stdlib, no network calls, no telemetry, CI-ready (--strict, --json). MIT License.

## Topics GitHub

`dotenv`, `env`, `cli`, `python`, `linter`, `diff`, `secret-scanning`, `security`, `devops`, `ci-cd`, `zero-dependencies`, `mit-license`

## Post de lancement (≤ 500 caractères)

Je partage envdiff v1.0.0, un CLI Python 3.9+ sans dépendance externe (stdlib pure, licence MIT) pour vérifier vos fichiers dotenv en local et en CI :
- check : valide syntaxe et style
- diff : compare deux fichiers (valeurs masquées par défaut)
- scan : détecte clés API et secrets courants
- audit : check + scan (+ diff) avec --strict et --json
Zéro télémétrie, zéro appel réseau.

## Prérequis humains

- **Outils `git` / `gh` et token GitHub** : absents de cet environnement. Un humain doit créer le dépôt GitHub, pousser les fichiers, renseigner la description et les topics ci-dessus, puis activer GitHub Pages sur la branche principale (`/docs`).
- **Activation des paiements Polar** : l'organisation `tom-devtools` sur Polar est actuellement en `test_mode`. Finaliser la vérification de compte / paiements Polar pour activer les encaissements réels et vérifier le lien de soutien (`https://buy.polar.sh/polar_cl_TA69Zh3BFGZY1F5MiC5NeSZ690SgC515qennY4AFC7J`) dans `docs/index.html`.
- **Publication PyPI (optionnelle)** : identifiants ou Trusted Publisher PyPI si une installation via `pip install envdiff` est souhaitée (non requis pour l'exécution directe via `python3 -m envdiff`).
- **Diffusion du post de lancement** : publier manuellement le post ci-dessus après vérification de l'URL publique du dépôt et de la page GitHub Pages.
