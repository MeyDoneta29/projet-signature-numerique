# Signature numérique de documents (SHA-256 + RSA)

Projet Cryptographie, Master Cybersécurité, Université Mondiapolis, groupe 3 (Luce et Fatimata).

Outil en ligne de commande qui signe un fichier (PDF, DOCX, image, etc.) puis vérifie que le fichier n'a pas été modifié et que la signature correspond bien à la clé publique du signataire.

## Principe : hash-then-sign

1. On calcule l'empreinte **SHA-256** du fichier, lu par blocs de 64 Ko.
2. On signe cette empreinte avec la **clé privée RSA** (2048 bits, padding **RSA-PSS**). La signature est écrite dans un fichier `.sig`.
3. Pour vérifier, on recalcule l'empreinte du fichier et on contrôle la signature avec la **clé publique**. Résultat : `VALIDE` ou `INVALIDE`, avec la cause.

## Installation

Python 3.10 ou plus récent (3.11 conseillé).

```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Sous Linux ou macOS, l'activation est `source .venv/bin/activate`.

## Utilisation

Toutes les commandes se lancent depuis la racine du projet.

**1. Générer une paire de clés**

```
python -m src.cli keygen
```

Crée `private_key.pem` (clé privée, à garder secrète) et `public_key.pem` (clé publique, à partager). Options : `--private`, `--public` pour choisir les noms, `--password` pour protéger la clé privée par un mot de passe.

**2. Signer un fichier**

```
python -m src.cli sign contrat.pdf -k private_key.pem
```

Crée `contrat.pdf.sig`. Options : `-o` pour choisir le nom de la signature, `--password` si la clé privée est protégée.

**3. Vérifier une signature**

```
python -m src.cli verify contrat.pdf -k public_key.pem
```

Affiche `VALIDE` (code de sortie 0) ou `INVALIDE` avec la cause (code de sortie 1). Option `-s` pour indiquer un fichier `.sig` différent.

**4. Calculer une empreinte SHA-256**

```
python -m src.cli hash contrat.pdf
```

**5. Démonstration de l'effet avalanche**

```
python -m src.avalanche_demo
```

Montre qu'un seul caractère modifié change l'empreinte presque entièrement.

## Scénario de démonstration

1. `keygen` : génération des clés.
2. `sign contrat.pdf` : signature.
3. `verify contrat.pdf` : résultat **VALIDE**.
4. Modification d'un seul octet du fichier, puis `verify` : **INVALIDE**.
5. `verify` avec une mauvaise clé publique : **INVALIDE**.
6. `python -m src.avalanche_demo` : effet avalanche.

## Tests

```
python -m pytest -q
```

Les tests couvrent le hachage (vecteurs officiels, gros fichier), la signature (fichier modifié, mauvaise clé, signature corrompue, clé protégée par mot de passe) et la CLI de bout en bout.

## Avec Docker

```
docker compose build
docker compose run --rm app python -m pytest
```

## Structure du projet

| Fichier | Rôle |
|---|---|
| `src/hashing.py` | SHA-256 par blocs de 64 Ko, comparaison d'empreintes |
| `src/keys.py` | Génération, sauvegarde et chargement des clés RSA (PEM) |
| `src/signer.py` | Signature RSA-PSS d'un fichier |
| `src/verifier.py` | Vérification avec message VALIDE / INVALIDE |
| `src/cli.py` | Commandes `keygen`, `sign`, `verify`, `hash` |
| `src/rsa_educational.py` | RSA « pédagogique » (Miller-Rabin, Euclide étendu), **non sécurisé**, pour illustrer les maths |
| `src/avalanche_demo.py` | Démonstration de l'effet avalanche |

## Sécurité et limites

- Ne jamais publier une vraie clé privée : les fichiers `*.pem` sont ignorés par Git.
- L'outil n'a pas de PKI : rien ne prouve qu'une clé publique appartient bien à la personne annoncée (il faudrait des certificats).
- Pas d'horodatage : on ne peut pas prouver la date de la signature.
