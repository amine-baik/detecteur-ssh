# Détecteur d'attaques SSH

Petit outil Python qui lit le journal SSH d'un serveur Linux et repère les attaques par force brute (beaucoup de mots de passe testés en peu de temps).

## Fonctionnalités

- Lit les deux formats de date de `auth.log`, l'ancien et le récent
- Compte les échecs par adresse IP avec une fenêtre de temps glissante
- Signale **CRITIQUE** si une connexion réussit après l'attaque
- Seuil et durée réglables, rapport enregistrable
- Aucune bibliothèque à installer

## Utilisation

```bash
python3 generer_journal.py          # crée un faux journal
python3 detecteur.py exemple.log    # l'analyse
python3 detecteur.py exemple.log --seuil 10 --minutes 5 --rapport rapport.txt
```

Sur un vrai serveur :

```bash
sudo python3 detecteur.py /var/log/auth.log
```

## Tests

```bash
python3 test_detecteur.py
```

## Limites

- Une attaque très lente, ou répartie sur beaucoup d'adresses IP, passe sous le seuil.
- L'outil signale les attaques mais ne les bloque pas (pour cela : fail2ban).
