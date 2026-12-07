"""Crée un faux journal SSH (exemple.log) pour tester le détecteur sans risque."""

import random
from datetime import datetime, timedelta

random.seed(42)  # toujours le même journal
DEBUT = datetime(2026, 12, 7, 8, 0, 0)
lignes = []


def ajouter(secondes, message):
    lignes.append((DEBUT + timedelta(seconds=secondes), message))


def echec(secondes, compte, ip, invalide=False):
    mot = "invalid user " if invalide else ""
    port = random.randint(30000, 60000)
    ajouter(secondes, f"Failed password for {mot}{compte} from {ip} port {port} ssh2")


def succes(secondes, compte, ip):
    port = random.randint(30000, 60000)
    ajouter(secondes, f"Accepted password for {compte} from {ip} port {port} ssh2")


# Amine se trompe 2 fois puis se connecte : normal, pas d'alerte
echec(60, "amine", "192.168.1.20")
echec(70, "amine", "192.168.1.20")
succes(80, "amine", "192.168.1.20")

# Attaque rapide : 57 essais, un toutes les 2 secondes
for i in range(57):
    compte = ["root", "admin", "test"][i % 3]
    echec(600 + i * 2, compte, "203.0.113.45", compte != "root")

# Attaque réussie : 20 essais puis le pirate trouve le mot de passe
for i in range(20):
    echec(1800 + i * 3, "sauvegarde", "198.51.100.7")
succes(1870, "sauvegarde", "198.51.100.7")

# Echecs très espacés (un toutes les 10 min) : sous le seuil
for i in range(6):
    echec(3600 + i * 600, "root", "192.0.2.99")

lignes.sort(key=lambda x: x[0])
with open("exemple.log", "w", encoding="utf-8") as f:
    for date, message in lignes:
        pid = random.randint(1000, 9999)
        f.write(f"{date.isoformat()}+01:00 serveur sshd[{pid}]: {message}\n")
print(f"exemple.log créé : {len(lignes)} lignes")
