"""Détecteur d'attaques SSH : repère les attaques par force brute dans un journal Linux."""

import argparse
import re
import sys
from datetime import datetime, timedelta

# Une ligne du journal : date, nom du serveur, sshd[numéro]: message
LIGNE = re.compile(
    r"^(?P<date>\w{3}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)"
    r" \S+ sshd(?:-session)?\[\d+\]: (?P<message>.*)$"
)
REPETE = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
ECHEC = re.compile(
    r"^Failed password for (?:invalid user )?(?P<compte>.*) from (?P<ip>\S+) port \d+(?: ssh2)?$"
)
SUCCES = re.compile(
    r"^Accepted \S+ for (?P<compte>.*) from (?P<ip>\S+) port \d+(?: ssh2.*)?$"
)


def lire_date(texte):
    """Transforme la date du journal en datetime."""
    if texte[0].isdigit():
        # Format récent : 2026-12-07T10:00:01.123+01:00 (on garde l'heure locale)
        return datetime.strptime(texte[:19], "%Y-%m-%dT%H:%M:%S")
    # Ancien format : "Dec  7 10:00:01", sans l'année
    maintenant = datetime.now()
    date = datetime.strptime(f"{maintenant.year} {texte}", "%Y %b %d %H:%M:%S")
    if date > maintenant + timedelta(days=1):
        date = date.replace(year=date.year - 1)
    return date


def analyser_ligne(ligne):
    """Renvoie une liste d'événements (date, type, compte, ip), vide si la ligne est inutile."""
    m = LIGNE.match(ligne.strip())
    if not m:
        return []
    message, fois = m["message"], 1
    r = REPETE.match(message)
    if r:
        fois, message = int(r[1]), r[2]

    for type_evt, motif in (("echec", ECHEC), ("succes", SUCCES)):
        e = motif.match(message)
        if e:
            try:
                date = lire_date(m["date"])
            except ValueError:
                return []
            return [(date, type_evt, e["compte"], e["ip"])] * fois
    return []


def pire_moment(dates, fenetre):
    """Nombre maximum d'échecs dans une fenêtre de temps (dates triées)."""
    maximum = debut = 0
    for fin in range(len(dates)):
        while dates[fin] - dates[debut] > fenetre:
            debut += 1
        maximum = max(maximum, fin - debut + 1)
    return maximum


def detecter(evenements, seuil, fenetre):
    """Renvoie la liste des alertes, les plus graves en premier."""
    par_ip = {}
    for evt in evenements:
        par_ip.setdefault(evt[3], []).append(evt)

    alertes = []
    for ip, liste in par_ip.items():
        liste.sort(key=lambda evt: evt[0])
        echecs = [evt for evt in liste if evt[1] == "echec"]
        dates = [evt[0] for evt in echecs]
        maximum = pire_moment(dates, fenetre)
        if maximum < seuil:
            continue
        # Moment où l'attaque est repérée : le seuil est atteint dans la fenêtre
        reperee = next(
            dates[i] for i in range(seuil - 1, len(dates))
            if dates[i] - dates[i - seuil + 1] <= fenetre
        )
        # Une connexion réussie après l'attaque : le pirate est peut-être entré !
        entres = {evt[2] for evt in liste if evt[1] == "succes" and evt[0] >= reperee}
        alertes.append({
            "ip": ip,
            "total": len(echecs),
            "maximum": maximum,
            "debut": dates[0],
            "fin": dates[-1],
            "comptes": sorted({evt[2] for evt in echecs}),
            "entres": sorted(entres),
        })
    alertes.sort(key=lambda a: (not a["entres"], -a["total"]))
    return alertes


def faire_rapport(evenements, alertes, seuil, minutes):
    echecs = sum(1 for evt in evenements if evt[1] == "echec")
    lignes = [
        "=== RAPPORT DE SECURITE SSH ===",
        f"Connexions ratées   : {echecs}",
        f"Connexions réussies : {len(evenements) - echecs}",
        f"Règle               : {seuil} échecs en {minutes} min",
        f"Attaques détectées  : {len(alertes)}",
    ]
    for a in alertes:
        niveau = "CRITIQUE" if a["entres"] else "ALERTE"
        # ascii() neutralise les caractères piégés dans les noms de compte
        noms = [ascii(c)[1:-1] for c in a["comptes"]]
        suite = f" (+{len(noms) - 5} autres)" if len(noms) > 5 else ""
        lignes += [
            "",
            f"[{niveau}] {a['ip']}",
            f"   Echecs        : {a['total']} (jusqu'à {a['maximum']} en {minutes} min)",
            f"   Période       : {a['debut']} -> {a['fin']}",
            f"   Comptes visés : {', '.join(noms[:5])}{suite}",
        ]
        if a["entres"]:
            entres = ", ".join(ascii(c)[1:-1] for c in a["entres"])
            lignes.append(f"   /!\\ CONNEXION REUSSIE après l'attaque : {entres}")
    return "\n".join(lignes)


def main():
    p = argparse.ArgumentParser(description="Détecte les attaques SSH dans un journal.")
    p.add_argument("journal", help="fichier à analyser, ex : /var/log/auth.log")
    p.add_argument("--seuil", type=int, default=5, help="nombre d'échecs (défaut : 5)")
    p.add_argument("--minutes", type=int, default=2, help="durée de la fenêtre (défaut : 2)")
    p.add_argument("--rapport", help="enregistre le rapport dans ce fichier")
    args = p.parse_args()
    if args.seuil < 1 or args.minutes < 1:
        p.error("--seuil et --minutes doivent être au moins 1")

    evenements = []
    try:
        with open(args.journal, encoding="utf-8", errors="replace") as f:
            for ligne in f:
                evenements += analyser_ligne(ligne)
    except OSError as erreur:
        sys.exit(f"Impossible de lire {args.journal} : {erreur.strerror}")

    alertes = detecter(evenements, args.seuil, timedelta(minutes=args.minutes))
    rapport = faire_rapport(evenements, alertes, args.seuil, args.minutes)
    print(rapport)
    if args.rapport:
        try:
            with open(args.rapport, "w", encoding="utf-8") as f:
                f.write(rapport + "\n")
        except OSError as erreur:
            sys.exit(f"Impossible d'écrire {args.rapport} : {erreur.strerror}")


if __name__ == "__main__":
    main()
