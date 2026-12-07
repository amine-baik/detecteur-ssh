import unittest
from datetime import datetime, timedelta

from detecteur import analyser_ligne, detecter

T0 = datetime(2026, 12, 7, 8, 0, 0)
DEUX_MIN = timedelta(minutes=2)


def evt(secondes, type_evt="echec", ip="203.0.113.1"):
    return (T0 + timedelta(seconds=secondes), type_evt, "root", ip)


class TestLecture(unittest.TestCase):
    def test_format_recent(self):
        l = "2026-12-07T08:00:00.12+01:00 pc sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2"
        self.assertEqual(analyser_ligne(l), [evt(0)])

    def test_ancien_format(self):
        l = "Dec  7 08:00:00 pc sshd[1]: Failed password for invalid user bob from 203.0.113.1 port 22 ssh2"
        self.assertEqual(analyser_ligne(l)[0][1:], ("echec", "bob", "203.0.113.1"))

    def test_message_repete(self):
        l = "Dec  7 08:00:00 pc sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.1 port 22 ssh2]"
        self.assertEqual(len(analyser_ligne(l)), 3)

    def test_ligne_inutile(self):
        self.assertEqual(analyser_ligne("Dec  7 08:00:00 pc cron[1]: bonjour"), [])

    def test_faux_nom_de_compte(self):
        # Le pirate met une fausse IP dans le nom : il faut garder la vraie
        l = "Dec  7 08:00:00 pc sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.1 port 22 ssh2"
        self.assertEqual(analyser_ligne(l)[0][3], "203.0.113.1")


class TestDetection(unittest.TestCase):
    def test_attaque(self):
        self.assertEqual(len(detecter([evt(i) for i in range(5)], 5, DEUX_MIN)), 1)

    def test_sous_le_seuil(self):
        self.assertEqual(detecter([evt(i) for i in range(4)], 5, DEUX_MIN), [])

    def test_echecs_espaces(self):
        self.assertEqual(detecter([evt(i * 600) for i in range(10)], 5, DEUX_MIN), [])

    def test_pirate_entre(self):
        e = [evt(i) for i in range(5)] + [evt(10, "succes")]
        self.assertEqual(detecter(e, 5, DEUX_MIN)[0]["entres"], ["root"])

    def test_succes_avant_attaque(self):
        e = [evt(0, "succes")] + [evt(i) for i in range(10, 20)]
        self.assertEqual(detecter(e, 5, DEUX_MIN)[0]["entres"], [])


if __name__ == "__main__":
    unittest.main()
