"""
Implémentation PÉDAGOGIQUE de RSA « à la main » (sans librairie).

But : montrer les mathématiques derrière la signature RSA dans le rapport.
    - Génération de deux grands nombres premiers p et q (test de Miller-Rabin)
    - n = p * q,  φ(n) = (p-1)(q-1)
    - e = 65537,  d = e^-1 mod φ(n)
    - Signature :    s = H(m)^d mod n
    - Vérification : H(m) == s^e mod n

⚠ Ce module est du « RSA manuel » (textbook RSA, sans padding) : il est
vulnérable en pratique. L'outil réel (crypto_core.py) utilise RSA-PSS via la
librairie `cryptography`.

Exécution :  python -m signature_tool.rsa_manuel
"""

from __future__ import annotations

import hashlib
import secrets


def est_probablement_premier(n: int, tours: int = 40) -> bool:
    """Test de primalité de Miller-Rabin."""
    if n < 2:
        return False
    petits = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in petits:
        if n % p == 0:
            return n == p
    # n - 1 = 2^r * d avec d impair
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(tours):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generer_premier(bits: int) -> int:
    while True:
        candidat = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if est_probablement_premier(candidat):
            return candidat


def inverse_modulaire(a: int, m: int) -> int:
    """Algorithme d'Euclide étendu : retourne x tel que a*x ≡ 1 (mod m)."""
    ancien_r, r = a, m
    ancien_s, s = 1, 0
    while r != 0:
        q = ancien_r // r
        ancien_r, r = r, ancien_r - q * r
        ancien_s, s = s, ancien_s - q * s
    if ancien_r != 1:
        raise ValueError("Pas d'inverse modulaire.")
    return ancien_s % m


def generer_cles(bits: int = 1024, e: int = 65537):
    """Retourne ((n, e), (n, d))."""
    while True:
        p = generer_premier(bits // 2)
        q = generer_premier(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            break
    n = p * q
    d = inverse_modulaire(e, phi)
    return (n, e), (n, d)


def hacher(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def signer(message: bytes, cle_privee) -> int:
    n, d = cle_privee
    return pow(hacher(message), d, n)


def verifier(message: bytes, signature: int, cle_publique) -> bool:
    n, e = cle_publique
    return pow(signature, e, n) == hacher(message) % n


if __name__ == "__main__":
    print("=== Démonstration RSA manuel ===")
    publique, privee = generer_cles(1024)
    n, e = publique
    print(f"n ({n.bit_length()} bits) = {hex(n)[:40]}...")
    print(f"e = {e}")

    message = b"Contrat : Alice paie 100 euros a Bob."
    s = signer(message, privee)
    print(f"\nMessage   : {message.decode()}")
    print(f"SHA-256   : {hashlib.sha256(message).hexdigest()}")
    print(f"Signature : {hex(s)[:40]}...")
    print(f"Vérification du message original : {verifier(message, s, publique)}")

    falsifie = b"Contrat : Alice paie 900 euros a Bob."
    print(f"Vérification du message falsifié : {verifier(falsifie, s, publique)}")
