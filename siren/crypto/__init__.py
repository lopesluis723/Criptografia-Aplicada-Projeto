"""Cryptographic building blocks used by SIREN.

ec          prime-order subgroup of edwards25519 (via libsodium)
ringsig     scoped-linkable ring signatures with verifiable identity escrow
zkp         Schnorr proofs of possession and Chaum-Pedersen (DLEQ) proofs
hybrid      multi-recipient key-committing hybrid encryption and ECIES
blindrsa    RSA blind signatures (RFC 9474, RSABSSA-SHA384-PSS-Randomized)
timestamp   linked time-stamp tokens (RFC 3161 inspired, Haber-Stornetta chain)
pki         X.509 CA, TLS certificates and SSL contexts
keystore    password-protected storage of private keys (scrypt + AES-GCM)
"""
