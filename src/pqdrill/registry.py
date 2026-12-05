"""Small, explicitly scoped algorithm registry; not a compliance authority."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Algorithm:
    family: str
    purpose: str
    posture: str
    replacement: str
    primitive: str

REGISTRY = {
    "RSA": Algorithm("RSA", "signature or encryption", "quantum-vulnerable", "ML-DSA/SLH-DSA for signatures; redesign encryption using an approved KEM-based protocol", "unknown"),
    "ECDSA": Algorithm("ECC", "signature", "quantum-vulnerable", "ML-DSA or SLH-DSA", "signature"),
    "ECDH": Algorithm("ECC", "key agreement", "quantum-vulnerable", "Standardized hybrid key establishment or ML-KEM in an appropriate protocol", "key-agree"),
    "X25519": Algorithm("ECC", "key agreement", "quantum-vulnerable", "X25519MLKEM768 where supported", "key-agree"),
    "Ed25519": Algorithm("ECC", "signature", "quantum-vulnerable", "ML-DSA or SLH-DSA", "signature"),
    "DSA": Algorithm("DSA", "signature", "quantum-vulnerable", "ML-DSA or SLH-DSA", "signature"),
    "ML-KEM-768": Algorithm("ML-KEM", "key encapsulation", "pqc-standard", "FIPS 203; assess protocol and implementation", "kem"),
    "ML-KEM-512": Algorithm("ML-KEM", "key encapsulation", "pqc-standard", "FIPS 203; assess protocol and implementation", "kem"),
    "ML-KEM-1024": Algorithm("ML-KEM", "key encapsulation", "pqc-standard", "FIPS 203; assess protocol and implementation", "kem"),
    "ML-DSA-44": Algorithm("ML-DSA", "signature", "pqc-standard", "FIPS 204; assess protocol and implementation", "signature"),
    "ML-DSA-65": Algorithm("ML-DSA", "signature", "pqc-standard", "FIPS 204; assess protocol and implementation", "signature"),
    "ML-DSA-87": Algorithm("ML-DSA", "signature", "pqc-standard", "FIPS 204; assess protocol and implementation", "signature"),
    "SLH-DSA-SHA2-128s": Algorithm("SLH-DSA", "signature", "pqc-standard", "FIPS 205; assess protocol and implementation", "signature"),
    "X25519MLKEM768": Algorithm("HYBRID", "key agreement", "hybrid", "Assess negotiation, authentication and fallback policy separately", "key-agree"),
    "AES-256-GCM": Algorithm("AES", "authenticated encryption", "symmetric", "Review key management and nonce handling", "ae"),
    "SHA-256": Algorithm("SHA-2", "hash", "hash", "Review purpose and protocol", "hash"),
    "SHA-1": Algorithm("SHA-1", "hash", "legacy", "SHA-256 or stronger as appropriate", "hash"),
    "MD5": Algorithm("MD5", "hash", "legacy", "SHA-256 or stronger as appropriate", "hash"),
}

def canonical(value: str) -> str:
    for name in REGISTRY:
        if name.upper() == value.upper():
            return name
    raise ValueError(f"Unsupported algorithm: {value}")

def retirement(value: str) -> str:
    valid = {a.family.upper() for a in REGISTRY.values()} | {n.upper() for n in REGISTRY}
    if value.upper() not in valid:
        raise ValueError(f"Unknown retirement target: {value}")
    return value.upper()

def blocked(name: str, targets: set[str]) -> bool:
    name = canonical(name)
    keys = {name.upper(), REGISTRY[name].family.upper()}
    # Conservatively retire a hybrid if either constituent is retired.
    if name == "X25519MLKEM768":
        keys |= {"ECC", "X25519", "ML-KEM", "ML-KEM-768"}
    return bool(keys & targets)
