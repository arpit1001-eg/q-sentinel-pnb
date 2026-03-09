VULNERABLE = ["RSA", "ECC", "ECDSA", "DIFFIE-HELLMAN", "ECDHE"]
PARTIAL = ["AES128", "AES 128", "AES256", "AES 256"]

RECOMMEND = {
    "RSA": "CRYSTALS-Kyber",
    "ECDSA": "CRYSTALS-Dilithium",
    "ECC": "Falcon",
    "ECDHE": "CRYSTALS-Kyber",
    "DIFFIE-HELLMAN": "CRYSTALS-Kyber",
}

def analyze_crypto(scan: dict) -> dict:
    findings = []

    cert_algo = scan.get("certificate_algorithm", "").upper()
    for alg in VULNERABLE:
        if alg in cert_algo:
            findings.append({"type": "certificate", "algo": alg, "status": "quantum_vulnerable"})

    kx = scan.get("key_exchange", "").upper()
    for alg in VULNERABLE:
        if alg in kx:
            findings.append({"type": "key_exchange", "algo": alg, "status": "quantum_vulnerable"})

    cipher = scan.get("cipher", "").upper()
    if "AES_256" in cipher or "AES256" in cipher:
        findings.append({"type": "cipher", "algo": "AES256", "status": "partially_safe"})
    elif "AES_128" in cipher or "AES128" in cipher:
        findings.append({"type": "cipher", "algo": "AES128", "status": "partially_safe"})

    status = "Quantum Safe"
    if any(f["status"] == "quantum_vulnerable" for f in findings):
        status = "Not Quantum Safe"
    elif any(f["status"] == "partially_safe" for f in findings):
        status = "PQC Ready"

    return {"status": status, "findings": findings}

def get_recommendations(findings: list) -> dict:
    key_exchange = None
    signatures = None

    for f in findings:
        alg = f["algo"]
        if alg in RECOMMEND:
            if f["type"] == "key_exchange":
                key_exchange = RECOMMEND[alg]
            if f["type"] == "certificate":
                signatures = RECOMMEND[alg]

    if not key_exchange:
        key_exchange = "CRYSTALS-Kyber"
    if not signatures:
        signatures = "CRYSTALS-Dilithium"

    return {
        "key_exchange": key_exchange,
        "digital_signatures": signatures,
    }
