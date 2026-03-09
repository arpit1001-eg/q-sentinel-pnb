def compute_quantum_score(scan: dict, findings: list) -> dict:
    score = 50

    tls = scan.get("tls_version", "").upper()
    cipher = scan.get("cipher", "").upper()

    if "TLS1.3" in tls or "TLSV1.3" in tls:
        score += 20
    elif "TLS1.2" in tls or "TLSV1.2" in tls:
        score -= 20
    else:
        score -= 30

    for f in findings:
        alg = f["algo"]
        if "RSA" in alg:
            score -= 40
        elif "ECC" in alg or "ECDSA" in alg or "ECDHE" in alg:
            score -= 30

    if "AES256" in cipher or "AES_256" in cipher:
        score += 15
    elif "AES128" in cipher or "AES_128" in cipher:
        score += 5

    score = max(0, min(100, score))

    if score < 40:
        classification = "High Risk"
    elif score < 70:
        classification = "PQC Ready"
    else:
        classification = "Quantum Safe"

    return {"score": score, "classification": classification}
