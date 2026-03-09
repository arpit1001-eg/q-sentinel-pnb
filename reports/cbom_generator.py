import json
from datetime import datetime

def generate_cbom(scan: dict, analysis: dict, risk: dict, recs: dict) -> dict:
    return {
        "system": scan["domain"],
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "tls_version": scan["tls_version"],
        "cipher_suite": scan["cipher"],
        "key_exchange": scan["key_exchange"],
        "certificate": scan["certificate_algorithm"],
        "quantum_security_score": risk["score"],
        "quantum_status": risk["classification"],
        "quantum_safety": analysis["status"],
        "findings": analysis["findings"],
        "recommendations": recs,
    }

def cbom_to_json(cbom: dict) -> str:
    return json.dumps(cbom, indent=2)
