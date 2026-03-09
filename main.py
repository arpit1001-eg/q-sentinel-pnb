from fastapi import FastAPI
from backend.scanner import scan_domain
from backend.crypto_analyzer import analyze_crypto, get_recommendations
from backend.risk_engine import compute_quantum_score
from reports.cbom_generator import generate_cbom

app = FastAPI(title="Q-Sentinel API")

@app.get("/scan/{domain}")
def scan(domain: str):
    scan_res = scan_domain(domain)
    analysis = analyze_crypto(scan_res)
    recs = get_recommendations(analysis["findings"])
    risk = compute_quantum_score(scan_res, analysis["findings"])
    cbom = generate_cbom(scan_res, analysis, risk, recs)
    return {
        "scan": scan_res,
        "analysis": analysis,
        "risk": risk,
        "recommendations": recs,
        "cbom": cbom,
    }
