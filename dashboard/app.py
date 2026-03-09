import streamlit as st
import requests
import pandas as pd
import json

API_URL = "http://127.0.0.1:8000"

st.set_page_config(page_title="Q-Sentinel", layout="wide")
st.title("Q-Sentinel: Quantum-Threat Aware Cryptography Scanner")

domain = st.text_input("Enter domain name", "example.com")

if st.button("Scan"):
    resp = requests.get(f"{API_URL}/scan/{domain}")
    data = resp.json()

    scan = data["scan"]
    analysis = data["analysis"]
    risk = data["risk"]
    recs = data["recommendations"]
    cbom = data["cbom"]

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Scan Summary")
        st.write(f"Domain: {scan['domain']}")
        st.write(f"TLS Version: {scan['tls_version']}")
        st.write(f"Cipher Suite: {scan['cipher']}")
        st.write(f"Key Exchange: {scan['key_exchange']}")
        st.write(f"Certificate: {scan['certificate_algorithm']}")

    with col2:
        st.subheader("Quantum Security Score")
        st.metric("Score", risk["score"])
        st.write(f"Status: {risk['classification']}")
        st.write(f"Overall Quantum Safety: {analysis['status']}")

    st.subheader("Findings")
    if analysis["findings"]:
        st.table(pd.DataFrame(analysis["findings"]))
    else:
        st.write("No issues detected.")

    st.subheader("PQC Recommendations")
    st.write(f"Key Exchange → {recs['key_exchange']}")
    st.write(f"Digital Signatures → {recs['digital_signatures']}")

    st.subheader("CBOM JSON")
    cbom_json = json.dumps(cbom, indent=2)
    st.code(cbom_json, language="json")
    st.download_button(
        "Download CBOM JSON",
        data=cbom_json,
        file_name=f"cbom_{domain}.json",
        mime="application/json",
    )
