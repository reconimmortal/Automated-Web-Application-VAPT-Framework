# Security, Ethical Use, and Legal Disclaimer

## 1. Ethical Mission Statement

The **Web VAPT Framework** was engineered strictly for **defensive cybersecurity auditing, educational research, and DevSecOps compliance verification**. 

The goal of this tool is to identify misconfigurations and missing defensive controls so that application developers and security engineers can remediate vulnerabilities before malicious threat actors exploit them.

---

## 2. Non-Destructive Scanning Policy

All assessment modules within this framework strictly enforce non-destructive probing:
- **No Denial-of-Service (DoS)**: Rate limits and socket timeouts prevent connection flooding.
- **No Automated Exploitation**: The scanner identifies weaknesses (e.g. missing CSP, exposed dotfiles, weak TLS ciphers) without weaponizing exploits or altering remote state.
- **No Credential Brute-Forcing**: Authentication endpoints are discovered passively; no password spraying or brute-forcing is conducted.

---

## 3. Authorization & Legal Notice

> [!WARNING]
> Scanning systems without explicit, prior written permission from the asset owner is illegal under cybercrime laws, including the **Computer Fraud and Abuse Act (CFAA)** in the US, the **Computer Misuse Act** in the UK, the **Information Technology Act** in India, and international cyber legislation.

Only assess targets that you personally own or have documented authorization to evaluate.
