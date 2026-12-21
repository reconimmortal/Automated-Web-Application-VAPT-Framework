# Installation and Execution Guide

This document provides step-by-step instructions for installing, configuring, and operating the **Web VAPT Framework** across different operating environments.

---

## 1. System Requirements

- **Operating System**: Windows 10/11, Ubuntu 20.04+, Debian 11+, macOS 12+
- **Python Version**: Python 3.11 or Python 3.12
- **Package Manager**: `pip`
- **Network Access**: Outbound TCP connectivity for target assessment probes.

---

## 2. Installation Steps

### Step 1: Clone or Open Repository
```bash
cd "d:/vapt project"
```

### Step 2: Create and Activate Virtual Environment
```bash
# Windows (PowerShell / Command Prompt)
python -m venv venv
.\venv\Scripts\activate

# Linux / macOS (Bash / Zsh)
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Environment Setup
```bash
# On Windows
copy .env.example .env

# On Linux / macOS
cp .env.example .env
```

---

## 3. Running the Application

### Option A: Interactive Web Dashboard (HTTP / HTTPS)
Start the web dashboard server:
```bash
# Standard HTTP Mode (http://127.0.0.1:5000)
python run.py --server

# Encrypted HTTPS Mode with ad-hoc SSL (https://127.0.0.1:5000)
python run.py --server --https
```
Open your browser and navigate to:
```text
http://127.0.0.1:5000   OR   https://127.0.0.1:5000
```

### Option B: Automated CLI Security Audit
Execute a full, non-destructive vulnerability assessment against a target directly from the command line:
```bash
# Full 16-Stage Security Scan
python run.py --target https://example.com

# Faster Scan with Custom Ports & Timeout
python run.py --target https://example.com --ports 80,443,8080 --timeout 5
```

---

## 4. Test Execution
Run the automated test suite with pytest:
```bash
python -m pytest -v
```
