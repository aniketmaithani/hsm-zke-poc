# HSM-ZKE PoC

## Hardware-Enforced Zero Key Exposure — Proof of Concept

| Property         | Value                                                               |
| ---------------- | ------------------------------------------------------------------- |
| **Platform**     | AWS CloudHSM (ap-south-1, Mumbai)                                   |
| **HSM Type**     | hsm2m.medium — FIPS 140-2 Level 3                                   |
| **Algorithm**    | AES-256-CBC (key generated in HSM hardware RNG)                     |
| **Architecture** | PKCS#11 via AWS CloudHSM SDK5                                       |
| **Guarantee**    | Key never in process RAM, never transmitted, never exportable       |
| **Components**   | `chsm.py` (provisioning) · `app.py` (Flask API) · `index.html` (UI) |

---

## 1. Problem Statement

In fintech and digital gold trading platforms, cryptographic keys are the single most critical attack surface. The conventional approach — generating keys in software (application memory, environment variables, or a secrets manager) — exposes them to a class of attacks that hardware isolation is specifically designed to prevent.

### 1.1 The Key Exposure Problem

When encryption keys live in application memory, the following attack vectors exist regardless of how well the application is written:

- **Memory scraping** — any process with sufficient OS privilege can read `/proc/<pid>/mem` and extract live AES key bytes from the Python heap
- **Core dump exfiltration** — a kernel panic or OOM kill writes process memory to disk; keys survive in the dump
- **Swap file persistence** — under memory pressure, the OS can page key bytes to disk as cleartext
- **Container escape** — in containerised environments, a container breakout can expose host memory regions
- **Hypervisor attacks** — hardware vulnerabilities (Spectre, Meltdown) can leak cross-process memory on shared cloud infrastructure
- **Cold boot attacks** — DRAM retains data for seconds after power loss; key material can be recovered from physically removed RAM
- **Secrets manager compromise** — Vault/SSM/Secrets Manager store keys in software-encrypted storage; key decryption happens in memory at use time

> **The Core Problem:** Any key that ever exists as bytes in process memory is vulnerable. The only architecturally sound solution is to ensure the key is never exposed outside of tamper-resistant hardware — not at creation, not at use, not ever.

### 1.2 What This PoC Solves

This PoC demonstrates that AES-256 encryption and decryption can be performed with **zero key material in the application process** at any point in time. The proof is not a claim — it is a live forensic scan of the Flask process memory (`/proc/self/mem`) that verifies the absence of key bytes after every operation.

---

## 2. Solution Architecture

### 2.1 How CloudHSM Achieves Zero Key Exposure

AWS CloudHSM is a dedicated hardware security module — a physical, tamper-evident device running inside AWS's data centre. When a key is generated in CloudHSM:

- The key is created using the HSM's own **hardware random number generator** — it never passes through the host OS
- The key is stored in **battery-backed, tamper-responsive RAM** inside the HSM enclosure
- The PKCS#11 interface returns only an **integer handle** (object reference) to the application — not key bytes
- All cryptographic operations (AES encrypt, decrypt, wrap, unwrap) execute inside the **HSM's dedicated processor**
- Only plaintext and ciphertext cross the HSM boundary — key material does not
- If the HSM is physically tampered with, it **zeroises all key material** automatically

### 2.2 PKCS#11 Handle vs Key Bytes

The distinction between a key handle and key bytes is the architectural foundation of this PoC:

| Approach         | Key Material Behaviour                                                               |
| ---------------- | ------------------------------------------------------------------------------------ |
| Software KMS     | Key bytes decrypted into application RAM at use time                                 |
| Software KMS     | Key is a Python `bytes` object — scannable, copyable, swappable                      |
| Software KMS     | `key.encrypt(data)` happens in Python/OpenSSL inside the process                     |
| CloudHSM PKCS#11 | `key_obj` is an integer handle — object ID in HSM-managed space                      |
| CloudHSM PKCS#11 | `key.encrypt(data)` sends data to HSM over encrypted channel; HSM returns ciphertext |
| CloudHSM PKCS#11 | No key bytes in Python heap, stack, or registers at any point                        |

### 2.3 Key Attributes: FIPS-Enforced Guarantees

Keys are created with the following PKCS#11 attributes, enforced by HSM firmware and **cannot be overridden by software**:

| Attribute         | Value   | Meaning                                                                   |
| ----------------- | ------- | ------------------------------------------------------------------------- |
| `CKA_SENSITIVE`   | `TRUE`  | HSM will never return key value in cleartext, even to authenticated users |
| `CKA_EXTRACTABLE` | `FALSE` | Key cannot be exported from the HSM in any form — wrapped or unwrapped    |
| `CKA_TOKEN`       | `TRUE`  | Key persists across sessions (stored in HSM flash, survives reboot)       |
| `CKA_PRIVATE`     | `TRUE`  | Key only accessible to authenticated Crypto Users                         |
| `KEY_TYPE`        | `AES`   | AES symmetric key                                                         |
| `KEY_LENGTH`      | `256`   | 256-bit key — maximum AES strength                                        |

---

## 3. Components

### 3.1 `chsm.py` — CloudHSM Provisioning Script

Automates the full CloudHSM cluster lifecycle from a local machine with AWS credentials. Runs in three phases:

- **Phase 1** (local): Creates CloudHSM cluster, provisions HSM, signs CSR with self-signed CA, initialises cluster
- **Phase 2** (manual on EC2): Activates cluster via `cloudhsm-cli`, creates Crypto Officer and Crypto User
- **Phase 3** (EC2): Connects via PKCS#11, generates AES-256 key, performs encrypt/decrypt demonstration

Key design decisions:

- All AWS operations use `boto3` — no dependency on AWS CLI
- CSR signing uses Python `cryptography` library — no OpenSSL binary required
- State persisted to `hsm_state.json` — phases are resumable
- Supports ARM64 (Graviton) EC2 — all SDK URLs point to `aarch64` packages

### 3.2 `app.py` — Flask API Server

A Flask application that exposes HSM operations as REST endpoints. Runs inside the VPC on the EC2 instance that has CloudHSM network access (TCP 2223–2225 to HSM ENI).

| Endpoint                    | Input                | Purpose                                   |
| --------------------------- | -------------------- | ----------------------------------------- |
| `GET  /api/health`          | —                    | HSM connectivity check, PID, token info   |
| `POST /api/hsm/key/ensure`  | —                    | Generate AES-256 key in HSM if not exists |
| `POST /api/encrypt`         | `{ plaintext }`      | Encrypt via HSM, return `ciphertext_b64`  |
| `POST /api/decrypt`         | `{ ciphertext_b64 }` | Decrypt via HSM, return plaintext         |
| `POST /api/memory/scan`     | —                    | Scan `/proc/self/mem` for key material    |
| `GET  /api/memory/snapshot` | —                    | Python GC object count snapshot           |
| `GET  /api/hsm/info`        | —                    | Slot/token details from HSM               |
| `GET  /api/log`             | —                    | Operation audit log (last 50 events)      |

### 3.3 `index.html` — Frontend POC Dashboard

A single-file HTML/CSS/JS dashboard with a terminal security aesthetic. No build toolchain required — open directly in browser with SSH port forward active.

- Architecture diagram showing Python ↔ PKCS#11 boundary ↔ HSM
- Encrypt / Decrypt UI with live ciphertext display
- Memory forensics panel — triggers `/proc/self/mem` scan and displays verdict
- Python object count snapshot — shows `bytes` objects without key material
- Live operation log streamed from Flask backend

---

## 4. Why Not HashiCorp Vault + PKCS#11

HashiCorp Vault was the initially considered approach for this PoC. After evaluation, it was determined that Vault cannot deliver the same architectural guarantee for this use case without significant cost and operational overhead.

### 4.1 Vault's PKCS#11 Seal Requires Enterprise License

Vault supports HSM integration via PKCS#11 exclusively as an **Auto-Unseal mechanism** — to protect Vault's own master key. This feature is part of **Vault Enterprise** and is not available in Vault OSS or Community Edition.

> **License cost:** Vault Enterprise pricing starts at approximately $30,000–$50,000/year depending on node count and tier. For a PoC or early-stage fintech product, this is a significant barrier before a single line of code is written.

### 4.2 Vault's Encryption is Transit-Based, Not HSM-Native

Even with an Enterprise license, Vault's Transit secrets engine operates differently from direct PKCS#11:

- Vault Transit generates and manages **Data Encryption Keys (DEKs)** inside Vault's encrypted storage, backed by the HSM-protected master key
- The DEK is **decrypted into Vault server memory** at encryption/decryption time
- Vault server RAM contains cleartext DEK material during transit operations
- The HSM protects only the **master key** — the per-secret DEKs live in Vault's memory
- This is architecturally weaker than direct PKCS#11 for use cases where per-operation key non-exposure must be provably demonstrated

### 4.3 Operational Complexity

Vault adds significant operational overhead unnecessary for a direct PKCS#11 integration:

- Vault cluster (typically 3–5 nodes for HA) must be provisioned, configured, and maintained separately
- HA requires Consul or Integrated Storage (Raft) — additional infrastructure
- Vault policies, auth methods, and audit logging must be configured separately from AWS IAM
- Vault Enterprise requires a licence management and renewal process
- For a PoC, Vault adds 2–4 weeks of setup time with no architectural advantage over direct PKCS#11

### 4.4 Direct PKCS#11 is the Correct Approach

| Property           | Direct PKCS#11             | Vault Transit (Enterprise)              |
| ------------------ | -------------------------- | --------------------------------------- |
| Key generation     | HSM hardware RNG           | Software PRNG seeded by HSM             |
| Key storage        | HSM secure flash           | Encrypted file backed by HSM master key |
| Key at use time    | Never in process memory    | DEK loaded into Vault server RAM        |
| Audit trail        | HSM audit log + app log    | Vault audit log (separate system)       |
| Cost               | CloudHSM ~$2.10/hr         | Vault Enterprise ~$30k–50k/yr           |
| PoC setup time     | ~4 hours                   | ~1–2 weeks                              |
| Key exposure proof | Live `/proc/self/mem` scan | Not directly provable at DEK level      |

---

## 5. What is Required for Production

This PoC demonstrates the architectural principle with real AWS CloudHSM hardware. The following must be addressed before deploying to production.

### 5.1 Infrastructure

- **Multi-AZ CloudHSM cluster** — minimum 2 HSMs in separate AZs for HA and CloudHSM SLA eligibility. Mumbai (ap-south-1) has 3 AZs — provision one HSM per AZ for maximum availability
- Dedicated EC2 instances for the Flask app service — separate from other workloads, inside private subnet with no public IP
- VPC endpoint or NAT Gateway for CloudHSM SDK — no public internet dependency
- Security group lockdown: allow TCP 2223–2225 only between app EC2 SG and HSM SG
- **Customer-signed HSM CA certificate** — replace the self-signed CA from this PoC with a CA signed by your organisation's PKI

### 5.2 Authentication & Access Control

- CU credentials must be rotated regularly — implement a rotation Lambda triggered on schedule
- **Separate CUs per service** — gold trading, audit service, and admin should be distinct PKCS#11 users with minimum required privileges
- Use AWS Secrets Manager or Parameter Store to inject CU password at runtime — never environment variables or code
- Enable **CloudHSM audit logging** to CloudWatch Logs — HSM-level audit trail independent of application logs
- IAM instance profile on EC2 — app authenticates to AWS via instance role, not long-lived access keys

### 5.3 Key Management

- **Key versioning** — maintain `key_v1`, `key_v2` etc. with re-encryption workflow for rotation
- **Key backup** — export HSM backup to S3 using `cloudhsm-backup`, encrypted with HSM-generated wrapping key
- Define rotation period (e.g., annual) and automate with Lambda
- **Key hierarchy (KEK/DEK)** — for high-throughput scenarios, use HSM to wrap Data Encryption Keys stored in the database; reduces direct HSM operations per transaction

### 5.4 Application

- **PKCS#11 session pooling** — sessions are not free; maintain a pool rather than open/close per request
- **Circuit breaker** — for gold trading, always fail closed (reject trade, do not proceed without encryption) on HSM connection failure
- **Throughput awareness** — CloudHSM supports ~3,000–10,000 ops/sec; instrument latency and alert on degradation
- Replace Flask dev server with `gunicorn` or `uvicorn` behind `nginx`
- Containerise with Docker on ECS/EKS; container must be in the same VPC with HSM security group access
- Expose `/api/health` as ALB target group health check with real HSM connectivity verification

### 5.5 Observability

- CloudWatch metrics for HSM: `CPUUtilization`, `JitterEntropy`, `HSMUsersAvailable`
- Application metrics: encrypt/decrypt latency (p50, p99), session pool utilisation, key operation error rate
- PagerDuty/SNS alert if HSM health check fails for >30 seconds
- Correlate HSM operation log entries with gold trade IDs via distributed trace context

### 5.6 Compliance

| Standard                      | Requirement Satisfied                                                          |
| ----------------------------- | ------------------------------------------------------------------------------ |
| FIPS 140-2 Level 3            | CloudHSM is validated — document in security attestation                       |
| PCI DSS Req 3.5/3.6           | HSM key management satisfies cryptographic key protection requirements         |
| RBI Digital Gold Guidelines   | Document HSM architecture in security assessment                               |
| ISO 27001 A.10 (Cryptography) | HSM usage satisfies cryptographic controls                                     |
| Annual Pentest                | Include HSM key extraction attempt in scope — expected result: not extractable |

### 5.7 Cost

| Item                           | Cost                                       |
| ------------------------------ | ------------------------------------------ |
| CloudHSM hsm2m.medium          | ~$2.10/hr per HSM (~$1,512/month)          |
| Production HA (2 HSMs minimum) | ~$3,024/month                              |
| CloudHSM API calls             | No per-call charge — HSM-hour billing only |
| EC2 (Graviton t4g.small)       | ~$12/month                                 |
| **Total (minimum HA)**         | **~$3,036/month**                          |

> CloudHSM does not offer reserved pricing — cost is purely on-demand. High-throughput workloads are cost-efficient at scale since there is no per-operation charge.

---

## 6. Quick Start

> **EC2 Architecture:** This guide assumes **AMD64 (x86_64)** EC2 — e.g. `t3.medium`, `m5.large`, `c5.xlarge` running **Ubuntu 22.04 LTS**. All CloudHSM SDK package URLs below are for `amd64`. If you are on Graviton (ARM64), replace `amd64` with `aarch64` in every package URL.

### Prerequisites

| What          | Requirement                                                             |
| ------------- | ----------------------------------------------------------------------- |
| AWS account   | CloudHSM service-linked role must exist (`AWSServiceRoleForCloudHSM`)   |
| Local machine | Python 3.10+, `pip install boto3 cryptography`                          |
| EC2 instance  | Ubuntu 22.04, AMD64, inside the same VPC as the CloudHSM cluster        |
| Network       | EC2 security group must include the CloudHSM cluster SG (TCP 2223–2225) |
| Python (EC2)  | Python 3.10+, `python3-venv` package                                    |

---

### Step 0 — Clone and install local deps

```bash
# On your LOCAL machine
git clone <repo-url>
cd hsm-zke-poc

pip install boto3 cryptography
```

---

### Step 1 — Provision CloudHSM cluster (local machine → AWS)

This creates the CloudHSM cluster, provisions one HSM, signs the CSR, and initialises the cluster. It runs entirely from your laptop using boto3.

```bash
python chsm.py --phase1 \
  --access-key  <AWS_ACCESS_KEY_ID> \
  --secret-key  <AWS_SECRET_ACCESS_KEY> \
  --session-token <AWS_SESSION_TOKEN> \   # omit if using long-term credentials
  --region      ap-south-1 \
  --vpc-id      vpc-xxxxxxxxxxxxxxxxx \
  --subnets     subnet-aaa,subnet-bbb,subnet-ccc \
  --hsm-subnet  subnet-aaa \
  --hsm-az      ap-south-1a \
  --cluster-name my-hsm-cluster
```

> State is saved to `hsm_state.json` after each step — if the script is interrupted, re-run the same command and it will resume from where it stopped.

At the end of Phase 1, the script prints:

- The **HSM ENI IP** (e.g. `172.31.39.237`) — note this down
- The **PRECO password** — needed for Phase 2 activation

---

### Step 2 — Fix security groups if HSM is unreachable (local machine)

After Phase 1, test connectivity from EC2:

```bash
# Run this ON EC2
nc -zv <HSM_ENI_IP> 2223
```

If this times out or fails, the EC2 instance is missing the CloudHSM cluster security group. Run the support script from your **local machine**:

```bash
python attach_cloudhsm_sg.py \
  --access-key  <AWS_ACCESS_KEY_ID> \
  --secret-key  <AWS_SECRET_ACCESS_KEY> \
  --private-ip  <EC2_PRIVATE_IP> \
  --region      ap-south-1
```

The script will:

1. Find the EC2 instance by private IP
2. Look up the `launch-wizard-1` base SG
3. Auto-discover the `cloudhsm-cluster-*` SG
4. Attach both to the instance

**Options:**

```bash
# If you already know the SG IDs (faster, no lookups):
python attach_cloudhsm_sg.py \
  --private-ip     <EC2_PRIVATE_IP> \
  --base-sg-id     sg-0aaaaaaa \
  --cloudhsm-sg-id sg-0bbbbbbb

# Keep all existing SGs and add the new ones on top:
python attach_cloudhsm_sg.py \
  --private-ip  <EC2_PRIVATE_IP> \
  --keep-existing

# Preview changes without applying (dry-run):
python attach_cloudhsm_sg.py \
  --private-ip  <EC2_PRIVATE_IP> \
  --dry-run
```

Re-test connectivity after running:

```bash
# ON EC2 — should print "succeeded"
nc -zv <HSM_ENI_IP> 2223
```

---

### Step 3 — Install CloudHSM SDK5 on EC2 (AMD64)

SSH into EC2 and run:

```bash
# ── CloudHSM CLI (for cluster activation and user management) ──
wget https://s3.amazonaws.com/cloudhsmv2-software/CloudHsmClient/Focal/cloudhsm-cli_latest_u20.04_amd64.deb
sudo apt install -y ./cloudhsm-cli_latest_u20.04_amd64.deb

# ── CloudHSM PKCS#11 library (for Python app.py) ──
wget https://s3.amazonaws.com/cloudhsmv2-software/CloudHsmClient/Focal/cloudhsm-pkcs11_latest_u20.04_amd64.deb
sudo apt install -y ./cloudhsm-pkcs11_latest_u20.04_amd64.deb

# ── Configure both SDKs to point to the HSM IP ──
sudo /opt/cloudhsm/bin/configure-cli -a <HSM_ENI_IP>
sudo /opt/cloudhsm/bin/configure-pkcs11 -a <HSM_ENI_IP>

# ── Verify ──
/opt/cloudhsm/bin/cloudhsm-cli --version
ls /opt/cloudhsm/lib/libcloudhsm_pkcs11.so   # must exist
```

> **ARM64 (Graviton)?** Replace `amd64` with `aarch64` in the two `wget` URLs above. Everything else is identical.

---

### Step 4 — Copy trust anchor cert to EC2

The `customerCA.crt` was generated by `chsm.py --phase1` and saved to `./hsm_certs/` on your local machine.

```bash
# From LOCAL machine
scp -i your-key.pem ./hsm_certs/customerCA.crt ubuntu@<EC2_PUBLIC_IP>:~/

# On EC2
sudo cp ~/customerCA.crt /opt/cloudhsm/etc/customerCA.crt
```

---

### Step 5 — Activate cluster and create Crypto User (on EC2)

This is Phase 2 — the one-time cluster activation. Use the PRECO password printed by `chsm.py --phase1`.

```bash
/opt/cloudhsm/bin/cloudhsm-cli interactive
```

Inside the interactive shell:

```
# Activate using PRECO password (one-time step)
cluster activate
> Enter PRECO password: <PRECO_PASSWORD_FROM_PHASE1>
> Enter new CO password: <YOUR_NEW_CO_PASSWORD>
> Confirm new CO password: <YOUR_NEW_CO_PASSWORD>

# Log in as the new Crypto Officer
login --username admin --role crypto-officer
> Enter password: <YOUR_NEW_CO_PASSWORD>

# Create a Crypto User for the application
user create --username <CU_USERNAME> --role crypto-user
> Enter password: <CU_PASSWORD>
> Confirm password: <CU_PASSWORD>

# Verify
user list

quit
```

Test the CU login:

```bash
/opt/cloudhsm/bin/cloudhsm-cli interactive
> login --username <CU_USERNAME> --role crypto-user
# Should print: "Logged in as <CU_USERNAME>"
> quit
```

---

### Step 6 — Set up Python environment on EC2

```bash
# Install venv support if missing
sudo apt install -y python3.12-venv   # or python3.10-venv / python3.11-venv

# Create venv and install all deps
python3 -m venv ~/cloudhsm-env
source ~/cloudhsm-env/bin/activate

pip install flask flask-cors python-pkcs11 boto3 cryptography

# Verify PKCS#11 library loads
python -c "
import pkcs11
lib = pkcs11.lib('/opt/cloudhsm/lib/libcloudhsm_pkcs11.so')
print('PKCS#11 library loaded OK')
"
```

---

### Step 7 — Run Phase 3: encrypt/decrypt test (on EC2)

```bash
source ~/cloudhsm-env/bin/activate

python chsm.py --phase3 \
  --hsm-ip     <HSM_ENI_IP> \
  --cu-user    <CU_USERNAME> \
  --cu-password <CU_PASSWORD>
```

Expected output:

```
[OK]  Connected to token: hsm1
[OK]  Session opened successfully
[OK]  AES-256 key generated inside HSM. Label: 'gold-aes-256'
[OK]  Ciphertext : <base64>...
[OK]  Decrypted  : Hello ...
[OK]  Verification PASSED: decrypted == original plaintext
      The AES key was NEVER in Python process memory at any point.
```

---

### Step 8 — Run the Flask PoC API (on EC2)

```bash
source ~/cloudhsm-env/bin/activate

HSM_CU_USER=<CU_USERNAME> \
HSM_CU_PASSWORD=<CU_PASSWORD> \
python app.py
```

The server starts on port `5050`. To change the port:

```bash
PORT=8080 HSM_CU_USER=... HSM_CU_PASSWORD=... python app.py
```

---

### Step 9 — Access the frontend (local machine)

```bash
# SSH tunnel — forwards EC2:5050 to localhost:5050
ssh -L 5050:localhost:5050 ubuntu@<EC2_PUBLIC_IP> -i your-key.pem -N &

# Open index.html in your browser (file:// works — it calls http://localhost:5050/api/...)
open index.html       # macOS
xdg-open index.html   # Linux
```

---

### Step 10 — Verify key non-exposure (the proof)

```bash
# 1. HSM health check
curl -s http://localhost:5050/api/health | python3 -m json.tool

# 2. Ensure key exists in HSM
curl -s -X POST http://localhost:5050/api/hsm/key/ensure | python3 -m json.tool

# 3. Encrypt
CIPHER=$(curl -s -X POST http://localhost:5050/api/encrypt \
  -H "Content-Type: application/json" \
  -d '{"plaintext":"Gold trade: BUY 10g TradeID GT-001"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['ciphertext_b64'])")

echo "Ciphertext: $CIPHER"

# 4. Decrypt
curl -s -X POST http://localhost:5050/api/decrypt \
  -H "Content-Type: application/json" \
  -d "{\"ciphertext_b64\": \"$CIPHER\"}" | python3 -m json.tool

# 5. THE PROOF — scan Flask process memory for key material
#    Expect: "verdict": "KEY_NOT_IN_MEMORY", "suspicious": []
curl -s -X POST http://localhost:5050/api/memory/scan \
  -H "Content-Type: application/json" \
  -d '{}' | python3 -m json.tool
```

---

### Teardown — delete cluster to stop billing

```bash
# From LOCAL machine
python chsm.py --delete \
  --access-key <AWS_ACCESS_KEY_ID> \
  --secret-key <AWS_SECRET_ACCESS_KEY> \
  --cluster-id <CLUSTER_ID>    # from hsm_state.json if omitted
```

> CloudHSM costs ~$2.10/hr. Delete immediately after testing if not needed.

---

## 7. Repository Structure

| File                    | Purpose                                                                      |
| ----------------------- | ---------------------------------------------------------------------------- |
| `chsm.py`               | CloudHSM cluster provisioning, HSM init, Phase 1–3 automation                |
| `attach_cloudhsm_sg.py` | Support script — attaches CloudHSM SG to EC2 when HSM is unreachable         |
| `app.py`                | Flask REST API — PKCS#11 operations, memory forensics endpoints              |
| `index.html`            | Single-file frontend dashboard — no build step required                      |
| `README.md`             | This document                                                                |
| `hsm_state.json`        | Auto-generated — persists cluster/HSM IDs across phases (**gitignore this**) |
| `hsm_certs/`            | Auto-generated — CA cert, cluster cert (**gitignore this**)                  |

---

_HSM-ZKE PoC · AWS CloudHSM · ap-south-1 · AES-256 · FIPS 140-2 Level 3_
