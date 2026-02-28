# Release Notes - HSM-ZKE PoC

## v0.1.0 (28 February 2026)

**Hardware-Enforced Zero Key Exposure -- Proof of Concept**

Initial release of the HSM-ZKE PoC demonstrating AES-256 encryption and decryption with zero key material in application memory, using AWS CloudHSM (PKCS#11).

### What's Included

- **`chsm.py`** -- CloudHSM cluster provisioning script (Phase 1: cluster/HSM creation, CSR signing, initialization; Phase 3: AES-256 key generation, encrypt/decrypt via PKCS#11)
- **`app.py`** -- Flask REST API exposing HSM operations (encrypt, decrypt, key generation) with live `/proc/self/mem` forensic scanning to prove key non-exposure
- **`index.html`** -- Single-file frontend dashboard with terminal security aesthetic, architecture diagram, encrypt/decrypt UI, and memory forensics panel
- **`cloudhsm_sg.py`** -- Support script to attach CloudHSM cluster security group to EC2 instances when HSM is unreachable
- **`.env.sample`** -- Sample environment configuration (all infrastructure values externalized, no hardcoded secrets)
- **`chsm_documentation.md`** -- Detailed function-wise technical documentation of `chsm.py`
- **`README.md`** -- Full project documentation with architecture, quick start guide, production checklist, and cost analysis

### Key Features

- All config (VPC, subnets, region, CA cert fields, key parameters) loaded from `.env` -- nothing hardcoded
- Idempotent provisioning steps with state persistence (`hsm_state.json`)
- Config validation at startup with clear error messages for missing values
- Cluster deletion with proper HSM polling (waits for full HSM removal before deleting cluster)
- Memory forensics endpoint that scans `/proc/self/mem` and proves AES key bytes are absent from process memory

### Author

Aniket Maithani
