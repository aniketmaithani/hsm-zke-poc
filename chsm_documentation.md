# chsm.py - Technical Documentation

**Version:** 0.1.0
**Author:** Aniket Maithani
**Date:** 28 February 2026

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture and Phases](#architecture-and-phases)
3. [Imports and Dependencies](#imports-and-dependencies)
4. [Configuration (`CONFIG`)](#configuration-config)
5. [Utility: Class `C`](#utility-class-c)
6. [Utility: `log()`](#utility-log)
7. [State Management: `save_state()` and `load_state()`](#state-management-save_state-and-load_state)
8. [Phase 1 Functions (AWS Infrastructure)](#phase-1-functions-aws-infrastructure)
   - [`get_client()`](#get_client)
   - [`step1_create_cluster()`](#step1_create_cluster)
   - [`step2_create_hsm()`](#step2_create_hsm)
   - [`step3_get_cluster_csr()`](#step3_get_cluster_csr)
   - [`step4_sign_csr()`](#step4_sign_csr)
   - [`step5_initialize_cluster()`](#step5_initialize_cluster)
   - [`step6_print_preco_and_next_steps()`](#step6_print_preco_and_next_steps)
9. [Phase 3 Function (PKCS#11 Operations)](#phase-3-function-pkcs11-operations)
   - [`phase3_hsm_operations()`](#phase3_hsm_operations)
10. [Internal Helpers](#internal-helpers)
    - [`_ensure_pkcs11_configured()`](#_ensure_pkcs11_configured)
    - [`_wait_for_cluster()`](#_wait_for_cluster)
    - [`_wait_for_hsm()`](#_wait_for_hsm)
11. [Cleanup: `delete_cluster()`](#cleanup-delete_cluster)
12. [Entrypoint: `main()`](#entrypoint-main)
13. [CLI Usage and Examples](#cli-usage-and-examples)
14. [Security Considerations](#security-considerations)
15. [Cost Notes](#cost-notes)

---

## Overview

`chsm.py` is a self-contained Python script that automates the full lifecycle of an AWS CloudHSM v2 cluster: provisioning, certificate signing, initialization, and performing AES-256 cryptographic operations (encrypt and decrypt) through the PKCS#11 interface. The script is organized into three distinct phases that are designed to run on different machines depending on network access requirements.

The core purpose is to set up a hardware-backed AES-256 encryption system where **the key material never leaves the HSM hardware boundary**. All cryptographic operations (key generation, encryption, decryption) happen inside the FIPS 140-2 Level 3 certified hardware.

---

## Architecture and Phases

The script is split into three phases:

| Phase       | What It Does                                                                                                               | Where It Runs                                       | Why                                                                                                          |
| ----------- | -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| **Phase 1** | Creates the CloudHSM cluster, provisions an HSM, signs the cluster CSR with a self-signed CA, and initializes the cluster. | Local machine (or any machine with AWS credentials) | Only needs boto3 API access to AWS.                                                                          |
| **Phase 2** | Activate the cluster, change the PRECO password to a Crypto Officer (CO) password, and create a Crypto User (CU).          | EC2 instance inside the same VPC                    | Requires direct network access to the HSM ENI. This phase is manual and documented via printed instructions. |
| **Phase 3** | Generates an AES-256 key inside the HSM, encrypts plaintext, and decrypts it back.                                         | EC2 instance inside the same VPC                    | Uses the PKCS#11 shared library (`libcloudhsm_pkcs11.so`) which requires direct HSM connectivity.            |

Phase 2 is not automated by the script. It is a set of interactive CLI commands that must be executed manually. The script prints detailed instructions for this phase at the end of Phase 1.

---

## Imports and Dependencies

```python
import boto3
import json
import time
import os
import sys
import base64
from datetime import datetime, timezone, timedelta
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
```

| Module                              | Purpose                                                                                                                                                                                                                                      |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `boto3`                             | AWS SDK. Used exclusively in Phase 1 to call CloudHSMv2 API endpoints (`create_cluster`, `create_hsm`, `describe_clusters`, `initialize_cluster`, `delete_hsm`, `delete_cluster`).                                                           |
| `json`                              | Serialization of the persistent state file (`hsm_state.json`).                                                                                                                                                                               |
| `time`                              | Provides `time.time()` for polling deadlines and `time.sleep()` for wait intervals during cluster and HSM provisioning loops.                                                                                                                |
| `os`                                | File and directory operations (creating certificate output directories, removing state files, setting environment variables for AWS credentials). Also used to read `.env` values via `os.environ.get()`.                                    |
| `sys`                               | Accessing `sys.argv` to detect if no arguments were passed, and `sys.exit(1)` for error termination.                                                                                                                                         |
| `base64`                            | Encoding encrypted ciphertext blobs into Base64 strings for display and transport.                                                                                                                                                           |
| `datetime`, `timezone`, `timedelta` | Timestamping log output and setting certificate validity periods (10-year validity window).                                                                                                                                                  |
| `Path`                              | Checking file existence for the state file and PKCS#11 library.                                                                                                                                                                              |
| `dotenv` (optional)                 | Loads variables from a `.env` file into `os.environ` at startup. Wrapped in a `try/except` so the script still works without it installed; in that case, values must be set as real environment variables or the built-in defaults are used. |

**Conditionally imported (inside functions):**

| Module                               | Imported In               | Purpose                                                                                                                                                   |
| ------------------------------------ | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cryptography` (multiple submodules) | `step4_sign_csr()`        | X.509 certificate generation and CSR signing. Provides RSA key generation, certificate building, and PEM serialization without requiring the OpenSSL CLI. |
| `pkcs11`                             | `phase3_hsm_operations()` | The `python-pkcs11` library. Wraps the PKCS#11 C API to communicate with the CloudHSM PKCS#11 shared library.                                             |
| `argparse`                           | `main()`                  | CLI argument parsing.                                                                                                                                     |
| `getpass`                            | `main()`                  | Secure password input from terminal (no echo).                                                                                                            |

These imports are deferred so that Phase 1 does not require `python-pkcs11` (which is only installable on the EC2 instance), and Phase 3 does not require `cryptography` if it is not installed.

---

## Configuration (`CONFIG`)

All configuration is loaded from environment variables (via a `.env` file if `python-dotenv` is installed). Each key has a built-in default so the script works out of the box without a `.env` file. To customize, copy `.env.sample` to `.env` and edit the values.

```python
CONFIG = {
    "region": os.environ.get("AWS_REGION", "ap-south-1"),
    "vpc_id": os.environ.get("VPC_ID", "vpc-085e6162028b55c68"),
    "subnets": [s.strip() for s in os.environ.get("HSM_SUBNETS", "...").split(",")],
    "hsm_subnet": os.environ.get("HSM_SUBNET", "subnet-0a6deeb969e091ee7"),
    "hsm_az": os.environ.get("HSM_AZ", "ap-south-1a"),
    "hsm_type": os.environ.get("HSM_TYPE", "hsm2m.medium"),
    "cluster_name": os.environ.get("CLUSTER_NAME", "gold-hsm-cluster"),
    "cert_output_dir": os.environ.get("CERT_OUTPUT_DIR", "./hsm_certs"),
    "key_label": os.environ.get("KEY_LABEL", "gold-aes-256"),
    "key_id": os.environ.get("KEY_ID", "gold_key_001"),
    "key_length": int(os.environ.get("KEY_LENGTH", "256")),
    "ca_country": os.environ.get("CA_COUNTRY", "IN"),
    "ca_organization": os.environ.get("CA_ORGANIZATION", "Aniket Maithani Gold HSM CA"),
    "ca_common_name": os.environ.get("CA_COMMON_NAME", "Gold HSM Root CA"),
    "cert_validity_days": int(os.environ.get("CERT_VALIDITY_DAYS", "3650")),
}
```

| Key                  | Env Variable         | Type        | Default                       | Description                                                                                                   |
| -------------------- | -------------------- | ----------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `region`             | `AWS_REGION`         | `str`       | `ap-south-1`                  | AWS region for all API calls.                                                                                 |
| `vpc_id`             | `VPC_ID`             | `str`       | `vpc-085e6162028b55c68`       | The VPC where the CloudHSM cluster is created. The cluster's ENIs reside in this VPC.                         |
| `subnets`            | `HSM_SUBNETS`        | `list[str]` | (3 subnets)                   | Comma-separated subnet IDs. Passed to `create_cluster()`. CloudHSM requires at least one.                     |
| `hsm_subnet`         | `HSM_SUBNET`         | `str`       | `subnet-0a6deeb969e091ee7`    | The specific subnet for the single HSM instance. Must match the AZ in `hsm_az`.                               |
| `hsm_az`             | `HSM_AZ`             | `str`       | `ap-south-1a`                 | Availability Zone. Must match the AZ of `hsm_subnet`.                                                         |
| `hsm_type`           | `HSM_TYPE`           | `str`       | `hsm2m.medium`                | HSM hardware type. `hsm2m.medium` is the only type in `ap-south-1`. Supports up to 16,666 keys.               |
| `cluster_name`       | `CLUSTER_NAME`       | `str`       | `gold-hsm-cluster`            | Human-readable tag applied to the cluster via the `Name` tag.                                                 |
| `cert_output_dir`    | `CERT_OUTPUT_DIR`    | `str`       | `./hsm_certs`                 | Local directory for saving certificates. Created automatically if absent.                                     |
| `key_label`          | `KEY_LABEL`          | `str`       | `gold-aes-256`                | Label assigned to the AES key inside the HSM. Used for idempotent key lookup in Phase 3.                      |
| `key_id`             | `KEY_ID`             | `str`       | `gold_key_001`                | Binary key identifier stored inside the HSM (encoded to bytes via `.encode()`).                               |
| `key_length`         | `KEY_LENGTH`         | `int`       | `256`                         | AES key size in bits. Valid values: 128, 192, or 256.                                                         |
| `ca_country`         | `CA_COUNTRY`         | `str`       | `IN`                          | Two-letter country code used in the Root CA certificate subject (ISO 3166-1 alpha-2).                         |
| `ca_organization`    | `CA_ORGANIZATION`    | `str`       | `Aniket Maithani Gold HSM CA` | Organization name in the Root CA certificate subject.                                                         |
| `ca_common_name`     | `CA_COMMON_NAME`     | `str`       | `Gold HSM Root CA`            | Common Name (CN) in the Root CA certificate subject.                                                          |
| `cert_validity_days` | `CERT_VALIDITY_DAYS` | `int`       | `3650`                        | Validity period in days for the Root CA certificate and the signed cluster certificate. Default is ~10 years. |

---

## Utility: Class `C`

```python
class C:
    HEADER = '\033[95m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    RED    = '\033[91m'
    BOLD   = '\033[1m'
    END    = '\033[0m'
```

A namespace class (not instantiated) that holds ANSI escape code constants for terminal color output. Each attribute is a string containing the escape sequence for a specific color or style. `END` resets all formatting. These codes are embedded inline in log messages and printed instructions to provide visual distinction between informational, success, warning, and error output.

---

## Utility: `log()`

```python
def log(msg, level="info"):
```

**Parameters:**

| Parameter | Type  | Default    | Description                                                          |
| --------- | ----- | ---------- | -------------------------------------------------------------------- |
| `msg`     | `str` | (required) | The message to print.                                                |
| `level`   | `str` | `"info"`   | One of: `"info"`, `"ok"`, `"warn"`, `"error"`, `"step"`, `"manual"`. |

**Behavior:**

1. Captures the current time as `HH:MM:SS` using `datetime.now().strftime()`.
2. Selects a prefix string from a dictionary keyed by `level`:
   - `"info"` -- Cyan `[HH:MM:SS] INFO` prefix.
   - `"ok"` -- Green `[HH:MM:SS] OK` prefix.
   - `"warn"` -- Yellow `[HH:MM:SS] WARN` prefix.
   - `"error"` -- Red `[HH:MM:SS] ERR` prefix.
   - `"step"` -- Bold blue `[HH:MM:SS] ====>` prefix with a leading newline for visual separation.
   - `"manual"` -- Yellow `[MANUAL STEP]` prefix with a leading newline.
3. Falls back to an empty string if the level key is not recognized.
4. Prints the concatenated prefix and message to stdout.

This function is the sole logging mechanism throughout the script. It does not write to any file or use Python's `logging` module.

---

## State Management: `save_state()` and `load_state()`

### `save_state()`

```python
def save_state(data: dict, filepath="./hsm_state.json"):
```

**Parameters:**

| Parameter  | Type   | Default              | Description                      |
| ---------- | ------ | -------------------- | -------------------------------- |
| `data`     | `dict` | (required)           | Arbitrary dictionary to persist. |
| `filepath` | `str`  | `"./hsm_state.json"` | Path to the JSON state file.     |

**Behavior:**

Writes the dictionary to disk as formatted JSON (2-space indent). Uses `default=str` in `json.dump()` to handle any non-serializable values (e.g., datetime objects) by converting them to strings. Logs a confirmation message on success.

**Purpose:** Phase 1 calls this after every step so that if the script crashes or is interrupted, the next run can resume from where it stopped rather than re-creating resources.

### `load_state()`

```python
def load_state(filepath="./hsm_state.json") -> dict:
```

**Parameters:**

| Parameter  | Type  | Default              | Description                  |
| ---------- | ----- | -------------------- | ---------------------------- |
| `filepath` | `str` | `"./hsm_state.json"` | Path to the JSON state file. |

**Returns:** The deserialized dictionary from the state file, or an empty `dict` if the file does not exist.

**Behavior:**

Checks for file existence using `Path(filepath).exists()`. If present, reads and parses the JSON. If absent, returns `{}` so that all `.get()` checks on the returned dictionary safely return `None`.

---

## Phase 1 Functions (AWS Infrastructure)

These functions run sequentially and use the `boto3` CloudHSMv2 client. They are designed to be idempotent: each step checks the saved state and skips if the resource already exists.

---

### `get_client()`

```python
def get_client():
    return boto3.client("cloudhsmv2", region_name=CONFIG["region"])
```

**Parameters:** None.

**Returns:** A `boto3` CloudHSMv2 client bound to the configured region (`ap-south-1`).

Creates a new client on each call. Credentials are resolved by boto3's standard chain: environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), shared credentials file (`~/.aws/credentials`), or IAM role (on EC2).

---

### `step1_create_cluster()`

```python
def step1_create_cluster(client, state: dict) -> str:
```

**Parameters:**

| Parameter | Type           | Description                                                                  |
| --------- | -------------- | ---------------------------------------------------------------------------- |
| `client`  | `boto3.client` | CloudHSMv2 API client.                                                       |
| `state`   | `dict`         | Persistent state dictionary. Checked for `cluster_id` to enable idempotency. |

**Returns:** `str` -- The cluster ID (e.g., `cluster-abc123def`).

**Behavior:**

1. **Idempotency check:** If `state["cluster_id"]` exists, logs a warning and returns the existing ID immediately.
2. **Create cluster:** Calls `client.create_cluster()` with:
   - `HsmType`: From CONFIG (`hsm2m.medium`).
   - `SubnetIds`: All three subnets from CONFIG.
   - `BackupRetentionPolicy`: 7 days.
   - `TagList`: Three tags (Name, Owner, Purpose).
   - `Mode`: `"NON_FIPS"`. The comment notes to use `"FIPS"` for production PCI-DSS workloads.
3. Extracts `ClusterId` from the response.
4. **Wait:** Calls `_wait_for_cluster()` with a target state of `"UNINITIALIZED"` and a 300-second timeout. A newly created cluster transitions from `CREATE_IN_PROGRESS` to `UNINITIALIZED` once ready for an HSM.

---

### `step2_create_hsm()`

```python
def step2_create_hsm(client, cluster_id: str, state: dict) -> str:
```

**Parameters:**

| Parameter    | Type           | Description                                        |
| ------------ | -------------- | -------------------------------------------------- |
| `client`     | `boto3.client` | CloudHSMv2 API client.                             |
| `cluster_id` | `str`          | The cluster to place the HSM in.                   |
| `state`      | `dict`         | Persistent state dictionary. Checked for `hsm_id`. |

**Returns:** `str` -- The HSM ID (e.g., `hsm-xyz789`).

**Behavior:**

1. **Idempotency check:** Skips if `state["hsm_id"]` is already set.
2. **Create HSM:** Calls `client.create_hsm()` with the cluster ID and availability zone. The `IpAddress` parameter is not passed, letting AWS automatically assign an IP from the subnet's range.
3. Extracts `HsmId` and the initial `EniIp` (may be `"pending..."` at creation time).
4. **Wait:** Calls `_wait_for_hsm()` with a 600-second (10-minute) timeout. This is longer because HSM hardware provisioning typically takes 5 to 10 minutes.
5. Returns the HSM's final ENI IP address.

---

### `step3_get_cluster_csr()`

```python
def step3_get_cluster_csr(client, cluster_id: str) -> str:
```

**Parameters:**

| Parameter    | Type           | Description                           |
| ------------ | -------------- | ------------------------------------- |
| `client`     | `boto3.client` | CloudHSMv2 API client.                |
| `cluster_id` | `str`          | The cluster to retrieve the CSR from. |

**Returns:** `str` -- The PEM-encoded Certificate Signing Request.

**Behavior:**

1. Calls `client.describe_clusters()` filtered by the cluster ID.
2. Reads the `Certificates.ClusterCsr` field from the cluster description.
3. **Error handling:** Raises `RuntimeError` if the CSR is not yet available. This can happen if the HSM has not fully activated.
4. Creates the certificate output directory (`./hsm_certs/`) if it does not exist.
5. Saves the CSR to `./hsm_certs/cluster.csr`.

**Context:** When a CloudHSM reaches the `UNINITIALIZED` state, the cluster generates a CSR. This CSR must be signed by a Certificate Authority (CA) to prove ownership of the cluster. The signed certificate is submitted back to AWS in Step 5.

---

### `step4_sign_csr()`

```python
def step4_sign_csr(csr_pem: str) -> tuple[str, str]:
```

**Parameters:**

| Parameter | Type  | Description                                   |
| --------- | ----- | --------------------------------------------- |
| `csr_pem` | `str` | PEM-encoded cluster CSR obtained from Step 3. |

**Returns:** A tuple of two PEM strings: `(signed_cluster_cert, ca_cert)`.

**Behavior:**

This is the most complex function in Phase 1. It replaces what would traditionally be a series of `openssl` CLI commands with pure Python using the `cryptography` library. The function performs five sub-steps:

**Sub-step 4a -- Generate Root CA Private Key:**

- Creates an RSA 2048-bit private key using `rsa.generate_private_key()`.
- Uses a public exponent of 65537 (the standard value, also known as F4).
- This key exists only in process memory and is saved to disk at the end.

**Sub-step 4b -- Create Self-Signed Root CA Certificate:**

- Builds an X.509 certificate with:
  - Subject/Issuer: Constructed from `CONFIG["ca_country"]`, `CONFIG["ca_organization"]`, and `CONFIG["ca_common_name"]`. Subject and issuer are the same because it is self-signed.
  - Validity: `CONFIG["cert_validity_days"]` days from the current UTC time (default: 3650, roughly 10 years).
  - `BasicConstraints` extension: `ca=True`, `path_length=None` (unlimited). Marked critical.
  - `SubjectKeyIdentifier` extension: Derived from the CA's public key. Non-critical.
- Signed with SHA-256.

**Sub-step 4c -- Load and Validate Cluster CSR:**

- Parses the PEM CSR using `load_pem_x509_csr()`.
- Verifies the CSR's signature integrity with `csr.is_signature_valid`. Raises `ValueError` if invalid.

**Sub-step 4d -- Sign the CSR:**

- Builds a new X.509 certificate using the CSR's subject and public key.
- The issuer is set to the Root CA's subject (establishing the chain of trust).
- `BasicConstraints` extension: `ca=False` (this is an end-entity certificate, not a CA).
- Validity: Same `CONFIG["cert_validity_days"]` period as the CA certificate.
- Signed with the CA's private key using SHA-256.

**Sub-step 4e -- Serialize and Save:**

- Serializes the CA certificate, signed cluster certificate, and CA private key to PEM format.
- Saves three files to the certificate output directory:

| File                 | Content                            | Security Notes                                                                                                                                      |
| -------------------- | ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `customerCA.crt`     | Root CA certificate (trust anchor) | Must be copied to the EC2 instance at `/opt/cloudhsm/etc/customerCA.crt`.                                                                           |
| `customerCA.key`     | Root CA private key                | **Must be kept offline and secure.** Do NOT copy to EC2. In production, this key should be generated and stored in a separate HSM or offline vault. |
| `cluster_signed.crt` | Signed cluster certificate         | Used in Step 5 to initialize the cluster.                                                                                                           |

---

### `step5_initialize_cluster()`

```python
def step5_initialize_cluster(client, cluster_id: str, signed_cert: str, ca_cert: str):
```

**Parameters:**

| Parameter     | Type           | Description                                            |
| ------------- | -------------- | ------------------------------------------------------ |
| `client`      | `boto3.client` | CloudHSMv2 API client.                                 |
| `cluster_id`  | `str`          | The cluster to initialize.                             |
| `signed_cert` | `str`          | PEM-encoded signed cluster certificate from Step 4.    |
| `ca_cert`     | `str`          | PEM-encoded CA certificate (trust anchor) from Step 4. |

**Returns:** None.

**Behavior:**

1. Queries the cluster's current state via `describe_clusters()`.
2. **State guard:** If the cluster is already `ACTIVE` or `INITIALIZED`, logs a warning and returns early. This makes the function safe to re-run.
3. Calls `client.initialize_cluster()` with:
   - `SignedCert`: The signed cluster certificate.
   - `TrustAnchor`: The CA certificate.
4. **Wait:** Calls `_wait_for_cluster()` targeting the `"INITIALIZED"` state with a 300-second timeout.

After successful initialization, the cluster transitions from `UNINITIALIZED` to `INITIALIZED`. It is not yet `ACTIVE`; activation requires the manual PRECO password change performed in Phase 2.

---

### `step6_print_preco_and_next_steps()`

```python
def step6_print_preco_and_next_steps(client, cluster_id: str):
```

**Parameters:**

| Parameter    | Type           | Description              |
| ------------ | -------------- | ------------------------ |
| `client`     | `boto3.client` | CloudHSMv2 API client.   |
| `cluster_id` | `str`          | The initialized cluster. |

**Returns:** None.

**Behavior:**

1. Retrieves the cluster description to obtain:
   - `PreCoPassword`: The initial Crypto Officer password generated by AWS. This is a one-time-use password for the first login. If the cluster has already been activated, this field returns `"N/A"`.
   - `EniIp`: The HSM's private IP address within the VPC.
2. Prints a comprehensive block of instructions covering all eight manual steps required to complete cluster setup and run Phase 3. The instructions include:
   - Copying the trust anchor certificate to EC2.
   - Installing CloudHSM SDK5 packages (CLI and PKCS#11).
   - Configuring PKCS#11 with the HSM IP.
   - Activating the cluster (changing PRECO to CO password).
   - Creating a Crypto User (CU) for application use.
   - Testing CU login.
   - Running Phase 3 of the script.
3. Includes a cost reminder about `hsm1.medium` pricing and the command to delete the cluster.

---

## Phase 3 Function (PKCS#11 Operations)

### `phase3_hsm_operations()`

```python
def phase3_hsm_operations(hsm_ip: str, cu_user: str, cu_password: str):
```

**Parameters:**

| Parameter     | Type  | Description                                          |
| ------------- | ----- | ---------------------------------------------------- |
| `hsm_ip`      | `str` | The ENI IP address of the HSM (private, within VPC). |
| `cu_user`     | `str` | The Crypto User username created during Phase 2.     |
| `cu_password` | `str` | The Crypto User password.                            |

**Returns:** None.

**Behavior:**

This function performs three cryptographic operations entirely inside the CloudHSM hardware. It must run on an EC2 instance within the cluster's VPC.

**Setup:**

1. Imports `pkcs11` and its submodules. Exits with an error if `python-pkcs11` is not installed.
2. Defines the PKCS#11 library path: `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so` (CloudHSM SDK5).
3. Verifies the library file exists on disk. Exits with an error if absent.
4. Calls `_ensure_pkcs11_configured()` (currently a no-op, see below).
5. Loads the PKCS#11 library into the process.
6. Constructs the PIN string in CloudHSM format: `"username:password"`.
7. Enumerates token slots and verifies at least one is present.
8. Opens a read-write (RW) session authenticated with the CU credentials using a `with` statement. The session is automatically closed when the block exits.

**Step 7 -- Generate AES-256 Key:**

1. Searches for an existing key with the configured label (`gold-aes-256`) using `session.get_objects()` filtered by `ObjectClass.SECRET_KEY` and the label attribute.
2. If found, reuses the existing key handle (idempotent behavior).
3. If not found, generates a new AES-256 key with `session.generate_key()`:

| Attribute     | Value                        | Meaning                                                     |
| ------------- | ---------------------------- | ----------------------------------------------------------- |
| `key_length`  | `CONFIG["key_length"]` (256) | AES key size in bits. Loaded from `KEY_LENGTH` env var.     |
| `label`       | `CONFIG["key_label"]`        | Human-readable identifier. Loaded from `KEY_LABEL` env var. |
| `id`          | `CONFIG["key_id"].encode()`  | Binary key identifier. Loaded from `KEY_ID` env var.        |
| `store`       | `True`                       | Persist across sessions (token object, not session object). |
| `SENSITIVE`   | `True`                       | Key material cannot be read in cleartext from the HSM.      |
| `EXTRACTABLE` | `False`                      | Key cannot be exported/wrapped out of the HSM.              |
| `TOKEN`       | `True`                       | Stored on the token (persistent).                           |
| `PRIVATE`     | `True`                       | Only accessible to authenticated sessions.                  |

The capabilities allow `ENCRYPT`, `DECRYPT`, `WRAP`, and `UNWRAP` operations.

**Step 8 -- Encrypt:**

1. Defines sample plaintext: `b"Hello Aniket! This is sensitive gold trading data. Encrypted inside HSM."`.
2. Generates a 16-byte random IV using `os.urandom(16)`.
3. Encrypts using `Mechanism.AES_CBC_PAD`:
   - The mechanism is AES-CBC with PKCS#7 padding.
   - The `mechanism_param` is the IV.
   - The comment explains that AES-GCM was the initial preference (for FIPS compliance), but `python-pkcs11`'s handling of `CK_GCM_PARAMS` requires low-level manipulation. AES-CBC with a random IV is a practical alternative.
4. Constructs the encrypted blob as `IV + ciphertext` (the IV is prepended for storage because it is needed for decryption but is not secret).
5. Base64-encodes the blob for display.

**Step 9 -- Decrypt:**

1. Base64-decodes the blob.
2. Splits out the first 16 bytes as the IV and the remainder as ciphertext.
3. Decrypts using the same key handle, mechanism (`AES_CBC_PAD`), and the extracted IV.
4. Asserts that the decrypted output matches the original plaintext. Raises `AssertionError` on mismatch.

**Summary Output:**

After the session closes, prints a summary showing the key's label, size, hardware location, and the `EXTRACTABLE=False` / `SENSITIVE=True` attributes, reinforcing that the key never existed in process memory.

---

## Internal Helpers

### `_ensure_pkcs11_configured()`

```python
def _ensure_pkcs11_configured(hsm_ip):
    pass  # already configured
```

**Parameters:** `hsm_ip` (str).

**Behavior:** No-op. This is a placeholder for potential future logic to programmatically run `/opt/cloudhsm/bin/configure-pkcs11 -a <hsm_ip>` if the PKCS#11 configuration file does not already contain the correct HSM IP. Currently, it assumes the EC2 instance has already been configured via the manual steps in Phase 2.

---

### `_wait_for_cluster()`

```python
def _wait_for_cluster(client, cluster_id: str, target_state: str, timeout: int = 300):
```

**Parameters:**

| Parameter      | Type           | Default    | Description                                               |
| -------------- | -------------- | ---------- | --------------------------------------------------------- |
| `client`       | `boto3.client` | (required) | CloudHSMv2 API client.                                    |
| `cluster_id`   | `str`          | (required) | Cluster to poll.                                          |
| `target_state` | `str`          | (required) | Desired state (e.g., `"UNINITIALIZED"`, `"INITIALIZED"`). |
| `timeout`      | `int`          | `300`      | Maximum seconds to wait.                                  |

**Returns:** None (returns when target state is reached).

**Raises:**

- `RuntimeError` if the cluster enters a state containing `"FAILED"` or `"DELETE"`.
- `TimeoutError` if the target state is not reached within the timeout.

**Behavior:**

Implements a polling loop with a 15-second interval. On each iteration:

1. Calls `describe_clusters()` to get the current state.
2. Logs the state.
3. Returns if the state matches `target_state`.
4. Raises if the state contains `"FAILED"` or `"DELETE"` (indicating an unrecoverable problem).
5. Sleeps 15 seconds before the next poll.

---

### `_wait_for_hsm()`

```python
def _wait_for_hsm(client, cluster_id: str, hsm_id: str, timeout: int = 600) -> str:
```

**Parameters:**

| Parameter    | Type           | Default    | Description                                   |
| ------------ | -------------- | ---------- | --------------------------------------------- |
| `client`     | `boto3.client` | (required) | CloudHSMv2 API client.                        |
| `cluster_id` | `str`          | (required) | Cluster containing the HSM.                   |
| `hsm_id`     | `str`          | (required) | Specific HSM to poll.                         |
| `timeout`    | `int`          | `600`      | Maximum seconds to wait (default 10 minutes). |

**Returns:** `str` -- The ENI IP address of the HSM once it becomes `ACTIVE`.

**Raises:**

- `RuntimeError` if the HSM state contains `"DELETE"` or `"DEGRADED"`.
- `TimeoutError` if the HSM does not become `ACTIVE` within the timeout.

**Behavior:**

Similar polling pattern to `_wait_for_cluster()`, but with a 20-second interval (HSM provisioning is slower). Iterates through the `Hsms` list in the cluster description to find the matching HSM by ID, then checks its state and IP.

---

## Cleanup: `delete_cluster()`

```python
def delete_cluster(cluster_id: str):
```

**Parameters:**

| Parameter    | Type  | Description            |
| ------------ | ----- | ---------------------- |
| `cluster_id` | `str` | The cluster to delete. |

**Returns:** None.

**Behavior:**

1. Creates a new boto3 client via `get_client()`.
2. Retrieves all HSMs in the cluster using `describe_clusters()`.
3. Iterates through each HSM and calls `client.delete_hsm()`. Waits 30 seconds after each deletion to allow AWS to process the removal. HSMs must be deleted before the cluster can be deleted.
4. Calls `client.delete_cluster()`.
5. Removes the local `hsm_state.json` file if it exists.

This function is critical for cost management. CloudHSM billing is per-HSM per-hour. Leaving a cluster running without deleting it will accumulate charges.

---

## Entrypoint: `main()`

```python
def main():
```

**Parameters:** None (reads from `sys.argv` via `argparse`).

**Returns:** None.

**Behavior:**

The `main()` function is the CLI entrypoint gated by `if __name__ == "__main__"`. It handles argument parsing, credential injection, and routing to the correct phase.

### Argument Parsing

Uses `argparse.ArgumentParser` with `RawDescriptionHelpFormatter` to preserve the formatting of the epilog examples.

**Phase selection arguments:**

| Argument   | Type | Description                                                                      |
| ---------- | ---- | -------------------------------------------------------------------------------- |
| `--phase1` | Flag | Run Phase 1 (infrastructure setup). Also the default if no arguments are passed. |
| `--phase3` | Flag | Run Phase 3 (PKCS#11 crypto operations).                                         |
| `--delete` | Flag | Delete the cluster and all HSMs.                                                 |

**Phase 3 arguments:**

| Argument        | Type  | Default     | Description                                                                  |
| --------------- | ----- | ----------- | ---------------------------------------------------------------------------- |
| `--hsm-ip`      | `str` | None        | Required for Phase 3. HSM's ENI IP address.                                  |
| `--cu-user`     | `str` | `"gold-cu"` | Crypto User username.                                                        |
| `--cu-password` | `str` | None        | Crypto User password. If not provided, prompted interactively via `getpass`. |

**Delete arguments:**

| Argument       | Type  | Description                                                           |
| -------------- | ----- | --------------------------------------------------------------------- |
| `--cluster-id` | `str` | Cluster ID to delete. Falls back to `hsm_state.json` if not provided. |

**AWS credential arguments (optional group):**

| Argument          | Env Var Fallback        | Description                                  |
| ----------------- | ----------------------- | -------------------------------------------- |
| `--access-key`    | `AWS_ACCESS_KEY_ID`     | AWS access key.                              |
| `--secret-key`    | `AWS_SECRET_ACCESS_KEY` | AWS secret key.                              |
| `--session-token` | `AWS_SESSION_TOKEN`     | Session token for temporary STS credentials. |

### Credential Injection

If `--access-key` and/or `--secret-key` are provided, they are injected into `os.environ` so that all subsequent `boto3.client()` calls pick them up automatically without needing to pass them through the function chain.

A validation check ensures that `--access-key` and `--secret-key` are either both provided or both absent (using XOR: `bool(a) ^ bool(b)`).

### Routing

1. **`--delete` mode:** Resolves the cluster ID from `--cluster-id` or from the state file. Calls `delete_cluster()`.
2. **`--phase3` mode:** Validates that `--hsm-ip` is provided. If `--cu-password` is not provided, prompts interactively. Calls `phase3_hsm_operations()`.
3. **`--phase1` mode (or no arguments):** Detected by `args.phase1 or len(sys.argv) == 1`. Runs Steps 1 through 6 sequentially, saving state after each step. The entire Phase 1 block is wrapped in a `try/except` that logs the error and re-raises, while noting that state has been saved for resumption.

---

## CLI Usage and Examples

```bash
# Phase 1: Create cluster, HSM, sign cert, initialize
python3 chsm.py --phase1 --access-key AKIA... --secret-key wJalr...

# Phase 1 with default credentials (~/.aws/credentials or IAM role)
python3 chsm.py --phase1

# Phase 1 runs by default if no arguments are passed
python3 chsm.py

# Phase 3: Encrypt/decrypt on EC2 (prompted for password)
python3 chsm.py --phase3 --hsm-ip 10.0.1.12 --cu-user gold-cu

# Phase 3 with password on command line
python3 chsm.py --phase3 --hsm-ip 10.0.1.12 --cu-user gold-cu --cu-password Gold@HSM2025!

# Delete cluster to stop billing
python3 chsm.py --delete --cluster-id cluster-abc123def

# Delete using state file
python3 chsm.py --delete
```

---

## Security Considerations

| Aspect                   | Implementation                                                                                                                                                                                                                           |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Key isolation**        | The AES-256 key is generated inside the HSM with `SENSITIVE=True` and `EXTRACTABLE=False`. It never enters process memory.                                                                                                               |
| **CA key protection**    | The self-signed CA private key (`customerCA.key`) is saved to the local machine only. The script warns not to copy it to EC2. In production, this key should be generated in an offline HSM or dedicated CA.                             |
| **Credential handling**  | AWS credentials can be passed via CLI flags, environment variables, or IAM roles. The `--cu-password` can be entered interactively via `getpass` to avoid shell history exposure.                                                        |
| **Cluster mode**         | Set to `NON_FIPS` in the CONFIG. The comment explicitly states to use `FIPS` for production PCI-DSS workloads.                                                                                                                           |
| **IV generation**        | A 16-byte random IV is generated via `os.urandom()` for each encryption operation. The IV is stored alongside the ciphertext (it is not secret).                                                                                         |
| **Encryption mechanism** | AES-CBC with PKCS#7 padding (`CKM_AES_CBC_PAD`). The comments note AES-GCM was the preferred mechanism for authenticated encryption, but practical limitations in the `python-pkcs11` library's GCM parameter handling led to using CBC. |

---

## Cost Notes

| Instance Type  | Hourly Cost (ap-south-1, as of 2025) | Monthly Cost (approximate) |
| -------------- | ------------------------------------ | -------------------------- |
| `hsm1.medium`  | ~$1.60/hour                          | ~$1,152/month              |
| `hsm2m.medium` | ~$2.10/hour                          | ~$1,512/month              |

Billing is per-HSM, per-hour, and starts as soon as the HSM is created. The `delete_cluster()` function and `--delete` CLI flag are provided specifically to stop billing when testing is complete.
