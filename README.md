# DigiBank Secure Gateway

A secure-by-design re-engineering of a legacy banking program for a **smart-city IT/OT environment**, written in plain Java with no external libraries.

In the scenario, a bank payment can unlock an EV charger and emergency vehicles use a priority API. That means a bug in the banking API can affect real city devices. The original program (`digibank.exe`) stored names, addresses and balances in a plain text file with no login, no access control and no logs. This project replaces it with a system where **every command passes one security gateway** and every action is signed, checked and logged.

> Term project for CENG 416 Computer and Network Security, OSTIM Technical University (Fall 2026).

![Live monitoring dashboard](screenshots/dashboard_alerts.png)

---

## Highlights

- **Zero-trust command pipeline**: rate limit → validate → authorize → verify signature → check nonce → execute → audit → publish event
- **Blocks** Confused Deputy, privilege escalation, injection, replay, tampering and DoS attacks
- **p95 latency 0.21 ms** (requirement: ≤ 250 ms), measured over 2,000 signed transfers
- **DoS survival**: 36,000-request flood shed at 100%, emergency lane stayed 100% available
- **Fuzzing found 2 real bugs** (947 failing cases), both fixed and re-tested to 0
- Tested on a **public cloud VM** (Azure via GitHub Codespaces) and a **segmented network** in Cisco Packet Tracer

## Security controls

| Threat (STRIDE) | Example | Control |
|---|---|---|
| Spoofing | Log in as another user | PBKDF2-HMAC-SHA256 (120k iterations), capability tokens |
| Tampering | Change a balance or a command | HMAC-SHA256 signatures, AES-256-GCM storage, hash chain |
| Repudiation | User denies a transfer | Hash-chained SHA-256 audit log |
| Information disclosure | Read customer data | Encrypted repository |
| Denial of service | Flood the public API | Token-bucket rate limiter with a priority lane |
| Elevation of privilege | Resident unlocks a charger | Role-based capabilities (RBAC) |

## Design patterns

| Pattern | Class | Why |
|---|---|---|
| Singleton | `SecurityGateway` | One place for all security checks |
| Command | `TransferCommand`, `UnlockEvChargerCommand` | Each action is an object that can be signed and logged |
| Template Method | `AbstractSecureCommand` | The check order is `final`, so no command can skip a step |
| Observer | `SecurityEventBus` + observers | Alerts, metrics, txt export and e-mail without coupling |
| Adapter | `CityControllerAdapter`, `SandboxedCryptoAdapter` | Isolate OT devices and an untrusted crypto service |

![Architecture](screenshots/uml_deployment_simple.png)

## Attack test results

| Attack | What was tried | Result |
|---|---|---|
| Confused Deputy / privilege escalation | Resident unlocks an EV charger | `AUTHORIZATION_DENIED` |
| Replay | Same signed command sent twice | `REPLAY_DETECTED` |
| Forged command | Wrong HMAC signature | `SIGNATURE_INVALID` |
| Injection | Account code `BOB02;DROP` | `VALIDATION_FAILURE` |
| Tampering | One byte changed in the vault file | GCM decryption fails |
| DoS | 36,000 requests, 12 threads | 35,989 rejected, emergency lane 200/200 |

**DoS before and after the rate limiter** (4 bots, 5 real residents, 3 s):

| Metric | Before | After |
|---|---|---|
| Attack requests accepted | 18,654 of 18,654 | 44 of 160,000 |
| Resident p95 latency | 0.652 ms | 0.319 ms |
| Resident error rate | 0% | 0% |

Raw output is in [`docs/results/`](docs/results).

## Getting started

Requires **Java 21+** (tested on 21 and 25).

```bash
mkdir -p out && javac -d out $(find src -name "*.java")
```

| Command | What it shows |
|---|---|
| `java -cp out com.digibank.app.DigiBankDashboard` | Swing dashboard with live metrics and attack buttons |
| `java -cp out com.digibank.app.Stage1Demo` | Login, RBAC and the audit hash chain |
| `java -cp out com.digibank.app.Stage2Demo` | Replay, confused deputy, forged signature and injection blocked |
| `java -cp out com.digibank.app.Stage3Demo` | AES-GCM tamper detection, crypto sandbox, txt export and e-mail |
| `java -cp out com.digibank.app.BenchmarkRunner` | Latency percentiles and DoS survivability |
| `java -cp out com.digibank.app.DosBeforeAfter` | Same flood with and without the rate limiter |
| `java -cp out com.digibank.app.FuzzRunner` | 5,000 random and broken inputs against storage and commands |

**Real e-mail alerts (optional):** set `GMAIL_USER` and `GMAIL_APP_PASSWORD` (a Google App Password, not your account password). Without them, alerts are saved as `.eml` files in `docs/runtime/outbox/`.

## Project structure

```
src/main/java/com/digibank/
├── core/       accounts, roles, capabilities, bank service
├── security/   gateway, authentication, signing, nonces, rate limiter, audit log
├── command/    signed commands (transfer, unlock EV charger)
├── template/   AbstractSecureCommand: the fixed security pipeline
├── adapter/    OT controller and sandboxed crypto adapters
├── observer/   event bus, alerts, metrics, txt export, SMTP mailer
├── storage/    AES-256-GCM encrypted repository
├── monitor/    metrics registry for the dashboard
└── app/        dashboard, demos, benchmark, DoS test, fuzzer
docs/           report, guides, UML sources, proposal, test results
network/        Cisco Packet Tracer file
screenshots/    dashboard, UML, Nmap, Wireshark, Packet Tracer, cloud
```

## Network segmentation (Packet Tracer)

Each zone is its own VLAN (residents 10, bank gateway 20, OT/EV chargers 30, management 99) behind a router-on-a-stick with extended ACLs. Residents can reach the bank over HTTPS but cannot reach OT devices; only the gateway and admins can.

![Packet Tracer topology](screenshots/pt_topology.png)

Open [`network/DigiBank_Network.pkt`](network) in Packet Tracer 8.2+, and see [`docs/PACKET_TRACER_GUIDE.md`](docs/PACKET_TRACER_GUIDE.md) for the commands and tests.

## Cloud deployment

The same code compiled and passed every test on an Azure VM (Ubuntu 22.04, 2 vCPU, OpenJDK 25). A full `nmap -sV -p-` scan and environment check showed three cloud risks: SSH listening on all interfaces, access tokens readable from environment variables, and shared public infrastructure. The report explains each risk and its countermeasure.

## Documentation

- [`docs/report.pdf`](docs/report.pdf): full IEEE-style report (threat model, design, trade-offs, results)
- [`docs/complexity.pdf`](docs/complexity.pdf): sources of complexity and the modular solution
- [`docs/proposal.pdf`](docs/proposal.pdf): TÜBİTAK 1002-A project proposal draft
- [`docs/pseudocode.md`](docs/pseudocode.md): pipeline pseudocode
- [`docs/KALI_LAB_GUIDE.md`](docs/KALI_LAB_GUIDE.md): network attack lab steps

## Limitations and future work

- Data lives in memory and in an encrypted file; a real deployment would use a database.
- Keys are generated at start-up; production would use a key management service.
- HMAC proves requests to the gateway only; RSA/ECDSA signatures could be added for very large transfers where third-party non-repudiation matters.

## Author

**Abdulrahman Shaalan** — Computer Engineering, OSTIM Technical University
GitHub: [@Abdulrahman-shaalan](https://github.com/Abdulrahman-shaalan)
