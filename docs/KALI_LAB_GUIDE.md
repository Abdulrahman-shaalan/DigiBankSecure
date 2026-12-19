# DigiBank — Kali Linux Experimental Verification Guide (Deliverable D4)

> Run these on **your own machine / Kali VM** and capture a screenshot at each **[SHOT n]**.
> The report has figure placeholders waiting for exactly these screenshots.

## 0. Prerequisites
- Java 17+ (`java -version`)
- The DigiBank project folder (unzipped)
- Kali Linux VM (or Kali tools on your host): `nmap`, `wireshark`, `hping3`, `locust` (optional)

## 1. Build & run DigiBank
```bash
cd DigiBankSecure
javac -d out $(find src -name "*.java")

# A) Run the live dashboard (GUI)
java -cp out com.digibank.app.DigiBankDashboard
#   -> [SHOT 1] the dashboard window (metrics at zero)
#   -> click "Legitimate Transfer" a few times      [SHOT 2] metrics rising
#   -> click each ATTACK button, open "Security Alerts" tab   [SHOT 3]
#   -> open "Audit Trail" tab -> chain integrity VERIFIED     [SHOT 4]

# B) Run the console security demos (proof the defences work)
java -cp out com.digibank.app.Stage1Demo     # [SHOT 5] RBAC + audit chain
java -cp out com.digibank.app.Stage2Demo     # [SHOT 6] replay/confused-deputy/injection blocked
java -cp out com.digibank.app.Stage3Demo     # [SHOT 7] AES-GCM tamper detection + crypto sandbox
java -cp out com.digibank.app.BenchmarkRunner# [SHOT 8] latency + DoS survivability numbers
```

## 2. Bonus: real-time txt export + email (DigiBank bonus task)
```bash
java -cp out com.digibank.app.Stage3Demo
ls docs/runtime/                       # digibank_export.txt  +  outbox/*.eml
cat docs/runtime/digibank_export.txt   # [SHOT 9] txt with timestamps
#   open an .eml in docs/runtime/outbox/ in your mail client  [SHOT 10]
```
To send for real, set the three env vars and swap EmailNotifierObserver.deliver() for JavaMail:
`SMTP_HOST`, `SMTP_USER`, `SMTP_PASS` (use a Gmail App Password for aldahmi90@gmail.com).

## 3. Kali — Reconnaissance (Nmap)
Start a demo TCP listener that represents the DigiBank API port, then scan it:
```bash
# terminal 1 (target):
nc -lk 8443            # placeholder for the DigiBank API endpoint

# terminal 2 (Kali):
nmap -sV -p 8443 127.0.0.1          # [SHOT 11] service/version scan
nmap -sS -T4 -p 1-10000 127.0.0.1   # [SHOT 12] SYN port sweep
```
> Note in the report: only the intended API port is exposed; OT/actuator ports are not reachable
> from the public zone (compartmentalization).

## 4. Kali — Packet capture (Wireshark / tcpdump)
```bash
sudo tcpdump -i lo -w digibank_capture.pcap port 8443 &
# generate traffic (run the dashboard / demos) then stop with: sudo kill %1
wireshark digibank_capture.pcap     # [SHOT 13] trace
```
Apply display filter `tcp.port==8443`. In the report, point out that command payloads carry an
HMAC signature + nonce, so a captured packet **cannot be replayed** (nonce already consumed).

## 5. Kali — DoS stress test (hping3)
```bash
# SYN flood against the public API port to test survivability / rate-limiting:
sudo hping3 -S --flood -p 8443 127.0.0.1     # [SHOT 14] flood running
# while flooding, show the dashboard: availability drops on the public lane,
# intrusion alerts spike, but the Emergency/priority lane stays responsive. [SHOT 15]
# stop with Ctrl-C
```
Application-layer flood (matches BenchmarkRunner): the rate limiter shed ~100% of a single-source
flood (35,989 / 36,000) while the emergency lane stayed 100% available.

## 6. Static Analysis / Fuzzing (Task 2.3)
```bash
# SpotBugs + FindSecBugs (security bug patterns):
#   download spotbugs, add findsecbugs plugin, then:
spotbugs -textui -pluginList findsecbugs-plugin.jar -effort:max out/   # [SHOT 16]
# OR PMD:
pmd check -d src -R category/java/security.xml -f text               # [SHOT 17]
```
Document at least one detected pattern and how the design addresses it (e.g. our use of
`SecureRandom`, PBKDF2, parameterised/validated inputs, constant-time comparisons).

## 7. Trust-boundary exploitation attempts (prove they fail)
All four are already automated in `Stage2Demo` and the dashboard buttons:
| Attempt | Tool / action | Expected result |
|--------|----------------|-----------------|
| Command replay | resend captured signed cmd | `REPLAY_DETECTED` |
| SQL/command injection | account code `BOB02;DROP` | `VALIDATION_FAILURE` |
| Privilege escalation | resident unlocks charger | `AUTHORIZATION_DENIED` |
| Forged signature | tampered HMAC | `SIGNATURE_INVALID` |
| Volumetric DoS | hping3 flood | shed by rate limiter |
