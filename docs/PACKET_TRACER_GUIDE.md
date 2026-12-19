# Task 1D — Cisco Packet Tracer: DigiBank Network Segmentation

الهدف: نبني شبكة صغيرة تمثل المدينة الذكية، ونفصل كل منطقة (Zone) في VLAN، ونمنع الإنترنت/السكان من الوصول لأجهزة OT (شواحن السيارات) إلا عن طريق الـ Gateway.
هذا نفس مبدأ الكود عندنا (Adapter + Zero-Trust) لكن على مستوى الشبكة.

---

## 1) الأجهزة اللي تحطها (من أسفل Packet Tracer)

| الجهاز | الموديل | الاسم |
|---|---|---|
| Router | 2911 | R1-CITY |
| Switch | 2960-24TT | SW1-CITY |
| PC × 2 | PC-PT | RESIDENT-1 , RESIDENT-2 |
| Server | Server-PT | DIGIBANK-GW |
| PC (يمثل شاحن EV) | PC-PT | EV-CHARGER |
| PC | PC-PT | ADMIN-PC |

## 2) التوصيل (Copper Straight-Through)

| من | إلى |
|---|---|
| RESIDENT-1 Fa0 | SW1 Fa0/1 |
| RESIDENT-2 Fa0 | SW1 Fa0/2 |
| DIGIBANK-GW Fa0 | SW1 Fa0/3 |
| EV-CHARGER Fa0 | SW1 Fa0/4 |
| ADMIN-PC Fa0 | SW1 Fa0/5 |
| SW1 Gi0/1 | R1 Gi0/0 |

## 3) العناوين (Desktop > IP Configuration)

| Zone | VLAN | الشبكة | الجهاز | IP | Gateway |
|---|---|---|---|---|---|
| Residents (Public) | 10 | 192.168.10.0/24 | RESIDENT-1 / RESIDENT-2 | .11 / .12 | 192.168.10.1 |
| Bank Gateway | 20 | 192.168.20.0/24 | DIGIBANK-GW | .10 | 192.168.20.1 |
| OT (EV chargers) | 30 | 192.168.30.0/24 | EV-CHARGER | .10 | 192.168.30.1 |
| Management | 99 | 192.168.99.0/24 | ADMIN-PC | .10 | 192.168.99.1 |

Subnet mask للكل: 255.255.255.0

على السيرفر DIGIBANK-GW: Services > HTTP → خلّي **HTTPS = On** (و HTTP = Off).
ملاحظة: Packet Tracer ما يدعم بورت 8443، فنستخدم 443 بداله (نفس الفكرة).

---

## 4) أوامر السويتش SW1 (CLI — انسخ والصق)

```
enable
configure terminal
hostname SW1-CITY
vlan 10
 name RESIDENTS
vlan 20
 name BANK-GW
vlan 30
 name OT-EV
vlan 99
 name MGMT
exit
interface range fa0/1 - 2
 switchport mode access
 switchport access vlan 10
 switchport port-security
 switchport port-security maximum 1
 switchport port-security violation shutdown
 switchport port-security mac-address sticky
interface fa0/3
 switchport mode access
 switchport access vlan 20
interface fa0/4
 switchport mode access
 switchport access vlan 30
interface fa0/5
 switchport mode access
 switchport access vlan 99
interface range fa0/6 - 24
 shutdown
interface gi0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,99
end
write memory
```

## 5) أوامر الراوتر R1 (Router-on-a-stick + ACL)

```
enable
configure terminal
hostname R1-CITY
interface gi0/0
 no shutdown
interface gi0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
interface gi0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0
interface gi0/0.30
 encapsulation dot1Q 30
 ip address 192.168.30.1 255.255.255.0
interface gi0/0.99
 encapsulation dot1Q 99
 ip address 192.168.99.1 255.255.255.0
exit

! Residents: only HTTPS (and ping) to the bank gateway. Nothing to OT.
ip access-list extended RESIDENTS_IN
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.20.10 eq 443
 permit icmp 192.168.10.0 0.0.0.255 host 192.168.20.10 echo
 permit icmp 192.168.10.0 0.0.0.255 192.168.99.0 0.0.0.255 echo-reply
 deny ip any any
exit

! Gateway: answers residents, and is the ONLY one allowed to talk to OT.
ip access-list extended GATEWAY_IN
 permit tcp host 192.168.20.10 eq 443 192.168.10.0 0.0.0.255 established
 permit icmp host 192.168.20.10 192.168.10.0 0.0.0.255 echo-reply
 permit ip host 192.168.20.10 192.168.30.0 0.0.0.255
 permit ip host 192.168.20.10 192.168.99.0 0.0.0.255
 deny ip any any
exit

! OT devices: may only talk to the gateway and the admin network.
ip access-list extended OT_IN
 permit ip 192.168.30.0 0.0.0.255 host 192.168.20.10
 permit ip 192.168.30.0 0.0.0.255 192.168.99.0 0.0.0.255
 deny ip any any
exit

interface gi0/0.10
 ip access-group RESIDENTS_IN in
interface gi0/0.20
 ip access-group GATEWAY_IN in
interface gi0/0.30
 ip access-group OT_IN in
end
write memory
```

(VLAN 99 بدون ACL لأن الأدمن لازم يوصل لكل شي.)

---

## 6) الاختبارات (وصوّر كل واحد)

| # | من | الأمر | النتيجة المتوقعة | معناها |
|---|---|---|---|---|
| T1 | RESIDENT-1 | Web Browser → `https://192.168.20.10` | الصفحة تفتح ✅ | الساكن يوصل للبنك |
| T2 | RESIDENT-1 | Command Prompt → `ping 192.168.20.10` | Reply ✅ | |
| T3 | RESIDENT-1 | `ping 192.168.30.10` | Destination host unreachable / Request timed out ❌ | الساكن ما يقدر يوصل للشاحن مباشرة (يمنع Confused Deputy على مستوى الشبكة) |
| T4 | EV-CHARGER | `ping 192.168.10.11` | فشل ❌ | جهاز OT مخترق ما يقدر يهاجم السكان |
| T5 | ADMIN-PC | `ping 192.168.30.10` | Reply ✅ | الإدارة توصل |
| T6 | R1 | `show access-lists` | تظهر أرقام matches جنب كل قاعدة | دليل إن الـ ACL اشتغل |
| T7 | SW1 | `show vlan brief` و `show port-security` | البورتات في VLANs الصحيحة | |

ملاحظة: أول ping ممكن يفشل مرة وحدة بسبب ARP — عيده مرة ثانية.

اختبار إضافي (اختياري): وصّل PC جديد في بورت Fa0/1 بدل RESIDENT-1 → البورت يتقفل (port-security) ويصير أحمر.

## 7) الصور المطلوبة (احفظها في `screenshots/`)

1. `pt_topology.png` — الشبكة كاملة.
2. `pt_t1_https_ok.png` — T1.
3. `pt_t3_ot_blocked.png` — T3 (أهم صورة).
4. `pt_t5_admin_ok.png` — T5.
5. `pt_acl_counters.png` — `show access-lists`.
6. `pt_vlan_brief.png` — `show vlan brief`.

واحفظ الملف نفسه باسم `DigiBank_Network.pkt` (نحطه في الـ zip).

---

## 8) Risks and Countermeasures (this text goes in the report)

**Risk 1 – Flat network / lateral movement.** In the legacy design every device is in one network, so an attacker who reaches the public side can scan and talk to the EV chargers directly. *Countermeasure:* each zone is a separate VLAN and routing between them goes through R1, where extended ACLs allow only the needed flows (residents → gateway HTTPS, gateway → OT). Test T3 shows that a resident cannot reach the charger.

**Risk 2 – Compromised OT device.** Cheap IoT devices are easy to hack and can be used to attack other users. *Countermeasure:* the OT_IN ACL only lets OT devices talk to the gateway and the admin network (test T4).

**Risk 3 – Rogue device on a public port.** Someone can plug a laptop into a switch port. *Countermeasure:* port security (1 MAC, shutdown on violation) and all unused ports are shut down.

**Risk 4 – VLAN hopping.** Attackers can abuse trunk negotiation. *Countermeasure:* access ports are fixed with `switchport mode access`, and the trunk only allows VLANs 10, 20, 30 and 99.

**Risk 5 – DoS on the gateway.** ACLs cannot stop a flood of valid HTTPS requests. *Countermeasure:* this is handled in the application by the token-bucket rate limiter and priority lane (see the DoS before/after results). Network segmentation and the application controls work together (defence in depth).
