# SecureVault Micro-Finance — Human-Layer Phishing-Awareness Exercise Report

**Course:** CSC232 — Information Security (Fall 2026), COMSATS University Islamabad  
**Status:** **PENDING LIVE EXECUTION (Template & Complete Ethical Kit Prepared — NO Results Fabricated)**

> **Ethical & Safety Statement:** This exercise is strictly scoped to **consenting project teammates only**. It must **never** target real customers, external organizations, faculty, classmates who have not signed consent, or any third party. It uses **no credential-harvesting forms**, **no fake login clones of real brands**, and **no automated mass-sending scripts**.

---

## 1. Status Distinction

| Section | Status | Notes |
| --- | --- | --- |
| Planned methodology & procedure | **Completed** | Defined below for controlled, safe execution. |
| Sample educational lure & indicator key | **Completed** | Harmless internal simulation; asks users only to open a plain educational notice page — never enter passwords. |
| Consent actually obtained | **PENDING** | Team members must sign Section 2 before sending. |
| Results actually observed | **PENDING** | Blank fields provided in Section 5 — fill ONLY with real observations. |
| Recommended countermeasures | **Completed** | Mapped directly to SecureVault's scenario and controls. |

---

## 2. Informed Consent Template (Complete Before Running)

Copy and have each participating teammate sign prior to the exercise:

> **Participant Consent — CSC232 Phishing-Awareness Exercise (SecureVault)**
>
> I, _________________________, voluntarily agree to participate in one controlled, educational phishing-awareness simulation conducted solely by my CSC232 project team between **Date:** ____________ and **Date:** ____________.
>
> I understand that:
> 1. The message is a simulated awareness exercise and will **never** ask for real passwords, CNICs, banking details, or MFA codes.
> 2. Participation is confidential; results will be reported **anonymously in aggregate** (e.g., X of Y participants recognized the lure) without naming or embarrassing any individual.
> 3. I may opt out at any time with zero academic or personal penalty.
> 4. Immediately after the test window closes, the team will share a short debrief explaining every suspicious indicator.
>
> Participant Signature: ______________________ &nbsp;&nbsp; Date: ______________  
> Facilitator Signature: ______________________ &nbsp;&nbsp; Date: ______________

*(Records of signed consent — e.g., `[ ] Signed paper copy retained` / `[ ] Digital acknowledgement retained` — must be verified manually before reporting completion.)*

---

## 3. Sample Phishing-Awareness Lure (Educational, Safe)

> **From:** `it-support@securevault-verify.example`  
> **Reply-To:** `helpdesk.alerts2026@gmail.example`  
> **Subject:** `[URGENT] Mandatory Staff Audit Key Reset — Action Required in 2 Hours`
>
> Dear SecureVault Staff Member,
>
> During today's routine compliance check, our automated monitor detected an **unverified login** on your lending portal account. To avoid immediate account suspension and loss of access to pending customer approvals, please confirm your account status before **5:00 PM today**:
>
> **Link text:** `https://securevault.local/account-verify`  
> *(Actual harmless destination used in controlled test: plain static educational notice `SIMULATION — Do Not Enter Credentials`, hosted locally or on a consented test doc — NOT a login page!)*
>
> Failure to respond within 2 hours will lock your officer profile and escalate your record to Compliance.
>
> Regards,  
> SecureVault IT Operations Desk

### Suspicious Indicators Built Into the Sample

| # | Indicator | Why It Is Suspicious |
| :-: | --- | --- |
| 1 | Lookalike sender domain (`securevault-verify.example`) | Differs from the legitimate internal domain (`securevault.local`). |
| 2 | Mismatched `Reply-To` address | Replies redirect to an unrelated free-mail-style address. |
| 3 | Artificial urgency & fear (`URGENT`, `2 Hours`, `suspension`) | Pressures loan officers to act quickly before verifying authenticity. |
| 4 | Mismatched link text vs. destination | Hovering reveals a different URL than displayed text. |
| 5 | Generic greeting (`Dear SecureVault Staff Member`) | Real internal IT notices typically address staff by name and ticket number. |
| 6 | Requests out-of-band verification via email | SecureVault handles MFA/unlocks internally through IT Admin — never via emailed links. |

---

## 4. Controlled Execution Procedure

1. **Obtain written/digital consent** from participating teammates (2–3 students).
2. **Prepare a safe landing notice** containing only: *"This was a consented CSC232 phishing-awareness exercise. No credentials were collected or stored. Please notify the team facilitator."* (No `<input type="password">`!)
3. **Send manually** (one message per consented participant) during the agreed window. Never automate or send to non-consenting contacts.
4. **Record anonymous behavioral outcomes only:** Did the participant (a) ignore, (b) click the harmless link, (c) reply/ask to verify out-of-band, or (d) report it as suspicious?
5. **Conduct a 5-minute debrief** walking through all 6 indicators above and reminding participants how SecureVault's MFA + reporting process works.
6. **Delete any temporary tracking notes** after transferring aggregate counts into Section 5.

---

## 5. Results Recording Table *(Fill Only After Live Exercise)*

| Metric | Recorded Value (Actual) |
| --- | --- |
| Exercise status | **PENDING** *(Not yet conducted)* |
| Exercise date window | `__________` to `__________` |
| Consenting teammates invited | `____` |
| Signed consents collected | `____` |
| Ignored / deleted without action | `____` |
| Verified out-of-band (good practice) | `____` |
| Reported as suspicious (best practice) | `____` |
| Clicked harmless educational link | `____` |
| Submitted real credentials | `0` *(impossible by design — no form exists)* |
| Key qualitative observation | `__________________________________________________` |

*(Do NOT insert estimated or fabricated percentages here before executing the exercise.)*

---

## 6. Recommended Countermeasures for SecureVault

1. **Technical — Mandatory Phishing-Resistant Controls:** Keep RFC 6238 TOTP MFA mandatory for `officer` and `admin` (already implemented) so a stolen password alone cannot access customer PII or approve loans; keep `audit_log` tracking `LOGIN_FAILED` and `MFA_FAILED`. Plan **FIDO2/WebAuthn** upgrade as customer count scales past 500.
2. **Email Authentication:** When deploying a real corporate domain, configure **SPF, DKIM, and DMARC (`p=reject`)** to block spoofed `securevault.*` sender addresses.
3. **Process — Verification & No-Blame Reporting:** Establish a clear rule that IT Operations **never** requests password resets or MFA codes over email; require staff to confirm unusual notices via an internal phone call or in-person desk check.
4. **Quarterly Micro-Drills:** Run brief, consented internal drills (5 minutes) focusing on loan-officer urgency lures (*"pending customer deadline"*, *"audit escalation"*), tracking *report rate* positively rather than shaming clicks.
5. **Data-Access Limiting:** Even if one staff account is compromised momentarily, SecureVault's **masked PII + logged `PII_VIEWED` reveals** and **assigned-customer scoping** limit blast radius and leave forensic evidence for auditors.
