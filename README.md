<div align="center">

# ConsentFix Protection for Microsoft Entra ID - O365 / Entra hardening

**Stop ConsentFix and AuthCodeFix OAuth phishing by locking down Azure CLI, Azure PowerShell, Microsoft Graph Command Line Tools and other Microsoft first-party apps, safely, with a dry run and one-click rollback.**

[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.x-5391FE?logo=powershell&logoColor=white)](#requirements)
[![Microsoft Graph SDK 2.x](https://img.shields.io/badge/Microsoft%20Graph%20SDK-2.x-0078D4)](#requirements)
[![Entra ID](https://img.shields.io/badge/Microsoft%20Entra%20ID-hardening-0078D4)](#what-the-script-does)
[![Lint](https://github.com/ReverseSecurity/ConsentFix-Protection/actions/workflows/lint.yml/badge.svg)](https://github.com/ReverseSecurity/ConsentFix-Protection/actions/workflows/lint.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[Quick start](#quick-start) · [What is ConsentFix?](#what-is-consentfix) · [Protected apps](#apps-it-protects) · [FAQ](#faq) · [Rollback](#undo-everything)

</div>

---

## In one minute

Attackers no longer need your password. With **ConsentFix** (also called **AuthCodeFix**), a phishing page sends a user to a *real* Microsoft sign-in link for Azure CLI, then asks them to copy and paste the address their browser ends up on. That address contains an OAuth authorization code. The attacker swaps it for tokens and is now signed in as that user, MFA included.

It works because Azure CLI, Azure PowerShell, Visual Studio, Graph PowerShell and similar Microsoft tools are **trusted in every tenant by default**. Anyone in your organization can sign in to them, and unlike third-party apps they can't simply be deleted or blocked.

**This script closes that door.** It makes those apps *assignment required*, so only the admins and developers you choose can sign in to them. Everyone else is refused by Entra ID, and a phishing page has nothing to steal.

It does this the careful way:

- **Audit** shows where you stand today, and hunts your sign-in logs for ConsentFix leads. Read-only.
- **Simulate** reads your sign-in logs and tells you exactly who would be blocked, app by app, with a plain verdict: SAFE, REVIEW, HIGH RISK, UNKNOWN or BLOCKED.
- **Apply** protects only what you approve, and refuses to lock you out.
- **Rollback** undoes it, for one app or all of them.

## Quick start

```powershell
# 1. Install Microsoft Graph PowerShell (once)
Install-Module Microsoft.Graph -Scope CurrentUser

# 2. Download the script and unblock it
Invoke-WebRequest https://raw.githubusercontent.com/ReverseSecurity/ConsentFix-Protection/main/ConsentFix-Protection.ps1 -OutFile ConsentFix-Protection.ps1
Unblock-File .\ConsentFix-Protection.ps1

# 3. Run it. You get a menu: start with Audit, then Simulate.
.\ConsentFix-Protection.ps1
```

You sign in once, then move between **Audit, Simulate, Apply and Rollback** from the menu without restarting. Nothing changes in your tenant until you type `APPLY`.

> **When the consent prompt appears, consent for yourself only.** Do not tick *"Consent on behalf of your organization"*. The [FAQ](#faq) explains why.

## What is ConsentFix?

ConsentFix, also known as **AuthCodeFix**, is an OAuth authorization-code phishing technique that was publicly disclosed in December 2025.

1. The victim lands on a page with a fake "verify you're human" check (a fake Cloudflare Turnstile in the first campaign), in the style of ClickFix.
2. They click a **genuine** Microsoft sign-in link for Azure CLI. Most people are already signed in, so they see no password or MFA prompt, at most an account picker.
3. The browser lands on a `localhost` address that looks broken, but it contains an OAuth authorization code. The page asks the victim to copy that address and paste it back.
4. The attacker redeems the code for access and refresh tokens and takes over the session.

There's no fake login page to spot, no password stolen, and no consent screen, because Microsoft's own tools are pre-consented. In 2026 an automated kit known as "ConsentFix v3" began circulating that runs the whole chain for the attacker.

The most direct fix is to stop letting everyone sign in to these apps. This script does that for the best-known abusable admin and developer apps, with impact checks so you don't break your admins, developers or partners on the way. It covers every app on the published January 2026 list of 11 apps abused by ConsentFix (Microsoft Teams is monitored rather than locked, see below). Wider lists of Microsoft first-party apps exist, so treat the table below as a strong baseline rather than a complete list.

## What the script does

For each app you choose to protect, it:

1. **Creates the service principal** if it doesn't exist yet. Some of these apps may have no service principal in your tenant yet, and there's nothing to lock until one exists.
2. **Assigns your approved users and security groups** *before* locking, so nobody you approved is shut out even for a moment.
3. **Turns on "Assignment required"** (`appRoleAssignmentRequired`). From then on, anyone not assigned gets error `AADSTS50105` and no token is issued.
4. **Records every change** in a state file, so Rollback knows exactly what to undo.

## Apps it protects

| App | App ID | Who normally uses it | Default |
|---|---|---|---|
| Azure CLI | `04b07795-8ddb-461a-bbee-02f9e1bf7b46` | Azure admins, DevOps, `az login` scripts | Protected |
| Azure PowerShell | `1950a258-227b-4e31-a9cf-717495945fc2` | `Connect-AzAccount` | Protected |
| Visual Studio | `04f0c124-f2bc-4f59-8241-bf6df9866bbd` | Developers on work accounts | Protected |
| Visual Studio (second app ID) | `872cd9fa-d31f-45e0-9eab-6e460a02d1f1` | Developers on work accounts | Protected |
| VS Code | `aebc6443-996d-45c2-90f0-388ff96faa56` | Azure / Microsoft sign-in in VS Code | Protected |
| Teams PowerShell | `12128f48-ec9e-42f0-b203-ea49fb6af367` | `Connect-MicrosoftTeams` | Protected |
| SharePoint Online Management Shell | `9bc3ab49-b65d-410a-85ad-de819febfddc` | `Connect-SPOService` | Protected |
| Aadrm Admin PowerShell | `90f610bf-206d-4950-b61d-37fa6fd1b224` | AIPService module | Protected |
| Graph Explorer | `de8bc8b5-d9f9-48b1-a8ad-b748da725064` | Testing Graph queries | Protected |
| Microsoft Graph Command Line Tools | `14d82eec-204b-4c2f-b7e8-296a70dab67e` | Graph / Entra PowerShell, many admin tools, **and this script** | Protected, your admins always kept |
| Exchange Online PowerShell | `fb78d390-0c51-40cd-8e17-fdbfab77341b` | `Connect-ExchangeOnline` | Optional |
| Microsoft Power Query for Excel | `a672d62c-fc7b-4e81-a576-e60dc46e951d` | Excel *Get Data* from Microsoft sources | Optional |
| Microsoft Whiteboard Client | `57336123-6e14-4acc-8dcf-287b6088aa28` | Whiteboard desktop and mobile | Optional |
| Microsoft Flow Mobile PROD-GCCH-CN | `57fcbcfa-7cee-4eb1-8b25-12d2030b4ee0` | Check Audit for real use | Optional |
| Enterprise Roaming and Backup | `60c8bde5-3167-4f92-8fdb-059f6176dc0f` | Check Audit for real use, including non-interactive sign-ins | Optional |
| Microsoft Teams | `1fec8e78-bce4-4aaf-ab1b-5451cc387264` | The Teams desktop and mobile client | Monitored only, never changed |

**Optional apps** are always audited, but only protected if you include them. If the sign-in logs show nobody would be blocked (no one uses the app, or only people already on your list), the script offers to include it. You still have to say yes.

**Microsoft Teams** is abusable too, but requiring assignment on it would block Teams for everyone you don't assign, which in practice is the whole company. So the script never changes it. It's kept in a separate list that only Audit reads, and Audit checks its sign-ins for ConsentFix leads (below). Protect it with Conditional Access instead.

## Know the impact before you change anything

Simulate reads up to 30 days of interactive **and** non-interactive sign-ins for every app, then gives each one a verdict:

| Verdict | Meaning |
|---|---|
| **SAFE** | Nobody outside your assignment list used the app recently. |
| **REVIEW** | Some people would lose access. Assign them, or confirm they don't need it. |
| **HIGH RISK** | Partner/guest accounts or likely automation would break, or there's no data for a high-impact app. |
| **UNKNOWN** | No sign-in data available. Check the Entra sign-in logs yourself. |
| **BLOCKED** | Apply won't touch it, because it would lock you out or the app's role is ambiguous. |

It also flags **external and partner accounts** (partner technicians signing in from another tenant, such as MSPs using GDAP, may not be assignable) and **accounts with only non-interactive sign-ins**, which usually means a script or scheduled task.

Audit has a bonus: it lists **failed sign-ins to these apps by people who don't use them**, ranked by what the error codes suggest. A row like *"PASSWORD ACCEPTED, stopped at MFA"* is worth a phone call. Many different users failing on admin tools they've never touched is a classic sign of an active phishing or password-spray campaign.

## Hunt for ConsentFix sign-ins

Published ConsentFix incident research recommends hunting sign-ins to the abusable apps that target two resources: **Windows Azure Active Directory** (Azure AD Graph, `00000002-0000-0000-c000-000000000000`) and **Microsoft Intune Checkin** (`26a4ae64-5862-427f-a9b0-044e62572a4f`). When it can read sign-in logs, Audit does this for every app in the table, Teams included, and lists each hit with the user, time, result, interactive or not, and IP address and country.

A hit is a lead to check, not proof. Legitimate tools can use these resources too. Ask the user whether they ran the tool at that time, check the IP address, and if it wasn't them, revoke their sessions and investigate.

The same research also recommends turning on the `AADGraphActivityLogs` diagnostic log. That's a diagnostic setting the script doesn't change, so enable it yourself.

## Built so you can't hurt yourself

- **Lockout guard.** The script signs in through Microsoft Graph Command Line Tools. It always keeps your admin accounts assigned to it and refuses to apply if that would lock out the account you're using.
- **Nothing happens without typing `APPLY`** (or `ROLLBACK`), even when run with `-Mode`.
- **Risky apps need a second yes.** Anything rated REVIEW, HIGH RISK or UNKNOWN is shown with the people it would block before you confirm.
- **Additive and resumable.** Apps protected in an earlier run are skipped. If a run is interrupted, the next Apply picks up where it stopped.
- **Fail closed.** If an app exposes more than one assignable role, the script won't guess. It stops and tells you to assign in the portal.
- **Safe state handling.** The state file is written atomically, validated, backed up before every change, tied to your tenant ID, and kept in a folder locked to Administrators and SYSTEM.
- **Full run log.** Every session is transcribed to `C:\ProgramData\ConsentFix\Logs`.
- **Tenant pinning.** Pass `-ExpectedTenantId` and the script refuses to run anywhere else.

## Undo everything

Choose **Rollback** from the menu, or run:

```powershell
.\ConsentFix-Protection.ps1 -Mode Rollback
```

Pick all apps or just a few (for example `3,10`). Rollback turns "Assignment required" back to what it was, removes only the assignments the script created, and leaves anything you added in the portal alone. Deleting service principals the script created is optional and off by default. Switching assignment off is enough to restore access.

## Common commands

```powershell
# Read-only check of everything
.\ConsentFix-Protection.ps1 -Mode Audit

# Dry run, including the optional Exchange Online PowerShell app
.\ConsentFix-Protection.ps1 -Mode Simulate -IncludeExchange

# Protect, assigning a security group of approved admins and developers
.\ConsentFix-Protection.ps1 -AllowedGroups "SG-AdminTools-Allowed"

# Most locked-down: assign nobody (except the Graph tools admins)
.\ConsentFix-Protection.ps1 -Mode Apply -NoUsers

# Pin the tenant and pre-set your lists
.\ConsentFix-Protection.ps1 -ExpectedTenantId <tenant-guid> `
    -GraphToolsAdmins admin1@contoso.com,admin2@contoso.com `
    -DefaultAllowedUsers admin1@contoso.com,admin2@contoso.com
```

<details>
<summary><b>All parameters</b></summary>

| Parameter | What it does |
|---|---|
| `-Mode` | `Audit`, `Simulate`, `Apply` or `Rollback`. Runs once and exits. Omit for the menu. |
| `-AllowedUsers` | UPNs to assign to every newly protected app. |
| `-AllowedGroups` | Security groups (name or object ID) to assign. Only **direct** members get access; Entra ID ignores nested groups for app assignment. |
| `-NoUsers` | Assign nobody. Graph tools admins are still assigned to Graph Command Line Tools. |
| `-GraphToolsAdmins` | Admins who must always keep Graph Command Line Tools. Defaults to the signed-in account. |
| `-DefaultAllowedUsers` | The "Default list" offered in the menu. |
| `-IncludeExchange` | Include Exchange Online PowerShell without being asked. |
| `-IncludeOptionalApps` | Include all optional apps without being asked. |
| `-AuthMethod` | `Interactive` (recommended, supports Windows Hello / FIDO2 and device-based Conditional Access) or `DeviceCode` (fallback for Server Core). |
| `-ExpectedTenantId` | Refuse to run against any other tenant. |
| `-SkipSignInCheck` | Don't read sign-in logs. Verdicts become UNKNOWN / HIGH RISK. |
| `-SignInLookbackDays` | Days of sign-in logs to review, 1 to 30. Default 30. |
| `-StateDirectory` | Where state, backups and logs live. Default `C:\ProgramData\ConsentFix`. |
| `-AcceptDisclaimer` | Accept the disclaimer without the prompt. |

Full help: `Get-Help .\ConsentFix-Protection.ps1 -Full`

</details>

## Requirements

- **Windows PowerShell 5.1** or **PowerShell 7** on Windows.
- **Microsoft Graph PowerShell SDK 2.x** (`Microsoft.Graph.Authentication`, `.Applications`, `.Users`).
- An admin who can manage enterprise apps, such as **Cloud Application Administrator** or **Application Administrator**.
- Delegated Graph permissions, requested at sign-in: `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `User.Read.All`, `Directory.Read.All`, and `AuditLog.Read.All` for the sign-in check.
- **For impact checks:** a role that can read sign-in logs (Reports Reader, Security Reader, Security Operator, Security Administrator or Global Reader). Microsoft documents Graph access to activity logs for Entra ID P1 or P2 tenants. If the logs can't be read, the script still works; it just can't measure impact.
- **For group assignment:** Entra ID P1 or P2 (a Microsoft requirement for assigning groups to apps).

## FAQ

**Will this break Azure CLI or PowerShell for my admins?**
Not if they're on your list. Assigned users and direct members of assigned groups keep working exactly as before. Simulate shows you everyone who used each app in the last 30 days, so you can add them before anything changes.

**Does it affect automation that uses service principals or certificates?**
No. App-only authentication (a service principal with a certificate or secret, managed identities) doesn't sign in as a user through these apps, so user assignment doesn't apply to it. What *is* affected is automation that signs in **as a user**. Simulate flags accounts with only non-interactive sign-ins so you can find it.

**What about MSP or partner technicians (GDAP)?**
Accounts that sign in from a partner's tenant may not be assignable in yours. Simulate marks them **EXTERNAL** and rates the app HIGH RISK so you can decide, or talk to your partner first.

**Does this stop ConsentFix completely?**
It removes the attack path for everyone you haven't assigned, which is almost everyone. The people you *do* assign (your admins) can still be phished, and they're the most valuable targets. MFA, even phishing-resistant MFA, doesn't stop it on its own, because the victim signs in on the real Microsoft page. Pair this with Conditional Access that limits these apps to trusted locations and managed or compliant devices, and watch sign-ins to them. Token Protection is sometimes suggested too, but Microsoft currently supports it for a limited set of apps (Exchange Online, SharePoint Online, Teams, and Azure Resource Manager in preview), so check whether it covers your case. Think of it as shrinking the target from the whole company to a short list of people you can protect harder.

**Why isn't Microsoft Teams locked?**
Because requiring assignment would block Teams for everyone you don't assign. The script only monitors it and hunts its sign-ins. Use Conditional Access to restrict it.

**Why "consent for yourself only"?**
Because org-wide consent would quietly hand these high-privilege Graph scopes to every assigned user with no consent screen, and a missing consent screen is exactly what ConsentFix-style phishing relies on. Consenting for yourself is enough for the script to work.

**Can I do this in the Entra portal instead?**
Partly. You can set "Assignment required" on an enterprise app that already exists. If an app has no service principal in your tenant yet, there's nothing to change there until you create one, and the portal gives you no impact check, no lockout guard and no rollback. That's the gap this script fills.

**How do I undo it?**
Run Rollback for one app or all of them. See [Undo everything](#undo-everything).

**Is it free?**
Yes. MIT licensed, no telemetry, no account. It talks only to Microsoft Graph and Entra ID.

## Disclaimer

This script changes Microsoft Entra ID configuration using highly privileged permissions. It's provided **as is, without warranty of any kind**. It isn't a Microsoft product and isn't supported by Microsoft. Run Audit and Simulate first, and test in a non-production tenant where you can. You're responsible for how you use it. The full disclaimer is in the script header.

## License

[MIT](LICENSE) © SecurityDummy ([ReverseSecurity](https://github.com/ReverseSecurity))

Found a bug, or an abusable first-party app that should be on the list? [Open an issue](https://github.com/ReverseSecurity/ConsentFix-Protection/issues).
