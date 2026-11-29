# Changelog

## 3.2

- New optional apps: Microsoft Flow Mobile PROD-GCCH-CN (`57fcbcfa-7cee-4eb1-8b25-12d2030b4ee0`) and Enterprise Roaming and Backup (`60c8bde5-3167-4f92-8fdb-059f6176dc0f`). Both are on the published list of apps abused by ConsentFix. Like the other optional apps, they are audited and offered for protection only when nobody would be blocked.
- Microsoft Teams (`1fec8e78-bce4-4aaf-ab1b-5451cc387264`) is now monitored. It is kept in a separate list that only Audit reads, so Simulate, Apply and Rollback can never change it. Requiring assignment on Teams would block everyone who is not assigned.
- ConsentFix hunting in Audit: lists sign-ins to the covered apps that target the Windows Azure Active Directory (Azure AD Graph) or Microsoft Intune Checkin resources, with user, time, result, interactive or not, IP and country. For Teams, only those sign-ins are queried, filtered on the server. A hit is a lead to check, not proof.
- Apply: if a service principal cannot be created for one app, that app is skipped and reported, and the other apps carry on. Before, the whole run stopped.

## 3.1.1

- Fixed: the sign-in log date filter used the machine's culture. On Windows set to a culture that uses `.` as the time separator (for example Finnish or Danish), the Graph filter was rejected, sign-in logs were treated as unreadable, and every verdict fell back to UNKNOWN or HIGH RISK. The timestamp is now always formatted with the invariant culture.
- First public release.

## 3.1

- Optional apps (Exchange Online PowerShell, Power Query for Excel, Whiteboard) are audited, and offered for inclusion when nobody would be blocked.
- Security group assignment, with nested-group and large-group warnings.
- Failed sign-in summary in Audit, ranked by what the error codes suggest.
- Resumable Apply, per-app Rollback, atomic and backed-up state file.
