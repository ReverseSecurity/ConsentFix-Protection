# Changelog

## 3.1.1

- Fixed: the sign-in log date filter used the machine's culture. On Windows set to a culture that uses `.` as the time separator (for example Finnish or Danish), the Graph filter was rejected, sign-in logs were treated as unreadable, and every verdict fell back to UNKNOWN or HIGH RISK. The timestamp is now always formatted with the invariant culture.
- First public release.

## 3.1

- Optional apps (Exchange Online PowerShell, Power Query for Excel, Whiteboard) are audited, and offered for inclusion when nobody would be blocked.
- Security group assignment, with nested-group and large-group warnings.
- Failed sign-in summary in Audit, ranked by what the error codes suggest.
- Resumable Apply, per-app Rollback, atomic and backed-up state file.
