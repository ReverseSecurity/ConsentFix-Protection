#Requires -Version 5.1

<#
.SYNOPSIS
    ConsentFix / AuthCodeFix mitigation for Microsoft first-party OAuth applications.
    Version 3.2
    Author:  SecurityDummy (ReverseSecurity)

    ------------------------------------------------------------------
    DISCLAIMER - NO WARRANTY
    ------------------------------------------------------------------
    THIS SCRIPT IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
    EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE AND
    NON-INFRINGEMENT.

    IN NO EVENT SHALL THE AUTHOR (SecurityDummy) OR ANY CONTRIBUTOR BE
    LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
    ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
    CONNECTION WITH THE SCRIPT OR ITS USE, INCLUDING BUT NOT LIMITED TO
    SERVICE OUTAGES, USERS OR ADMINISTRATORS BEING LOCKED OUT, LOSS OF
    DATA, LOSS OF ACCESS OR BUSINESS INTERRUPTION.

    This script changes Microsoft Entra ID configuration using highly
    privileged permissions. It is not a Microsoft product and is not
    supported by Microsoft. You are solely responsible for reviewing,
    testing and using it in your environment. Run Audit and Simulate
    first, and test in a non-production tenant where possible.
    By running this script you accept these terms.
    ------------------------------------------------------------------

.DESCRIPTION
    Protects Microsoft first-party admin and developer applications that
    can be abused by ConsentFix / AuthCodeFix OAuth authorization-code
    phishing, by creating their service principals (if missing),
    requiring app role assignment, and assigning only approved users
    and security groups.

    OPTIONAL APPS (Exchange Online PowerShell, Power Query for Excel,
    Microsoft Whiteboard Client, Microsoft Flow Mobile PROD-GCCH-CN,
    Enterprise Roaming and Backup) are always checked by Audit but only
    protected when included. Audit, Simulate and Apply offer to include
    any optional app that nobody would be blocked from - no successful
    sign-ins, or only users already on your assignment list. You approve
    it; nothing is included automatically.

    MONITORED ONLY (Microsoft Teams) is never changed. Requiring
    assignment would block everyone who is not assigned, so Audit only
    checks its sign-ins for ConsentFix hunting leads (see below).

    CONSENTFIX HUNTING: when sign-in logs are readable, Audit lists
    sign-ins to these apps that target the Windows Azure Active
    Directory (Azure AD Graph) or Microsoft Intune Checkin resources,
    which published ConsentFix research recommends hunting for. A hit is a lead to
    check, not proof: legitimate tools can use these resources too.

    Run it with no parameters for an interactive menu. You must accept
    the disclaimer first. You sign in once, and can then run Audit,
    Simulate, Apply and Rollback in the same session without editing
    the script. Every run is logged to <StateDirectory>\Logs.

    ACTIONS:

        Audit     - Read-only. Shows current state and, optionally, who
                    has signed in to each app recently and would be
                    blocked by Apply.
        Simulate  - Dry run of Apply. For every app not yet protected it
                    shows the planned changes, who would be blocked
                    (from sign-in logs), flags external/partner accounts
                    and likely automation, and gives a verdict:
                    SAFE / REVIEW / HIGH RISK / UNKNOWN / BLOCKED.
        Apply     - Runs the simulation, lets you exclude apps, asks for
                    extra confirmation on risky ones, then protects them.
                    Apply is additive: apps protected by an earlier run
                    are skipped.
        Rollback  - Reverts changes recorded in the state file, for all
                    apps or only the ones you choose. Deleting service
                    principals the script created is optional (default
                    no - turning off "assignment required" is enough).

    STATE FILE:

        C:\ProgramData\ConsentFix\ConsentFix-State.json

        Every Apply run appends to this file (a backup is taken first).
        After a successful Rollback it is renamed to
        ConsentFix-State.rolledback-<timestamp>.json.

.PARAMETER GraphToolsAdmins
    Admin UPNs that must always keep access to Microsoft Graph Command
    Line Tools (which this script signs in through). If not supplied and
    not configured in the script, the signed-in account is used.

.PARAMETER DefaultAllowedUsers
    UPNs offered as the "Default list" in the menu, and used with -Mode
    when neither -AllowedUsers nor -NoUsers is given.

.PARAMETER StateDirectory
    Folder for the state file and backups.
    Default: C:\ProgramData\ConsentFix

.PARAMETER Mode
    Audit, Simulate, Apply or Rollback. Runs that action once and exits.
    Omit for the interactive menu.

.PARAMETER AllowedUsers
    UPNs to assign to every newly protected app. If omitted, the script
    asks (interactive menu) or uses $DefaultAllowedUsers (with -Mode).

.PARAMETER AllowedGroups
    Security groups (display name or object ID) to assign to every
    newly protected app, in addition to users. Only DIRECT members of an
    assigned group get access - Entra ID does not support nested groups
    for app assignment. Can also be set from the menu (option 7).

.PARAMETER NoUsers
    Assign nobody to newly protected apps. The accounts in
    $GraphToolsAdmins are still assigned to Microsoft Graph Command
    Line Tools.

.PARAMETER IncludeExchange
    Include Exchange Online PowerShell (optional app) in Simulate and
    Apply without being asked.

.PARAMETER IncludeOptionalApps
    Include ALL optional apps in Simulate and Apply without being asked.
    Without this, optional apps can be chosen in the menu (option 6), and
    unused ones are offered automatically. Rollback is unaffected.

.PARAMETER AcceptDisclaimer
    Accept the disclaimer without being asked at start-up. Without it,
    the script stops unless you type ACCEPT. Using this switch counts
    as accepting the disclaimer.

.PARAMETER AuthMethod
    Interactive or DeviceCode. If omitted, the script asks at start-up
    (Interactive is the default - just press Enter).

    Interactive (recommended): normal Microsoft sign-in window (WAM on
    Windows). Works with Windows Hello / FIDO2 and device-based
    Conditional Access, and the token refreshes itself.

    DeviceCode (fallback): enter a code at microsoft.com/devicelogin in
    any browser. Use only where no sign-in window can open (Server Core,
    some remote sessions). Device code sign-in is often blocked by
    Conditional Access, as Microsoft recommends.

.PARAMETER ExpectedTenantId
    Refuse to run against any tenant other than this GUID.

.PARAMETER SkipSignInCheck
    Do not read sign-in logs (Audit, Simulate and Apply). Verdicts then
    become UNKNOWN / HIGH RISK because impact cannot be measured.

.PARAMETER SignInLookbackDays
    How many days of sign-in logs are reviewed. Default 30 (the maximum
    Entra ID keeps).

.EXAMPLE
    .\ConsentFix-Protection.ps1

    Interactive menu.

.EXAMPLE
    .\ConsentFix-Protection.ps1 -Mode Audit

.EXAMPLE
    .\ConsentFix-Protection.ps1 -Mode Apply -NoUsers

.EXAMPLE
    .\ConsentFix-Protection.ps1 -AllowedGroups "SG-DevTools-Allowed"

    Assign a security group (plus the chosen users) to newly protected apps.

.EXAMPLE
    .\ConsentFix-Protection.ps1 -Mode Simulate -IncludeExchange

    Dry run including the optional Exchange Online PowerShell app.

.EXAMPLE
    .\ConsentFix-Protection.ps1 -ExpectedTenantId <tenant-guid> `
        -GraphToolsAdmins admin1@contoso.com,admin2@contoso.com `
        -DefaultAllowedUsers admin1@contoso.com,admin2@contoso.com

.NOTES
    Author  : SecurityDummy (ReverseSecurity)
    Version : 3.2
    License : MIT. Provided AS IS, without warranty of any kind (see DISCLAIMER).

    Microsoft Graph PowerShell SDK 2.x

    Required delegated Graph permissions:

        Application.ReadWrite.All
        AppRoleAssignment.ReadWrite.All
        User.Read.All
        Directory.Read.All     (group lookup and group membership)
        AuditLog.Read.All      (sign-in check only)

    The first sign-in may show a consent prompt for these permissions.
    Do NOT tick "Consent on behalf of your organization". Consent for
    yourself only. Locking Graph Command Line Tools with this script
    does not make org-wide consent safe, because:
      * the prompt appears BEFORE the app is locked (Audit/Simulate run
        while it is still open to everyone);
      * you may choose not to lock Graph Command Line Tools, and
        Rollback unlocks it again - the org-wide consent stays;
      * locked or not, every ASSIGNED user would then get these
        high-privilege scopes silently, with no consent screen. A
        missing consent screen is exactly what ConsentFix-style
        phishing relies on. Delegated permissions are still limited by
        each user's own roles, so the main risk is to admin accounts.

    Reading sign-in logs through Graph requires Entra ID P1/P2 and a
    role such as Reports Reader, Security Reader or Global Reader.
    If sign-in logs cannot be read, Audit, Simulate and Apply continue
    without them.

    Interactive sign-in is recommended. Device code is only a fallback:
    it is often blocked by Conditional Access (authentication flows
    policy), and device code phishing is a known attack technique.

    -Mode still asks for confirmation (APPLY / ROLLBACK) before changing
    anything; it is not meant for unattended runs.

    Both sign-in methods use Microsoft Graph Command Line Tools
    (14d82eec-204b-4c2f-b7e8-296a70dab67e). If that app is protected,
    the account you run the script with MUST be assigned to it. Apply
    checks this and refuses to lock you out.
#>

[CmdletBinding()]
param(
    [ValidateSet("Audit", "Simulate", "Apply", "Rollback")]
    [string]$Mode,

    [string[]]$AllowedUsers,

    [string[]]$AllowedGroups,

    [switch]$NoUsers,

    [switch]$IncludeExchange,

    [switch]$IncludeOptionalApps,

    [switch]$AcceptDisclaimer,

    [ValidateSet("Interactive", "DeviceCode")]
    [string]$AuthMethod,

    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string]$ExpectedTenantId = "",

    [switch]$SkipSignInCheck,

    [ValidateRange(1, 30)]
    [int]$SignInLookbackDays = 30,

    [string[]]$GraphToolsAdmins,

    [string[]]$DefaultAllowedUsers,

    [string]$StateDirectory = "C:\ProgramData\ConsentFix"
)

$ScriptVersion = "3.2"
$ScriptAuthor  = "SecurityDummy (ReverseSecurity)"


# ============================================================
# CONFIGURATION
# ============================================================
#
# Either edit the two lists below for your organisation, or pass
# -DefaultAllowedUsers and -GraphToolsAdmins on the command line
# (parameters override these lists).
#
# Leaving both empty is safe:
#   * The "Default list" menu option is hidden (choose Nobody or a
#     custom list instead).
#   * Graph Command Line Tools is assigned to the signed-in account.
#

# ------------------------------------------------------------
# DEFAULT USERS OFFERED FOR NEW APPS
# ------------------------------------------------------------
#
# Example:
#   "admin1@contoso.com"
#   "admin2@contoso.com"
#
if (-not $PSBoundParameters.ContainsKey("DefaultAllowedUsers")) {

    $DefaultAllowedUsers = @(
    )
}

$DefaultAllowedUsers = @($DefaultAllowedUsers | Where-Object { $_ } | ForEach-Object { $_.Trim() })


# ------------------------------------------------------------
# ADMIN ACCOUNTS THAT MUST ALWAYS KEEP GRAPH POWERSHELL ACCESS
# ------------------------------------------------------------
#
# Assigned to Microsoft Graph Command Line Tools regardless of the
# user choice, so this script (and Rollback) keep working.
# If empty, the signed-in account is used automatically.
#
# Example:
#   "admin1@contoso.com"
#   "admin2@contoso.com"
#
if (-not $PSBoundParameters.ContainsKey("GraphToolsAdmins")) {

    $GraphToolsAdmins = @(
    )
}

$GraphToolsAdmins = @($GraphToolsAdmins | Where-Object { $_ } | ForEach-Object { $_.Trim() })


# ------------------------------------------------------------
# STATE FILE
# ------------------------------------------------------------

$StateFile = Join-Path `
    $StateDirectory `
    "ConsentFix-State.json"


# ------------------------------------------------------------
# SIGN-IN LOG CHECK
# ------------------------------------------------------------

$CheckSignInLogs = -not $SkipSignInCheck

# Set to $false for the session if sign-in logs turn out to be unreadable.
$script:SignInLogsUsable = $true
$script:UsageCache       = @{}


# ------------------------------------------------------------
# USER SELECTION FOR THIS SESSION
# ------------------------------------------------------------
#
# $null means "not chosen yet" - the menu will ask.
#

# Optional apps are only processed by Simulate / Apply when included.
# AppId -> $true. Filled from -IncludeExchange / -IncludeOptionalApps
# after the app list is defined, and changed from the menu (option 6).
$script:OptionalIncluded   = @{}

# Set once you have answered the "include unused optional apps?" offer,
# so it is not asked again in the same session.
$script:OptionalOfferDone  = $false

# Groups assigned to newly protected apps (names or object IDs).
$script:AllowedGroups     = @($AllowedGroups | Where-Object { $_ } | ForEach-Object { $_.Trim() })
$script:ResolvedGroups    = $null
$script:GroupMemberCache  = @{}

$script:AllowedUsers      = $null
$script:UsersChoiceLabel  = $null
$script:ResolvedUserMap   = $null

if ($NoUsers) {

    $script:AllowedUsers     = @()
    $script:UsersChoiceLabel = "Nobody (-NoUsers)"
}
elseif ($PSBoundParameters.ContainsKey("AllowedUsers")) {

    $script:AllowedUsers     = @($AllowedUsers)
    $script:UsersChoiceLabel = "Custom list (-AllowedUsers)"
}
elseif ($Mode) {

    $script:AllowedUsers = @($DefaultAllowedUsers)

    $script:UsersChoiceLabel = if ($DefaultAllowedUsers.Count -gt 0) {
        "Default list ($($DefaultAllowedUsers.Count) users)"
    }
    else {
        "Nobody (no default list configured)"
    }
}


# ============================================================
# APPLICATIONS TO PROTECT
# ============================================================

$ProtectedApps = @(

    # ---------------- Core admin / developer tools ----------------

    [PSCustomObject]@{
        Name         = "Azure CLI"
        Risk         = "Medium"
        RiskNote     = "Azure admins, DevOps engineers and deployment scripts (az login)."
        AppId        = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "Azure PowerShell"
        Risk         = "Medium"
        RiskNote     = "Azure admins and scripts using Connect-AzAccount."
        AppId        = "1950a258-227b-4e31-a9cf-717495945fc2"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "Visual Studio"
        Risk         = "Medium"
        RiskNote     = "Developers signing Visual Studio into a work account (Azure, DevOps, package feeds)."
        AppId        = "04f0c124-f2bc-4f59-8241-bf6df9866bbd"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "VS Code"
        Risk         = "Medium"
        RiskNote     = "Developers using Azure / Microsoft account sign-in inside VS Code."
        AppId        = "aebc6443-996d-45c2-90f0-388ff96faa56"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "Teams PowerShell"
        Risk         = "Low"
        RiskNote     = "Teams admins using Connect-MicrosoftTeams."
        AppId        = "12128f48-ec9e-42f0-b203-ea49fb6af367"
        AlwaysAssign = @()
    }

    # ---------------- Additional admin / developer tools ----------------

    [PSCustomObject]@{
        Name         = "Visual Studio (second app ID)"
        Risk         = "Medium"
        RiskNote     = "Developers signing Visual Studio into a work account."
        AppId        = "872cd9fa-d31f-45e0-9eab-6e460a02d1f1"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "SharePoint Online Management Shell"
        Risk         = "Low"
        RiskNote     = "SharePoint admins using Connect-SPOService. PnP PowerShell is not affected."
        AppId        = "9bc3ab49-b65d-410a-85ad-de819febfddc"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "Aadrm Admin PowerShell"
        Risk         = "Low"
        RiskNote     = "Admins managing Azure Information Protection (AIPService module)."
        AppId        = "90f610bf-206d-4950-b61d-37fa6fd1b224"
        AlwaysAssign = @()
    }

    [PSCustomObject]@{
        Name         = "Graph Explorer"
        Risk         = "Low"
        RiskNote     = "Developers/admins testing Graph queries in the browser."
        AppId        = "de8bc8b5-d9f9-48b1-a8ad-b748da725064"
        AlwaysAssign = @()
    }

    # ---------------- Optional (off by default) ----------------
    #
    # Not in the published ConsentFix app lists, so it is opt-in.
    # High impact: Exchange admins and interactive Connect-ExchangeOnline
    # scripts. App-only (certificate) automation is NOT affected.

    [PSCustomObject]@{
        Name         = "Exchange Online PowerShell"
        Risk         = "High"
        RiskNote     = "Exchange admins and interactive scripts using Connect-ExchangeOnline (ExchangeOnlineManagement). Certificate app-only automation is not affected."
        AppId        = "fb78d390-0c51-40cd-8e17-fdbfab77341b"
        AlwaysAssign = @()
        Optional     = $true
    }

    # Also abusable by ConsentFix. End-user apps,
    # so they are optional and only offered automatically when unused.

    [PSCustomObject]@{
        Name         = "Microsoft Power Query for Excel"
        Risk         = "Medium"
        RiskNote     = "Excel users using Get Data / refresh from SharePoint, Dataverse, Azure or other Microsoft sources."
        AppId        = "a672d62c-fc7b-4e81-a576-e60dc46e951d"
        AlwaysAssign = @()
        Optional     = $true
    }

    [PSCustomObject]@{
        Name         = "Microsoft Whiteboard Client"
        Risk         = "Medium"
        RiskNote     = "Users of the Whiteboard desktop / mobile app."
        AppId        = "57336123-6e14-4acc-8dcf-287b6088aa28"
        AlwaysAssign = @()
        Optional     = $true
    }

    [PSCustomObject]@{
        Name         = "Microsoft Flow Mobile PROD-GCCH-CN"
        Risk         = "Medium"
        RiskNote     = "Microsoft first-party app. Check Audit / Simulate for real sign-ins before including it."
        AppId        = "57fcbcfa-7cee-4eb1-8b25-12d2030b4ee0"
        AlwaysAssign = @()
        Optional     = $true
    }

    [PSCustomObject]@{
        Name         = "Enterprise Roaming and Backup"
        Risk         = "Medium"
        RiskNote     = "Microsoft first-party app. Check Audit / Simulate for real sign-ins, including non-interactive ones, before including it."
        AppId        = "60c8bde5-3167-4f92-8fdb-059f6176dc0f"
        AlwaysAssign = @()
        Optional     = $true
    }

    # This script signs in through this app. Admins are ALWAYS assigned.
    [PSCustomObject]@{
        Name         = "Microsoft Graph Command Line Tools"
        Risk         = "High"
        RiskNote     = "Graph PowerShell, Entra PowerShell, many admin scripts, some vendor/MSP tools, and THIS script."
        AppId        = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
        AlwaysAssign = $GraphToolsAdmins
    }
)


# ------------------------------------------------------------
# MONITORED ONLY - NEVER CHANGED
# ------------------------------------------------------------
#
# Also abusable by ConsentFix, but requiring assignment would block
# everyone who is not assigned. Kept OUT of $ProtectedApps on purpose:
# only Audit reads this list, so Simulate / Apply / Rollback can never
# touch these apps. Use Conditional Access for them instead.

$MonitorOnlyApps = @(

    [PSCustomObject]@{
        Name     = "Microsoft Teams"
        AppId    = "1fec8e78-bce4-4aaf-ab1b-5451cc387264"
        RiskNote = "The Teams desktop / mobile client. Locking it would block Teams for everyone not assigned."
    }
)


# ------------------------------------------------------------
# RESOURCES TO HUNT FOR
# ------------------------------------------------------------
#
# Published ConsentFix research recommends hunting sign-ins to the
# abusable apps that target these resources. Legitimate tools can use
# them too, so a hit is a lead to check, not proof.

$ConsentFixHuntResources = @{
    "00000002-0000-0000-c000-000000000000" = "Windows Azure Active Directory (Azure AD Graph)"
    "26a4ae64-5862-427f-a9b0-044e62572a4f" = "Microsoft Intune Checkin"
}


foreach ($App in $ProtectedApps) {

    if ($App.PSObject.Properties.Name -contains "Optional" -and $App.Optional) {

        if ($IncludeOptionalApps -or
            ($IncludeExchange -and $App.AppId -eq "fb78d390-0c51-40cd-8e17-fdbfab77341b")) {

            $script:OptionalIncluded[$App.AppId] = $true
        }
    }
}


# ============================================================
# GRAPH SCOPES
# ============================================================

$GraphScopes = @(
    "Application.ReadWrite.All"
    "AppRoleAssignment.ReadWrite.All"
    "User.Read.All"
    "Directory.Read.All"
)

if ($CheckSignInLogs) {

    $GraphScopes += "AuditLog.Read.All"
}


# ============================================================
# CONSTANTS
# ============================================================

$DefaultAppRoleId = [Guid]"00000000-0000-0000-0000-000000000000"

# Properties requested whenever a service principal is read.
$SPProperties = @(
    "id"
    "appId"
    "displayName"
    "appRoleAssignmentRequired"
    "appRoles"
)


# ============================================================
# FUNCTIONS
# ============================================================

function Write-Section {
    [CmdletBinding()]
    param(
        [string]$Text
    )

    Write-Host ""
    Write-Host "============================================================" `
        -ForegroundColor Cyan

    Write-Host $Text `
        -ForegroundColor Cyan

    Write-Host "============================================================" `
        -ForegroundColor Cyan

    Write-Host ""
}


function Invoke-WithRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [scriptblock]$ScriptBlock,

        [string]$Description = "Operation",

        [int]$MaxAttempts = 6,

        [int]$DelaySeconds = 5
    )

    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {

        try {

            return & $ScriptBlock
        }
        catch {

            $Message = "$($_.Exception.Message)"

            # Replication delay right after creating a service principal
            # often comes back as 400 BadRequest ("... does not exist").
            # That WILL fix itself, so it is always retried.
            $Replication = $Message -match "does not exist|Request_ResourceNotFound|ResourceNotFound|nonexistent|NotFound"

            # Permission and validation errors will not fix themselves.
            $Permanent = $Message -match "Authorization_RequestDenied|Insufficient privileges|Forbidden|BadRequest|Request_BadRequest"

            if ($Attempt -eq $MaxAttempts -or ($Permanent -and -not $Replication)) {

                throw
            }

            Write-Host "    $Description failed (attempt $Attempt of $MaxAttempts). Retrying in $DelaySeconds seconds..." `
                -ForegroundColor DarkYellow

            Start-Sleep -Seconds $DelaySeconds
        }
    }
}


function Test-AppIncluded {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$App
    )

    # Optional apps are only processed by Simulate / Apply when enabled.

    $IsOptional = ($App.PSObject.Properties.Name -contains "Optional") -and [bool]$App.Optional

    return (-not $IsOptional) -or [bool]$script:OptionalIncluded[$App.AppId]
}


function Get-OptionalApps {
    [CmdletBinding()]
    param()

    return @($ProtectedApps | Where-Object { $_.PSObject.Properties.Name -contains "Optional" -and $_.Optional })
}


function Get-OptionalAppUse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$App
    )

    # Status:
    #   Unused       - sign-in logs read completely, no successful sign-ins
    #   ApprovedOnly - only users on the assignment list signed in (already
    #                  assigned, assigned via a group, or to be assigned)
    #   InUse        - other users signed in and would be blocked
    #   Unknown      - sign-in logs unavailable or truncated

    if (-not $CheckSignInLogs -or -not $script:SignInLogsUsable) {

        return [PSCustomObject]@{ Status = "Unknown"; Others = @(); Reason = "sign-in logs not available" }
    }

    try {

        $Usage = Get-CachedSignInUsage -AppId $App.AppId
    }
    catch {

        $script:SignInLogsUsable = $false

        return [PSCustomObject]@{ Status = "Unknown"; Others = @(); Reason = "sign-in logs could not be read" }
    }

    if ($Usage.Truncated) {

        return [PSCustomObject]@{ Status = "Unknown"; Others = @(); Reason = "sign-in results were truncated" }
    }

    $Active = @($Usage.Users | Where-Object { $_.Successful -gt 0 })

    if ($Active.Count -eq 0) {

        return [PSCustomObject]@{ Status = "Unused"; Others = @(); Reason = "no successful sign-ins in $SignInLookbackDays days" }
    }

    # Who is already on the list for this app?
    $Approved = @{}

    if ($null -ne $script:ResolvedUserMap) {

        foreach ($U in @(Get-TargetUsers -App $App)) { $Approved["$($U.Id)"] = $true }
    }

    $SP          = Get-ExistingServicePrincipal -AppId $App.AppId
    $Assignments = @()

    if ($SP) {

        $Assignments = @(Get-SPAssignments -ServicePrincipalId $SP.Id)

        foreach ($A in $Assignments) { $Approved["$($A.PrincipalId)"] = $true }
    }

    $GroupAccess = Get-GroupAccess -Assignments $Assignments -TargetGroups @(Get-TargetGroups)

    foreach ($Id in $GroupAccess.Map.Keys) { $Approved["$Id"] = $true }

    $Others = @($Active | Where-Object { -not $Approved.ContainsKey("$($_.UserId)") })

    if ($Others.Count -eq 0) {

        return [PSCustomObject]@{
            Status = "ApprovedOnly"
            Others = @()
            Reason = "only approved users signed in ($(($Active | ForEach-Object { $_.UserPrincipalName }) -join ', '))"
        }
    }

    return [PSCustomObject]@{
        Status = "InUse"
        Others = $Others
        Reason = "$($Others.Count) user(s) not on your list signed in"
    }
}


function Request-UnusedOptionalApps {
    [CmdletBinding()]
    param(
        [object]$State,

        [string]$Context = "this run"
    )

    # Offers optional apps that nobody would be blocked from (no sign-ins,
    # or only users already on your list). Asks once per session; nothing
    # is included without your approval, and including only means the
    # app takes part in Simulate / Apply - nothing changes in the tenant.

    if ($script:OptionalOfferDone) {

        return
    }

    $Candidates = @(
        foreach ($App in (Get-OptionalApps)) {

            if (Test-AppIncluded -App $App) { continue }
            if (Test-EntryComplete (Get-AppStateEntry -State $State -AppId $App.AppId)) { continue }

            $Use = Get-OptionalAppUse -App $App

            if ($Use.Status -in @("Unused", "ApprovedOnly")) {

                [PSCustomObject]@{ App = $App; Use = $Use }
            }
        }
    )

    if ($Candidates.Count -eq 0) {

        return
    }

    Write-Section "OPTIONAL APPS NOBODY WOULD BE BLOCKED FROM"

    Write-Host "Sign-in logs for the last $SignInLookbackDays days (interactive and non-interactive):" -ForegroundColor Cyan
    Write-Host ""

    foreach ($C in $Candidates) {

        Write-Host "    $($C.App.Name)" -ForegroundColor White
        Write-Host "      $($C.Use.Reason)" -ForegroundColor Green
        Write-Host "      $($C.App.RiskNote)" -ForegroundColor DarkGray
    }

    Write-Host ""
    Write-Host "Protecting them should not block anyone who uses them today. Something used less" -ForegroundColor DarkGray
    Write-Host "often than every $SignInLookbackDays days (for example a quarterly report or admin task) would not show up." -ForegroundColor DarkGray
    Write-Host ""

    $Answer = "$(Read-Host "Include these $($Candidates.Count) app(s) in $($Context)? (y/N)")".Trim()

    $script:OptionalOfferDone = $true

    if ($Answer -match '^[Yy]') {

        foreach ($C in $Candidates) {

            $script:OptionalIncluded[$C.App.AppId] = $true
        }

        Write-Host "Included. Nothing has changed yet - they are protected only after Simulate and the APPLY confirmation." -ForegroundColor Green
    }
    else {

        Write-Host "Not included. You can include them later from the menu (option 6)." -ForegroundColor Yellow
    }
}


function Select-OptionalApps {
    [CmdletBinding()]
    param()

    while ($true) {

        Write-Section "Optional apps"

        $Apps = @(Get-OptionalApps)

        for ($i = 0; $i -lt $Apps.Count; $i++) {

            $App  = $Apps[$i]
            $On   = Test-AppIncluded -App $App
            $Use  = Get-OptionalAppUse -App $App

            $Mark = if ($On) { "[x]" } else { "[ ]" }

            Write-Host ("  {0} {1}  {2,-36} risk: {3,-6}  use: {4}" -f ($i + 1), $Mark, $App.Name, $App.Risk, $Use.Reason) `
                -ForegroundColor $(if ($On) { "Green" } else { "White" })
        }

        Write-Host ""
        Write-Host "  Number - include / exclude that app      A - include all      Enter - done" -ForegroundColor DarkGray
        Write-Host ""

        $Choice = "$(Read-Host "Choose")".Trim()

        if ($Choice -eq "") {

            return
        }

        if ($Choice -match '^[Aa]$') {

            foreach ($App in $Apps) { $script:OptionalIncluded[$App.AppId] = $true }

            continue
        }

        if ($Choice -match '^\d{1,2}$' -and [int]$Choice -ge 1 -and [int]$Choice -le $Apps.Count) {

            $App = $Apps[[int]$Choice - 1]

            if (-not (Test-AppIncluded -App $App)) {

                $Use = Get-OptionalAppUse -App $App

                if ($Use.Status -eq "InUse") {

                    Write-Host ""
                    Write-Host "$($App.Name) is in use by people NOT on your list:" -ForegroundColor Yellow

                    foreach ($U in $Use.Others) {

                        Write-Host "    $($U.UserPrincipalName)  (last sign-in $('{0:yyyy-MM-dd}' -f $U.LastSignIn))" -ForegroundColor Yellow
                    }

                    Write-Host "Including it means they are blocked unless you assign them (users / groups, or in the portal)." -ForegroundColor Yellow

                    $Override = "$(Read-Host "Include anyway? (y/N)")".Trim()

                    if ($Override -notmatch '^[Yy]') {

                        continue
                    }
                }
            }

            $script:OptionalIncluded[$App.AppId] = -not (Test-AppIncluded -App $App)

            continue
        }

        Write-Host "Please enter a number from 1 to $($Apps.Count), A, or press Enter." -ForegroundColor Yellow
    }
}


function Get-IncludedApps {
    [CmdletBinding()]
    param()

    return @($ProtectedApps | Where-Object { Test-AppIncluded -App $_ })
}


function Get-ExistingServicePrincipal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AppId
    )

    # Errors (permissions, throttling, network) must NOT be mistaken
    # for "service principal does not exist", so stop on error.
    $Result = @(
        Get-MgServicePrincipal `
            -Filter "appId eq '$AppId'" `
            -Property $SPProperties `
            -ErrorAction Stop
    )

    return ($Result | Select-Object -First 1)
}


function Get-ServicePrincipalById {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ServicePrincipalId
    )

    return Get-MgServicePrincipal `
        -ServicePrincipalId $ServicePrincipalId `
        -Property $SPProperties `
        -ErrorAction Stop
}


function Test-ServicePrincipalExists {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ServicePrincipalId
    )

    try {

        $null = Get-ServicePrincipalById `
            -ServicePrincipalId $ServicePrincipalId

        return $true
    }
    catch {

        if ($_.Exception.Message -match "does not exist|Request_ResourceNotFound|NotFound|404") {

            return $false
        }

        throw
    }
}


function Get-SPAssignments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ServicePrincipalId
    )

    return @(
        Get-MgServicePrincipalAppRoleAssignedTo `
            -ServicePrincipalId $ServicePrincipalId `
            -All `
            -ErrorAction Stop
    )
}


function Find-UserAssignment {
    [CmdletBinding()]
    param(
        [object[]]$Assignments,

        [Parameter(Mandatory)]
        [string]$UserId
    )

    return (
        $Assignments |
            Where-Object { $_.PrincipalId -eq $UserId } |
            Select-Object -First 1
    )
}


function Get-ResolvedUser {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$UPN
    )

    try {

        if ($UPN -match "#") {

            # Guest UPNs (user_contoso.com#EXT#@tenant...) cannot be used
            # in the URL path, so look them up with a filter instead.
            $Escaped = $UPN.Replace("'", "''")

            $Found = @(
                Get-MgUser `
                    -Filter "userPrincipalName eq '$Escaped'" `
                    -Property Id,DisplayName,UserPrincipalName `
                    -ErrorAction Stop
            )

            if ($Found.Count -ne 1) {

                throw "No unique user found with this UPN."
            }

            return $Found[0]
        }

        return Get-MgUser `
            -UserId $UPN `
            -Property Id,DisplayName,UserPrincipalName `
            -ErrorAction Stop
    }
    catch {

        throw "Unable to resolve user '$UPN'. $($_.Exception.Message)"
    }
}


function Get-AppRoleForAssignment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$ServicePrincipal
    )

    # App roles are a property of the service principal.
    # Microsoft first-party public clients such as these normally have
    # no app roles, in which case the default access role is used.
    #
    # Fail closed: if the app exposes MORE than one user-assignable role,
    # the right one cannot be chosen safely, so stop instead of guessing.

    $UserRoles = @(Get-UserAssignableRoles -ServicePrincipal $ServicePrincipal)

    if ($UserRoles.Count -gt 1) {

        throw "Service principal '$($ServicePrincipal.DisplayName)' exposes $($UserRoles.Count) user-assignable app roles ($(($UserRoles | ForEach-Object { $_.DisplayName }) -join ', ')). The script will not guess which one to assign. Assign access in the Entra portal instead."
    }

    if ($UserRoles.Count -eq 1) {

        return [Guid]$UserRoles[0].Id
    }

    return $DefaultAppRoleId
}


function Get-UserAssignableRoles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$ServicePrincipal
    )

    return @(
        @($ServicePrincipal.AppRoles) |
            Where-Object {
                $_ -and
                $_.IsEnabled -and
                ($_.AllowedMemberTypes -contains "User")
            }
    )
}


function Protect-StateDirectory {
    [CmdletBinding()]
    param()

    # Creates the state folder if needed and restricts it to SYSTEM,
    # local Administrators and the account running the script. The
    # folder holds the state file (which drives Rollback) and run logs,
    # so other local users must not be able to read or change it.

    if (-not (Test-Path $StateDirectory)) {

        New-Item -Path $StateDirectory -ItemType Directory -Force | Out-Null
    }

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {

        return
    }

    try {

        $System = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
        $Admins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
        $Me     = [System.Security.Principal.WindowsIdentity]::GetCurrent().User

        $Acl = Get-Acl -Path $StateDirectory

        # Warn if someone else pre-created the folder (they could have
        # tampered with its contents before it was locked down).
        $Owner = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier])

        if ($Owner -ne $System -and $Owner -ne $Admins -and $Owner -ne $Me) {

            Write-Host "WARNING: $StateDirectory is owned by $($Owner.Translate([System.Security.Principal.NTAccount]))." -ForegroundColor Yellow
            Write-Host "         Check that nobody else created or changed its contents." -ForegroundColor Yellow
        }

        $Inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
        $None    = [System.Security.AccessControl.PropagationFlags]::None
        $Allow   = [System.Security.AccessControl.AccessControlType]::Allow
        $Full    = [System.Security.AccessControl.FileSystemRights]::FullControl

        $NewAcl = New-Object System.Security.AccessControl.DirectorySecurity

        # Do not inherit from C:\ProgramData (which lets Users read).
        $NewAcl.SetAccessRuleProtection($true, $false)

        foreach ($Sid in @($System, $Admins, $Me)) {

            $NewAcl.AddAccessRule(
                (New-Object System.Security.AccessControl.FileSystemAccessRule($Sid, $Full, $Inherit, $None, $Allow))
            )
        }

        Set-Acl -Path $StateDirectory -AclObject $NewAcl -ErrorAction Stop
    }
    catch {

        Write-Host "WARNING: could not restrict permissions on $StateDirectory ($($_.Exception.Message))." -ForegroundColor Yellow
        Write-Host "         Restrict it manually to Administrators and SYSTEM." -ForegroundColor Yellow
    }
}


function Save-State {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$State
    )

    if (-not (Test-Path $StateDirectory)) {

        New-Item `
            -Path $StateDirectory `
            -ItemType Directory `
            -Force |
            Out-Null
    }

    # Write to a temporary file first, then replace, so an interrupted
    # write can never leave a half-written (corrupt) state file.
    $TempFile = "$StateFile.tmp"

    $State |
        ConvertTo-Json -Depth 20 |
        Set-Content `
            -Path $TempFile `
            -Encoding UTF8 `
            -ErrorAction Stop

    # Validate what was written before replacing the real file.
    $null = Get-Content -Path $TempFile -Raw -ErrorAction Stop | ConvertFrom-Json

    if (Test-Path $StateFile) {

        # Atomic replace on NTFS.
        [System.IO.File]::Replace($TempFile, $StateFile, [NullString]::Value)
    }
    else {

        Move-Item -Path $TempFile -Destination $StateFile -ErrorAction Stop
    }
}


function Load-State {
    [CmdletBinding()]
    param()

    if (-not (Test-Path $StateFile)) {

        throw "State file does not exist: $StateFile"
    }

    try {

        $Loaded = Get-Content `
            -Path $StateFile `
            -Raw `
            -ErrorAction Stop |
            ConvertFrom-Json
    }
    catch {

        throw "State file $StateFile could not be read or is not valid JSON. It has not been changed. Restore it from a ConsentFix-State.before-*.json backup if needed. Details: $($_.Exception.Message)"
    }

    # Windows PowerShell 5.1 can serialise arrays as {"value":[...],"Count":n}.
    # Unwrap that shape if it is ever encountered.
    if ($Loaded.Changes -and ($Loaded.Changes.PSObject.Properties.Name -contains "value")) {

        $Loaded.Changes = @($Loaded.Changes.value)
    }

    foreach ($Entry in @($Loaded.Changes)) {

        foreach ($Prop in "CreatedAssignments", "ExistingAssignments") {

            $Value = $Entry.$Prop

            if ($Value -and ($Value.PSObject.Properties.Name -contains "value")) {

                $Entry.$Prop = @($Value.value)
            }
        }
    }

    if (-not $Loaded.TenantId) {

        throw "State file $StateFile has no TenantId and cannot be trusted."
    }

    return $Loaded
}


function Test-EntryComplete {
    param([object]$Entry)

    # Entries written before the Completed flag existed were only
    # written by runs that finished, so treat them as complete.

    if (-not $Entry) {

        return $false
    }

    if ($Entry.PSObject.Properties.Name -contains "Completed") {

        return [bool]$Entry.Completed
    }

    return $true
}


function ConvertFrom-JwtPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Token
    )

    $Payload = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')

    switch ($Payload.Length % 4) {
        2 { $Payload += '==' }
        3 { $Payload += '=' }
    }

    $Json = [Text.Encoding]::UTF8.GetString(
        [Convert]::FromBase64String($Payload)
    )

    return ($Json | ConvertFrom-Json)
}


function Get-OAuthError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    # Returns the parsed OAuth error body ({ error, error_description })
    # from a failed Invoke-RestMethod call, or $null.

    $Body = $null

    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {

        $Body = $ErrorRecord.ErrorDetails.Message
    }
    elseif ($ErrorRecord.Exception.Response) {

        try {

            $Reader = New-Object System.IO.StreamReader(
                $ErrorRecord.Exception.Response.GetResponseStream()
            )

            $Body = $Reader.ReadToEnd()
        }
        catch {

            $Body = $null
        }
    }

    if (-not $Body) {

        return $null
    }

    try {

        return ($Body | ConvertFrom-Json)
    }
    catch {

        return $null
    }
}


function Invoke-DeviceCodeSignIn {
    [CmdletBinding()]
    param()

    # --------------------------------------------------------
    # The device code flow is performed directly against
    # Entra ID, so the code is ALWAYS printed by this script
    # with Write-Host, regardless of Graph SDK version or
    # PowerShell host. The resulting token is then handed to
    # Connect-MgGraph.
    #
    # Client: Microsoft Graph Command Line Tools
    # (the same app Connect-MgGraph uses by default)
    # --------------------------------------------------------

    $ClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

    $Tenant = if ($ExpectedTenantId) { $ExpectedTenantId } else { "organizations" }

    $ScopeString = (
        @($GraphScopes | ForEach-Object { "https://graph.microsoft.com/$_" }) +
        @("openid", "profile")
    ) -join " "

    # Windows PowerShell 5.1 may not enable TLS 1.2 by default.
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor
        [Net.SecurityProtocolType]::Tls12

    $DeviceCodeUri = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/devicecode"
    $TokenUri      = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/token"

    # --------------------------------------------------------
    # Request a device code
    # --------------------------------------------------------

    try {

        $DeviceCode = Invoke-RestMethod `
            -Method Post `
            -Uri $DeviceCodeUri `
            -ContentType "application/x-www-form-urlencoded" `
            -Body @{
                client_id = $ClientId
                scope     = $ScopeString
            } `
            -ErrorAction Stop
    }
    catch {

        $OAuthError = Get-OAuthError -ErrorRecord $_

        if ($OAuthError) {

            throw "Device code request failed: $($OAuthError.error) - $($OAuthError.error_description)"
        }

        throw "Device code request failed: $($_.Exception.Message)"
    }

    # --------------------------------------------------------
    # Show the code
    # --------------------------------------------------------

    Write-Host ""
    Write-Host "  1. Open this page in any browser:" -ForegroundColor White
    Write-Host ""
    Write-Host "         $($DeviceCode.verification_uri)" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  2. Enter this code:" -ForegroundColor White
    Write-Host ""
    Write-Host "         " -NoNewline
    Write-Host "  $($DeviceCode.user_code)  " -ForegroundColor Black -BackgroundColor Yellow
    Write-Host ""

    try {

        Set-Clipboard -Value $DeviceCode.user_code -ErrorAction Stop

        Write-Host "     (The code has also been copied to your clipboard.)" `
            -ForegroundColor DarkGray

        Write-Host ""
    }
    catch {
        # Clipboard not available. Not important.
    }

    Write-Host "  3. Confirm the app shown is: Microsoft Graph Command Line Tools" -ForegroundColor White
    Write-Host "  4. Sign in with your administrative account and complete MFA" -ForegroundColor White
    Write-Host ""
    Write-Host "  The code expires in $([int]([int]$DeviceCode.expires_in / 60)) minutes." `
        -ForegroundColor DarkGray

    Write-Host ""
    Write-Host "Waiting for sign-in to complete..." -ForegroundColor Cyan

    # --------------------------------------------------------
    # Poll for the token
    # --------------------------------------------------------

    $Interval = [int]$DeviceCode.interval

    if ($Interval -lt 1) {

        $Interval = 5
    }

    $Deadline = (Get-Date).AddSeconds([int]$DeviceCode.expires_in)

    while ((Get-Date) -lt $Deadline) {

        Start-Sleep -Seconds $Interval

        try {

            $TokenResponse = Invoke-RestMethod `
                -Method Post `
                -Uri $TokenUri `
                -ContentType "application/x-www-form-urlencoded" `
                -Body @{
                    grant_type  = "urn:ietf:params:oauth:grant-type:device_code"
                    client_id   = $ClientId
                    device_code = $DeviceCode.device_code
                } `
                -ErrorAction Stop

            Write-Host "Sign-in completed." -ForegroundColor Green

            return $TokenResponse
        }
        catch {

            $ErrorRecord = $_
            $OAuthError  = Get-OAuthError -ErrorRecord $ErrorRecord
            $ErrorCode   = if ($OAuthError) { $OAuthError.error } else { $null }

            if ($ErrorCode -eq "authorization_pending") {

                # User has not finished signing in yet. Keep waiting.
            }
            elseif ($ErrorCode -eq "slow_down") {

                $Interval += 5
            }
            elseif ($ErrorCode) {

                throw "Sign-in failed: $ErrorCode - $($OAuthError.error_description)"
            }
            else {

                throw "Sign-in failed: $($ErrorRecord.Exception.Message)"
            }
        }
    }

    throw "The device code expired before sign-in was completed. Run the script again for a new code."
}


function Confirm-GraphConnection {
    [CmdletBinding()]
    param()

    # --------------------------------------------------------
    # Reuse an existing session only if it has every scope we need
    # --------------------------------------------------------

    $Existing = Get-MgContext

    if ($Existing -and "$($Existing.AuthType)" -eq "UserProvidedAccessToken") {

        # A token-based session from an earlier run may be close to
        # expiry, and its lifetime cannot be read. Always sign in again.
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null

        $Existing = $null
    }

    if ($Existing) {

        $MissingScopes = @(
            $GraphScopes |
                Where-Object { $Existing.Scopes -notcontains $_ }
        )

        if ($MissingScopes.Count -eq 0) {

            return [PSCustomObject]@{
                Account   = $Existing.Account
                TenantId  = $Existing.TenantId
                ClientId  = $Existing.ClientId
                Scopes    = @($Existing.Scopes)
                ExpiresOn = $null
            }
        }

        Write-Host ""
        Write-Host "Existing Graph session does not have all required scopes." `
            -ForegroundColor Yellow

        Write-Host "Disconnecting and signing in again..." `
            -ForegroundColor Yellow

        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
    }
    else {

        Write-Host ""
        Write-Host "Microsoft Graph is not connected." `
            -ForegroundColor Yellow
    }

    switch ($AuthMethod) {

        "DeviceCode" {

            Write-Host ""
            Write-Host "Starting device code authentication..." `
                -ForegroundColor Cyan

            $TokenResponse = Invoke-DeviceCodeSignIn

            $Claims = ConvertFrom-JwtPayload `
                -Token $TokenResponse.access_token

            $SecureToken = ConvertTo-SecureString `
                -String $TokenResponse.access_token `
                -AsPlainText `
                -Force

            Connect-MgGraph `
                -AccessToken $SecureToken `
                -NoWelcome `
                -ErrorAction Stop |
                Out-Null

            $GrantedScopes = @("$($Claims.scp)" -split ' ' | Where-Object { $_ })

            $Account = if ($Claims.upn) { $Claims.upn } else { $Claims.preferred_username }

            $Context = [PSCustomObject]@{
                Account  = $Account
                TenantId = $Claims.tid
                ClientId  = if ($Claims.appid) { $Claims.appid } else { $Claims.azp }
                Scopes    = $GrantedScopes
                ExpiresOn = ([DateTimeOffset]::FromUnixTimeSeconds([int64]$Claims.exp)).LocalDateTime
            }
        }

        "Interactive" {

            Write-Host ""
            Write-Host "Starting interactive (WAM) authentication..." `
                -ForegroundColor Cyan

            Write-Host "If no sign-in window can open here, run again and choose Device code (or use -AuthMethod DeviceCode)." `
                -ForegroundColor DarkGray

            Write-Host ""

            Connect-MgGraph `
                -Scopes $GraphScopes `
                -NoWelcome `
                -ErrorAction Stop |
                Out-Null

            $MgContext = Get-MgContext

            if (-not $MgContext) {

                throw "Microsoft Graph connection could not be established."
            }

            $Context = [PSCustomObject]@{
                Account   = $MgContext.Account
                TenantId  = $MgContext.TenantId
                ClientId  = $MgContext.ClientId
                Scopes    = @($MgContext.Scopes)
                ExpiresOn = $null   # The SDK refreshes WAM tokens itself.
            }
        }

        default {

            throw "Invalid AuthMethod '$AuthMethod'. Use DeviceCode or Interactive."
        }
    }

    $MissingScopes = @(
        $GraphScopes |
            Where-Object { $Context.Scopes -notcontains $_ }
    )

    if ($MissingScopes.Count -gt 0) {

        throw "Signed in, but these permissions were not granted: $($MissingScopes -join ', ')"
    }

    return $Context
}


function Get-TargetUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$App
    )

    # $AllowedUsers + this app's AlwaysAssign, de-duplicated,
    # returned as resolved user objects.

    $Upns = @(
        @($script:AllowedUsers) + @($App.AlwaysAssign) |
            Where-Object { $_ } |
            ForEach-Object { $_.ToString().Trim().ToLowerInvariant() } |
            Select-Object -Unique
    )

    return @(
        $Upns |
            ForEach-Object { $script:ResolvedUserMap[$_] } |
            Where-Object { $_ }
    )
}


function Get-TargetGroups {
    [CmdletBinding()]
    param()

    # Groups assigned to every newly protected app.
    return @($script:ResolvedGroups | Where-Object { $_ })
}


function Get-GroupDirectMembers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$GroupId,

        [int]$MaxPages = 100
    )

    # Direct user members of a group (app assignment does not follow
    # nested groups). Cached for the session. Throws on error.

    if ($script:GroupMemberCache.ContainsKey($GroupId)) {

        return $script:GroupMemberCache[$GroupId]
    }

    $UserIds = New-Object 'System.Collections.Generic.HashSet[string]'
    $Nested  = $false
    $Page    = 0
    $Uri     = "https://graph.microsoft.com/v1.0/groups/$GroupId/members?`$select=id&`$top=999"

    while ($Uri -and $Page -lt $MaxPages) {

        $Page++

        Write-Progress -Id 3 -ParentId 1 -Activity "Reading group members" -Status "Page $Page - $($UserIds.Count) members so far"

        $Response = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop

        foreach ($Member in @($Response['value'])) {

            if (-not $Member) { continue }

            switch ("$($Member['@odata.type'])") {

                "#microsoft.graph.user"  { [void]$UserIds.Add("$($Member['id'])") }
                "#microsoft.graph.group" { $Nested = $true }
            }
        }

        $Uri = $Response['@odata.nextLink']
    }

    Write-Progress -Id 3 -ParentId 1 -Activity "Reading group members" -Completed

    $Result = [PSCustomObject]@{
        UserIds   = $UserIds
        Nested    = $Nested
        Truncated = [bool]$Uri
    }

    $script:GroupMemberCache[$GroupId] = $Result

    return $Result
}


function Get-GroupAccess {
    [CmdletBinding()]
    param(
        [object[]]$Assignments,

        [object[]]$TargetGroups
    )

    # Which users get access through a group - either a group already
    # assigned to the app, or a group Apply would assign.
    # Returns a map of userId -> group name, plus notes for the verdict.

    $Groups = @{}

    foreach ($A in @($Assignments | Where-Object { $_ -and "$($_.PrincipalType)" -eq "Group" })) {

        $Groups["$($A.PrincipalId)"] = "$($A.PrincipalDisplayName)"
    }

    foreach ($G in @($TargetGroups | Where-Object { $_ })) {

        $Groups["$($G.Id)"] = "$($G.DisplayName)"
    }

    $Map   = @{}
    $Notes = New-Object System.Collections.Generic.List[string]

    foreach ($GroupId in $Groups.Keys) {

        $Name = $Groups[$GroupId]

        try {

            $Members = Get-GroupDirectMembers -GroupId $GroupId

            foreach ($UserId in $Members.UserIds) {

                if (-not $Map.ContainsKey($UserId)) {

                    $Map[$UserId] = $Name
                }
            }

            if ($Members.Nested) {

                $Notes.Add("Group '$Name' contains nested groups. Their members do NOT get access - Entra ID app assignment only honours direct members.")
            }

            if ($Members.Truncated) {

                $Notes.Add("Group '$Name' is very large; its member list was truncated, so some users may be wrongly shown as blocked.")
            }
        }
        catch {

            $Notes.Add("Members of group '$Name' could not be read ($($_.Exception.Message)). Its members may be wrongly shown as blocked.")
        }
    }

    return [PSCustomObject]@{
        Map   = $Map
        Notes = @($Notes)
    }
}


function Get-SignInErrorText {
    [CmdletBinding()]
    param([string]$Code)

    # Plain-language meaning of the most common Entra sign-in error codes.
    switch ($Code) {
        "0"      { "success" }
        "50126"  { "wrong username or password" }
        "50053"  { "account locked by smart lockout, or malicious IP" }
        "50055"  { "password expired" }
        "50057"  { "account disabled" }
        "50074"  { "MFA required - password was CORRECT" }
        "50076"  { "MFA required - password was CORRECT" }
        "50079"  { "MFA registration required - password was CORRECT" }
        "500121" { "MFA failed or not completed" }
        "50105"  { "not assigned to this app - blocked by this protection" }
        "53003"  { "blocked by Conditional Access" }
        "530032" { "blocked by security policy" }
        "50097"  { "device authentication required" }
        "50140"  { "'stay signed in' prompt (normal)" }
        "50199"  { "security confirmation prompt (normal)" }
        "16000"  { "account selection (normal)" }
        "65001"  { "consent required" }
        "70043"  { "token expired or revoked (Conditional Access)" }
        "700082" { "refresh token expired (inactivity)" }
        "50173"  { "token no longer valid (password changed / revoked)" }
        "50133"  { "session invalid due to password change" }
        default  { "see learn.microsoft.com/entra/identity-platform/reference-error-codes" }
    }
}


function Get-AttemptAssessment {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Row)

    # What failed sign-ins most likely mean, from their error codes.
    # Returns Severity (High / Medium / Low / Info) and a short text.

    $Codes = @($Row.ErrorCodes.Keys | ForEach-Object { "$_" })

    if ($Codes | Where-Object { $_ -in @("50074", "50076", "50079", "500121") }) {

        return [PSCustomObject]@{ Severity = "High"; Text = "PASSWORD ACCEPTED - stopped at MFA. Reset password, check for compromise." }
    }

    if ($Codes -contains "50105") {

        if ($Row.NonInteractive -gt 0) {

            return [PSCustomObject]@{ Severity = "High"; Text = "Existing session/token in use, blocked by assignment. Check for compromise or an unknown tool." }
        }

        return [PSCustomObject]@{ Severity = "Medium"; Text = "Sign-in got past password/session, then blocked by assignment. User or phishing page - ask the user." }
    }

    if ($Codes -contains "53003" -or $Codes -contains "530032") {

        return [PSCustomObject]@{ Severity = "Medium"; Text = "Blocked by Conditional Access / security policy. Check which policy and the source IP." }
    }

    if ($Codes | Where-Object { $_ -in @("50126", "50053") }) {

        return [PSCustomObject]@{ Severity = "Low"; Text = "Password guessing / probing - password NOT accepted." }
    }

    return [PSCustomObject]@{ Severity = "Info"; Text = "Other failures - check the sign-in logs." }
}


function Format-SignInDetail {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Row)

    # One-line summary of error codes, sign-in type and source.

    $CodeText = @(
        $Row.ErrorCodes.GetEnumerator() |
            Where-Object { "$($_.Key)" -ne "0" } |
            Sort-Object Value -Descending |
            ForEach-Object { "$($_.Key) x$($_.Value) ($(Get-SignInErrorText "$($_.Key)"))" }
    ) -join ", "

    $IpText = if (@($Row.IPs).Count -gt 0) {
        "IP: " + ((@($Row.IPs) | Select-Object -First 2) -join ", ") + $(if (@($Row.IPs).Count -gt 2) { " (+$(@($Row.IPs).Count - 2) more)" } else { "" })
    } else { "" }

    $CountryText = if (@($Row.Countries).Count -gt 0) { "from: " + (@($Row.Countries) -join ", ") } else { "" }

    $Parts = @(
        $(if ($CodeText) { "codes: $CodeText" })
        "interactive $($Row.Interactive) / non-interactive $($Row.NonInteractive)"
        $IpText
        $CountryText
    ) | Where-Object { $_ }

    return ($Parts -join " | ")
}


function Get-SignInSince {
    [CmdletBinding()]
    param(
        [int]$Days = 30
    )

    # Invariant culture: some cultures (fi-FI, da-DK) use "." as the time
    # separator, which would produce an invalid OData timestamp.
    return (Get-Date).ToUniversalTime().AddDays(-$Days).ToString(
        "yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
}


function ConvertTo-HuntHit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$SignIn
    )

    # One sign-in to a resource in $ConsentFixHuntResources, flattened
    # for the hunting report at the end of Audit.

    $ResourceId = "$($SignIn['resourceId'])"
    $Code       = if ($SignIn['status']) { [int]$SignIn['status']['errorCode'] } else { -1 }

    [PSCustomObject]@{
        Time              = [datetime]$SignIn['createdDateTime']
        UserPrincipalName = "$($SignIn['userPrincipalName'])"
        App               = "$($SignIn['appDisplayName'])"
        AppId             = "$($SignIn['appId'])"
        ResourceId        = $ResourceId
        Resource          = "$($ConsentFixHuntResources[$ResourceId])"
        Successful        = ($Code -eq 0)
        ErrorCode         = $Code
        Interactive       = ($SignIn['isInteractive'] -eq $true)
        IPAddress         = "$($SignIn['ipAddress'])"
        Country           = if ($SignIn['location']) { "$($SignIn['location']['countryOrRegion'])" } else { "" }
    }
}


function Get-HuntSignIns {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AppId,

        [int]$Days = 30,

        [int]$MaxPages = 5
    )

    # Reads ONLY the sign-ins to $AppId that target a hunted resource,
    # filtered server-side (one query per resource; resourceId supports
    # $filter eq). Used for monitored-only apps such as Teams, where
    # reading every sign-in would be far too much data. Throws on error.

    $Since = Get-SignInSince -Days $Days

    $Hits      = New-Object System.Collections.Generic.List[object]
    $Truncated = $false

    foreach ($ResourceId in @($ConsentFixHuntResources.Keys)) {

        $Filter = "appId eq '$AppId' and resourceId eq '$ResourceId' and createdDateTime ge $Since and " +
                  "signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')"

        $Uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=" +
               [uri]::EscapeDataString($Filter) +
               "&`$top=999"

        $Page = 0

        while ($Uri -and $Page -lt $MaxPages) {

            $Page++

            $Response = Invoke-MgGraphRequest `
                -Method GET `
                -Uri $Uri `
                -ErrorAction Stop

            foreach ($Item in @($Response['value'])) {

                if ($Item) {

                    $Hits.Add((ConvertTo-HuntHit -SignIn $Item))
                }
            }

            $Uri = $Response['@odata.nextLink']
        }

        if ($Uri) {

            $Truncated = $true
        }
    }

    return [PSCustomObject]@{
        Hits      = $Hits.ToArray()
        Truncated = $Truncated
    }
}


function Get-AppSignInUsage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AppId,

        [int]$Days = 30,

        [int]$MaxPages = 20
    )

    # Returns one row per user who signed in to the app (interactive
    # and non-interactive) in the last $Days days, or throws.

    $Since = Get-SignInSince -Days $Days

    $Filter = "appId eq '$AppId' and createdDateTime ge $Since and " +
              "signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')"

    $Uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=" +
           [uri]::EscapeDataString($Filter) +
           "&`$top=999"

    $SignIns = New-Object System.Collections.Generic.List[object]
    $Page    = 0

    while ($Uri -and $Page -lt $MaxPages) {

        $Page++

        Write-Progress -Id 2 -ParentId 1 `
            -Activity "Reading sign-in logs" `
            -Status "Page $Page - $($SignIns.Count) sign-ins so far"

        $Response = Invoke-MgGraphRequest `
            -Method GET `
            -Uri $Uri `
            -ErrorAction Stop

        foreach ($Item in @($Response['value'])) {

            if ($Item) {

                $SignIns.Add($Item)
            }
        }

        $Uri = $Response['@odata.nextLink']
    }

    Write-Progress -Id 2 -ParentId 1 -Activity "Reading sign-in logs" -Completed

    $Truncated = [bool]$Uri

    $Rows = $SignIns |
        Group-Object { "$($_['userId'])" } |
        ForEach-Object {

            $Group   = @($_.Group)
            $First   = $Group[0]

            $Success = @(
                $Group | Where-Object {
                    $_['status'] -and ([int]$_['status']['errorCode'] -eq 0)
                }
            ).Count

            $Last = (
                $Group |
                    ForEach-Object { [datetime]$_['createdDateTime'] } |
                    Sort-Object -Descending |
                    Select-Object -First 1
            )

            $Interactive = @(
                $Group | Where-Object { $_['isInteractive'] -eq $true }
            ).Count

            $HomeTenant = "$($First['homeTenantId'])"

            $Codes = @{}

            foreach ($S in $Group) {

                $Code = if ($S['status']) { "$($S['status']['errorCode'])" } else { "?" }

                $Codes[$Code] = 1 + [int]$Codes[$Code]
            }

            $IPs = @(
                $Group |
                    ForEach-Object { "$($_['ipAddress'])" } |
                    Where-Object { $_ } |
                    Select-Object -Unique
            )

            $Countries = @(
                $Group |
                    ForEach-Object { if ($_['location']) { "$($_['location']['countryOrRegion'])" } } |
                    Where-Object { $_ } |
                    Select-Object -Unique
            )

            $External = (
                ("$($First['userType'])" -ieq "guest") -or
                ($HomeTenant -and $script:Context.TenantId -and ($HomeTenant -ne $script:Context.TenantId))
            )

            # Sign-ins targeting a resource ConsentFix research recommends
            # hunting for (reported at the end of Audit).
            $HuntHits = @(
                $Group |
                    Where-Object { $ConsentFixHuntResources.ContainsKey("$($_['resourceId'])") } |
                    ForEach-Object { ConvertTo-HuntHit -SignIn $_ }
            )

            [PSCustomObject]@{
                UserId            = "$($First['userId'])"
                UserPrincipalName = "$($First['userPrincipalName'])"
                SignIns           = $Group.Count
                Successful        = $Success
                Interactive       = $Interactive
                NonInteractive    = $Group.Count - $Interactive
                External          = [bool]$External
                HomeTenantId      = $HomeTenant
                LastSignIn        = $Last
                ErrorCodes        = $Codes
                IPs               = $IPs
                Countries         = $Countries
                HuntHits          = $HuntHits
            }
        } |
        Sort-Object LastSignIn -Descending

    return [PSCustomObject]@{
        Users     = @($Rows)
        Truncated = $Truncated
    }
}


function Get-AppStateEntry {
    [CmdletBinding()]
    param(
        [object]$State,

        [Parameter(Mandatory)]
        [string]$AppId
    )

    if (-not $State) {

        return $null
    }

    return (
        @($State.Changes) |
            Where-Object { $_ -and $_.AppId -eq $AppId } |
            Select-Object -First 1
    )
}



function Get-CachedSignInUsage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AppId
    )

    # Sign-in queries are slow, so results are reused for 15 minutes
    # within one session (Audit -> Simulate -> Apply).

    $Cached = $script:UsageCache[$AppId]

    if ($Cached -and ((Get-Date) - $Cached.Time).TotalMinutes -lt 15) {

        return $Cached.Data
    }

    $Data = Get-AppSignInUsage `
        -AppId $AppId `
        -Days $SignInLookbackDays

    $script:UsageCache[$AppId] = [PSCustomObject]@{
        Time = Get-Date
        Data = $Data
    }

    return $Data
}


function Get-AppImpact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$App,

        [object]$State
    )

    # Works out, without changing anything, exactly what Apply would do
    # to this app and who would be affected.

    $StateEntry  = Get-AppStateEntry -State $State -AppId $App.AppId
    $Incomplete  = [bool]($StateEntry -and -not (Test-EntryComplete $StateEntry))

    if ($Incomplete) {

        # A previous Apply stopped part-way. Treat as pending so it resumes.
        $StateEntry = $null
    }

    $TargetUsers = @(Get-TargetUsers -App $App)
    $TargetIds   = @($TargetUsers | ForEach-Object { $_.Id })

    $TargetGroups = @(Get-TargetGroups)

    $SP            = Get-ExistingServicePrincipal -AppId $App.AppId
    $Locked        = $false
    $SPAssignments = @()
    $AssignedIds   = @()

    if ($SP) {

        $Locked        = [bool]$SP.AppRoleAssignmentRequired
        $SPAssignments = @(Get-SPAssignments -ServicePrincipalId $SP.Id)
        $AssignedIds   = @($SPAssignments | ForEach-Object { $_.PrincipalId })
    }

    $UserRoleCount = if ($SP) { @(Get-UserAssignableRoles -ServicePrincipal $SP).Count } else { 0 }

    $ToAssign       = @($TargetUsers  | Where-Object { $AssignedIds -notcontains $_.Id })
    $GroupsToAssign = @($TargetGroups | Where-Object { $AssignedIds -notcontains $_.Id })
    $GroupNotes     = @()

    # ---- Would this lock out the account running the script? ----

    $SelfLockout = $false

    if ($App.AppId -eq $script:Context.ClientId) {

        $SelfLockout = -not (
            @($TargetUsers | Where-Object { $_.UserPrincipalName -ieq $script:Context.Account }).Count -gt 0
        )
    }

    # ---- Sign-in evidence ----

    $UsageAvailable = $false
    $UsageError     = $null
    $Truncated      = $false
    $Users          = @()

    if ($CheckSignInLogs -and $script:SignInLogsUsable) {

        try {

            $Usage          = Get-CachedSignInUsage -AppId $App.AppId
            $UsageAvailable = $true
            $Truncated      = [bool]$Usage.Truncated

            $GroupAccess    = Get-GroupAccess -Assignments $SPAssignments -TargetGroups $TargetGroups
            $GroupNotes     = @($GroupAccess.Notes)

            $Users = @(
                foreach ($Row in $Usage.Users) {

                    $Blocked = $false

                    if ($TargetIds -contains $Row.UserId) {

                        $Status = "Keeps access (in assignment list)"
                    }
                    elseif ($AssignedIds -contains $Row.UserId) {

                        $Status = "Keeps access (already assigned)"
                    }
                    elseif ($GroupAccess.Map.ContainsKey("$($Row.UserId)")) {

                        $Status = "Keeps access (via group '$($GroupAccess.Map["$($Row.UserId)"])')"
                    }
                    elseif ($Locked -or $StateEntry) {

                        $Status = "Already blocked (not assigned)"
                    }
                    elseif ($Row.External) {

                        $Status  = "WOULD BE BLOCKED - external/partner account"
                        $Blocked = $true
                    }
                    else {

                        $Status  = "WOULD BE BLOCKED"
                        $Blocked = $true
                    }

                    # A user whose sign-ins all failed never had working
                    # access, so blocking them changes nothing in practice.
                    if ($Blocked -and $Row.Successful -eq 0) {

                        $Blocked = $false
                        $Status  = "No successful sign-ins (not counted)"
                    }

                    $Automation = ($Row.NonInteractive -gt 0 -and $Row.Interactive -eq 0)

                    [PSCustomObject]@{
                        UserPrincipalName = $Row.UserPrincipalName
                        SignIns           = $Row.SignIns
                        Successful        = $Row.Successful
                        Interactive       = $Row.Interactive
                        NonInteractive    = $Row.NonInteractive
                        LastSignIn        = $Row.LastSignIn
                        ErrorCodes        = $Row.ErrorCodes
                        IPs               = $Row.IPs
                        Countries         = $Row.Countries
                        External          = $Row.External
                        PossibleAutomation = [bool]$Automation
                        WouldBeBlocked    = $Blocked
                        Status            = $Status
                    }
                }
            )
        }
        catch {

            $script:SignInLogsUsable = $false
            $UsageError = $_.Exception.Message
        }
    }

    $Blocked           = @($Users | Where-Object { $_.WouldBeBlocked })
    $BlockedExternal   = @($Blocked | Where-Object { $_.External })
    $BlockedAutomation = @($Blocked | Where-Object { $_.PossibleAutomation })

    # ---- Verdict ----

    $Reasons = New-Object System.Collections.Generic.List[string]

    if ($StateEntry) {

        $Verdict = "ALREADY PROTECTED"
    }
    elseif ($SelfLockout) {

        $Verdict = "BLOCKED"
        $Reasons.Add("You are signed in as $($script:Context.Account), who is not in this app's assignment list. Applying it would lock you out of this script, including Rollback.")
    }
    elseif ($UserRoleCount -gt 1) {

        $Verdict = "BLOCKED"
        $Reasons.Add("The app exposes $UserRoleCount user-assignable app roles, so the correct role cannot be chosen safely. Assign access in the Entra portal instead.")
    }
    elseif (-not $UsageAvailable) {

        $Verdict = if ($App.Risk -eq "High") { "HIGH RISK" } else { "UNKNOWN" }
        $Reasons.Add("No sign-in data available, so impact cannot be measured.")
    }
    elseif ($BlockedExternal.Count -gt 0 -or $BlockedAutomation.Count -gt 0) {

        $Verdict = "HIGH RISK"

        if ($BlockedExternal.Count -gt 0) {

            $Reasons.Add("$($BlockedExternal.Count) external/partner account(s) would be blocked. These usually cannot be assigned (for example MSP technicians using GDAP).")
        }

        if ($BlockedAutomation.Count -gt 0) {

            $Reasons.Add("$($BlockedAutomation.Count) account(s) with ONLY non-interactive sign-ins would be blocked. This often means a script or scheduled task.")
        }
    }
    elseif ($Blocked.Count -gt 0) {

        $Verdict = "REVIEW"
        $Reasons.Add("$($Blocked.Count) user(s) signed in during the last $SignInLookbackDays days and would lose access unless assigned.")
    }
    elseif ($Truncated) {

        # Not every sign-in was read, so "nobody would be blocked" is not proven.
        $Verdict = "REVIEW"
        $Reasons.Add("No blocked users found in the sign-ins that were read, but not all sign-ins could be read. Check the Entra sign-in logs for this app before applying.")
    }
    else {

        $Verdict = "SAFE"
        $Reasons.Add("Nobody outside the assignment list signed in during the last $SignInLookbackDays days.")

        if ($App.Risk -eq "High") {

            $Reasons.Add("High-impact app: scripts that run less often than every $SignInLookbackDays days would not show up here.")
        }
    }

    if ($Incomplete) {

        $Reasons.Add("A previous Apply stopped part-way through this app. Apply will resume it.")
    }

    if (-not $StateEntry -and -not $Incomplete -and $Locked) {

        $Reasons.Add("Already set to 'assignment required' outside this script's records (manual change, or a state file on another machine). Rollback would leave it locked.")
    }

    if ($Truncated) {

        $Reasons.Add("Sign-in results were truncated because of high volume; the user list may be incomplete.")
    }

    foreach ($Note in $GroupNotes) {

        $Reasons.Add($Note)
    }

    if (-not $SP -and -not $StateEntry) {

        $Reasons.Add("App roles can only be checked once the service principal exists. Apply stops for this app if it exposes more than one user-assignable role.")
    }

    return [PSCustomObject]@{
        App               = $App
        StateEntry        = $StateEntry
        SPExists          = [bool]$SP
        Locked            = $Locked
        TargetUsers       = $TargetUsers
        ToAssign          = $ToAssign
        GroupsToAssign    = $GroupsToAssign
        SelfLockout       = $SelfLockout
        UsageAvailable    = $UsageAvailable
        UsageError        = $UsageError
        Users             = $Users
        BlockedCount      = $Blocked.Count
        ExternalCount     = $BlockedExternal.Count
        AutomationCount   = $BlockedAutomation.Count
        Verdict           = $Verdict
        Reasons           = @($Reasons)
    }
}


function Get-VerdictColour {
    param([string]$Verdict)

    switch -Wildcard ($Verdict) {
        "SAFE"              { return "Green" }
        "ALREADY PROTECTED" { return "DarkGray" }
        "REVIEW"            { return "Yellow" }
        "UNKNOWN"           { return "Yellow" }
        default             { return "Red" }
    }
}


function Show-AppImpact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Impact
    )

    $App = $Impact.App

    $RiskColour = switch ($App.Risk) {
        "High"   { "Red" }
        "Medium" { "Yellow" }
        default  { "Green" }
    }

    Write-Host ""
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host $App.Name -ForegroundColor Cyan
    Write-Host "AppId: $($App.AppId)" -ForegroundColor DarkGray
    Write-Host "Risk : " -NoNewline
    Write-Host "$($App.Risk)" -ForegroundColor $RiskColour -NoNewline
    Write-Host " - $($App.RiskNote)" -ForegroundColor DarkGray

    Write-Host ""
    Write-Host "  Planned changes:"

    if (-not $Impact.SPExists) {

        Write-Host "    * Create service principal"
    }

    if ($Impact.ToAssign.Count -eq 0 -and $Impact.GroupsToAssign.Count -eq 0) {

        Write-Host "    * Assign users/groups: none needed"
    }
    else {

        foreach ($User in $Impact.ToAssign) {

            Write-Host "    * Assign $($User.UserPrincipalName)"
        }

        foreach ($Group in $Impact.GroupsToAssign) {

            Write-Host "    * Assign group '$($Group.DisplayName)'"
        }
    }

    if (-not $Impact.Locked) {

        Write-Host "    * Turn on 'assignment required' (everyone else blocked)"
    }

    Write-Host ""

    if (-not $Impact.UsageAvailable) {

        Write-Host "  Sign-in evidence: not available" -ForegroundColor DarkYellow

        if ($Impact.UsageError) {

            Write-Host "    Reason: $($Impact.UsageError)" -ForegroundColor DarkYellow
            Write-Host "    (Requires Entra ID P1/P2 and a reports-capable role. Skipped for remaining apps.)" -ForegroundColor DarkYellow
        }
    }
    elseif ($Impact.Users.Count -eq 0) {

        Write-Host "  Sign-in evidence: nobody signed in during the last $SignInLookbackDays days" -ForegroundColor Green
    }
    else {

        Write-Host "  Sign-in evidence (last $SignInLookbackDays days):"

        foreach ($U in $Impact.Users) {

            $Colour = if ($U.WouldBeBlocked) { "Red" } elseif ($U.Status -like "Already*") { "DarkGray" } else { "Green" }

            $Flags = @()

            if ($U.External)           { $Flags += "EXTERNAL" }
            if ($U.PossibleAutomation) { $Flags += "POSSIBLE AUTOMATION" }

            $FlagText = if ($Flags) { " [" + ($Flags -join ", ") + "]" } else { "" }

            $Line = "    {0,-42} int:{1,4} non-int:{2,5}  last {3:yyyy-MM-dd}  {4}{5}" -f `
                $U.UserPrincipalName,
                $U.Interactive,
                $U.NonInteractive,
                $U.LastSignIn,
                $U.Status,
                $FlagText

            Write-Host $Line -ForegroundColor $Colour

            if ($U.Successful -lt $U.SignIns) {

                Write-Host "      $(Format-SignInDetail -Row $U)" -ForegroundColor DarkGray
            }
        }
    }

    Write-Host ""
    Write-Host "  Verdict: " -NoNewline
    Write-Host $Impact.Verdict -ForegroundColor (Get-VerdictColour $Impact.Verdict)

    foreach ($Reason in $Impact.Reasons) {

        Write-Host "    - $Reason" -ForegroundColor DarkGray
    }
}


function Invoke-Simulation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$Apps,

        [object]$State
    )

    Write-Section "SIMULATION (DRY RUN - NO CHANGES)"

    Write-Host "Simulating Apply for $($Apps.Count) app(s) not yet protected." -ForegroundColor Cyan

    if ($CheckSignInLogs) {

        Write-Host "Checking $SignInLookbackDays days of interactive and non-interactive sign-ins. This can take a minute." -ForegroundColor DarkGray
    }

    $Index = 0

    $Impacts = @(
        foreach ($App in $Apps) {

            $Index++

            Write-Progress -Id 1 -Activity "Simulating" `
                -Status "App $Index of $($Apps.Count): $($App.Name)" `
                -PercentComplete ([int](100 * ($Index - 1) / [math]::Max($Apps.Count, 1)))

            $Impact = Get-AppImpact -App $App -State $State

            Show-AppImpact -Impact $Impact

            $Impact
        }
    )

    Write-Progress -Id 1 -Activity "Simulating" -Completed

    Write-Host ""
    Write-Host "SIMULATION SUMMARY" -ForegroundColor Cyan

    $Impacts |
        ForEach-Object {
            [PSCustomObject]@{
                Application = $_.App.Name
                Risk        = $_.App.Risk
                Create      = if ($_.SPExists) { "no" } else { "yes" }
                Assign      = $_.ToAssign.Count + $_.GroupsToAssign.Count
                WouldBlock  = if ($_.UsageAvailable) { $_.BlockedCount } else { "?" }
                External    = if ($_.UsageAvailable) { $_.ExternalCount } else { "?" }
                Automation  = if ($_.UsageAvailable) { $_.AutomationCount } else { "?" }
                Verdict     = $_.Verdict
            }
        } |
        Format-Table -AutoSize |
        Out-String -Width 250 |
        Write-Host

    Write-Host "Verdicts:" -ForegroundColor DarkGray
    Write-Host "  SAFE      - nobody outside the assignment list used the app recently" -ForegroundColor DarkGray
    Write-Host "  REVIEW    - some users would lose access; assign them or confirm they don't need it" -ForegroundColor DarkGray
    Write-Host "  HIGH RISK - partner accounts or likely automation would break, or no data for a high-impact app" -ForegroundColor DarkGray
    Write-Host "  UNKNOWN   - no sign-in data; check the Entra sign-in logs manually" -ForegroundColor DarkGray
    Write-Host "  BLOCKED   - Apply will not touch this app (it would lock you out, or its app role is ambiguous)" -ForegroundColor DarkGray
    Write-Host ""

    return $Impacts
}
function Get-CurrentState {
    [CmdletBinding()]
    param()

    if (-not (Test-Path $StateFile)) {

        return $null
    }

    $Loaded = Load-State

    if ($Loaded.TenantId -ne $script:Context.TenantId) {

        throw "The state file belongs to tenant $($Loaded.TenantId), but you are connected to $($script:Context.TenantId). Stopping."
    }

    return $Loaded
}


function Assert-GraphSession {
    [CmdletBinding()]
    param()

    # Device code tokens last about 60-90 minutes and are not refreshed.
    # Sign in again before an action if less than 20 minutes remain, so
    # an Apply or Rollback never runs out of time half-way through.

    $Expires = $script:Context.ExpiresOn

    if (-not $Expires) {

        return
    }

    $Remaining = ($Expires - (Get-Date)).TotalMinutes

    if ($Remaining -gt 20) {

        return
    }

    Write-Host ""
    Write-Host ("Your sign-in expires in {0:N0} minutes. Signing in again before continuing..." -f [math]::Max($Remaining, 0)) `
        -ForegroundColor Yellow

    $Previous = $script:Context

    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null

    $NewContext = Confirm-GraphConnection

    if ($NewContext.TenantId -ne $Previous.TenantId) {

        throw "Signed in to a different tenant ($($NewContext.TenantId)) than before ($($Previous.TenantId)). Stopping."
    }

    if ("$($NewContext.Account)" -ine "$($Previous.Account)") {

        # Not fatal - the lockout checks use the new account - but the
        # Graph Command Line Tools admin list was based on the old one.
        Write-Host "WARNING: signed in as $($NewContext.Account), previously $($Previous.Account)." -ForegroundColor Yellow
        Write-Host "         Apply will refuse to lock Graph Command Line Tools unless this account is in its assignment list." -ForegroundColor Yellow
    }

    $script:Context = $NewContext

    Write-Host "Signed in again as $($NewContext.Account)." -ForegroundColor Green
}


function Select-AllowedUsers {
    [CmdletBinding()]
    param()

    Write-Section "Users to assign to newly protected apps"

    Write-Host "Apps already protected by an earlier run are NOT changed by this choice." -ForegroundColor DarkGray
    Write-Host "These accounts are ALWAYS assigned to Microsoft Graph Command Line Tools:" -ForegroundColor DarkGray

    foreach ($UPN in $GraphToolsAdmins) {

        Write-Host "    $UPN" -ForegroundColor DarkGray
    }

    Write-Host ""

    $HasDefault = $DefaultAllowedUsers.Count -gt 0

    if ($HasDefault) {

        Write-Host "  [1] Default list:" -ForegroundColor White

        foreach ($UPN in $DefaultAllowedUsers) {

            Write-Host "          $UPN"
        }
    }
    else {

        Write-Host "  [1] Default list: not configured (set `$DefaultAllowedUsers or use -DefaultAllowedUsers)" -ForegroundColor DarkGray
    }

    Write-Host "  [2] Nobody (most secure - add users in the portal when needed)" -ForegroundColor White
    Write-Host "  [3] Enter a custom list" -ForegroundColor White
    Write-Host "  [C] Cancel - back to the main menu (nothing changed)" -ForegroundColor White
    Write-Host ""

    $Prompt = if ($HasDefault) { "Choose 1, 2, 3 or C" } else { "Choose 2, 3 or C" }

    while ($true) {

        $Choice = "$(Read-Host $Prompt)".Trim()

        if ($Choice -match '^[Cc]$') {

            Write-Host "Cancelled. User selection not changed." -ForegroundColor Yellow

            return $false
        }

        switch ($Choice) {

            "1" {
                if (-not $HasDefault) {

                    Write-Host "No default list is configured. Choose 2 or 3." -ForegroundColor Yellow

                    $Choice = $null
                }
                else {

                    $script:AllowedUsers     = @($DefaultAllowedUsers)
                    $script:UsersChoiceLabel = "Default list ($($DefaultAllowedUsers.Count) users)"
                }
            }

            "2" {
                $script:AllowedUsers     = @()
                $script:UsersChoiceLabel = "Nobody"
            }

            "3" {
                $Raw = Read-Host "Enter UPNs separated by commas"

                $List = @(
                    $Raw -split "[,;\s]+" |
                        ForEach-Object { $_.Trim() } |
                        Where-Object { $_ }
                )

                if ($List.Count -eq 0) {

                    Write-Host "No UPNs entered." -ForegroundColor Yellow

                    $Choice = $null
                }
                else {

                    $script:AllowedUsers     = $List
                    $script:UsersChoiceLabel = "Custom list ($($List.Count) users)"
                }
            }

            default {

                Write-Host "Please enter $($Prompt.Replace('Choose ', ''))." -ForegroundColor Yellow

                $Choice = $null
            }
        }

        if ($Choice) {

            break
        }
    }

    # Force re-resolution for the new selection.
    $script:ResolvedUserMap = $null

    Write-Host ""
    Write-Host "Selected: $($script:UsersChoiceLabel)" -ForegroundColor Green

    return $true
}


function Resolve-AllUsers {
    [CmdletBinding()]
    param()

    Write-Section "Resolving Users"

    $AllUpns = @(
        @($script:AllowedUsers) +
        @($ProtectedApps | ForEach-Object { @($_.AlwaysAssign) }) |
            Where-Object { $_ } |
            ForEach-Object { $_.ToString().Trim().ToLowerInvariant() } |
            Select-Object -Unique
    )

    $Map = @{}

    foreach ($UPN in $AllUpns) {

        try {

            $User = Get-ResolvedUser -UPN $UPN

            $Map[$UPN] = $User

            Write-Host "FOUND   " -ForegroundColor Green -NoNewline
            Write-Host "$($User.UserPrincipalName)"
        }
        catch {

            Write-Host "FAILED  " -ForegroundColor Red -NoNewline
            Write-Host "$UPN"

            throw
        }
    }

    $script:ResolvedUserMap = $Map

    Write-Host ""
    Write-Host "$($Map.Count) users resolved successfully." -ForegroundColor Green
}


function Select-AllowedGroups {
    [CmdletBinding()]
    param()

    Write-Section "Groups to assign to newly protected apps"

    Write-Host "Use security groups (or security-enabled Microsoft 365 groups)." -ForegroundColor DarkGray
    Write-Host "Only DIRECT members get access - Entra ID ignores nested groups for app assignment." -ForegroundColor DarkGray
    Write-Host "Groups are assigned to every app protected in this run (you can exclude apps in Apply)." -ForegroundColor DarkGray
    Write-Host ""

    if (@($script:AllowedGroups).Count -gt 0) {

        Write-Host "Current: $($script:AllowedGroups -join '; ')" -ForegroundColor Cyan
        Write-Host ""
    }

    $Raw = Read-Host "Enter group names or object IDs separated by ; or , (empty = no groups, C = cancel)"

    if ("$Raw".Trim() -match '^[Cc]$') {

        Write-Host "Cancelled. Group selection not changed." -ForegroundColor Yellow

        return
    }

    $script:AllowedGroups = @(
        "$Raw" -split "[,;]" |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ }
    )

    # Force re-resolution for the new selection.
    $script:ResolvedGroups = $null

    Write-Host ""

    if ($script:AllowedGroups.Count -eq 0) {

        Write-Host "Selected: no groups" -ForegroundColor Green
    }
    else {

        Write-Host "Selected: $($script:AllowedGroups.Count) group(s)" -ForegroundColor Green
    }
}


function Resolve-AllGroups {
    [CmdletBinding()]
    param()

    $Resolved = @()

    if (@($script:AllowedGroups).Count -gt 0) {

        Write-Section "Resolving Groups"
    }

    foreach ($Name in @($script:AllowedGroups)) {

        try {

            if ($Name -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {

                $Group = Invoke-MgGraphRequest `
                    -Method GET `
                    -Uri "https://graph.microsoft.com/v1.0/groups/$($Name)?`$select=id,displayName,securityEnabled" `
                    -ErrorAction Stop
            }
            else {

                $Filter = "displayName eq '$($Name.Replace("'", "''"))'"

                $Found = @(@(
                    (Invoke-MgGraphRequest `
                        -Method GET `
                        -Uri ("https://graph.microsoft.com/v1.0/groups?`$filter=" + [uri]::EscapeDataString($Filter) + "&`$select=id,displayName,securityEnabled") `
                        -ErrorAction Stop)['value']
                ) | Where-Object { $_ })

                if ($Found.Count -eq 0) {

                    throw "No group found with that name."
                }

                if ($Found.Count -gt 1) {

                    throw "$($Found.Count) groups have that name. Use the group's object ID instead."
                }

                $Group = $Found[0]
            }

            if (-not $Group['securityEnabled']) {

                throw "Group '$($Group['displayName'])' is not security-enabled, so it cannot be assigned to an app."
            }

            $Resolved += [PSCustomObject]@{
                Id          = "$($Group['id'])"
                DisplayName = "$($Group['displayName'])"
            }

            Write-Host "FOUND   " -ForegroundColor Green -NoNewline
            Write-Host "group '$($Group['displayName'])' ($($Group['id']))"
        }
        catch {

            Write-Host "FAILED  " -ForegroundColor Red -NoNewline
            Write-Host "group '$Name'"

            throw "Unable to resolve group '$Name'. $($_.Exception.Message)"
        }
    }

    # Remove duplicates (same group given by name and ID).
    $script:ResolvedGroups = @($Resolved | Sort-Object Id -Unique)
}


function Initialize-Users {
    [CmdletBinding()]
    param(
        # Audit only reports current status, so it never asks.
        [switch]$NoPrompt
    )

    # Returns $false if the user cancelled the selection.

    if ($null -eq $script:AllowedUsers -and -not $NoPrompt) {

        if (-not (Select-AllowedUsers)) {

            return $false
        }
    }

    if ($null -eq $script:ResolvedUserMap) {

        Resolve-AllUsers
    }

    if ($null -eq $script:ResolvedGroups) {

        Resolve-AllGroups
    }

    return $true
}


function Show-Targets {
    [CmdletBinding()]
    param()

    Write-Section "Protected Applications"

    $ProtectedApps |
        Format-Table `
            Name,
            AppId,
            @{ Label = "Included"; Expression = { if (Test-AppIncluded -App $_) { "yes" } else { "no (optional)" } } } `
            -AutoSize |
        Out-String -Width 250 |
        Write-Host

    if ($null -eq $script:AllowedUsers) {

        Write-Host "Users to assign to newly protected apps: not chosen yet (asked when you run Simulate or Apply)." -ForegroundColor Cyan
    }
    else {

        Write-Host "Assigned to every newly protected app: $($script:UsersChoiceLabel)" -ForegroundColor Cyan
    }

    if ($null -eq $script:AllowedUsers) {

        # Nothing to list yet.
    }
    elseif (@($script:AllowedUsers).Count -eq 0) {

        Write-Host "    (nobody)" -ForegroundColor Yellow
    }
    else {

        foreach ($UPN in $script:AllowedUsers) {

            Write-Host "    $UPN" -ForegroundColor Green
        }
    }

    Write-Host ""
    Write-Host "Groups assigned to every newly protected app:" -ForegroundColor Cyan

    if (@(Get-TargetGroups).Count -eq 0) {

        Write-Host "    (none)" -ForegroundColor DarkGray
    }
    else {

        foreach ($Group in (Get-TargetGroups)) {

            Write-Host "    $($Group.DisplayName)  ($($Group.Id))" -ForegroundColor Green
        }
    }

    Write-Host ""
    Write-Host "Always assigned to Microsoft Graph Command Line Tools:" -ForegroundColor Cyan

    foreach ($UPN in $GraphToolsAdmins) {

        Write-Host "    $UPN" -ForegroundColor Green
    }

    Write-Host ""
}


function Invoke-RollbackAction {
    [CmdletBinding()]
    param()

    Assert-GraphSession

    $State   = Get-CurrentState
    $Context = $script:Context

    Write-Section "ROLLBACK"

    if (-not $State) {

        throw @"
No ConsentFix state file was found.

Expected:

$StateFile

Nothing can be safely rolled back because this script has no
record of what it previously changed.
"@
    }

    $Entries = @($State.Changes | Where-Object { $_ })

    if ($Entries.Count -eq 0) {

        Write-Host "The state file contains no changes. Nothing to roll back." -ForegroundColor Green

        return
    }

    Write-Host "State created    : $($State.Timestamp)"
    Write-Host "State tenant     : $($State.TenantId)"
    Write-Host "First applied by : $($State.Account)"
    Write-Host ""
    Write-Host "Applications recorded:" -ForegroundColor Cyan
    Write-Host ""

    for ($i = 0; $i -lt $Entries.Count; $i++) {

        $E = $Entries[$i]

        $Status  = if (Test-EntryComplete $E) { "protected" } else { "INCOMPLETE" }
        $Created = if ($E.CreatedByScript) { "SP created by script" } else { "SP existed before" }
        $Count   = @($E.CreatedAssignments | Where-Object { $_ }).Count

        Write-Host ("  [{0,2}] {1,-38} {2,-11} {3,-22} assignments added: {4}" -f ($i + 1), $E.Name, $Status, $Created, $Count)
    }

    Write-Host ""
    Write-Host "  A      - roll back ALL apps above" -ForegroundColor White
    Write-Host "  3,10   - roll back only those apps" -ForegroundColor White
    Write-Host "  C      - cancel" -ForegroundColor White
    Write-Host ""

    while ($true) {

        $Selection = (Read-Host "Choose").Trim()

        if ($Selection -match '^[AaCc]$') {

            break
        }

        if ($Selection -match '^[\d,;\s]+$') {

            $Bad = @(
                $Selection -split "[,;\s]+" |
                    Where-Object { $_ } |
                    Where-Object { $_ -notmatch '^\d{1,4}$' -or [int]$_ -lt 1 -or [int]$_ -gt $Entries.Count }
            )

            if ($Bad.Count -eq 0) {

                break
            }

            Write-Host "Not in the list: $($Bad -join ', ')." -ForegroundColor Yellow

            continue
        }

        Write-Host "Please enter A, C, or numbers such as 3,10." -ForegroundColor Yellow
    }

    if ($Selection -match '^[Cc]$') {

        Write-Host "Rollback cancelled. No changes were made." -ForegroundColor Yellow

        return
    }

    if ($Selection -match '^[Aa]$') {

        $Selected = $Entries
    }
    else {

        $Numbers  = @($Selection -split "[,;\s]+" | Where-Object { $_ } | ForEach-Object { [int]$_ })
        $Selected = @(for ($i = 0; $i -lt $Entries.Count; $i++) { if ($Numbers -contains ($i + 1)) { $Entries[$i] } })
    }

    # --------------------------------------------------------
    # LOCKOUT / SESSION NOTES
    # --------------------------------------------------------

    $GraphToolsId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

    if ($Selected | Where-Object { $_.AppId -eq $GraphToolsId }) {

        Write-Host ""
        Write-Host "NOTE: Microsoft Graph Command Line Tools is selected. It is processed" -ForegroundColor Yellow
        Write-Host "      last, and this session keeps working throughout." -ForegroundColor Yellow
    }

    # --------------------------------------------------------
    # SERVICE PRINCIPAL DELETION CHOICE
    # --------------------------------------------------------

    $CreatedCount = @($Selected | Where-Object { $_.CreatedByScript -eq $true }).Count
    $DeleteCreated = $false

    if ($CreatedCount -gt 0) {

        Write-Host ""
        Write-Host "$CreatedCount of the selected service principals were created by this script." -ForegroundColor Cyan
        Write-Host "Turning 'assignment required' off already restores normal access." -ForegroundColor Cyan
        Write-Host "Deleting them as well restores the tenant exactly, but is not needed" -ForegroundColor Cyan
        Write-Host "and removes anything else attached to them since (for example consents)." -ForegroundColor Cyan
        Write-Host ""

        $Answer = (Read-Host "Also delete the service principals this script created? (y/N)").Trim()

        $DeleteCreated = $Answer -match '^[Yy]'
    }

    Write-Host ""
    Write-Host "Target tenant: $($Context.TenantId)" -ForegroundColor Yellow
    Write-Host "Apps to roll back: $($Selected.Count)" -ForegroundColor Yellow
    Write-Host "Delete created service principals: $(if ($DeleteCreated) { 'YES' } else { 'no' })" -ForegroundColor Yellow
    Write-Host ""

    $Confirmation = Read-Host "Type ROLLBACK to continue"

    if ($Confirmation -cne "ROLLBACK") {

        Write-Host ""
        Write-Host "Rollback cancelled. No changes were made." -ForegroundColor Yellow

        return
    }

    # Backup before changing the state file.
    $BackupPath = Join-Path $StateDirectory (
        "ConsentFix-State.before-rollback-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss")
    )

    Copy-Item -Path $StateFile -Destination $BackupPath -ErrorAction Stop


    # --------------------------------------------------------
    # PROCESS IN REVERSE ORDER (Graph Command Line Tools last)
    # --------------------------------------------------------

    $Ordered = @($Selected)
    [array]::Reverse($Ordered)

    $Ordered = @(
        @($Ordered | Where-Object { $_.AppId -ne $GraphToolsId }) +
        @($Ordered | Where-Object { $_.AppId -eq $GraphToolsId })
    )

    $Succeeded = 0
    $Failed    = 0
    $Warnings  = 0
    $RbIndex   = 0

    foreach ($Change in $Ordered) {

        $RbIndex++

        Write-Progress -Id 1 -Activity "Rolling back" `
            -Status "App $RbIndex of $($Ordered.Count): $($Change.Name)" `
            -PercentComplete ([int](100 * ($RbIndex - 1) / [math]::Max($Ordered.Count, 1)))

        Write-Host ""
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "Rolling back $($Change.Name)" -ForegroundColor Cyan
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray

        try {

            $SPId = $Change.ServicePrincipalId

            if (-not $SPId) {

                Write-Host "No service principal recorded. Nothing to undo." -ForegroundColor Yellow
            }
            elseif (-not (Test-ServicePrincipalExists -ServicePrincipalId $SPId)) {

                Write-Host "Service principal no longer exists. Nothing to undo." -ForegroundColor Yellow
            }
            else {

                # ---- Restore original assignment requirement FIRST ----
                #
                # Unlocking before removing assignments means a failure
                # part-way can never leave the app locked with approved
                # users (including the admin) already unassigned.

                $CurrentSP        = Get-ServicePrincipalById -ServicePrincipalId $SPId
                $OriginalRequired = [bool]$Change.OriginalAssignmentRequired

                if ([bool]$CurrentSP.AppRoleAssignmentRequired -ne $OriginalRequired) {

                    Update-MgServicePrincipal `
                        -ServicePrincipalId $SPId `
                        -BodyParameter @{ appRoleAssignmentRequired = $OriginalRequired } `
                        -ErrorAction Stop

                    Write-Host "Assignment required restored to: $OriginalRequired" -ForegroundColor Green
                }
                else {

                    Write-Host "Assignment required already matches original state ($OriginalRequired)." -ForegroundColor Green
                }

                # ---- Remove only assignments this script created ----

                $CreatedAssignments = @(
                    $Change.CreatedAssignments |
                        Where-Object { $_ -and $_.AssignmentId }
                )

                $CreatedIds = @($CreatedAssignments | ForEach-Object { $_.AssignmentId })

                $CurrentAssignments = @(Get-SPAssignments -ServicePrincipalId $SPId)

                # If the app this session signs in through stays locked
                # (it was already locked before Apply), removing our own
                # assignment would lock us out of Graph PowerShell.
                $KeepOwnAssignment = ($Change.AppId -eq $Context.ClientId) -and $OriginalRequired

                foreach ($CreatedAssignment in $CreatedAssignments) {

                    $Assignment = $CurrentAssignments |
                        Where-Object { $_.Id -eq $CreatedAssignment.AssignmentId } |
                        Select-Object -First 1

                    if (-not $Assignment) {

                        Write-Host "Assignment already removed: $($CreatedAssignment.UserPrincipalName)" -ForegroundColor Yellow

                        continue
                    }

                    if ($KeepOwnAssignment -and ("$($CreatedAssignment.UserPrincipalName)" -ieq "$($Context.Account)")) {

                        $Warnings++

                        Write-Host "KEPT assignment: $($CreatedAssignment.UserPrincipalName) (signed-in account; the app stays locked, so removing it would lock you out)." -ForegroundColor Yellow

                        continue
                    }

                    Remove-MgServicePrincipalAppRoleAssignedTo `
                        -ServicePrincipalId $SPId `
                        -AppRoleAssignmentId $Assignment.Id `
                        -ErrorAction Stop

                    Write-Host "Removed assignment: $($CreatedAssignment.UserPrincipalName)" -ForegroundColor Green
                }

                # ---- Optionally delete a service principal we created ----

                if ($Change.CreatedByScript -eq $true) {

                    if (-not $DeleteCreated) {

                        Write-Host "Service principal kept (created by script; deletion not requested)." -ForegroundColor DarkGray
                    }
                    elseif ($Change.AppId -eq $Context.ClientId) {

                        # Deleting the SP this session signs in through would
                        # remove its consents and break Graph PowerShell for
                        # every admin until it is consented again.
                        Write-Host "Service principal kept: this session signs in through it. Delete it in the portal if you really need to." -ForegroundColor Yellow
                    }
                    else {

                        $Remaining = @(Get-SPAssignments -ServicePrincipalId $SPId)

                        $Unexpected = @($Remaining | Where-Object { $CreatedIds -notcontains $_.Id })

                        if ($Unexpected.Count -gt 0) {

                            $Warnings++

                            Write-Host "WARNING: $($Unexpected.Count) assignment(s) not created by this script exist (for example added in the portal)." -ForegroundColor Red
                            Write-Host "         The service principal will NOT be deleted." -ForegroundColor Red
                        }
                        else {

                            Remove-MgServicePrincipal `
                                -ServicePrincipalId $SPId `
                                -ErrorAction Stop

                            Write-Host "Service principal deleted." -ForegroundColor Green
                        }
                    }
                }
                else {

                    Write-Host "Service principal existed before this script. It is kept." -ForegroundColor DarkGray
                }
            }

            # ---- Remove this app from the state file ----

            $State.Changes = @(
                @($State.Changes) |
                    Where-Object { $_ -and $_.AppId -ne $Change.AppId }
            )

            Save-State -State $State

            $Succeeded++
        }
        catch {

            $Failed++

            Write-Host "FAILED: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host "This app stays in the state file so Rollback can be retried." -ForegroundColor Yellow
        }
    }

    Write-Progress -Id 1 -Activity "Rolling back" -Completed

    # --------------------------------------------------------
    # ARCHIVE THE STATE FILE IF NOTHING IS LEFT
    # --------------------------------------------------------

    $Left = @($State.Changes | Where-Object { $_ }).Count

    if ($Left -eq 0) {

        $ArchivePath = Join-Path $StateDirectory (
            "ConsentFix-State.rolledback-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss")
        )

        Move-Item -Path $StateFile -Destination $ArchivePath -ErrorAction Stop
    }

    Write-Section "ROLLBACK COMPLETE"

    Write-Host "Rolled back : $Succeeded"
    Write-Host "Failed      : $Failed" -ForegroundColor $(if ($Failed) { "Red" } else { "Gray" })
    Write-Host "Warnings    : $Warnings" -ForegroundColor $(if ($Warnings) { "Yellow" } else { "Gray" })
    Write-Host ""

    if ($Left -eq 0) {

        Write-Host "Nothing is left in the state file. It was archived to:" -ForegroundColor White
        Write-Host "  $ArchivePath" -ForegroundColor DarkGray
    }
    else {

        Write-Host "$Left app(s) remain in the state file (still protected, or failed above)." -ForegroundColor White
    }

    Write-Host "State before this rollback was backed up to:" -ForegroundColor DarkGray
    Write-Host "  $BackupPath" -ForegroundColor DarkGray
}


function Invoke-AuditAction {
    [CmdletBinding()]
    param()

    Assert-GraphSession

    # Audit shows CURRENT status only - it does not ask which users to
    # assign. That choice is made when you run Simulate or Apply.
    $null = Initialize-Users -NoPrompt
    Show-Targets

    $State   = Get-CurrentState
    $Context = $script:Context

    Write-Section "AUDIT RESULTS"

    if ($State) {

        Write-Host "State file found: $StateFile" -ForegroundColor Cyan
        Write-Host "Apps already protected by this script are marked below." -ForegroundColor Cyan
        Write-Host "Apply will only process apps that are not yet recorded." -ForegroundColor Cyan
        Write-Host ""
    }

    $SignInCheckAvailable = [bool]$CheckSignInLogs -and $script:SignInLogsUsable

    if ($CheckSignInLogs) {

        Write-Host "Sign-in impact check: last $SignInLookbackDays days (interactive + non-interactive)." `
            -ForegroundColor Cyan

        Write-Host ""
    }

    $AuditResults  = @()
    $FailedAttempts = New-Object System.Collections.Generic.List[object]
    $HuntHits      = New-Object System.Collections.Generic.List[object]
    $HuntGaps      = New-Object System.Collections.Generic.List[string]
    $AuditIndex    = 0

    foreach ($App in $ProtectedApps) {

        $AuditIndex++

        Write-Progress -Id 1 -Activity "Audit" `
            -Status "App $AuditIndex of $($ProtectedApps.Count): $($App.Name)" `
            -PercentComplete ([int](100 * ($AuditIndex - 1) / $ProtectedApps.Count))

        Write-Host ""
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host $App.Name -ForegroundColor Cyan
        Write-Host "AppId: $($App.AppId)" -ForegroundColor DarkGray
        Write-Host "Risk : $($App.Risk) - $($App.RiskNote)" -ForegroundColor DarkGray

        $Included = Test-AppIncluded -App $App

        if (-not $Included) {

            Write-Host "OPTIONAL app - not included yet (menu option 6; offered automatically if unused)." -ForegroundColor Yellow
        }

        $StateEntry  = Get-AppStateEntry -State $State -AppId $App.AppId
        $TargetUsers  = @(Get-TargetUsers -App $App)
        $TargetIds    = @($TargetUsers | ForEach-Object { $_.Id })
        $TargetGroups = @(Get-TargetGroups)

        if ($StateEntry -and -not (Test-EntryComplete $StateEntry)) {

            Write-Host "Recorded in state file: INCOMPLETE (a previous Apply stopped part-way; Apply will resume it)" `
                -ForegroundColor Yellow

            $StateEntry = $null
        }
        elseif ($StateEntry) {

            Write-Host "Recorded in state file: YES (protected by this script)" `
                -ForegroundColor Green
        }

        $SP = Get-ExistingServicePrincipal -AppId $App.AppId

        $AssignedIds   = @()
        $AssignedCount = 0
        $Assignments   = @()

        if (-not $SP) {

            Write-Host "Service Principal: NOT PRESENT" -ForegroundColor Yellow

            $SPText     = "NOT PRESENT"
            $ReqText    = "N/A"
            $LockedNow  = $false
            $Action     = "CREATE + LOCK"
        }
        else {

            Write-Host "Service Principal: PRESENT ($($SP.Id))" -ForegroundColor Green

            $SPText    = "PRESENT"
            $LockedNow = [bool]$SP.AppRoleAssignmentRequired
            $ReqText   = if ($LockedNow) { "TRUE" } else { "FALSE" }

            if ($LockedNow) {

                Write-Host "Assignment Required: TRUE" -ForegroundColor Green
            }
            else {

                Write-Host "Assignment Required: FALSE" -ForegroundColor Yellow
            }

            $Assignments = @(Get-SPAssignments -ServicePrincipalId $SP.Id)

            $AssignedIds = @($Assignments | ForEach-Object { $_.PrincipalId })

            $GroupAssignments = @($Assignments | Where-Object { "$($_.PrincipalType)" -eq "Group" })

            Write-Host "Existing assignments (all principals): $($Assignments.Count) (groups: $($GroupAssignments.Count))"

            foreach ($A in $Assignments) {

                $Kind = if ("$($A.PrincipalType)" -eq "Group") { "group" } else { "$("$($A.PrincipalType)".ToLower())" }

                Write-Host "    $($Kind): $($A.PrincipalDisplayName)" -ForegroundColor DarkGray
            }

            $Action = if ($LockedNow) { "ALREADY LOCKED" } else { "LOCK" }
        }

        # ----------------------------------------------------
        # PLANNED USERS
        # ----------------------------------------------------

        $UsersLabel = if ($null -eq $script:AllowedUsers) { "Always-assigned accounts" } else { "Users to assign" }

        if ($TargetUsers.Count -eq 0) {

            if ($null -ne $script:AllowedUsers) {

                Write-Host "Users to assign: (none)" -ForegroundColor Yellow
            }
        }
        else {

            Write-Host "$($UsersLabel):"

            foreach ($User in $TargetUsers) {

                if ($AssignedIds -contains $User.Id) {

                    $AssignedCount++

                    Write-Host "    ASSIGNED     $($User.UserPrincipalName)" -ForegroundColor Green
                }
                else {

                    Write-Host "    NOT ASSIGNED $($User.UserPrincipalName)" -ForegroundColor Yellow
                }
            }
        }

        $GroupsAssignedCount = 0

        if ($TargetGroups.Count -gt 0) {

            Write-Host "Groups to assign:"

            foreach ($Group in $TargetGroups) {

                if ($AssignedIds -contains $Group.Id) {

                    $GroupsAssignedCount++

                    Write-Host "    ASSIGNED     group '$($Group.DisplayName)'" -ForegroundColor Green
                }
                else {

                    Write-Host "    NOT ASSIGNED group '$($Group.DisplayName)'" -ForegroundColor Yellow
                }
            }
        }

        if ($StateEntry) {

            $Action = "SKIP (already applied)"
        }
        elseif ($SP -and $LockedNow -and
                (($AssignedCount -lt $TargetUsers.Count) -or ($GroupsAssignedCount -lt $TargetGroups.Count))) {

            $Action = "LOCKED + WOULD ASSIGN"
        }

        # ----------------------------------------------------
        # SAFETY: THE APP THIS SESSION SIGNS IN THROUGH
        # ----------------------------------------------------

        if ($App.AppId -eq $Context.ClientId) {

            $SelfAssigned = @(
                $TargetUsers |
                    Where-Object { $_.UserPrincipalName -ieq $Context.Account }
            ).Count -gt 0

            Write-Host "NOTE: This script signs in through this app." -ForegroundColor Cyan

            if (-not $SelfAssigned -and -not $StateEntry) {

                Write-Host "WARNING: $($Context.Account) is NOT in its assignment list." -ForegroundColor Red
                Write-Host "         Apply will refuse to lock this app until it is." -ForegroundColor Red

                $Action = "BLOCKED (would lock you out)"
            }
        }

        if (-not $Included -and -not $StateEntry) {

            $Action = "OPTIONAL - not included"
        }

        # ----------------------------------------------------
        # SIGN-IN IMPACT
        # ----------------------------------------------------

        $RecentUsersText = "n/a"
        $WouldBlockText  = "n/a"

        if ($SignInCheckAvailable) {

            try {

                $Usage = Get-CachedSignInUsage `
                    -AppId $App.AppId

                $GroupAccess = Get-GroupAccess -Assignments $Assignments -TargetGroups $TargetGroups

                $WouldBlock = 0

                if ($Usage.Users.Count -eq 0) {

                    Write-Host "Recent sign-ins: none" -ForegroundColor Green
                }
                else {

                    Write-Host "Recent sign-ins:"

                    foreach ($Row in $Usage.Users) {

                        if ($TargetIds -contains $Row.UserId) {

                            $Impact = "OK - in assignment list"
                            $Colour = "Green"
                        }
                        elseif ($AssignedIds -contains $Row.UserId) {

                            $Impact = "OK - already assigned"
                            $Colour = "Green"
                        }
                        elseif ($GroupAccess.Map.ContainsKey("$($Row.UserId)")) {

                            $Impact = "OK - via group '$($GroupAccess.Map["$($Row.UserId)"])'"
                            $Colour = "Green"
                        }
                        elseif ($LockedNow -or $StateEntry) {

                            $Impact = "BLOCKED (not assigned)"
                            $Colour = "Yellow"
                        }
                        elseif ($Row.Successful -eq 0) {

                            # Never had working access - same rule as Simulate.
                            $Impact = "no successful sign-ins (not counted)"
                            $Colour = "DarkGray"
                        }
                        else {

                            $Impact = "WOULD BE BLOCKED"
                            $Colour = "Red"
                            $WouldBlock++
                        }

                        $Flag = if ($Row.External) { " [EXTERNAL]" } else { "" }

                        $Line = "    {0,-45} sign-ins: {1,4} (ok {2,4})  last: {3:yyyy-MM-dd}  -> {4}{5}" -f `
                            $Row.UserPrincipalName,
                            $Row.SignIns,
                            $Row.Successful,
                            $Row.LastSignIn,
                            $Impact,
                            $Flag

                        Write-Host $Line -ForegroundColor $Colour

                        if ($Row.Successful -lt $Row.SignIns) {

                            Write-Host "      $(Format-SignInDetail -Row $Row)" -ForegroundColor DarkGray

                            # Failed attempts by users without access are
                            # summarised at the end of the audit.
                            if ($Impact -like "BLOCKED*" -or $Row.Successful -eq 0) {

                                $Assessment = Get-AttemptAssessment -Row $Row

                                $FailedAttempts.Add([PSCustomObject]@{
                                    User       = $Row.UserPrincipalName
                                    App        = $App.Name
                                    Attempts   = $Row.SignIns - $Row.Successful
                                    Last       = $Row.LastSignIn
                                    Codes      = (@($Row.ErrorCodes.Keys | Where-Object { "$_" -ne "0" } | Sort-Object) -join ",")
                                    From       = (@($Row.Countries) -join ",")
                                    Severity   = $Assessment.Severity
                                    Assessment = $Assessment.Text
                                })
                            }
                        }
                    }

                    if ($Usage.Truncated) {

                        Write-Host "    (Results truncated - very high sign-in volume.)" -ForegroundColor DarkYellow
                    }
                }

                $AppHunt = @($Usage.Users | ForEach-Object { @($_.HuntHits) } | Where-Object { $_ })

                foreach ($H in $AppHunt) { $HuntHits.Add($H) }

                if ($Usage.Truncated) {

                    $HuntGaps.Add("$($App.Name) (sign-in results truncated)")
                }

                if ($AppHunt.Count -gt 0) {

                    Write-Host "    HUNT: $($AppHunt.Count) sign-in(s) to Azure AD Graph / Intune Checkin (see CONSENTFIX HUNTING below)." `
                        -ForegroundColor Magenta
                }

                foreach ($Note in $GroupAccess.Notes) {

                    Write-Host "    NOTE: $Note" -ForegroundColor DarkYellow
                }

                $RecentUsersText = "$($Usage.Users.Count)"

                if (-not $Included -and -not $StateEntry) {

                    $Use = Get-OptionalAppUse -App $App

                    $Action = switch ($Use.Status) {
                        "Unused"       { "OPTIONAL - unused (offered)" }
                        "ApprovedOnly" { "OPTIONAL - approved users only (offered)" }
                        "InUse"        { "OPTIONAL - in use, not included" }
                        default        { "OPTIONAL - not included" }
                    }
                }
                $WouldBlockText  = "$WouldBlock"
            }
            catch {

                $SignInCheckAvailable = $false
                $script:SignInLogsUsable = $false

                Write-Host ""
                Write-Host "Sign-in logs could not be read. The impact check is skipped for the" -ForegroundColor DarkYellow
                Write-Host "remaining apps. Check sign-in logs in the Entra portal instead." -ForegroundColor DarkYellow
                Write-Host "Reason: $($_.Exception.Message)" -ForegroundColor DarkYellow
                Write-Host "(Requires Entra ID P1/P2 and a reports-capable admin role.)" -ForegroundColor DarkYellow
            }
        }

        $AuditResults += [PSCustomObject]@{
            Application        = $App.Name
            Risk               = $App.Risk
            SP                 = $SPText
            AssignRequired     = $ReqText
            Assigned           = "$($AssignedCount + $GroupsAssignedCount)/$($TargetUsers.Count + $TargetGroups.Count)"
            RecentUsers        = $RecentUsersText
            WouldBlock         = $WouldBlockText
            Action             = $Action
        }
    }

    Write-Progress -Id 1 -Activity "Audit" -Completed

    # ----------------------------------------------------
    # MONITORED-ONLY APPS (never changed)
    # ----------------------------------------------------

    foreach ($App in $MonitorOnlyApps) {

        Write-Host ""
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "$($App.Name)  (MONITORED ONLY - never changed by this script)" -ForegroundColor Cyan
        Write-Host "AppId: $($App.AppId)" -ForegroundColor DarkGray
        Write-Host "Note : $($App.RiskNote)" -ForegroundColor DarkGray
        Write-Host "Also abusable by ConsentFix. Protect it with Conditional Access instead." -ForegroundColor DarkGray

        $HuntText = "n/a"

        if ($SignInCheckAvailable) {

            # Own try/catch: a failure here must not switch off sign-in
            # checks for anything else.
            try {

                $Watch = Get-HuntSignIns -AppId $App.AppId -Days $SignInLookbackDays

                foreach ($H in $Watch.Hits) { $HuntHits.Add($H) }

                if ($Watch.Truncated) {

                    $HuntGaps.Add("$($App.Name) (sign-in results truncated)")
                }

                $HuntText = "$(@($Watch.Hits).Count)"

                if (@($Watch.Hits).Count -gt 0) {

                    Write-Host "    HUNT: $(@($Watch.Hits).Count) sign-in(s) to Azure AD Graph / Intune Checkin (see CONSENTFIX HUNTING below)." `
                        -ForegroundColor Magenta
                }
                else {

                    Write-Host "    No sign-ins to Azure AD Graph / Intune Checkin in the last $SignInLookbackDays days." -ForegroundColor Green
                }
            }
            catch {

                $HuntGaps.Add("$($App.Name) (could not be read: $($_.Exception.Message))")

                Write-Host "    Hunting query failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
            }
        }

        $AuditResults += [PSCustomObject]@{
            Application        = $App.Name
            Risk               = "-"
            SP                 = "-"
            AssignRequired     = "-"
            Assigned           = "-"
            RecentUsers        = "-"
            WouldBlock         = "-"
            Action             = "MONITOR ONLY (hunt hits: $HuntText)"
        }
    }

    Write-Host ""
    Write-Host "AUDIT SUMMARY" -ForegroundColor Cyan
    Write-Host ""

    $AuditResults |
        Format-Table -AutoSize |
        Out-String -Width 250 |
        Write-Host

    Write-Host "RecentUsers = users who signed in during the last $SignInLookbackDays days." -ForegroundColor DarkGray
    Write-Host "WouldBlock  = of those, users who would lose access after Apply." -ForegroundColor DarkGray
    Write-Host "Optional apps are audited but only protected when included (menu option 6)." -ForegroundColor DarkGray
    Write-Host "Ones nobody would be blocked from are offered for inclusion (Audit, Simulate, Apply)." -ForegroundColor DarkGray
    Write-Host "Users who are DIRECT members of an assigned group are shown as OK. Members of" -ForegroundColor DarkGray
    Write-Host "nested groups do not get access (Entra ID limitation) and are shown as blocked." -ForegroundColor DarkGray
    # ----------------------------------------------------
    # FAILED / BLOCKED SIGN-IN ATTEMPTS
    # ----------------------------------------------------

    if ($FailedAttempts.Count -gt 0) {

        Write-Host ""
        Write-Section "FAILED SIGN-IN ATTEMPTS (users without access, last $SignInLookbackDays days)"

        $Order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }

        $Sorted = @($FailedAttempts | Sort-Object { $Order[$_.Severity] }, { -$_.Attempts })

        foreach ($F in $Sorted) {

            $Colour = switch ($F.Severity) { "High" { "Red" } "Medium" { "Yellow" } default { "Gray" } }

            Write-Host ("  [{0,-6}] {1,-38} {2,-32} {3,4} attempts  last {4:yyyy-MM-dd}  codes {5}  {6}" -f `
                $F.Severity, $F.User, $F.App, $F.Attempts, $F.Last, $F.Codes, $(if ($F.From) { "from $($F.From)" })) `
                -ForegroundColor $Colour

            Write-Host "           $($F.Assessment)" -ForegroundColor DarkGray
        }

        $Users = @($FailedAttempts | Select-Object -ExpandProperty User -Unique)

        Write-Host ""
        Write-Host "$($Users.Count) user(s), $(($FailedAttempts | Measure-Object Attempts -Sum).Sum) failed attempt(s)." -ForegroundColor White

        if ($Users.Count -ge 5) {

            Write-Host "Many different users failing on admin/developer apps they do not use is a typical sign of a" -ForegroundColor Yellow
            Write-Host "phishing or password-spraying campaign. Check source IPs and ask the users about recent sign-in prompts." -ForegroundColor Yellow
        }

        Write-Host "Severity is a hint from the error codes, not proof. Confirm in the Entra sign-in logs." -ForegroundColor DarkGray
    }

    # ----------------------------------------------------
    # CONSENTFIX HUNTING
    # ----------------------------------------------------

    Write-Section "CONSENTFIX HUNTING (last $SignInLookbackDays days)"

    Write-Host "Published ConsentFix research recommends hunting sign-ins to these apps that target the" -ForegroundColor DarkGray
    Write-Host "Windows Azure Active Directory (00000002-0000-0000-c000-000000000000) or" -ForegroundColor DarkGray
    Write-Host "Microsoft Intune Checkin (26a4ae64-5862-427f-a9b0-044e62572a4f) resources." -ForegroundColor DarkGray
    Write-Host ""

    if (-not $CheckSignInLogs) {

        Write-Host "Not run: sign-in check is switched off (-SkipSignInCheck)." -ForegroundColor DarkYellow
    }
    elseif (-not $SignInCheckAvailable) {

        Write-Host "Not run or incomplete: sign-in logs could not be read (Entra ID P1/P2 and a" -ForegroundColor DarkYellow
        Write-Host "reports-capable role are required). Hunt in the Entra sign-in logs instead." -ForegroundColor DarkYellow
    }
    elseif ($HuntHits.Count -eq 0) {

        Write-Host "No sign-ins to those resources found." -ForegroundColor Green
    }
    else {

        $Sorted = @($HuntHits | Sort-Object Time -Descending)
        $Shown  = 50

        foreach ($H in @($Sorted | Select-Object -First $Shown)) {

            $Result = if ($H.Successful) { "SUCCESS" } else { "failed $($H.ErrorCode)" }
            $Kind   = if ($H.Interactive) { "interactive" } else { "non-interactive" }
            $Colour = if ($H.Successful) { "Magenta" } else { "Gray" }

            Write-Host ("  {0:yyyy-MM-dd HH:mm}  {1,-38} {2,-30} -> {3}" -f `
                $H.Time, $H.UserPrincipalName, $H.App, $H.Resource) `
                -ForegroundColor $Colour

            Write-Host ("                    {0}, {1}, IP {2}{3}" -f `
                $Result, $Kind, $H.IPAddress, $(if ($H.Country) { " ($($H.Country))" })) `
                -ForegroundColor DarkGray
        }

        if ($Sorted.Count -gt $Shown) {

            Write-Host "  ... and $($Sorted.Count - $Shown) more. Filter the Entra sign-in logs by these app and resource IDs." -ForegroundColor DarkGray
        }

        $HuntUsers = @($HuntHits | Select-Object -ExpandProperty UserPrincipalName -Unique)
        $HuntOk    = @($HuntHits | Where-Object { $_.Successful }).Count

        Write-Host ""
        Write-Host "$($HuntHits.Count) sign-in(s) ($HuntOk successful) by $($HuntUsers.Count) user(s)." -ForegroundColor White
        Write-Host "This is a lead to check, not proof: legitimate tools can use these resources too." -ForegroundColor Yellow
        Write-Host "Ask each user whether they ran the tool at that time, and check the IP address." -ForegroundColor Yellow
        Write-Host "If a sign-in was not them, revoke their sessions and investigate." -ForegroundColor Yellow
    }

    foreach ($Gap in $HuntGaps) {

        Write-Host "Incomplete: $Gap" -ForegroundColor DarkYellow
    }

    Write-Host ""
    Write-Host "The same research also recommends enabling the AADGraphActivityLogs diagnostic log." -ForegroundColor DarkGray
    Write-Host "This script does not change diagnostic settings." -ForegroundColor DarkGray

    Write-Host ""
    Write-Host "AUDIT COMPLETE." -ForegroundColor Green
    Write-Host "NO CHANGES WERE MADE." -ForegroundColor Green

    # In the interactive menu, offer optional apps nobody would be blocked
    # from, so they are ready for Simulate / Apply. (Pointless with -Mode
    # Audit, which exits straight after.)
    if (-not $Mode) {

        Request-UnusedOptionalApps -State $State -Context "the next Simulate / Apply"
    }

    return
}


function Invoke-ApplyAction {
    [CmdletBinding()]
    param()

    Assert-GraphSession

    if (-not (Initialize-Users)) {

        return
    }

    Show-Targets

    $State   = Get-CurrentState
    $Context = $script:Context

    Request-UnusedOptionalApps -State $State

    Write-Section "APPLYING PROTECTION"

    # --------------------------------------------------------
    # WORK OUT WHAT TO DO
    # --------------------------------------------------------

    $AppsToProcess = @()
    $AppsSkipped   = @()

    foreach ($App in (Get-IncludedApps)) {

        if (Test-EntryComplete (Get-AppStateEntry -State $State -AppId $App.AppId)) {

            $AppsSkipped += $App
        }
        else {

            $AppsToProcess += $App
        }
    }

    if ($AppsSkipped.Count -gt 0) {

        Write-Host "Already protected by an earlier run (will be SKIPPED):" -ForegroundColor Green

        foreach ($App in $AppsSkipped) {

            Write-Host "    $($App.Name)" -ForegroundColor Green
        }

        Write-Host ""
    }

    if ($AppsToProcess.Count -eq 0) {

        Write-Host "Nothing to do. Every app in the list is already recorded in the state file." `
            -ForegroundColor Green

        return
    }

    # --------------------------------------------------------
    # SIMULATE FIRST, THEN LET THE USER CHOOSE
    # --------------------------------------------------------

    $Impacts = @(Invoke-Simulation -Apps $AppsToProcess -State $State)

    Write-Section "CHOOSE APPS TO PROTECT"

    $Numbered = @()
    $Index    = 0

    foreach ($Impact in $Impacts) {

        $Index++

        $Numbered += [PSCustomObject]@{
            Number = $Index
            Impact = $Impact
        }

        $Line = "  [{0,2}] {1,-38} risk: {2,-7} verdict: " -f $Index, $Impact.App.Name, $Impact.App.Risk

        Write-Host $Line -NoNewline
        Write-Host $Impact.Verdict -ForegroundColor (Get-VerdictColour $Impact.Verdict) -NoNewline

        if ($Impact.Verdict -eq "BLOCKED") {

            Write-Host "  (will be skipped automatically)" -ForegroundColor DarkGray
        }
        else {

            Write-Host ""
        }
    }

    $SafeCount = @($Impacts | Where-Object { $_.Verdict -eq "SAFE" }).Count

    Write-Host ""
    Write-Host "Options:" -ForegroundColor White
    Write-Host "  S      - protect ONLY apps marked SAFE ($SafeCount), skip everything else" -ForegroundColor Green
    Write-Host "  Enter  - protect all apps above (except BLOCKED); you will be asked" -ForegroundColor White
    Write-Host "           separately about each REVIEW / HIGH RISK / UNKNOWN app" -ForegroundColor White
    Write-Host "  3,10   - type numbers to EXCLUDE those apps (other risky apps are still asked about)" -ForegroundColor White
    Write-Host "  C      - cancel" -ForegroundColor White
    Write-Host ""

    while ($true) {

        $Selection = (Read-Host "Choose").Trim()

        if ($Selection -eq "" -or $Selection -match '^[CcSs]$') {

            break
        }

        if ($Selection -match '^[\d,;\s]+$') {

            $Bad = @(
                $Selection -split "[,;\s]+" |
                    Where-Object { $_ } |
                    Where-Object { $_ -notmatch '^\d{1,4}$' -or [int]$_ -lt 1 -or [int]$_ -gt $Numbered.Count }
            )

            if ($Bad.Count -eq 0) {

                break
            }

            Write-Host "Not in the list: $($Bad -join ', '). Use numbers 1-$($Numbered.Count)." -ForegroundColor Yellow

            continue
        }

        Write-Host "Please enter S, C, numbers such as 3,10, or just press Enter." -ForegroundColor Yellow
    }

    if ($Selection -match '^[Cc]$') {

        Write-Host "Cancelled. No changes were made." -ForegroundColor Yellow

        return
    }

    if ($Selection -match '^[Ss]$') {

        $Chosen = @($Impacts | Where-Object { $_.Verdict -eq "SAFE" })

        foreach ($Impact in @($Impacts | Where-Object { $_.Verdict -ne "SAFE" })) {

            Write-Host "Excluded: $($Impact.App.Name) ($($Impact.Verdict))" -ForegroundColor Yellow
        }
    }
    else {

        $ExcludeNumbers = @(
            $Selection -split "[,;\s]+" |
                Where-Object { $_ -match '^\d+$' } |
                ForEach-Object { [int]$_ }
        )

        $Chosen = @(
            $Numbered |
                Where-Object {
                    $ExcludeNumbers -notcontains $_.Number -and
                    $_.Impact.Verdict -ne "BLOCKED"
                } |
                ForEach-Object { $_.Impact }
        )
    }

    # Extra confirmation for anything risky.
    $Final = @()

    foreach ($Impact in $Chosen) {

        if ($Impact.Verdict -in @("HIGH RISK", "REVIEW", "UNKNOWN")) {

            Write-Host ""
            Write-Host "$($Impact.App.Name): " -NoNewline
            Write-Host $Impact.Verdict -ForegroundColor (Get-VerdictColour $Impact.Verdict)

            foreach ($Reason in $Impact.Reasons) {

                Write-Host "    - $Reason" -ForegroundColor DarkGray
            }

            foreach ($U in @($Impact.Users | Where-Object { $_.WouldBeBlocked })) {

                Write-Host "    would block: $($U.UserPrincipalName)" -ForegroundColor Red
            }

            $Answer = (Read-Host "Protect $($Impact.App.Name) anyway? (y/N)").Trim()

            if ($Answer -notmatch '^[Yy]') {

                Write-Host "    Skipped." -ForegroundColor Yellow

                continue
            }
        }

        $Final += $Impact
    }

    if ($Final.Count -eq 0) {

        Write-Host ""
        Write-Host "No apps selected. No changes were made." -ForegroundColor Yellow

        return
    }

    $AppsToProcess = @($Final | ForEach-Object { $_.App })


    # --------------------------------------------------------
    # LOCKOUT SAFETY CHECK
    # --------------------------------------------------------

    foreach ($App in $AppsToProcess) {

        if ($App.AppId -ne $Context.ClientId) {

            continue
        }

        $TargetUsers = @(Get-TargetUsers -App $App)

        $SelfAssigned = @(
            $TargetUsers |
                Where-Object { $_.UserPrincipalName -ieq $Context.Account }
        ).Count -gt 0

        if (-not $SelfAssigned) {

            throw @"
$($App.Name) is the app this script signs in through.

You are signed in as $($Context.Account), who is not in its
assignment list. Locking it would prevent you from running this
script again, including Rollback.

Add $($Context.Account) to `$GraphToolsAdmins (or sign in as one
of those accounts) and run Apply again.
"@
        }
    }

    # --------------------------------------------------------
    # SAFETY CONFIRMATION
    # --------------------------------------------------------

    Write-Host "Target tenant: " -NoNewline
    Write-Host $Context.TenantId -ForegroundColor Yellow

    Write-Host "Signed in as:  " -NoNewline
    Write-Host $Context.Account -ForegroundColor Yellow

    Write-Host ""
    Write-Host "These apps will be protected in this run:" -ForegroundColor Yellow
    Write-Host ""

    foreach ($App in $AppsToProcess) {

        $Count      = @(Get-TargetUsers -App $App).Count
        $GroupCount = @(Get-TargetGroups).Count

        Write-Host ("    {0,-40} users to assign: {1}  groups: {2}" -f $App.Name, $Count, $GroupCount)
    }

    Write-Host ""
    Write-Host "For each app this will:"
    Write-Host "  * Create the service principal if missing"
    Write-Host "  * Assign the listed users and groups"
    Write-Host "  * Enable AppRoleAssignmentRequired"
    Write-Host ""
    Write-Host "Anyone NOT assigned will be blocked from signing in to these apps."
    Write-Host ""
    Write-Host "State will be appended to:"
    Write-Host "  $StateFile" -ForegroundColor DarkGray
    Write-Host ""

    $Confirmation = Read-Host `
        "Type APPLY to continue"

    if ($Confirmation -cne "APPLY") {

        Write-Host ""
        Write-Host "Cancelled. No changes were made." `
            -ForegroundColor Yellow

        return
    }


    # --------------------------------------------------------
    # CREATE OR REUSE STATE OBJECT
    # --------------------------------------------------------

    if (-not $State) {

        $State = [PSCustomObject]@{
            Version       = 3
            ScriptVersion = $ScriptVersion
            Timestamp     = (Get-Date).ToString("o")
            TenantId  = $Context.TenantId
            Account   = $Context.Account
            Changes   = @()
        }
    }
    else {

        # Keep a backup of the state as it was before this run.
        $BackupPath = Join-Path $StateDirectory (
            "ConsentFix-State.before-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss")
        )

        Copy-Item -Path $StateFile -Destination $BackupPath -ErrorAction Stop

        Write-Host ""
        Write-Host "Backup of existing state saved to:" -ForegroundColor DarkGray
        Write-Host "  $BackupPath" -ForegroundColor DarkGray
    }

    Save-State -State $State


    # --------------------------------------------------------
    # PROCESS APPLICATIONS
    # --------------------------------------------------------

    $ApplyIndex   = 0
    $CreateFailed = @{}

    foreach ($App in $AppsToProcess) {

        $ApplyIndex++

        Write-Progress -Id 1 -Activity "Applying protection" `
            -Status "App $ApplyIndex of $($AppsToProcess.Count): $($App.Name)" `
            -PercentComplete ([int](100 * ($ApplyIndex - 1) / $AppsToProcess.Count))

        Write-Host ""
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host $App.Name -ForegroundColor Cyan
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray

        $TargetUsers = @(Get-TargetUsers -App $App)

        $Resumed = Get-AppStateEntry -State $State -AppId $App.AppId

        if ($Resumed) {

            # A previous run stopped part-way. Keep its original record
            # (CreatedByScript, OriginalAssignmentRequired, assignments)
            # and carry on from where it stopped.
            Write-Host "Resuming an Apply that stopped part-way through this app." -ForegroundColor Yellow

            $AppState = $Resumed

            if (-not ($AppState.PSObject.Properties.Name -contains "Completed")) {

                $AppState | Add-Member -NotePropertyName Completed -NotePropertyValue $false
            }

            $AppState.CreatedAssignments = @($AppState.CreatedAssignments | Where-Object { $_ })
        }
        else {

            $AppState = [PSCustomObject]@{
                Name                       = $App.Name
                AppId                      = $App.AppId
                ServicePrincipalId         = $null
                CreatedByScript            = $false
                OriginalAssignmentRequired = $false
                AppRoleId                  = $null
                ExistingAssignments        = @()
                CreatedAssignments         = @()
                AppliedAt                  = (Get-Date).ToString("o")
                AppliedBy                  = $Context.Account
                ScriptVersion              = $ScriptVersion
                Completed                  = $false
            }
        }


        # ----------------------------------------------------
        # FIND OR CREATE SERVICE PRINCIPAL
        # ----------------------------------------------------

        $SP = Get-ExistingServicePrincipal -AppId $App.AppId

        if ($Resumed) {

            if (-not $SP) {

                throw "$($App.Name): the service principal recorded by the earlier run no longer exists. Run Rollback for this app, then Apply again."
            }

            Write-Host "Service principal: $($SP.Id)" -ForegroundColor Green
        }
        elseif (-not $SP) {

            Write-Host "Creating service principal..." -ForegroundColor Cyan

            try {

                $NewSP = New-MgServicePrincipal `
                    -AppId $App.AppId `
                    -ErrorAction Stop
            }
            catch {

                # Nothing was created or recorded for this app, so skipping
                # it is safe. The other apps carry on.
                Write-Host "Could not create the service principal: $($_.Exception.Message)" -ForegroundColor Red
                Write-Host "SKIPPED - $($App.Name) was not changed. Check the app ID in the Entra portal." -ForegroundColor Red

                $CreateFailed[$App.AppId] = $true

                continue
            }

            Write-Host "Created: $($NewSP.Id)" -ForegroundColor Green

            # Record immediately so a later failure can still be rolled back.
            $AppState.ServicePrincipalId = $NewSP.Id
            $AppState.CreatedByScript    = $true

            $State.Changes = @($State.Changes) + $AppState
            Save-State -State $State

            $NewSPId = $NewSP.Id

            $SP = Invoke-WithRetry `
                -Description "Reading new service principal" `
                -ScriptBlock {
                    Get-ServicePrincipalById -ServicePrincipalId $NewSPId
                }

            if (-not $SP) {

                $SP = $NewSP
            }
        }
        else {

            Write-Host "Service principal already exists: $($SP.Id)" -ForegroundColor Green

            $AppState.ServicePrincipalId         = $SP.Id
            $AppState.OriginalAssignmentRequired = [bool]$SP.AppRoleAssignmentRequired

            $State.Changes = @($State.Changes) + $AppState
            Save-State -State $State
        }

        $SPId = $SP.Id


        # ----------------------------------------------------
        # EXISTING ASSIGNMENTS
        # ----------------------------------------------------

        $ExistingAssignments = @(
            Invoke-WithRetry `
                -Description "Reading assignments" `
                -ScriptBlock {
                    Get-SPAssignments -ServicePrincipalId $SPId
                }
        )

        # Assignment IDs this script created (earlier in a resumed run).
        $OurAssignmentIds = @($AppState.CreatedAssignments | ForEach-Object { $_.AssignmentId })

        $ExistingAllowed = @()

        foreach ($User in $TargetUsers) {

            $Existing = Find-UserAssignment `
                -Assignments $ExistingAssignments `
                -UserId $User.Id

            if ($Existing -and ($OurAssignmentIds -notcontains $Existing.Id)) {

                $ExistingAllowed += [PSCustomObject]@{
                    UserPrincipalName = $User.UserPrincipalName
                    UserId            = $User.Id
                    AssignmentId      = $Existing.Id
                }
            }
        }


        # ----------------------------------------------------
        # APP ROLE
        # ----------------------------------------------------

        $AppRoleId = Get-AppRoleForAssignment -ServicePrincipal $SP

        Write-Host "AppRoleId: $AppRoleId" -ForegroundColor DarkGray

        $AppState.AppRoleId = $AppRoleId.ToString()

        if (-not $Resumed) {

            $AppState.ExistingAssignments = @($ExistingAllowed)
        }

        Save-State -State $State


        # ----------------------------------------------------
        # ASSIGN USERS (before locking, so nobody approved is
        # locked out even briefly)
        # ----------------------------------------------------

        if ($TargetUsers.Count -eq 0) {

            Write-Host "No users to assign." -ForegroundColor Yellow
        }

        foreach ($User in $TargetUsers) {

            $Existing = Find-UserAssignment `
                -Assignments $ExistingAssignments `
                -UserId $User.Id

            if ($Existing) {

                Write-Host "EXISTS   $($User.UserPrincipalName)" -ForegroundColor Green

                continue
            }

            Write-Host "ASSIGN   $($User.UserPrincipalName)" -ForegroundColor Cyan

            $AssignmentBody = @{
                principalId = $User.Id
                resourceId  = $SPId
                appRoleId   = $AppRoleId.ToString()
            }

            $AssignUserId = $User.Id

            # If an earlier attempt succeeded but its response was lost,
            # the retry finds that assignment instead of failing on a
            # duplicate - and it is still recorded as created by us.
            $NewAssignment = Invoke-WithRetry `
                -Description "Creating assignment" `
                -ScriptBlock {
                    $Already = Find-UserAssignment `
                        -Assignments @(Get-SPAssignments -ServicePrincipalId $SPId) `
                        -UserId $AssignUserId

                    if ($Already) {

                        $Already
                    }
                    else {

                        New-MgServicePrincipalAppRoleAssignedTo `
                            -ServicePrincipalId $SPId `
                            -BodyParameter $AssignmentBody `
                            -ErrorAction Stop
                    }
                }

            Write-Host "         SUCCESS" -ForegroundColor Green

            $AppState.CreatedAssignments += [PSCustomObject]@{
                UserPrincipalName = $User.UserPrincipalName
                UserId            = $User.Id
                AssignmentId      = $NewAssignment.Id
                PrincipalType     = "User"
            }

            Save-State -State $State
        }


        # ----------------------------------------------------
        # ASSIGN GROUPS (also before locking)
        # ----------------------------------------------------

        foreach ($Group in @(Get-TargetGroups)) {

            $Existing = Find-UserAssignment `
                -Assignments $ExistingAssignments `
                -UserId $Group.Id

            if ($Existing) {

                Write-Host "EXISTS   group '$($Group.DisplayName)'" -ForegroundColor Green

                continue
            }

            Write-Host "ASSIGN   group '$($Group.DisplayName)'" -ForegroundColor Cyan

            $GroupAssignmentBody = @{
                principalId = $Group.Id
                resourceId  = $SPId
                appRoleId   = $AppRoleId.ToString()
            }

            $AssignGroupId = $Group.Id

            $NewGroupAssignment = Invoke-WithRetry `
                -Description "Creating group assignment" `
                -ScriptBlock {
                    $Already = Find-UserAssignment `
                        -Assignments @(Get-SPAssignments -ServicePrincipalId $SPId) `
                        -UserId $AssignGroupId

                    if ($Already) {

                        $Already
                    }
                    else {

                        New-MgServicePrincipalAppRoleAssignedTo `
                            -ServicePrincipalId $SPId `
                            -BodyParameter $GroupAssignmentBody `
                            -ErrorAction Stop
                    }
                }

            Write-Host "         SUCCESS" -ForegroundColor Green

            # Recorded like a user assignment, so Rollback removes it.
            $AppState.CreatedAssignments += [PSCustomObject]@{
                UserPrincipalName = "group: $($Group.DisplayName)"
                UserId            = $Group.Id
                AssignmentId      = $NewGroupAssignment.Id
                PrincipalType     = "Group"
            }

            Save-State -State $State
        }


        # ----------------------------------------------------
        # ENABLE ASSIGNMENT REQUIREMENT
        # ----------------------------------------------------

        if (-not $SP.AppRoleAssignmentRequired) {

            Write-Host ""
            Write-Host "Enabling assignment requirement..." -ForegroundColor Cyan

            Invoke-WithRetry `
                -Description "Enabling assignment requirement" `
                -ScriptBlock {
                    Update-MgServicePrincipal `
                        -ServicePrincipalId $SPId `
                        -BodyParameter @{ appRoleAssignmentRequired = $true } `
                        -ErrorAction Stop
                } | Out-Null

            Write-Host "Assignment requirement ENABLED." -ForegroundColor Green
        }
        else {

            Write-Host ""
            Write-Host "Assignment requirement already enabled." -ForegroundColor Green
        }

        $AppState.Completed = $true
        Save-State -State $State

        Write-Host ""
        Write-Host "Application protected." -ForegroundColor Green
    }


    # ========================================================
    # VERIFICATION (ALL APPS IN THE LIST)
    # ========================================================

    Write-Progress -Id 1 -Activity "Applying protection" -Completed

    Write-Section "VERIFYING PROTECTION"

    $VerificationFailed = $false

    foreach ($App in $AppsToProcess) {

        if ($CreateFailed[$App.AppId]) {

            Write-Host "$($App.Name): SKIPPED (service principal could not be created; not changed)." `
                -ForegroundColor Red

            $VerificationFailed = $true

            continue
        }

        $TargetUsers = @(Get-TargetUsers -App $App)

        $SP = Get-ExistingServicePrincipal -AppId $App.AppId

        if (-not $SP) {

            Write-Host "$($App.Name): SP not visible yet (replication). Re-run Audit in a few minutes." `
                -ForegroundColor Yellow

            $VerificationFailed = $true

            continue
        }

        Write-Host $App.Name -ForegroundColor Cyan

        Write-Host "    Assignment Required: " -NoNewline

        if ($SP.AppRoleAssignmentRequired) {

            Write-Host "TRUE" -ForegroundColor Green
        }
        else {

            Write-Host "FALSE" -ForegroundColor Red

            $VerificationFailed = $true
        }

        $Assignments = @(Get-SPAssignments -ServicePrincipalId $SP.Id)

        foreach ($User in $TargetUsers) {

            if (Find-UserAssignment -Assignments $Assignments -UserId $User.Id) {

                Write-Host "    $($User.UserPrincipalName): ASSIGNED" -ForegroundColor Green
            }
            else {

                Write-Host "    $($User.UserPrincipalName): NOT ASSIGNED" -ForegroundColor Red

                $VerificationFailed = $true
            }
        }

        foreach ($Group in @(Get-TargetGroups)) {

            if (Find-UserAssignment -Assignments $Assignments -UserId $Group.Id) {

                Write-Host "    group '$($Group.DisplayName)': ASSIGNED" -ForegroundColor Green
            }
            else {

                Write-Host "    group '$($Group.DisplayName)': NOT ASSIGNED" -ForegroundColor Red

                $VerificationFailed = $true
            }
        }

        Write-Host ""
    }

    Write-Section "APPLY COMPLETE"

    if ($VerificationFailed) {

        Write-Host "Apply finished, but verification found items to review above." -ForegroundColor Yellow
        Write-Host "This can be replication delay. Run Audit again in a few minutes." -ForegroundColor Yellow
    }
    else {

        Write-Host "Protection has been applied and verified." -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "Rollback state saved to:" -ForegroundColor White
    Write-Host $StateFile -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "If anything breaks, choose Rollback from the menu (you can roll back single apps)." -ForegroundColor Yellow

    return
}


function Invoke-SimulateAction {
    [CmdletBinding()]
    param()

    Assert-GraphSession

    if (-not (Initialize-Users)) {

        return
    }

    $State = Get-CurrentState

    Request-UnusedOptionalApps -State $State

    $Pending = @(
        Get-IncludedApps |
            Where-Object { -not (Test-EntryComplete (Get-AppStateEntry -State $State -AppId $_.AppId)) }
    )

    if ($Pending.Count -eq 0) {

        Write-Host ""
        Write-Host "Every app in the list is already protected. Nothing to simulate." -ForegroundColor Green

        return
    }

    $null = Invoke-Simulation -Apps $Pending -State $State

    Write-Host "SIMULATION COMPLETE. NO CHANGES WERE MADE." -ForegroundColor Green
}


# ============================================================
# START
# ============================================================

$ErrorActionPreference = "Stop"

# Windows PowerShell 5.1: stop ConvertTo-Json from writing arrays as
# {"value":[...],"Count":n}, which would corrupt the state file.
if ($PSVersionTable.PSVersion.Major -lt 6) {

    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}

Clear-Host

Write-Section "ConsentFix / AuthCodeFix Protection  v$ScriptVersion"

Write-Host "Author: $ScriptAuthor" -ForegroundColor White
Write-Host ""
Write-Host "DISCLAIMER: This script is provided AS IS, without warranty of any kind," -ForegroundColor Yellow
Write-Host "express or implied. The author accepts no liability for any damage, outage" -ForegroundColor Yellow
Write-Host "or lockout resulting from its use. It changes Entra ID configuration with" -ForegroundColor Yellow
Write-Host "highly privileged permissions - run Audit and Simulate first. By continuing" -ForegroundColor Yellow
Write-Host "you accept full responsibility for its use in your environment." -ForegroundColor Yellow
Write-Host ""
Write-Host "The full disclaimer is in the script header (Get-Help .\ConsentFix-Protection.ps1 -Full)." -ForegroundColor DarkGray
Write-Host ""

if ($AcceptDisclaimer) {

    Write-Host "Disclaimer accepted with -AcceptDisclaimer." -ForegroundColor DarkGray
}
else {

    $DisclaimerAnswer = Read-Host "Type ACCEPT to accept the disclaimer and continue (anything else exits)"

    if ("$DisclaimerAnswer".Trim() -cne "ACCEPT") {

        Write-Host ""
        Write-Host "Disclaimer not accepted. Nothing was changed. Exiting." -ForegroundColor Yellow

        exit 1
    }
}

$script:DisclaimerAcceptedAt = Get-Date


# ============================================================
# RUN LOG (TRANSCRIPT)
# ============================================================

$script:TranscriptStarted = $false

# Lock down the state / log folder before anything is written to it.
Protect-StateDirectory

try {

    $LogDirectory = Join-Path $StateDirectory "Logs"

    if (-not (Test-Path $LogDirectory)) {

        New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null
    }

    $LogFile = Join-Path $LogDirectory (
        "ConsentFix-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss")
    )

    Start-Transcript -Path $LogFile -ErrorAction Stop | Out-Null

    $script:TranscriptStarted = $true

    Write-Host "Run log: $LogFile" -ForegroundColor DarkGray
}
catch {

    Write-Host "WARNING: could not start the run log ($($_.Exception.Message)). Continuing without it." -ForegroundColor Yellow
}

Write-Host ("Disclaimer accepted at {0:yyyy-MM-dd HH:mm:ss} on {1} by Windows user {2}." -f `
    $script:DisclaimerAcceptedAt, $env:COMPUTERNAME, $env:USERNAME) -ForegroundColor DarkGray

try {


# ============================================================
# CHECK MODULES
# ============================================================

Write-Section "Checking Microsoft Graph PowerShell"

$RequiredModules = @(
    "Microsoft.Graph.Authentication"
    "Microsoft.Graph.Applications"
    "Microsoft.Graph.Users"
)

foreach ($Module in $RequiredModules) {

    if (-not (Get-Module -ListAvailable -Name $Module)) {

        throw @"
Missing required module:

$Module

Install Microsoft Graph PowerShell with:

Install-Module Microsoft.Graph -Scope CurrentUser
"@
    }
}

Import-Module Microsoft.Graph.Authentication
Import-Module Microsoft.Graph.Applications
Import-Module Microsoft.Graph.Users

$GraphAuthVersion = (
    Get-Module Microsoft.Graph.Authentication |
        Select-Object -First 1
).Version

Write-Host "Graph modules are installed. (Authentication module $GraphAuthVersion)" `
    -ForegroundColor Green


# ============================================================
# CONNECT GRAPH (ONCE PER SESSION)
# ============================================================

Write-Section "Microsoft Graph Authentication"

if (-not $AuthMethod) {

    Write-Host "Choose how to sign in:" -ForegroundColor White
    Write-Host ""
    Write-Host "  [1] Interactive (recommended) - normal Microsoft sign-in window" -ForegroundColor Green
    Write-Host "  [2] Device code              - only if no sign-in window can open here" -ForegroundColor White
    Write-Host "                                 (Server Core, some remote sessions)" -ForegroundColor DarkGray
    Write-Host ""

    while (-not $AuthMethod) {

        $AuthChoice = "$(Read-Host "Choose 1 or 2 (Enter = 1)")".Trim()

        switch ($AuthChoice) {

            ""      { $AuthMethod = "Interactive" }
            "1"     { $AuthMethod = "Interactive" }
            "2"     { $AuthMethod = "DeviceCode" }
            default { Write-Host "Please enter 1 or 2." -ForegroundColor Yellow }
        }
    }
}

Write-Host ""
Write-Host "Sign-in method: $AuthMethod" -ForegroundColor DarkGray

if ($AuthMethod -eq "DeviceCode") {

    Write-Host "Only enter a device code that THIS script shows you on this screen." -ForegroundColor Yellow
    Write-Host "Never enter a code someone sent you by email, chat or phone - that is a phishing technique." -ForegroundColor Yellow
}

$script:Context = Confirm-GraphConnection

Write-Host "Connected successfully." -ForegroundColor Green
Write-Host "Disclaimer accepted by signed-in account: $($script:Context.Account)" -ForegroundColor DarkGray
Write-Host ""
Write-Host "Account : $($script:Context.Account)"
Write-Host "Tenant  : $($script:Context.TenantId)"
Write-Host "Client  : $($script:Context.ClientId)"
Write-Host ""

if ($ExpectedTenantId -and ($script:Context.TenantId -ne $ExpectedTenantId)) {

    throw "Connected to tenant $($script:Context.TenantId), but ExpectedTenantId is $ExpectedTenantId. Stopping."
}


# ============================================================
# GRAPH TOOLS ADMINS DEFAULT
# ============================================================
#
# If no admins were configured for Microsoft Graph Command Line Tools,
# use the signed-in account so the script can never lock itself out.
#

if ($GraphToolsAdmins.Count -eq 0) {

    $GraphToolsAdmins = @("$($script:Context.Account)")

    Write-Host "No Graph Command Line Tools admins configured - using the signed-in account:" -ForegroundColor Yellow
    Write-Host "    $($script:Context.Account)" -ForegroundColor Yellow
    Write-Host ""
}

foreach ($App in $ProtectedApps) {

    if ($App.AppId -eq "14d82eec-204b-4c2f-b7e8-296a70dab67e") {

        $App.AlwaysAssign = @($GraphToolsAdmins)
    }
}


# ============================================================
# NON-INTERACTIVE: -Mode SUPPLIED
# ============================================================

if ($Mode) {

    switch ($Mode) {

        "Audit"    { Invoke-AuditAction }
        "Simulate" { Invoke-SimulateAction }
        "Apply"    { Invoke-ApplyAction }
        "Rollback" { Invoke-RollbackAction }
    }

    exit 0
}


# ============================================================
# INTERACTIVE MENU
# ============================================================

while ($true) {

    Write-Section "MAIN MENU"

    Write-Host "Signed in as : $($script:Context.Account)"
    Write-Host "Tenant       : $($script:Context.TenantId)"

    if (Test-Path $StateFile) {

        try {

            $MenuState = Load-State

            $Recorded = @($MenuState.Changes | Where-Object { $_ }).Count

            Write-Host "State file   : $Recorded app(s) protected by this script"
        }
        catch {

            Write-Host "State file   : present but could not be read" -ForegroundColor Yellow
        }
    }
    else {

        Write-Host "State file   : none (nothing applied yet)"
    }

    $UsersText = if ($script:UsersChoiceLabel) { $script:UsersChoiceLabel } else { "not chosen yet" }

    Write-Host "Users to add : $UsersText"

    $GroupsText = if (@($script:AllowedGroups).Count -gt 0) { $script:AllowedGroups -join "; " } else { "none" }

    Write-Host "Groups to add: $GroupsText"

    $OptAll  = @(Get-OptionalApps)
    $OptOn   = @($OptAll | Where-Object { Test-AppIncluded -App $_ })

    Write-Host "Optional apps: $($OptOn.Count) of $($OptAll.Count) included$(if ($OptOn.Count) { ' (' + (($OptOn | ForEach-Object { $_.Name }) -join ', ') + ')' })"
    Write-Host ""
    Write-Host "  [1] Audit      - read-only check of all apps" -ForegroundColor Green
    Write-Host "  [2] Simulate   - dry run of Apply with risk verdicts (no changes)" -ForegroundColor Green
    Write-Host "  [3] Apply      - simulate, choose apps, then protect them" -ForegroundColor Red
    Write-Host "  [4] Rollback   - revert everything this script changed" -ForegroundColor Yellow
    Write-Host "  [5] Change which users are assigned to new apps" -ForegroundColor White
    Write-Host "  [6] Choose optional apps (Exchange, Power Query, Whiteboard, Flow Mobile, Roaming)" -ForegroundColor White
    Write-Host "  [7] Change which groups are assigned to new apps" -ForegroundColor White
    Write-Host "  [Q] Quit" -ForegroundColor White
    Write-Host ""

    $Choice = (Read-Host "Choose").Trim()

    if ($Choice -match '^[Qq]$') {

        break
    }

    try {

        switch ($Choice) {

            "1" { Invoke-AuditAction }
            "2" { Invoke-SimulateAction }
            "3" { Invoke-ApplyAction }
            "4" { Invoke-RollbackAction }
            "5" { $null = Select-AllowedUsers }

            "7" { Select-AllowedGroups }

            "6" { Select-OptionalApps }

            default {

                Write-Host "Please choose 1-7 or Q." -ForegroundColor Yellow
            }
        }
    }
    catch {

        Write-Host ""
        Write-Host "ERROR:" -ForegroundColor Red
        Write-Host $_.Exception.Message -ForegroundColor Red
        Write-Host ""
        Write-Host "Any changes made before the error are recorded in the state file" -ForegroundColor Yellow
        Write-Host "and can be reverted with Rollback. Run Audit to review the current state." -ForegroundColor Yellow
    }

    Write-Host ""
    [void](Read-Host "Press Enter to return to the menu")
}

Write-Host ""
Write-Host "Done." -ForegroundColor Green

}
finally {

    if ($script:TranscriptStarted) {

        Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
    }
}
