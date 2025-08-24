# Native Active Directory Enumeration Script
# Uses only built-in Windows PowerShell cmdlets and .NET classes
# For Educational/Lab Testing Purposes
# Author: Lab Student
# Date: $(Get-Date)

param(
    [string]$OutputFile = "Native-AD-Enumeration-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt",
    [switch]$Verbose
)

# Colors for output
$Colors = @{
    Header = "Cyan"
    Success = "Green" 
    Warning = "Yellow"
    Error = "Red"
    Info = "White"
    Critical = "Magenta"
}

function Write-Banner {
    param([string]$Text)
    $separator = "=" * 80
    Write-Host "`n$separator" -ForegroundColor $Colors.Header
    Write-Host " $Text" -ForegroundColor $Colors.Header
    Write-Host "$separator" -ForegroundColor $Colors.Header
}

function Write-SubHeader {
    param([string]$Text)
    $separator = "-" * 60
    Write-Host "`n$separator" -ForegroundColor $Colors.Info
    Write-Host " $Text" -ForegroundColor $Colors.Info
    Write-Host "$separator" -ForegroundColor $Colors.Info
}

function Write-Results {
    param([string]$Content)
    Write-Host $Content -ForegroundColor $Colors.Success
    Add-Content -Path $OutputFile -Value $Content
}

function Write-Critical {
    param([string]$Content)
    Write-Host $Content -ForegroundColor $Colors.Critical
    Add-Content -Path $OutputFile -Value "*** CRITICAL: $Content ***"
}

function Get-FormattedTable {
    param([object]$Data, [string]$Title)
    
    if ($Data -and @($Data).Count -gt 0) {
        Write-SubHeader $Title
        $FormattedData = $Data | Format-Table -AutoSize | Out-String
        Write-Results $FormattedData
        return $true
    } else {
        Write-Host "No data found for $Title" -ForegroundColor $Colors.Warning
        return $false
    }
}

function Get-ADDomainInfo {
    try {
        # Get domain information using .NET
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
        
        $domainInfo = [PSCustomObject]@{
            'Domain Name' = $domain.Name
            'Forest Name' = $forest.Name
            'Domain Mode' = $domain.DomainMode
            'Forest Mode' = $forest.ForestMode
            'Domain SID' = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.AccountDomainSid
            'PDC Emulator' = $domain.PdcRoleOwner.Name
        }
        
        return $domainInfo
    }
    catch {
        Write-Host "Error getting domain info: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return $null
    }
}

function Get-ADUsers {
    try {
        # Using DirectorySearcher for LDAP queries
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user))"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'description', 'lastLogon', 'pwdLastSet', 'adminCount', 'userAccountControl', 'servicePrincipalName', 'memberOf', 'msDS-AllowedToDelegateTo', 'userPrincipalName', 'badPwdCount', 'lockoutTime', 'accountExpires'))
        $users = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $user = [PSCustomObject]@{
                'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Description' = if($result.Properties['description']) { $result.Properties['description'][0] } else { "N/A" }
                'Last Logon' = if($result.Properties['lastlogon']) { [DateTime]::FromFileTime([Int64]$result.Properties['lastlogon'][0]) } else { "Never" }
                'Pwd Last Set' = if($result.Properties['pwdlastset']) { [DateTime]::FromFileTime([Int64]$result.Properties['pwdlastset'][0]) } else { "Never" }
                'Admin Count' = if($result.Properties['admincount']) { $result.Properties['admincount'][0] } else { 0 }
                'UAC' = if($result.Properties['useraccountcontrol']) { $result.Properties['useraccountcontrol'][0] } else { 0 }
                'SPN' = if($result.Properties['serviceprincipalname']) { $result.Properties['serviceprincipalname'] -join "; " } else { "None" }
            }
            $users += $user
        }
        
        return $users | Sort-Object 'SAM Account'
    }
    catch {
        Write-Host "Error enumerating users: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-ADGroups {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(objectCategory=group)"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'description', 'member'))
        
        $groups = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $memberCount = if($result.Properties['member']) { $result.Properties['member'].Count } else { 0 }
            
            $group = [PSCustomObject]@{
                'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Description' = if($result.Properties['description']) { $result.Properties['description'][0] } else { "N/A" }
                'Member Count' = $memberCount
            }
            $groups += $group
        }
        
        return $groups | Sort-Object 'SAM Account'
    }
    catch {
        Write-Host "Error enumerating groups: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-ADComputers {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(objectCategory=computer)"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'operatingSystem', 'operatingSystemVersion', 'lastLogon', 'userAccountControl'))
        
        $computers = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $computer = [PSCustomObject]@{
                'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Operating System' = if($result.Properties['operatingsystem']) { $result.Properties['operatingsystem'][0] } else { "N/A" }
                'OS Version' = if($result.Properties['operatingsystemversion']) { $result.Properties['operatingsystemversion'][0] } else { "N/A" }
                'Last Logon' = if($result.Properties['lastlogon']) { [DateTime]::FromFileTime([Int64]$result.Properties['lastlogon'][0]) } else { "Never" }
                'UAC' = if($result.Properties['useraccountcontrol']) { $result.Properties['useraccountcontrol'][0] } else { 0 }
            }
            $computers += $computer
        }
        
        return $computers | Sort-Object Name
    }
    catch {
        Write-Host "Error enumerating computers: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-GroupMembers {
    param([string]$GroupName)
    
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=group)(name=$GroupName))"
        $searcher.PropertiesToLoad.Add('member')
        
        $result = $searcher.FindOne()
        if ($result -and $result.Properties['member']) {
            $members = @()
            foreach ($memberDN in $result.Properties['member']) {
                # Get member details
                $memberSearcher = New-Object System.DirectoryServices.DirectorySearcher
                $memberSearcher.Filter = "(distinguishedName=$memberDN)"
                $memberSearcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'objectClass'))
                
                $memberResult = $memberSearcher.FindOne()
                if ($memberResult) {
                    $member = [PSCustomObject]@{
                        'Member Name' = if($memberResult.Properties['samaccountname']) { $memberResult.Properties['samaccountname'][0] } else { $memberResult.Properties['name'][0] }
                        'Display Name' = if($memberResult.Properties['name']) { $memberResult.Properties['name'][0] } else { "N/A" }
                        'Object Class' = if($memberResult.Properties['objectclass']) { $memberResult.Properties['objectclass'][-1] } else { "N/A" }
                        'Distinguished Name' = $memberDN
                    }
                    $members += $member
                }
            }
            return $members
        }
        return @()
    }
    catch {
        Write-Host "Error getting members for group $GroupName`: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-ADTrusts {
    try {
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $trusts = $domain.GetAllTrustRelationships()
        
        $trustInfo = @()
        foreach ($trust in $trusts) {
            $trustObj = [PSCustomObject]@{
                'Source Domain' = $domain.Name
                'Target Domain' = $trust.TargetName
                'Trust Direction' = $trust.TrustDirection
                'Trust Type' = $trust.TrustType
            }
            $trustInfo += $trustObj
        }
        
        return $trustInfo
    }
    catch {
        Write-Host "Error enumerating trusts: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-ADOrganizationalUnits {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(objectCategory=organizationalUnit)"
        $searcher.PropertiesToLoad.AddRange(@('name', 'distinguishedName', 'description'))
        
        $ous = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $ou = [PSCustomObject]@{
                'Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Distinguished Name' = if($result.Properties['distinguishedname']) { $result.Properties['distinguishedname'][0] } else { "N/A" }
                'Description' = if($result.Properties['description']) { $result.Properties['description'][0] } else { "N/A" }
            }
            $ous += $ou
        }
        
        return $ous | Sort-Object Name
    }
    catch {
        Write-Host "Error enumerating OUs: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Analyze-UserAccountControl {
    param([int]$UAC)
    
    $flags = @()
    if ($UAC -band 0x0001) { $flags += "ACCOUNT_DISABLED" }
    if ($UAC -band 0x0002) { $flags += "ACCOUNT_LOCKOUT" } 
    if ($UAC -band 0x0020) { $flags += "PASSWD_NOTREQD" }
    if ($UAC -band 0x0040) { $flags += "PASSWD_CANT_CHANGE" }
    if ($UAC -band 0x10000) { $flags += "DONT_EXPIRE_PASSWORD" }
    if ($UAC -band 0x80000) { $flags += "TRUSTED_FOR_DELEGATION" }
    if ($UAC -band 0x100000) { $flags += "NOT_DELEGATED" }
    if ($UAC -band 0x400000) { $flags += "TRUSTED_TO_AUTH_FOR_DELEGATION" }
    
    return $flags -join ", "
}

function Get-NetworkShares {
    try {
        $shares = @()
        
        # Get list of computers from AD
        $computers = Get-ADComputers | Where-Object { $_.Name -ne $env:COMPUTERNAME }
        
        foreach ($computer in $computers | Select-Object -First 10) { # Limit to first 10 for performance
            try {
                $computerName = $computer.Name
                if ($computerName -match '\$') { $computerName = $computerName.TrimEnd('$') }
                
                # Try to get shares using WMI
                $wmiShares = Get-WmiObject -Class Win32_Share -ComputerName $computerName -ErrorAction SilentlyContinue
                
                if ($wmiShares) {
                    foreach ($share in $wmiShares) {
                        $shareObj = [PSCustomObject]@{
                            'Computer Name' = $computerName
                            'Share Name' = $share.Name
                            'Share Path' = $share.Path
                            'Description' = $share.Description
                            'Type' = $share.Type
                        }
                        $shares += $shareObj
                    }
                }
            }
            catch {
                # Silently continue if can't access computer
            }
        }
        
        return $shares
    }
    catch {
        Write-Host "Error enumerating shares: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}
function Get-UnconstrainedDelegation {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'operatingSystem', 'lastLogon', 'servicePrincipalName'))
        
        $computers = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $computer = [PSCustomObject]@{
                'Computer Name' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Operating System' = if($result.Properties['operatingsystem']) { $result.Properties['operatingsystem'][0] } else { "N/A" }
                'Last Logon' = if($result.Properties['lastlogon']) { [DateTime]::FromFileTime([Int64]$result.Properties['lastlogon'][0]) } else { "Never" }
                'SPNs' = if($result.Properties['serviceprincipalname']) { $result.Properties['serviceprincipalname'] -join "; " } else { "None" }
            }
            $computers += $computer
        }
        
        return $computers
    }
    catch {
        Write-Host "Error finding unconstrained delegation: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-ConstrainedDelegation {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(msDS-AllowedToDelegateTo=*)"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'msDS-AllowedToDelegateTo', 'objectClass'))
        
        $objects = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $object = [PSCustomObject]@{
                'Account Name' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Object Type' = if($result.Properties['objectclass']) { $result.Properties['objectclass'][-1] } else { "N/A" }
                'Allowed To Delegate To' = if($result.Properties['msds-allowedtodelegateto']) { $result.Properties['msds-allowedtodelegateto'] -join "; " } else { "None" }
            }
            $objects += $object
        }
        
        return $objects
    }
    catch {
        Write-Host "Error finding constrained delegation: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-DangerousACLs {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(objectClass=*)"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'objectClass', 'nTSecurityDescriptor'))
        $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        
        $dangerousACLs = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results | Select-Object -First 100) { # Limit for performance
            try {
                if ($result.Properties['ntsecuritydescriptor']) {
                    $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
                    $sd.SetSecurityDescriptorBinaryForm($result.Properties['ntsecuritydescriptor'][0])
                    
                    foreach ($ace in $sd.GetAccessRules($true, $true, [System.Security.Principal.NTAccount])) {
                        # Look for dangerous permissions
                        if ($ace.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite") {
                            $aclEntry = [PSCustomObject]@{
                                'Object Name' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { $result.Properties['name'][0] }
                                'Object Type' = if($result.Properties['objectclass']) { $result.Properties['objectclass'][-1] } else { "N/A" }
                                'Identity' = $ace.IdentityReference.Value
                                'Rights' = $ace.ActiveDirectoryRights
                                'Access' = $ace.AccessControlType
                                'Inheritance' = $ace.InheritanceType
                            }
                            $dangerousACLs += $aclEntry
                        }
                    }
                }
            }
            catch {
                # Skip objects we can't read
            }
        }
        
        return $dangerousACLs | Where-Object { $_.Identity -notmatch "SYSTEM|Administrators|Domain Admins|Enterprise Admins" }
    }
    catch {
        Write-Host "Error analyzing ACLs: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}

function Get-PasswordPolicy {
    try {
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $domainDN = "DC=" + ($domain.Name -replace "\.", ",DC=")
        
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDN")
        $searcher.Filter = "(objectClass=domain)"
        $searcher.PropertiesToLoad.AddRange(@('minPwdLength', 'minPwdAge', 'maxPwdAge', 'pwdHistoryLength', 'lockoutDuration', 'lockoutThreshold', 'pwdProperties'))
        
        $result = $searcher.FindOne()
        
        if ($result) {
            $pwdPolicy = [PSCustomObject]@{
                'Min Password Length' = if($result.Properties['minpwdlength']) { $result.Properties['minpwdlength'][0] } else { "Not Set" }
                'Min Password Age (Days)' = if($result.Properties['minpwdage']) { [math]::Round([Int64]$result.Properties['minpwdage'][0] / -864000000000, 2) } else { "Not Set" }
                'Max Password Age (Days)' = if($result.Properties['maxpwdage']) { [math]::Round([Int64]$result.Properties['maxpwdage'][0] / -864000000000, 2) } else { "Not Set" }
                'Password History' = if($result.Properties['pwdhistorylength']) { $result.Properties['pwdhistorylength'][0] } else { "Not Set" }
                'Lockout Duration (Min)' = if($result.Properties['lockoutduration']) { [math]::Round([Int64]$result.Properties['lockoutduration'][0] / -600000000, 2) } else { "Not Set" }
                'Lockout Threshold' = if($result.Properties['lockoutthreshold']) { $result.Properties['lockoutthreshold'][0] } else { "Not Set" }
                'Complexity Enabled' = if($result.Properties['pwdproperties']) { ($result.Properties['pwdproperties'][0] -band 1) -eq 1 } else { $false }
                'Reversible Encryption' = if($result.Properties['pwdproperties']) { ($result.Properties['pwdproperties'][0] -band 16) -eq 16 } else { $false }
            }
            
            return $pwdPolicy
        }
        
        return $null
    }
    catch {
        Write-Host "Error getting password policy: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return $null
    }
}

function Get-WeakPasswords {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user))"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'userAccountControl', 'pwdLastSet', 'badPwdCount', 'lockoutTime'))
        
        $weakUsers = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $uac = if($result.Properties['useraccountcontrol']) { $result.Properties['useraccountcontrol'][0] } else { 0 }
            $pwdLastSet = if($result.Properties['pwdlastset']) { [DateTime]::FromFileTime([Int64]$result.Properties['pwdlastset'][0]) } else { [DateTime]::MinValue }
            
            $isWeak = $false
            $weaknessType = @()
            
            # Check for password not required
            if ($uac -band 0x0020) { 
                $isWeak = $true
                $weaknessType += "Password Not Required"
            }
            
            # Check for password never expires
            if ($uac -band 0x10000) { 
                $isWeak = $true
                $weaknessType += "Password Never Expires"
            }
            
            # Check for old passwords (older than 90 days)
            if ($pwdLastSet -ne [DateTime]::MinValue -and $pwdLastSet -lt (Get-Date).AddDays(-90)) {
                $isWeak = $true
                $weaknessType += "Password Older Than 90 Days"
            }
            
            # Check for never set password
            if ($pwdLastSet -eq [DateTime]::MinValue) {
                $isWeak = $true
                $weaknessType += "Password Never Set"
            }
            
            if ($isWeak) {
                $weakUser = [PSCustomObject]@{
                    'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                    'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                    'Password Last Set' = if ($pwdLastSet -eq [DateTime]::MinValue) { "Never" } else { $pwdLastSet }
                    'Bad Password Count' = if($result.Properties['badpwdcount']) { $result.Properties['badpwdcount'][0] } else { 0 }
                    'Weakness Type' = $weaknessType -join "; "
                }
                $weakUsers += $weakUser
            }
        }
        
        return $weakUsers
    }
    catch {
        Write-Host "Error analyzing password weaknesses: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}
function Get-ASREPRoastableUsers {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'userPrincipalName'))
        
        $asrepUsers = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $user = [PSCustomObject]@{
                'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'UPN' = if($result.Properties['userprincipalname']) { $result.Properties['userprincipalname'][0] } else { "N/A" }
            }
            $asrepUsers += $user
        }
        
        return $asrepUsers
    }
    catch {
        Write-Host "Error finding ASREP-roastable users: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}
function Get-UserDelegation {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)))"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'userAccountControl'))
        
        $delegationUsers = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $uac = if($result.Properties['useraccountcontrol']) { $result.Properties['useraccountcontrol'][0] } else { 0 }
            $delegationType = if ($uac -band 524288) { "Unconstrained" } elseif ($uac -band 16777216) { "Protocol Transition" } else { "Constrained" }
            
            $user = [PSCustomObject]@{
                'SAM Account' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Delegation Type' = $delegationType
                'SPNs' = if($result.Properties['serviceprincipalname']) { $result.Properties['serviceprincipalname'] -join "; " } else { "None" }
                'Allowed To Delegate To' = if($result.Properties['msds-allowedtodelegateto']) { $result.Properties['msds-allowedtodelegateto'] -join "; " } else { "N/A" }
            }
            $delegationUsers += $user
        }
        
        return $delegationUsers
    }
    catch {
        Write-Host "Error finding user delegation: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}
function Get-AdminSDHolderObjects {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(adminCount=1)"
        $searcher.PropertiesToLoad.AddRange(@('samaccountname', 'name', 'objectClass', 'adminCount', 'lastLogon'))
        
        $adminObjects = @()
        $results = $searcher.FindAll()
        
        foreach ($result in $results) {
            $obj = [PSCustomObject]@{
                'Account Name' = if($result.Properties['samaccountname']) { $result.Properties['samaccountname'][0] } else { "N/A" }
                'Display Name' = if($result.Properties['name']) { $result.Properties['name'][0] } else { "N/A" }
                'Object Type' = if($result.Properties['objectclass']) { $result.Properties['objectclass'][-1] } else { "N/A" }
                'Last Logon' = if($result.Properties['lastlogon']) { [DateTime]::FromFileTime([Int64]$result.Properties['lastlogon'][0]) } else { "Never" }
            }
            $adminObjects += $obj
        }
        
        return $adminObjects
    }
    catch {
        Write-Host "Error finding AdminSDHolder objects: $($_.Exception.Message)" -ForegroundColor $Colors.Error
        return @()
    }
}
# Initialize
Write-Banner "Native Active Directory Enumeration Script"
Write-Host "Using only built-in Windows PowerShell and .NET functionality" -ForegroundColor $Colors.Info
Write-Host "Output will be saved to: $OutputFile" -ForegroundColor $Colors.Info
Write-Host "Started at: $(Get-Date)" -ForegroundColor $Colors.Info

# Clear previous results
if (Test-Path $OutputFile) { Remove-Item $OutputFile -Force }
$separator = "=" * 80
Add-Content -Path $OutputFile -Value "Native AD Enumeration Results - $(Get-Date)"
Add-Content -Path $OutputFile -Value $separator

try {
    # 1. Domain Information
    Write-Banner "DOMAIN INFORMATION"
    $domainInfo = Get-ADDomainInfo
    Get-FormattedTable -Data $domainInfo -Title "Domain Details"

    # 2. Domain Users
    Write-Banner "DOMAIN USERS"
    Write-Host "Enumerating domain users (this may take a moment)..." -ForegroundColor $Colors.Info
    $users = Get-ADUsers
    Get-FormattedTable -Data $users -Title "Domain Users"
    
    # Analyze users for security issues
    Write-SubHeader "User Security Analysis"
    
    # Users with AdminCount = 1
    $adminUsers = $users | Where-Object { $_.'Admin Count' -eq 1 }
    if ($adminUsers) {
        Write-Critical "Found $(@($adminUsers).Count) users with AdminCount=1 (privileged accounts)"
        Get-FormattedTable -Data $adminUsers -Title "Privileged Users (AdminCount=1)"
    }
    
    # Users with SPNs (Kerberoastable)
    $spnUsers = $users | Where-Object { $_.'SPN' -ne "None" }
    if ($spnUsers) {
        Write-Critical "Found $(@($spnUsers).Count) users with SPNs (Kerberoastable targets!)"
        Get-FormattedTable -Data $spnUsers -Title "Users with SPNs - Kerberoastable Targets"
        
        # Analyze SPN users for high-value targets
        $highValueSPN = $spnUsers | Where-Object { 
            $_.'Admin Count' -eq 1 -or 
            $_.'SAM Account' -match "admin|svc.*admin|service.*admin"
        }
        
        if ($highValueSPN) {
            Write-Critical "HIGH-VALUE Kerberoastable targets found!"
            Get-FormattedTable -Data $highValueSPN -Title "HIGH-VALUE Kerberoastable Targets"
        }
    }
    
    # Users with interesting UAC flags
    $suspiciousUsers = @()
    foreach ($user in $users) {
        $uacFlags = Analyze-UserAccountControl $user.UAC
        if ($uacFlags -match "PASSWD_NOTREQD|DONT_EXPIRE_PASSWORD|TRUSTED_FOR_DELEGATION") {
            $suspiciousUser = $user | Add-Member -NotePropertyName 'UAC Flags' -NotePropertyValue $uacFlags -PassThru
            $suspiciousUsers += $suspiciousUser
        }
    }
    
    if ($suspiciousUsers) {
        Write-Critical "Found users with suspicious UAC flags"
        Get-FormattedTable -Data $suspiciousUsers -Title "Users with Suspicious UAC Flags"
    }
    # ASREP-Roastable Users
    Write-SubHeader "ASREP-Roastable Users Analysis"
    $asrepUsers = Get-ASREPRoastableUsers
    if ($asrepUsers) {
        Write-Critical "Found $(@($asrepUsers).Count) ASREP-Roastable users!"
        Get-FormattedTable -Data $asrepUsers -Title "ASREP-Roastable Users (No Kerberos Pre-Auth)"
    }
    
    # User Delegation Analysis
    Write-SubHeader "User Delegation Analysis"
    $userDelegation = Get-UserDelegation
    if ($userDelegation) {
        Write-Critical "Found $(@($userDelegation).Count) users with delegation permissions!"
        Get-FormattedTable -Data $userDelegation -Title "Users with Delegation Permissions"
    }
    # 3. Domain Groups
    Write-Banner "DOMAIN GROUPS" 
    $groups = Get-ADGroups
    Get-FormattedTable -Data $groups -Title "Domain Groups"
    
    # Privileged groups analysis
    Write-SubHeader "Privileged Group Membership Analysis"
    $privilegedGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators", "Print Operators")
    
    foreach ($group in $privilegedGroups) {
        $members = Get-GroupMembers -GroupName $group
        if ($members) {
            Get-FormattedTable -Data $members -Title "Members of $group"
        }
    }

    # 4. Domain Computers
    Write-Banner "DOMAIN COMPUTERS"
    $computers = Get-ADComputers  
    Get-FormattedTable -Data $computers -Title "Domain Computers"
    
    # Server analysis
    $servers = $computers | Where-Object { $_.'Operating System' -match "Server" }
    if ($servers) {
        Get-FormattedTable -Data $servers -Title "Server Computers"
    }
    
    # Computers with delegation
    $delegationComputers = @()
    foreach ($computer in $computers) {
        $uacFlags = Analyze-UserAccountControl $computer.UAC
        if ($uacFlags -match "TRUSTED_FOR_DELEGATION") {
            $delegationComputer = $computer | Add-Member -NotePropertyName 'UAC Flags' -NotePropertyValue $uacFlags -PassThru
            $delegationComputers += $delegationComputer
        }
    }
    
    if ($delegationComputers) {
        Write-Critical "Found computers with delegation permissions"
        Get-FormattedTable -Data $delegationComputers -Title "Computers with Delegation"
    }

    # 5. Organizational Units
    Write-Banner "ORGANIZATIONAL UNITS"
    $ous = Get-ADOrganizationalUnits
    Get-FormattedTable -Data $ous -Title "Organizational Units"

    # 6. Domain Trusts
    Write-Banner "DOMAIN TRUSTS"
    $trusts = Get-ADTrusts
    if ($trusts) {
        Get-FormattedTable -Data $trusts -Title "Domain Trust Relationships"
    } else {
        Write-Host "No external trusts found" -ForegroundColor $Colors.Info
    }

    # 7. Network Shares (Limited)
    Write-Banner "NETWORK SHARES DISCOVERY"
    Write-Host "Attempting to discover network shares (may be slow)..." -ForegroundColor $Colors.Info
    $shares = Get-NetworkShares
    if ($shares) {
        Get-FormattedTable -Data $shares -Title "Discovered Network Shares"
        
        # Look for interesting shares
        $interestingShares = $shares | Where-Object {
            $_.Description -match "password|secret|creds|confidential|admin|backup|finance|hr|sensitive" -or
            $_.'Share Name' -match "password|secret|creds|confidential|admin|backup|finance|hr|sensitive"
        }
        
        if ($interestingShares) {
            Write-Critical "Found potentially interesting shares!"
            Get-FormattedTable -Data $interestingShares -Title "Potentially Interesting Shares"
        }
    } else {
        Write-Host "No accessible shares found or insufficient permissions" -ForegroundColor $Colors.Warning
    }

    # 8. Current User Context
    Write-Banner "CURRENT USER CONTEXT"
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $userInfo = [PSCustomObject]@{
        'User Name' = $currentUser.Name
        'Authentication Type' = $currentUser.AuthenticationType
        'Is System' = $currentUser.IsSystem
        'Is Guest' = $currentUser.IsGuest
        'Is Anonymous' = $currentUser.IsAnonymous
        'Token' = $currentUser.Token
    }
    Get-FormattedTable -Data $userInfo -Title "Current User Context"
    
    # Check if user is in interesting groups
    $userGroups = $currentUser.Groups | ForEach-Object {
        try {
            $sid = $_
            $account = $sid.Translate([System.Security.Principal.NTAccount])
            [PSCustomObject]@{
                'Group Name' = $account.Value
                'SID' = $sid.Value
            }
        } catch {
            [PSCustomObject]@{
                'Group Name' = "Unknown"
                'SID' = $_.Value
            }
        }
    }
    Get-FormattedTable -Data $userGroups -Title "Current User Group Memberships"
    # 9. Unconstrained Delegation Analysis
    Write-Banner "UNCONSTRAINED DELEGATION ANALYSIS"
    Write-Host "Searching for computers with unconstrained delegation..." -ForegroundColor $Colors.Info
    $unconstrainedComputers = Get-UnconstrainedDelegation
    if ($unconstrainedComputers) {
        Write-Critical "Found $(@($unconstrainedComputers).Count) computers with UNCONSTRAINED delegation!"
        Get-FormattedTable -Data $unconstrainedComputers -Title "Computers with Unconstrained Delegation"
    } else {
        Write-Host "No computers with unconstrained delegation found" -ForegroundColor $Colors.Success
    }

    # 10. Constrained Delegation Analysis  
    Write-Banner "CONSTRAINED DELEGATION ANALYSIS"
    Write-Host "Searching for constrained delegation..." -ForegroundColor $Colors.Info
    $constrainedObjects = Get-ConstrainedDelegation
    if ($constrainedObjects) {
        Write-Critical "Found $(@($constrainedObjects).Count) objects with constrained delegation permissions"
        Get-FormattedTable -Data $constrainedObjects -Title "Objects with Constrained Delegation"
    } else {
        Write-Host "No constrained delegation found" -ForegroundColor $Colors.Info
    }

    # 11. Dangerous ACL Analysis
    Write-Banner "DANGEROUS ACL PERMISSIONS"
    Write-Host "Analyzing ACLs for dangerous permissions (this may take a moment)..." -ForegroundColor $Colors.Info
    $dangerousACLs = Get-DangerousACLs
    if ($dangerousACLs) {
        Write-Critical "Found $(@($dangerousACLs).Count) potentially dangerous ACL entries!"
        Get-FormattedTable -Data $dangerousACLs -Title "Dangerous ACL Permissions"
        
        # Focus on GenericAll permissions
        $genericAllACLs = $dangerousACLs | Where-Object { $_.Rights -match "GenericAll" }
        if ($genericAllACLs) {
            Write-Critical "Objects with GenericAll permissions found!"
            Get-FormattedTable -Data $genericAllACLs -Title "GenericAll Permissions - HIGH RISK"
        }
    } else {
        Write-Host "No dangerous ACLs found (limited scan)" -ForegroundColor $Colors.Info
    }

    # 12. Password Policy Analysis
    Write-Banner "PASSWORD POLICY ANALYSIS"
    $passwordPolicy = Get-PasswordPolicy
    if ($passwordPolicy) {
        Get-FormattedTable -Data $passwordPolicy -Title "Domain Password Policy"
        
        # Analyze policy weaknesses
        if ($passwordPolicy.'Min Password Length' -lt 8) {
            Write-Critical "Weak minimum password length: $($passwordPolicy.'Min Password Length')"
        }
        if ($passwordPolicy.'Lockout Threshold' -eq 0 -or $passwordPolicy.'Lockout Threshold' -eq "Not Set") {
            Write-Critical "Account lockout is disabled!"
        }
        if (!$passwordPolicy.'Complexity Enabled') {
            Write-Critical "Password complexity is disabled!"
        }
        if ($passwordPolicy.'Reversible Encryption') {
            Write-Critical "Reversible password encryption is enabled!"
        }
    }

    # 13. Password Weakness Analysis
    Write-Banner "PASSWORD WEAKNESS ANALYSIS"
    Write-Host "Analyzing user account password weaknesses..." -ForegroundColor $Colors.Info
    $weakPasswords = Get-WeakPasswords
    if ($weakPasswords) {
        Write-Critical "Found $(@($weakPasswords).Count) users with password weaknesses!"
        Get-FormattedTable -Data $weakPasswords -Title "Users with Password Weaknesses"
        
        # Break down by weakness type
        $neverSetPwd = $weakPasswords | Where-Object { $_.'Weakness Type' -match "Never Set" }
        $oldPasswords = $weakPasswords | Where-Object { $_.'Weakness Type' -match "Older Than 90 Days" }
        $noPasswordReq = $weakPasswords | Where-Object { $_.'Weakness Type' -match "Not Required" }
        
        if ($neverSetPwd) {
            Write-Critical "Users with passwords never set: $(@($neverSetPwd).Count)"
        }
        if ($oldPasswords) {
            Write-Critical "Users with passwords older than 90 days: $(@($oldPasswords).Count)"
        }
        if ($noPasswordReq) {
            Write-Critical "Users with no password required: $(@($noPasswordReq).Count)"
        }
    } else {
        Write-Host "No obvious password weaknesses found" -ForegroundColor $Colors.Success
    }
    # 14. AdminSDHolder Analysis
    Write-Banner "ADMINSDOLDER PROTECTED OBJECTS"
    $adminSDObjects = Get-AdminSDHolderObjects
    if ($adminSDObjects) {
        Get-FormattedTable -Data $adminSDObjects -Title "AdminSDHolder Protected Objects"
        
        # Check for suspicious AdminSDHolder objects
        $suspiciousAdmin = $adminSDObjects | Where-Object { 
            $_.'Object Type' -eq "user" -and $_.'Last Logon' -eq "Never" 
        }
        if ($suspiciousAdmin) {
            Write-Critical "Found AdminSDHolder protected users that never logged in!"
        }
    }

} catch {
    Write-Host "Critical error occurred: $($_.Exception.Message)" -ForegroundColor $Colors.Error
}


# Summary
Write-Banner "ENUMERATION COMPLETE"
Write-Host "Results saved to: $OutputFile" -ForegroundColor $Colors.Success
Write-Host "Completed at: $(Get-Date)" -ForegroundColor $Colors.Info

Write-SubHeader "KEY FINDINGS SUMMARY"
Write-Host "Review the output file for detailed results. Key areas to investigate:" -ForegroundColor $Colors.Info
Write-Host "  - Users with AdminCount=1 (privileged accounts)" -ForegroundColor $Colors.Info
Write-Host "  - Users with SPNs (Kerberoastable targets)" -ForegroundColor $Colors.Info  
Write-Host "  - Computers with unconstrained delegation (HIGH RISK)" -ForegroundColor $Colors.Info
Write-Host "  - Objects with constrained delegation" -ForegroundColor $Colors.Info
Write-Host "  - Dangerous ACL permissions (GenericAll, etc.)" -ForegroundColor $Colors.Info
Write-Host "  - Password policy weaknesses" -ForegroundColor $Colors.Info
Write-Host "  - Users with password weaknesses" -ForegroundColor $Colors.Info
Write-Host "  - Privileged group memberships" -ForegroundColor $Colors.Info
Write-Host "  - Suspicious UAC flags" -ForegroundColor $Colors.Info

# Optional: Open results file
$openFile = Read-Host "Open results file? (y/n)"
if ($openFile -eq 'y' -or $openFile -eq 'Y') {
    if (Test-Path $OutputFile) {
        Invoke-Item $OutputFile
    }
}