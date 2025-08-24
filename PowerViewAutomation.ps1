# PowerView Active Directory Enumeration Script - Enhanced Version
# For Educational/Lab Testing Purposes
# Requires PowerView to be loaded first
# Author: Mehdi 
# Date: $(Get-Date)

param(
    [string]$OutputFile = "PowerView-Enumeration-Results.txt",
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
    
    if ($Data) {
        Write-SubHeader $Title
        $FormattedData = $Data | Format-Table -AutoSize | Out-String
        Write-Results $FormattedData
    } else {
        Write-Host "No data found for $Title" -ForegroundColor $Colors.Warning
    }
}

function Test-PowerViewLoaded {
    $PowerViewCommands = @('Get-Domain', 'Get-DomainUser', 'Get-DomainComputer', 'Get-DomainController')
    $LoadedCommands = 0
    
    foreach ($Command in $PowerViewCommands) {
        if (Get-Command $Command -ErrorAction SilentlyContinue) {
            $LoadedCommands++
        }
    }
    
    if ($LoadedCommands -eq $PowerViewCommands.Count) {
        return $true
    } else {
        Write-Host "PowerView not fully loaded. Please run: Import-Module .\PowerView.ps1" -ForegroundColor $Colors.Error
        return $false
    }
}

# Initialize
Write-Banner "Enhanced PowerView Active Directory Enumeration Script"
Write-Host "Output will be saved to: $OutputFile" -ForegroundColor $Colors.Info
Write-Host "Started at: $(Get-Date)" -ForegroundColor $Colors.Info

# Clear previous results
if (Test-Path $OutputFile) { Remove-Item $OutputFile -Force }
$separator = "=" * 80
Add-Content -Path $OutputFile -Value "PowerView Enhanced Enumeration Results - $(Get-Date)"
Add-Content -Path $OutputFile -Value $separator

if (-not (Test-PowerViewLoaded)) {
    Write-Host "PowerView commands not available. Exiting." -ForegroundColor $Colors.Error
    exit 1
}

try {
    # 1. Domain Information
    Write-Banner "DOMAIN INFORMATION"
    
    try {
        $Domain = Get-Domain
        $DomainInfo = [PSCustomObject]@{
            'Domain Name' = $Domain.Name
            'Forest' = $Domain.Forest
            'Domain SID' = $Domain.DomainSID
            'PDC Emulator' = $Domain.PdcRoleOwner
        }
        Get-FormattedTable -Data $DomainInfo -Title "Domain Details"
    } catch {
        Write-Host "Could not retrieve domain information: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 2. Domain Controllers
    Write-Banner "DOMAIN CONTROLLERS"
    
    try {
        $DCs = Get-DomainController | Select-Object Name, IPAddress, OSVersion, Roles
        Get-FormattedTable -Data $DCs -Title "Domain Controllers"
    } catch {
        Write-Host "Could not enumerate domain controllers: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 3. Domain Users
    Write-Banner "DOMAIN USERS"
    
    try {
        $Users = Get-DomainUser | Select-Object samaccountname, name, description, lastlogon, pwdlastset, admincount | 
                 Sort-Object samaccountname
        Get-FormattedTable -Data $Users -Title "Domain Users"
        
        # Admin users
        Write-SubHeader "Users with AdminCount=1"
        $AdminUsers = Get-DomainUser -AdminCount | Select-Object samaccountname, name, description, lastlogon
        Get-FormattedTable -Data $AdminUsers -Title "Privileged Users (AdminCount=1)"
        
        # Domain Admins
        $DomainAdmins = Get-DomainGroupMember -Identity "Domain Admins" | Select-Object MemberName, MemberSID, MemberDN, MemberObjectClass
        Get-FormattedTable -Data $DomainAdmins -Title "Domain Administrators"
        
    } catch {
        Write-Host "Could not enumerate users: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }
    # Advanced User Attribute Analysis
    Write-SubHeader "Users with Specific Security Attributes"
    $UserNoPassReq = Get-DomainUser -UACFilter PASSWD_NOTREQD | Select-Object samaccountname, name, description, lastlogon, useraccountcontrol
    if($UserNoPassReq){
        Write-Critical "Found users with PASSWD_NOTREQD flag - weak password policy!"
        Get-FormattedTable -Data $UserNoPassReq -Title "Users with Password Not Required"

    }
    # Users allowed for delegation
    $DelegationUsers = Get-DomainUser -AllowDelegation | Select-Object samaccountname, name, description, lastlogon, useraccountcontrol
    if($DelegationUsers){
        Write-Critical "Found users allowed for delegation - potential security risk!"
        Get-FormattedTable -Data $DelegationUsers -Title "Found users allowed for delegation - potential security risk!"

    }
    # Users with passwords that don't expire
    $NoExpireUsers = Get-DomainUser -UACFilter DONT_EXPIRE_PASSWORD | Select-Object samaccountname, name, description, lastlogon, pwdlastset
    Get-FormattedTable -Data $NoExpireUsers -Title "Users with Non-Expiring Passwords"
    # 4. Domain Groups
    Write-Banner "DOMAIN GROUPS"
    
    try {
        $Groups = Get-DomainGroup | Select-Object samaccountname, name, description, membercount | Sort-Object samaccountname
        Get-FormattedTable -Data $Groups -Title "Domain Groups"
        
        # Privileged groups
        $PrivGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators", "Print Operators")
        foreach ($Group in $PrivGroups) {
            try {
                $Members = Get-DomainGroupMember -Identity $Group -ErrorAction SilentlyContinue
                if ($Members) {
                    # Get more detailed information for each member
                    $DetailedMembers = $Members | ForEach-Object {
                        $MemberInfo = Get-DomainObject -Identity $_.MemberName -Properties distinguishedname,objectclass,samaccountname -ErrorAction SilentlyContinue
                        [PSCustomObject]@{
                            'Member Name' = $_.MemberName
                            'Member SID' = $_.MemberSID
                            'Distinguished Name' = if ($MemberInfo) { $MemberInfo.distinguishedname } else { $_.MemberDN }
                            'Object Class' = if ($MemberInfo) { $MemberInfo.objectclass -join "," } else { $_.MemberObjectClass }
                            'SAM Account' = if ($MemberInfo) { $MemberInfo.samaccountname } else { $_.MemberName }
                        }
                    }
                    Get-FormattedTable -Data $DetailedMembers -Title "Members of $Group"
                }
            } catch {
                Write-Host "Could not enumerate $Group members" -ForegroundColor $Colors.Warning
            }
        }
    } catch {
        Write-Host "Could not enumerate groups: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 5. Domain Computers
    Write-Banner "DOMAIN COMPUTERS"
    
    try {
        $Computers = Get-DomainComputer | Select-Object samaccountname, name, operatingsystem, operatingsystemversion, lastlogon | 
                     Sort-Object samaccountname
        Get-FormattedTable -Data $Computers -Title "Domain Computers"
        
        # Server computers
        $Servers = Get-DomainComputer -OperatingSystem "*Server*" | Select-Object samaccountname, name, operatingsystem, lastlogon
        Get-FormattedTable -Data $Servers -Title "Server Computers"
        
    } catch {
        Write-Host "Could not enumerate computers: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 6. Organizational Units
    Write-Banner "ORGANIZATIONAL UNITS"
    
    try {
        $OUs = Get-DomainOU | Select-Object Name, DistinguishedName | Sort-Object Name
        Get-FormattedTable -Data $OUs -Title "Organizational Units"
    } catch {
        Write-Host "Could not enumerate OUs: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 7. Group Policies
    Write-Banner "GROUP POLICIES"
    
    try {
        $GPOs = Get-DomainGPO | Select-Object DisplayName, Name, CreatedTime, ModifiedTime | Sort-Object DisplayName
        Get-FormattedTable -Data $GPOs -Title "Group Policy Objects"
    } catch {
        Write-Host "Could not enumerate Group Policies: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 8. Domain Trusts
    Write-Banner "DOMAIN TRUSTS"
    
    try {
        $Trusts = Get-DomainTrust | Select-Object SourceName, TargetName, TrustType, TrustDirection
        Get-FormattedTable -Data $Trusts -Title "Domain Trusts"
        
        # Trust mapping
        Write-SubHeader "Trust Mapping"
        $TrustMapping = Get-DomainTrustMapping
        Get-FormattedTable -Data $TrustMapping -Title "Complete Trust Mapping"
    } catch {
        Write-Host "Could not enumerate trusts: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 9. Network Shares
    Write-Banner "NETWORK SHARES"
    
    try {
        $Shares = Find-DomainShare | Select-Object Name, Type, Remark, ComputerName | Sort-Object ComputerName
        Get-FormattedTable -Data $Shares -Title "Domain Shares"
        
        # NEW: Custom Keyword Share Crawler
        Write-SubHeader "Suspicious Share Detection"
        $Keywords = @("password", "secret", "creds", "confidential", "admin", "backup", "finance", "hr", "sensitive")
        $SuspiciousShares = @()
        
        foreach ($Share in (Find-DomainShare -CheckShareAccess)) {
            foreach ($Word in $Keywords) {
                if ($Share.Remark -match $Word -or $Share.Name -match $Word) {
                    $SuspiciousShares += [PSCustomObject]@{
                        'Share Name' = $Share.Name
                        'Computer' = $Share.ComputerName
                        'Remark' = $Share.Remark
                        'Matched Keyword' = $Word
                        'Share Type' = $Share.Type
                    }
                    Write-Critical "Suspicious share found: $($Share.Name) on $($Share.ComputerName) → matched keyword '$Word'"
                }
            }
        }
        
        if ($SuspiciousShares) {
            Get-FormattedTable -Data $SuspiciousShares -Title "Shares with Suspicious Keywords"
        } else {
            Write-Host "No suspicious shares detected based on keywords" -ForegroundColor $Colors.Info
        }
        
    } catch {
        Write-Host "Could not enumerate shares: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 10. Interesting ACLs
    Write-Banner "INTERESTING ACLs"
    
    try {
        Write-Host "Searching for interesting ACLs (this may take a while)..." -ForegroundColor $Colors.Info
        $InterestingACLs = Find-InterestingDomainAcl -ResolveGUIDs | 
            Select-Object ObjectDN, ActiveDirectoryRights, SecurityIdentifier, IdentityReferenceName, ObjectAceType |
            Where-Object {$_.IdentityReferenceName -notmatch "^S-1-" -and $_.IdentityReferenceName -ne $null}
        
        if ($InterestingACLs) {
            # Format for better readability
            $FormattedACLs = $InterestingACLs | ForEach-Object {
                [PSCustomObject]@{
                    'Target Object' = ($_.ObjectDN -split ',')[0] -replace 'CN=|DC=',''
                    'Full Target DN' = $_.ObjectDN
                    'Permission' = $_.ActiveDirectoryRights
                    'Granted To' = $_.IdentityReferenceName
                    'Permission Type' = $_.ObjectAceType
                    'Security ID' = $_.SecurityIdentifier
                }
            }
            
            Get-FormattedTable -Data $FormattedACLs -Title "Interesting ACLs - Detailed View"
            
            # Also show a summary of critical permissions
            Write-SubHeader "Critical Permissions Summary"
            $CriticalPerms = $InterestingACLs | Where-Object {
                $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|WriteProperty|ExtendedRight" -or
                $_.ObjectAceType -match "ms-DS-MachineAccountQuota|User-Force-Change-Password|DS-Replication-Get-Changes"
            }
            
            if ($CriticalPerms) {
                $CriticalSummary = $CriticalPerms | ForEach-Object {
                    [PSCustomObject]@{
                        'Target' = ($_.ObjectDN -split ',')[0] -replace 'CN=|DC=',''
                        'Granted To' = $_.IdentityReferenceName
                        'Permission' = $_.ActiveDirectoryRights
                        'Specific Right' = $_.ObjectAceType
                    }
                }
                Get-FormattedTable -Data $CriticalSummary -Title "Critical Permissions Found"
            }
        } else {
            Write-Host "No interesting ACLs found or all ACLs are from system accounts" -ForegroundColor $Colors.Warning
        }
    } catch {
        Write-Host "Could not enumerate interesting ACLs: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # NEW: 11. DCSync Rights Detection
    Write-Banner "DCSYNC RIGHTS DETECTION"
    
    try {
        Write-Host "Checking for DCSync rights (high-risk permission)..." -ForegroundColor $Colors.Info
        $DCSyncUsers = Get-ObjectAcl -SamAccountName "Domain Controllers" -ResolveGUIDs | 
            Where-Object { 
                $_.ObjectAceType -match "Replication-Get-Changes|Replication-Get-Changes-All" -and 
                $_.ActiveDirectoryRights -match "ExtendedRight" 
            } | 
            Select-Object IdentityReferenceName, ActiveDirectoryRights, ObjectAceType
        
        if ($DCSyncUsers) {
            Write-Critical "DCSync rights detected! These accounts can dump all domain credentials:"
            Get-FormattedTable -Data $DCSyncUsers -Title "Users with DCSync Rights"
        } else {
            Write-Host "No suspicious DCSync rights found" -ForegroundColor $Colors.Success
        }
    } catch {
        Write-Host "Could not check DCSync rights: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 12. User Hunting
    Write-Banner "USER HUNTING"
    
    try {
        Write-Host "Searching for local admin access..." -ForegroundColor $Colors.Info
        $LocalAdminAccess = Find-LocalAdminAccess | Select-Object ComputerName
        Get-FormattedTable -Data $LocalAdminAccess -Title "Local Admin Access"
    } catch {
        Write-Host "Could not perform local admin access check: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    try {
        Write-Host "Searching for domain user locations..." -ForegroundColor $Colors.Info
        $UserLocations = Find-DomainUserLocation | Select-Object UserName, ComputerName, SessionFrom, LocalAdmin
        Get-FormattedTable -Data $UserLocations -Title "Domain User Locations"
    } catch {
        Write-Host "Could not perform user location hunting: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # 13. Service Principal Names (Enhanced)
    try {
    # Get all users with SPNs first
    Write-Host "Enumerating all users with SPNs..." -ForegroundColor $Colors.Info
    $AllSPNUsers = Get-DomainUser -SPN | Select-Object samaccountname, name, serviceprincipalname, lastlogon, admincount, memberof
    
    if ($AllSPNUsers) {
        Write-Host "Found $($AllSPNUsers.Count) users with SPNs" -ForegroundColor $Colors.Success
        Get-FormattedTable -Data $AllSPNUsers -Title "All Users with SPNs (Kerberoastable)"
        
        # Enhanced High-Value Target Detection
        Write-SubHeader "High-Value Kerberoastable Targets Analysis"
        
        # Method 1: Check AdminCount = 1
        $AdminCountTargets = $AllSPNUsers | Where-Object { $_.admincount -eq 1 }
        
        # Method 2: Check for privileged group membership
        $PrivilegedGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators")
        $GroupMemberTargets = @()
        
        foreach ($User in $AllSPNUsers) {
            if ($User.memberof) {
                foreach ($Group in $PrivilegedGroups) {
                    if ($User.memberof -match $Group) {
                        $GroupMemberTargets += $User
                        break
                    }
                }
            }
        }
        
        # Method 3: Check for users with "admin" in name/samaccountname
        $AdminNameTargets = $AllSPNUsers | Where-Object { 
            $_.samaccountname -match "admin|svc.*admin|service.*admin" -or 
            $_.name -match "admin|service.*admin"
        }
        
        # Combine all high-value targets
        $HighValueTargets = @()
        $HighValueTargets += $AdminCountTargets
        $HighValueTargets += $GroupMemberTargets
        $HighValueTargets += $AdminNameTargets
        
        # Remove duplicates
        $HighValueTargets = $HighValueTargets | Sort-Object samaccountname | Get-Unique -AsString
        
        if ($HighValueTargets) {
            Write-Critical "Found $($HighValueTargets.Count) high-value Kerberoastable targets!"
            
            # Create detailed output for high-value targets
            $DetailedTargets = $HighValueTargets | ForEach-Object {
                $reason = @()
                if ($_.admincount -eq 1) { $reason += "AdminCount=1" }
                if ($_.memberof -match ($PrivilegedGroups -join "|")) { $reason += "Privileged Group Member" }
                if ($_.samaccountname -match "admin|svc.*admin|service.*admin") { $reason += "Admin in Name" }
                
                [PSCustomObject]@{
                    'Account' = $_.samaccountname
                    'Display Name' = $_.name
                    'SPN' = $_.serviceprincipalname
                    'Last Logon' = $_.lastlogon
                    'AdminCount' = $_.admincount
                    'Risk Reason' = $reason -join ", "
                }
            }
            
            Get-FormattedTable -Data $DetailedTargets -Title "High-Value Kerberoastable Targets - DETAILED"
            
            # Generate Kerberoasting commands
            Write-SubHeader "Kerberoasting Commands"
            Write-Host "Use these commands to perform Kerberoasting:" -ForegroundColor $Colors.Info
            Write-Host ""
            
            foreach ($Target in $HighValueTargets) {
                $kerbCmd = "Get-DomainSPNTicket -SPN '$($Target.serviceprincipalname)' -OutputFormat HashCat"
                Write-Host $kerbCmd -ForegroundColor $Colors.Warning
                Add-Content -Path $OutputFile -Value "Kerberoasting Command: $kerbCmd"
            }
            
        } else {
            Write-Host "No high-value Kerberoastable targets found using enhanced detection" -ForegroundColor $Colors.Info
        }
        
        # Additional SPN Analysis
        Write-SubHeader "SPN Analysis by Service Type"
        $SPNByType = $AllSPNUsers | ForEach-Object {
            $spnServices = $_.serviceprincipalname -split "," | ForEach-Object {
                ($_ -split "/")[0]
            }
            foreach ($service in $spnServices) {
                [PSCustomObject]@{
                    'Service Type' = $service
                    'Account' = $_.samaccountname
                    'Full SPN' = $_.serviceprincipalname
                }
            }
        } | Group-Object 'Service Type' | Sort-Object Count -Descending
        
        $SPNSummary = $SPNByType | ForEach-Object {
            [PSCustomObject]@{
                'Service Type' = $_.Name
                'Count' = $_.Count
                'Accounts' = ($_.Group | Select-Object -ExpandProperty Account) -join ", "
            }
        }
        
        Get-FormattedTable -Data $SPNSummary -Title "SPN Services Summary"
        
    } else {
        Write-Host "No users with SPNs found in the domain" -ForegroundColor $Colors.Warning
        Write-Host "This could indicate:" -ForegroundColor $Colors.Info
        Write-Host "  - No service accounts configured with SPNs" -ForegroundColor $Colors.Info
        Write-Host "  - Insufficient permissions to enumerate SPNs" -ForegroundColor $Colors.Info
        Write-Host "  - Domain is very small/basic setup" -ForegroundColor $Colors.Info
    }
    
} catch {
    Write-Host "Could not enumerate SPNs: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    Write-Host "Try running with elevated privileges or check PowerView is properly loaded" -ForegroundColor $Colors.Warning
}

    # 14. Unconstrained Delegation
    Write-Banner "DELEGATION ANALYSIS"
    
    try {
        $UnconstrainedDelegation = Get-DomainComputer -Unconstrained | Select-Object samaccountname, name, operatingsystem
        Get-FormattedTable -Data $UnconstrainedDelegation -Title "Computers with Unconstrained Delegation"
        
        $ConstrainedDelegation = Get-DomainUser -TrustedToAuth | Select-Object samaccountname, name, msds-allowedtodelegateto
        Get-FormattedTable -Data $ConstrainedDelegation -Title "Users with Constrained Delegation"
    } catch {
        Write-Host "Could not enumerate delegation settings: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # NEW: 15. GPO Delegation / Ownership Abuse
    Write-Banner "GPO SECURITY ANALYSIS"
    
    try {
        Write-Host "Analyzing GPO permissions for potential abuse..." -ForegroundColor $Colors.Info
        $GPOs = Get-DomainGPO
        $SuspiciousGPOACLs = @()
        
        foreach ($GPO in $GPOs) {
            try {
                $GPOACLs = Get-DomainObjectAcl -DistinguishedName $GPO.DistinguishedName -ResolveGUIDs | 
                    Where-Object { 
                        $_.ActiveDirectoryRights -match "WriteDACL|WriteOwner|GenericAll" -and 
                        $_.IdentityReferenceName -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators" 
                    }
                
                if ($GPOACLs) {
                    foreach ($ACL in $GPOACLs) {
                        $SuspiciousGPOACLs += [PSCustomObject]@{
                            'GPO Name' = $GPO.DisplayName
                            'GPO DN' = $GPO.DistinguishedName
                            'Principal' = $ACL.IdentityReferenceName
                            'Permission' = $ACL.ActiveDirectoryRights
                            'Object Type' = $ACL.ObjectAceType
                        }
                    }
                    Write-Critical "Suspicious GPO permissions found on: $($GPO.DisplayName)"
                }
            } catch {
                Write-Host "Could not analyze GPO: $($GPO.DisplayName)" -ForegroundColor $Colors.Warning
            }
        }
        
        if ($SuspiciousGPOACLs) {
            Get-FormattedTable -Data $SuspiciousGPOACLs -Title "Suspicious GPO Permissions"
        } else {
            Write-Host "No suspicious GPO permissions found" -ForegroundColor $Colors.Success
        }
    } catch {
        Write-Host "Could not analyze GPO permissions: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

    # NEW: 16. Additional High-Value Targets
    Write-Banner "ADDITIONAL HIGH-VALUE TARGETS"
    
    try {
        # LAPS Analysis
        Write-SubHeader "LAPS Analysis"
        $LAPSComputers = Get-DomainComputer -Properties ms-mcs-admpwdexpirationtime | 
            Where-Object { $_."ms-mcs-admpwdexpirationtime" -ne $null } | 
            Select-Object samaccountname, name, ms-mcs-admpwdexpirationtime
        
        if ($LAPSComputers) {
            Get-FormattedTable -Data $LAPSComputers -Title "LAPS Enabled Computers"
        } else {
            Write-Host "No LAPS enabled computers found" -ForegroundColor $Colors.Info
        }
        
        # Pre-Windows 2000 Compatible Access
        Write-SubHeader "Pre-Windows 2000 Compatible Access Group"
        $PreW2KMembers = Get-DomainGroupMember -Identity "Pre-Windows 2000 Compatible Access" -ErrorAction SilentlyContinue
        if ($PreW2KMembers) {
            Get-FormattedTable -Data $PreW2KMembers -Title "Pre-Windows 2000 Compatible Access Members"
        }
        
        # Protected Users Group
        Write-SubHeader "Protected Users Group"
        $ProtectedUsers = Get-DomainGroupMember -Identity "Protected Users" -ErrorAction SilentlyContinue
        if ($ProtectedUsers) {
            Get-FormattedTable -Data $ProtectedUsers -Title "Protected Users Group Members"
        } else {
            Write-Host "No Protected Users group found or empty" -ForegroundColor $Colors.Warning
        }
        
    } catch {
        Write-Host "Could not enumerate additional targets: $($_.Exception.Message)" -ForegroundColor $Colors.Error
    }

} catch {
    Write-Host "Critical error occurred: $($_.Exception.Message)" -ForegroundColor $Colors.Error
}

# Summary
Write-Banner "ENUMERATION COMPLETE"
Write-Host "Results saved to: $OutputFile" -ForegroundColor $Colors.Success
Write-Host "Completed at: $(Get-Date)" -ForegroundColor $Colors.Info

# Generate quick summary of critical findings
Write-SubHeader "CRITICAL FINDINGS SUMMARY"
$CriticalFindings = @()

# You can expand this section based on what was found
Write-Host "Review the output file for detailed results and look for items marked as 'CRITICAL'" -ForegroundColor $Colors.Warning
Write-Host "Pay special attention to:" -ForegroundColor $Colors.Info
Write-Host "  - DCSync rights" -ForegroundColor $Colors.Info
Write-Host "  - Kerberoastable privileged accounts" -ForegroundColor $Colors.Info
Write-Host "  - Suspicious GPO permissions" -ForegroundColor $Colors.Info
Write-Host "  - Shares with sensitive keywords" -ForegroundColor $Colors.Info
Write-Host "  - Unconstrained delegation" -ForegroundColor $Colors.Info

# Optional: Open results file
$OpenFile = Read-Host "Open results file? (y/n)"
if ($OpenFile -eq 'y' -or $OpenFile -eq 'Y') {
    if (Test-Path $OutputFile) {
        Invoke-Item $OutputFile
    }
}