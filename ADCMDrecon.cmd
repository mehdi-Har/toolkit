@echo off
REM ================================================================
REM     Active Directory Enumeration Script - CMD Version
REM     For Educational/Lab Testing Purposes
REM     Uses only built-in Windows commands
REM ================================================================

setlocal enabledelayedexpansion

REM Set output file with timestamp
for /f "tokens=2 delims==" %%a in ('wmic OS Get localdatetime /value') do set "dt=%%a"
set "YY=%dt:~2,2%" & set "YYYY=%dt:~0,4%" & set "MM=%dt:~4,2%" & set "DD=%dt:~6,2%"
set "HH=%dt:~8,2%" & set "Min=%dt:~10,2%" & set "Sec=%dt:~12,2%"
set "datestamp=%YYYY%%MM%%DD%-%HH%%Min%%Sec%"
set "outputfile=CMD-AD-Enumeration-%datestamp%.txt"

echo ================================================================
echo     ACTIVE DIRECTORY ENUMERATION - CMD VERSION
echo ================================================================
echo Using only built-in Windows commands
echo Output will be saved to: %outputfile%
echo Started at: %date% %time%
echo ================================================================

REM Initialize output file
echo CMD-AD-Enumeration Results - %date% %time% > "%outputfile%"
echo ================================================================ >> "%outputfile%"

REM ================================================================
REM 1. DOMAIN INFORMATION
REM ================================================================
echo.
echo ================================================================
echo 1. DOMAIN INFORMATION
echo ================================================================
echo [+] Basic Domain Info:
echo Domain: %USERDOMAIN%
echo Logon Server: %LOGONSERVER%
echo Computer Name: %COMPUTERNAME%

echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 1. DOMAIN INFORMATION >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo Domain: %USERDOMAIN% >> "%outputfile%"
echo Logon Server: %LOGONSERVER% >> "%outputfile%"
echo Computer Name: %COMPUTERNAME% >> "%outputfile%"

echo [+] Detailed Domain Info:
wmic computersystem get domain,domainrole,manufacturer,model /format:list 2>nul
wmic computersystem get domain,domainrole,manufacturer,model /format:list >> "%outputfile%" 2>nul

echo [+] Domain Controllers:
nltest /dclist:%USERDOMAIN% 2>nul
echo Domain Controllers: >> "%outputfile%"
nltest /dclist:%USERDOMAIN% >> "%outputfile%" 2>nul

REM ================================================================
REM 2. CURRENT USER CONTEXT
REM ================================================================
echo.
echo ================================================================
echo 2. CURRENT USER CONTEXT
echo ================================================================
echo [+] Current User:
whoami
whoami >> "%outputfile%"

echo [+] User Privileges:
whoami /priv /fo table
echo User Privileges: >> "%outputfile%"
whoami /priv /fo table >> "%outputfile%"

echo [+] User Groups:
whoami /groups /fo table
echo User Groups: >> "%outputfile%"
whoami /groups /fo table >> "%outputfile%"

REM ================================================================
REM 3. DOMAIN USERS ENUMERATION
REM ================================================================
echo.
echo ================================================================
echo 3. DOMAIN USERS ENUMERATION
echo ================================================================
echo [+] Enumerating domain users (this may take a moment)...
net user /domain 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 3. DOMAIN USERS >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
net user /domain >> "%outputfile%" 2>nul

echo [+] Getting detailed user information...
for /f "skip=4 tokens=1" %%i in ('net user /domain 2^>nul') do (
    if not "%%i"=="The" if not "%%i"=="" (
        echo ---- User Details for %%i ----
        net user "%%i" /domain 2>nul | findstr /i "User\|Full\|Comment\|Last\|Logon\|Password\|Account"
        echo ---- User Details for %%i ---- >> "%outputfile%"
        net user "%%i" /domain >> "%outputfile%" 2>nul
        echo. >> "%outputfile%"
    )
)

REM ================================================================
REM 4. DOMAIN GROUPS ENUMERATION  
REM ================================================================
echo.
echo ================================================================
echo 4. DOMAIN GROUPS ENUMERATION
echo ================================================================
echo [+] Domain Groups:
net group /domain 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 4. DOMAIN GROUPS >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
net group /domain >> "%outputfile%" 2>nul

echo [+] Privileged Group Memberships:
echo ---- Domain Admins ----
net group "Domain Admins" /domain 2>nul
echo ---- Enterprise Admins ----  
net group "Enterprise Admins" /domain 2>nul
echo ---- Schema Admins ----
net group "Schema Admins" /domain 2>nul
echo ---- Administrators ----
net group "Administrators" /domain 2>nul
echo ---- Account Operators ----
net group "Account Operators" /domain 2>nul
echo ---- Backup Operators ----
net group "Backup Operators" /domain 2>nul
echo ---- Server Operators ----
net group "Server Operators" /domain 2>nul

echo PRIVILEGED GROUP MEMBERSHIPS: >> "%outputfile%"
echo ---- Domain Admins ---- >> "%outputfile%"
net group "Domain Admins" /domain >> "%outputfile%" 2>nul
echo ---- Enterprise Admins ---- >> "%outputfile%"
net group "Enterprise Admins" /domain >> "%outputfile%" 2>nul
echo ---- Schema Admins ---- >> "%outputfile%"
net group "Schema Admins" /domain >> "%outputfile%" 2>nul
echo ---- Administrators ---- >> "%outputfile%"
net group "Administrators" /domain >> "%outputfile%" 2>nul
echo ---- Account Operators ---- >> "%outputfile%"
net group "Account Operators" /domain >> "%outputfile%" 2>nul
echo ---- Backup Operators ---- >> "%outputfile%"
net group "Backup Operators" /domain >> "%outputfile%" 2>nul
echo ---- Server Operators ---- >> "%outputfile%"
net group "Server Operators" /domain >> "%outputfile%" 2>nul

REM ================================================================
REM 5. DOMAIN COMPUTERS
REM ================================================================
echo.
echo ================================================================
echo 5. DOMAIN COMPUTERS
echo ================================================================
echo [+] Domain Computers:
net view /domain 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 5. DOMAIN COMPUTERS >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
net view /domain >> "%outputfile%" 2>nul

echo [+] Detailed Computer Information:
wmic /node:"%USERDOMAIN%" computersystem list brief 2>nul
wmic /node:"%USERDOMAIN%" computersystem list brief >> "%outputfile%" 2>nul

REM ================================================================
REM 6. NETWORK SHARES DISCOVERY
REM ================================================================
echo.
echo ================================================================
echo 6. NETWORK SHARES DISCOVERY  
echo ================================================================
echo [+] Discovering network shares...
for /f "tokens=1" %%i in ('net view /domain 2^>nul ^| findstr "\\\\"') do (
    echo ---- Shares on %%i ----
    net view %%i 2>nul
    echo ---- Shares on %%i ---- >> "%outputfile%"
    net view %%i >> "%outputfile%" 2>nul
)

REM ================================================================
REM 7. TRUST RELATIONSHIPS
REM ================================================================
echo.
echo ================================================================
echo 7. TRUST RELATIONSHIPS
echo ================================================================
echo [+] Domain Trusts:
nltest /domain_trusts 2>nul
nltest /trusted_domains 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 7. TRUST RELATIONSHIPS >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
nltest /domain_trusts >> "%outputfile%" 2>nul
nltest /trusted_domains >> "%outputfile%" 2>nul

REM ================================================================
REM 8. PASSWORD POLICY ANALYSIS
REM ================================================================
echo.
echo ================================================================
echo 8. PASSWORD POLICY ANALYSIS
echo ================================================================
echo [+] Domain Password Policy:
net accounts /domain 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 8. PASSWORD POLICY >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
net accounts /domain >> "%outputfile%" 2>nul

echo [+] Local Password Policy:
net accounts 2>nul
echo Local Password Policy: >> "%outputfile%"
net accounts >> "%outputfile%" 2>nul

REM ================================================================
REM 9. SERVICE PRINCIPAL NAMES (SPNs)
REM ================================================================
echo.
echo ================================================================
echo 9. SERVICE PRINCIPAL NAMES (SPNs)
echo ================================================================
echo [+] Searching for SPNs (Kerberoastable targets)...
setspn -Q */* 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 9. SERVICE PRINCIPAL NAMES >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
setspn -Q */* >> "%outputfile%" 2>nul

echo [+] HTTP SPNs:
setspn -Q HTTP/* 2>nul
echo HTTP SPNs: >> "%outputfile%"
setspn -Q HTTP/* >> "%outputfile%" 2>nul

echo [+] MSSQL SPNs:
setspn -Q MSSQL/* 2>nul
echo MSSQL SPNs: >> "%outputfile%"
setspn -Q MSSQL/* >> "%outputfile%" 2>nul

REM ================================================================
REM 10. LDAP QUERIES (if dsquery available)
REM ================================================================
echo.
echo ================================================================
echo 10. LDAP QUERIES
echo ================================================================
echo [+] LDAP User Query:
dsquery user -limit 100 2>nul
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 10. LDAP QUERIES >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
dsquery user -limit 100 >> "%outputfile%" 2>nul

echo [+] LDAP Computer Query:
dsquery computer -limit 100 2>nul
dsquery computer -limit 100 >> "%outputfile%" 2>nul

echo [+] LDAP Group Query:
dsquery group -limit 100 2>nul
dsquery group -limit 100 >> "%outputfile%" 2>nul

REM ================================================================
REM 11. CREDENTIAL HUNTING
REM ================================================================
echo.
echo ================================================================
echo 11. CREDENTIAL HUNTING
echo ================================================================
echo [+] Checking for AutoLogon credentials:
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword 2>nul

echo CREDENTIAL HUNTING: >> "%outputfile%"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName >> "%outputfile%" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword >> "%outputfile%" 2>nul

echo [+] Searching for interesting files:
echo Searching for config files...
dir /s /b C:\*.config 2>nul | findstr -i password | more
dir /s /b C:\*.xml 2>nul | findstr -i password | more-10

REM ================================================================
REM 12. SYSTEM INFORMATION
REM ================================================================
echo.
echo ================================================================
echo 12. SYSTEM INFORMATION
echo ================================================================
echo [+] System Info:
systeminfo | findstr /i "Host\|OS\|System\|Domain"
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 12. SYSTEM INFORMATION >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
systeminfo >> "%outputfile%"

echo [+] Network Configuration:
ipconfig /all
echo Network Configuration: >> "%outputfile%"
ipconfig /all >> "%outputfile%"

REM ================================================================
REM 13. PROCESS AND SERVICES
REM ================================================================
echo.
echo ================================================================
echo 13. RUNNING PROCESSES AND SERVICES
echo ================================================================
echo [+] Running Processes:
tasklist /svc 2>nul | findstr -i "lsass\|winlogon\|csrss\|services\|spoolsv"
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo 13. RUNNING PROCESSES AND SERVICES >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
tasklist /svc >> "%outputfile%" 2>nul

echo [+] Interesting Services:
sc query type= service state= all | findstr -i "SERVICE_NAME\|DISPLAY_NAME" | findstr -i "sql\|iis\|apache\|ftp\|ssh"
sc query type= service state= all >> "%outputfile%" 2>&1

REM ================================================================
REM 14. EVENT LOG ANALYSIS
REM ================================================================
echo.
echo ================================================================
echo 14. EVENT LOG ANALYSIS
echo ================================================================
echo [+] Recent Security Events (Logons):
wevtutil qe Security /q:"*[System[EventID=4624]]" /f:text /c:5 2>nul | findstr -i "Account Name\|Logon Type\|Source Network"

echo [+] Failed Logon Attempts:
wevtutil qe Security /q:"*[System[EventID=4625]]" /f:text /c:5 2>nul | findstr -i "Account Name\|Failure Reason"

echo EVENT LOG ANALYSIS: >> "%outputfile%"
wevtutil qe Security /q:"*[System[EventID=4624]]" /f:text /c:10 >> "%outputfile%" 2>nul
wevtutil qe Security /q:"*[System[EventID=4625]]" /f:text /c:10 >> "%outputfile%" 2>nul

REM ================================================================
REM 15. NETWORK ENUMERATION
REM ================================================================
echo.
echo ================================================================
echo 15. NETWORK ENUMERATION
echo ================================================================
echo [+] Network Connections:
netstat -an | findstr :445
netstat -an | findstr :139
netstat -an | findstr :389
netstat -an | findstr :88

echo [+] ARP Table:
arp -a

echo NETWORK ENUMERATION: >> "%outputfile%"
netstat -an >> "%outputfile%"
echo ARP Table: >> "%outputfile%"
arp -a >> "%outputfile%"

REM ================================================================
REM ENUMERATION COMPLETE
REM ================================================================
echo.
echo ================================================================
echo ENUMERATION COMPLETE
echo ================================================================
echo Results saved to: %outputfile%
echo Completed at: %date% %time%
echo.
echo KEY AREAS TO INVESTIGATE:
echo   - Domain Admin group members
echo   - Users with SPNs (Kerberoastable targets)
echo   - Password policy weaknesses  
echo   - Network shares and permissions
echo   - Service accounts and SPNs
echo   - Trust relationships
echo   - AutoLogon credentials
echo   - Privileged group memberships
echo ================================================================

REM Final summary to output file
echo. >> "%outputfile%"
echo ================================================================ >> "%outputfile%"
echo ENUMERATION COMPLETED AT: %date% %time% >> "%outputfile%"
echo ================================================================ >> "%outputfile%"


echo.
pause