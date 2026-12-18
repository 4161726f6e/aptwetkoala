/* ============ Evasion variants and rule robustness ============
   Each packaged rule is tested against one textbook attack form (EVT tp). VAR lists other forms of the same attack:
   the same behaviour done a different way, as a fake log event. A rule's robustness is how many of those forms it
   still catches, counted only over the forms an actor of the scenario's sophistication would use (ms <= tier).
   VAR[id] entries:
     c       variant class (key of VAR_CLASS)
     ms      minimum actor sophistication (2-5, same scale as plan steps)
     why     what changed, in a few words
     ref     public source for the technique
     caught  expected result of the packaged Sigma rule (CI asserts it with pySigma, tools/test/sigma_events.py)
     hard    expected result of the hardened Sigma rule, for rules in HARD
     ev      fields that differ from the rule's match event (EVT[id].tp[0]); same placeholders as EVT
   Variants are already-public techniques written as log events, not runnable payloads. They have not yet been
   replayed on a Windows lab host, so each form says "not yet lab-run" until that is done.
   Scores are for the Sigma rule; KQL and SPL may catch different forms. Coverage figures do not use them yet. */
const VAR_CLASS={
  rename:{nm:"Renamed binary",fix:"Match OriginalFileName or a hash as well as the file name (Sysmon event 1 has it; Security 4688 does not)."},
  relocate:{nm:"Another folder",fix:"Don't depend on the folder the tool runs from."},
  shorthand:{nm:"Switch shorthand",fix:"Match the stem of the switch, or use a regex."},
  arg_insertion:{nm:"Inserted characters",fix:"Use a regex, or normalise the command line before matching."},
  whitespace:{nm:"Other whitespace",fix:"Match whitespace with \\s in a regex instead of literal spaces."},
  alt_syntax:{nm:"Equivalent syntax",fix:"Detect what the command asks for, not one way of writing it."},
  alt_args:{nm:"Other arguments",fix:"Add a selection for the second form of the command."},
  alt_tool:{nm:"Another tool",fix:"Add a selection per tool, or detect a lower-level event they all cause."},
  wrapper:{nm:"Wrapper",fix:"Keep cmd and PowerShell in the child list."},
  alt_parent:{nm:"Another parent",fix:"Widen the parent list to the servers you run."},
  filter_abuse:{nm:"Hides in a filtered place",fix:"Filter named images or signers, not whole folders."}
};
const VAR={
 "T1087.002":[
  {c:"rename",ms:2,why:"AdFind renamed; same arguments",ref:"https://attack.mitre.org/software/S0552",caught:true,ev:{"Image": "C:\\ProgramData\\af.exe", "OriginalFileName": "AdFind.exe"}},
  {c:"alt_syntax",ms:3,why:"Equivalent LDAP filter",ref:"https://attack.mitre.org/software/S0552",caught:false,ev:{"CommandLine": "AdFind.exe -f \"(objectClass=computer)\" -csv name operatingSystem"}},
  {c:"alt_syntax",ms:3,why:"AdFind built-in shortcut",ref:"https://attack.mitre.org/software/S0552",caught:false,ev:{"CommandLine": "AdFind.exe -sc computers_active -csv name operatingSystem"}},
  {c:"arg_insertion",ms:4,why:"Quote insertion (CommandLineToArgvW strips quotes)",ref:"https://github.com/wietze/windows-command-line-obfuscation",caught:false,ev:{"CommandLine": "AdFind.exe -f objectcategory=comp\"uter\" -csv name"}},
  {c:"shorthand",ms:2,why:"Net accepts /dom for /domain",ref:"https://attack.mitre.org/techniques/T1087/002/",caught:false,ev:{"Image": "C:\\Windows\\System32\\net1.exe", "CommandLine": "net1.exe group \"domain admins\" /dom"}},
  {c:"alt_tool",ms:3,why:"Dsquery (RSAT)",ref:"https://attack.mitre.org/techniques/T1087/002/",caught:false,ev:{"Image": "C:\\Windows\\System32\\dsquery.exe", "CommandLine": "dsquery.exe computer -limit 0"}},
  {c:"alt_tool",ms:2,why:"AD PowerShell module",ref:"https://attack.mitre.org/techniques/T1087/002/",caught:false,ev:{"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Get-ADComputer -Filter * -Properties operatingSystem"}}],
 "T1219":[
  {c:"relocate",ms:2,why:"Same binary, other folder",ref:"https://www.cisa.gov/ncas/alerts/aa23-025a",caught:true,hard:true,ev:{"Image": "C:\\ProgramData\\AnyDesk\\AnyDesk.exe", "CommandLine": "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --start-with-win --silent"}},
  {c:"rename",ms:3,why:"Renamed portable AnyDesk",ref:"https://www.cisa.gov/ncas/alerts/aa23-025a",caught:false,hard:true,ev:{"Image": "C:\\ProgramData\\ad\\RuntimeBroker.exe", "OriginalFileName": "AnyDesk.exe", "CommandLine": "\"C:\\ProgramData\\ad\\RuntimeBroker.exe\" --start-with-win --silent"}},
  {c:"alt_tool",ms:2,why:"NetSupport Manager client",ref:"https://www.cisa.gov/ncas/alerts/aa23-025a",caught:false,hard:true,ev:{"Image": "C:\\ProgramData\\NetSupport\\client32.exe", "CommandLine": "C:\\ProgramData\\NetSupport\\client32.exe"}},
  {c:"alt_tool",ms:2,why:"MeshCentral agent",ref:"https://www.cisa.gov/ncas/alerts/aa23-025a",caught:false,hard:true,ev:{"Image": "C:\\Program Files\\Mesh Agent\\MeshAgent.exe", "CommandLine": "\"C:\\Program Files\\Mesh Agent\\MeshAgent.exe\""}},
  {c:"alt_tool",ms:2,why:"TeamViewer QuickSupport",ref:"https://www.cisa.gov/ncas/alerts/aa23-025a",caught:false,hard:true,ev:{"Image": "C:\\Users\\{U}\\Downloads\\TeamViewerQS.exe", "CommandLine": "\"C:\\Users\\{U}\\Downloads\\TeamViewerQS.exe\""}},
  {c:"filter_abuse",ms:4,why:"Dropped into the allow-listed folder (needs admin)",ref:"https://attack.mitre.org/techniques/T1219/",caught:false,hard:false,ev:{"Image": "C:\\Program Files\\Sanctioned\\AnyDesk\\AnyDesk.exe", "CommandLine": "\"C:\\Program Files\\Sanctioned\\AnyDesk\\AnyDesk.exe\" --start-with-win --silent"}}],
 "T1560.001":[
  {c:"alt_tool",ms:2,why:"RAR with header encryption",ref:"https://attack.mitre.org/techniques/T1560/001/",caught:true,ev:{"Image": "C:\\Program Files\\WinRAR\\Rar.exe", "CommandLine": "rar.exe a -hpTr41ning C:\\ProgramData\\out\\src.rar \\\\{H}-FS-01\\Engineering"}},
  {c:"relocate",ms:2,why:"Standalone 7za",ref:"https://attack.mitre.org/techniques/T1560/001/",caught:true,ev:{"Image": "C:\\ProgramData\\7za.exe", "CommandLine": "7za.exe a -pTr41ning C:\\ProgramData\\out\\src.7z \\\\{H}-FS-01\\Engineering"}},
  {c:"rename",ms:3,why:"Renamed 7za",ref:"https://attack.mitre.org/techniques/T1560/001/",caught:false,ev:{"Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "7za.exe", "CommandLine": "svc.exe a -pTr41ning C:\\ProgramData\\out\\src.7z \\\\{H}-FS-01\\Engineering"}},
  {c:"arg_insertion",ms:3,why:"Switch wrapped in quotes",ref:"https://github.com/wietze/windows-command-line-obfuscation",caught:false,ev:{"CommandLine": "7z.exe a -tzip \"-pTr41ning\" -mhe=on C:\\ProgramData\\out\\src.zip \\\\{H}-FS-01\\Engineering"}},
  {c:"whitespace",ms:4,why:"Tabs instead of spaces",ref:"https://github.com/wietze/windows-command-line-obfuscation",caught:false,ev:{"CommandLine": "7z.exe\ta\t-tzip\t-pTr41ning\t-mhe=on\tC:\\ProgramData\\out\\src.zip\t\\\\{H}-FS-01\\Engineering"}}],
 "T1003.001":[
  {c:"alt_args",ms:2,why:"Mimikatz-style minimal mask",ref:"https://attack.mitre.org/techniques/T1003/001/",caught:true,hard:true,ev:{"GrantedAccess": "0x1010"}},
  {c:"relocate",ms:2,why:"Dumper run from Windows\\Temp",ref:"https://attack.mitre.org/techniques/T1003/001/",caught:true,hard:true,ev:{"SourceImage": "C:\\Windows\\Temp\\pd64.exe"}},
  {c:"filter_abuse",ms:2,why:"Comsvcs.dll MiniDump via rundll32 (LOLBAS)",ref:"https://research.splunk.com/endpoint/76bb9e35-f314-4c3d-a385-83c72a13ce4e/",caught:false,hard:true,ev:{"SourceImage": "C:\\Windows\\System32\\rundll32.exe", "GrantedAccess": "0x1fffff"}},
  {c:"filter_abuse",ms:2,why:"Signed ProcDump under Program Files",ref:"https://attack.mitre.org/techniques/T1003/001/",caught:false,hard:true,ev:{"SourceImage": "C:\\Program Files\\Sysinternals\\procdump64.exe", "GrantedAccess": "0x1fffff"}},
  {c:"alt_args",ms:3,why:"Another read-capable mask",ref:"https://attack.mitre.org/techniques/T1003/001/",caught:false,hard:true,ev:{"GrantedAccess": "0x143a"}},
  {c:"filter_abuse",ms:4,why:"Silent-process-exit dump through WerFault",ref:"https://attack.mitre.org/techniques/T1003/001/",caught:false,hard:true,ev:{"SourceImage": "C:\\Windows\\System32\\WerFault.exe", "GrantedAccess": "0x1fffff"}}],
 "T1490":[
  {c:"alt_tool",ms:2,why:"WMIC",ref:"https://attack.mitre.org/techniques/T1490/",caught:true,ev:{"Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "CommandLine": "WMIC.exe shadowcopy delete /nointeractive"}},
  {c:"alt_tool",ms:2,why:"Bcdedit",ref:"https://attack.mitre.org/techniques/T1490/",caught:true,ev:{"Image": "C:\\Windows\\System32\\bcdedit.exe", "CommandLine": "bcdedit.exe /set {default} recoveryenabled No"}},
  {c:"alt_tool",ms:2,why:"Wbadmin catalog",ref:"https://attack.mitre.org/techniques/T1490/",caught:true,ev:{"Image": "C:\\Windows\\System32\\wbadmin.exe", "CommandLine": "wbadmin.exe delete catalog -quiet"}},
  {c:"alt_tool",ms:3,why:"CIM from PowerShell",ref:"https://attack.mitre.org/techniques/T1490/",caught:false,ev:{"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c \"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance\""}},
  {c:"alt_args",ms:3,why:"Shrink storage so Windows purges copies",ref:"https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-24-volume-shadow-copy-deleted-or-resized-via-vssadmin.html",caught:false,ev:{"CommandLine": "vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB"}},
  {c:"alt_args",ms:3,why:"Wbadmin system-state backups",ref:"https://attack.mitre.org/techniques/T1490/",caught:false,ev:{"Image": "C:\\Windows\\System32\\wbadmin.exe", "CommandLine": "wbadmin.exe delete systemstatebackup -keepversions:0 -quiet"}}],
 "T1505.003":[
  {c:"wrapper",ms:2,why:"Through cmd",ref:"https://attack.mitre.org/techniques/T1505/003/",caught:true,ev:{"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami /all"}},
  {c:"wrapper",ms:2,why:"Through PowerShell",ref:"https://attack.mitre.org/techniques/T1505/003/",caught:true,ev:{"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -enc dwBoAG8AYQBtAGkA"}},
  {c:"alt_tool",ms:2,why:"Web shell runs net.exe directly",ref:"https://attack.mitre.org/techniques/T1505/003/",caught:false,ev:{"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net.exe user /domain"}},
  {c:"alt_tool",ms:3,why:"Web shell runs nltest directly",ref:"https://attack.mitre.org/techniques/T1505/003/",caught:false,ev:{"Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest.exe /dclist:{D}"}},
  {c:"alt_parent",ms:3,why:"Java app server started from java.exe",ref:"https://attack.mitre.org/techniques/T1505/003/",caught:false,ev:{"ParentImage": "C:\\Program Files\\Java\\jdk-21\\bin\\java.exe"}}]
};
/* Hardened versions of the weakest rules, shown beside the packaged rule. They are not in the Sigma rule pack. */
const HARD={
 "T1219":{why:"Adds OriginalFileName and three more remote-access tools.",
  fp:["Sanctioned remote-support tools outside the allowlisted folder, such as a helpdesk NetSupport or MeshCentral install"],
  det:R`selection_img:
    Image|endswith:
        - '\AnyDesk.exe'
        - '\ScreenConnect.ClientService.exe'
        - '\AteraAgent.exe'
        - '\TeamViewer.exe'
        - '\TeamViewerQS.exe'
        - '\rustdesk.exe'
        - '\SplashtopStreamer.exe'
        - '\client32.exe'
        - '\MeshAgent.exe'
selection_pe:
    OriginalFileName:
        - 'AnyDesk.exe'
        - 'TeamViewer.exe'
        - 'client32.exe'
        - 'MeshAgent.exe'
        - 'rustdesk.exe'
filter_sanctioned:
    Image|startswith: 'C:\Program Files\Sanctioned\'`,cond:"1 of selection_* and not filter_sanctioned"},
 "T1003.001":{why:"Filters two named system processes instead of all of System32 and Program Files, and adds mask 0x143a.",
  fp:["EDR, backup and password-management agents and WerFault crash dumps; allowlist each by signer and path"],
  det:R`selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
        - '0x1010'
        - '0x1410'
        - '0x1fffff'
        - '0x1438'
        - '0x143a'
filter:
    SourceImage:
        - 'C:\Windows\System32\svchost.exe'
        - 'C:\Windows\System32\wininit.exe'`,cond:"selection and not filter"}
};
/* Forms of rule id that an actor of sophistication soph would use (all forms when soph is not given). */
function varFor(id,soph){return (VAR[id]||[]).filter(v=>!soph||v.ms<=soph);}
/* Robustness of rule id against an actor of sophistication soph: caught and tested forms, the missed ones,
   and the hardened rule's count where there is one. null when the rule has no variants. */
function robust(id,soph){
  const vs=varFor(id,soph);if(!VAR[id])return null;
  return {id,tested:vs.length,caught:vs.filter(v=>v.caught).length,missed:vs.filter(v=>!v.caught),
    hard:HARD[id]?vs.filter(v=>v.hard).length:null,forms:vs};
}
/* Totals over the scenario's rules that have variants. */
function robustSum(ids,soph){
  const rs=[...new Set(ids)].map(id=>robust(id,soph)).filter(r=>r);
  return {rules:rs.length,tested:rs.reduce((s,r)=>s+r.tested,0),caught:rs.reduce((s,r)=>s+r.caught,0),list:rs};
}
function robustText(r){return `catches ${r.caught} of ${r.tested} form${r.tested===1?'':'s'}`;}
