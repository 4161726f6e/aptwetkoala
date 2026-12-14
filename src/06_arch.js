/* ============ Campaign archetypes ============
   Each archetype is an ordered campaign drawn from current, publicly reported intrusion patterns.
   Steps: {t:technique, a:action, p:probability (default 1), ms:min sophistication, alt:[alternative techniques]}
   Placeholders filled from the industry profile: {edge} {idp} {saas} {hyp} {dc} {srv} {ws} {jewel} {ot} {repo} */
const ARCH={
 idp_takeover:{nm:"Help-desk social engineering → identity takeover",short:"Identity takeover",
  mw:{financial:5,insider:1,espionage:1.5},
  inj:["The help-desk lead says a caller who knew an employee's manager and staff number got an MFA reset yesterday.", "The identity team sees a new authenticator and a new device registered to the same account within minutes.", "Directory audit logs show an account added to a privileged admin role outside change control.", "A SaaS admin notices bulk downloads from the wiki and file storage by an account that rarely uses them."],
  sum:"Operators research staff on professional networks, call the IT help desk posing as an employee, and talk their way into an MFA reset. From the identity provider they pivot through SSO into SaaS and cloud consoles, steal data, and sometimes deploy ransomware against the hypervisor estate.",
  sumBy:{espionage:"Operators research staff on professional networks, call the IT help desk posing as an employee, and talk their way into an MFA reset. From the identity provider they pivot through SSO into SaaS and cloud consoles and quietly take documents, keeping their foothold in the identity layer rather than cashing it in."},
  tools:["rmm","tunnel","adrecon","rclone"],
  phases:[
   {n:"Targeting",s:[{t:"T1593.001",a:"Map help-desk staff, IT admins and new hires from professional profiles."},{t:"T1591.004",a:"Identify who can reset MFA and who holds admin rights in {idp}."},{t:"T1583.001",a:"Register lookalike SSO and help-desk domains for follow-up phishing.",p:.7}]},
   {n:"Identity compromise",s:[{t:"T1566.004",a:"Call the help desk as an employee and request an MFA reset."},{t:"T1684.001",a:"Impersonate the employee with details from public profiles and leaked HR data."},{t:"T1621",a:"Spam push prompts on a second account until one is approved.",p:.5,alt:["T1111"]}]},
   {n:"Persistence in the identity layer",s:[{t:"T1556.006",a:"Register an attacker-controlled authenticator on the account."},{t:"T1098.005",a:"Register an attacker device to satisfy device-based Conditional Access.",p:.7},{t:"T1078.004",a:"Sign in to {idp} from operator infrastructure as the employee."},{t:"T1098.003",a:"Escalate to a privileged directory role via a second help-desk call or misconfiguration.",p:.7},{t:"T1556.009",a:"Exclude the controlled accounts from Conditional Access.",ms:4,p:.6},{t:"T1484.002",a:"Add a federated identity provider so forged tokens are trusted.",ms:5,p:.5}]},
   {n:"Discovery across SaaS",s:[{t:"T1087.004",a:"Enumerate users, groups, and privileged roles in {idp}."},{t:"T1538",a:"Browse admin consoles to learn the environment."},{t:"T1021.007",a:"Use SSO to move into {saas} and cloud consoles."}]},
   {n:"Collection & exfiltration",s:[{t:"T1213",a:"Search wikis, tickets and chat for credentials and VPN guides."},{t:"T1530",a:"Download {jewel} from cloud storage.",alt:["T1213.006"]},{t:"T1219",a:"Install a commercial remote-access tool on a jump host for hands-on access.",p:.6},{t:"T1567.002",a:"Sync stolen data to attacker cloud storage.",alt:["T1537"]}]},
   {n:"Extortion / impact",s:[{t:"T1021.004",a:"SSH to {hyp} using credentials found in the vault or wiki.",p:.45,nmo:["espionage"]},{t:"T1486",a:"Encrypt VM datastores on {hyp}.",p:.45,nmo:["espionage"]},{t:"T1657",a:"Extort the victim with stolen data and harass staff by phone.",nmo:["espionage"]}]}
  ]},
 edge_espionage:{nm:"Edge-device exploitation → long-dwell espionage",short:"Edge-device espionage",
  mw:{espionage:6,destructive:1.5,influence:1},
  inj:["The appliance vendor publishes an advisory for an exploited flaw in your VPN version, with no patch yet.", "The vendor's integrity-check tool reports unexpected files on the appliance.", "Domain controllers log RDP sign-ins coming from the VPN appliance's internal address.", "Mail audit logs show a service account reading executives' mailboxes through the API."],
  sum:"A state-nexus operator exploits a zero- or n-day in an internet-facing VPN or firewall appliance, implants the device itself (where EDR cannot see), harvests credentials passing through it, and moves into the domain and mail. Traffic is relayed through a network of compromised home routers so sources look local.",
  tools:["custom_implant","tunnel","adrecon","impacket","archiver"],
  phases:[
   {n:"Preparation",s:[{t:"T1595.002",a:"Fingerprint {edge} versions across the target's IP space."},{t:"T1588.006",a:"Acquire an exploit for the appliance.",ms:3},{t:"T1584.008",a:"Build an operational relay network from compromised SOHO routers.",ms:4}]},
   {n:"Appliance compromise",s:[{t:"T1190",a:"Exploit {edge} for unauthenticated code execution."},{t:"T1505.003",a:"Drop a web shell or in-memory implant on the appliance."},{t:"T1554",a:"Patch appliance components so the implant survives upgrades.",ms:4,p:.7,alt:["T1601.001"]},{t:"T1036.005",a:"Name implant files after legitimate appliance binaries."}]},
   {n:"Credential harvest at the edge",s:[{t:"T1556.004",a:"Patch the appliance login flow to log credentials.",ms:4,p:.7},{t:"T1040",a:"Capture authentication traffic passing through the device.",p:.6},{t:"T1078.002",a:"Reuse harvested domain credentials internally."}]},
   {n:"Internal movement",s:[{t:"T1090.003",a:"Route all operator traffic through the relay network.",ms:4},{t:"T1021.001",a:"RDP from the appliance's internal interface to {srv}.",alt:["T1021.006"]},{t:"T1087.002",a:"Quietly enumerate privileged groups."},{t:"T1003.003",a:"Extract the AD database from {dc}.",p:.6}]},
   {n:"Collection",s:[{t:"T1114.002",a:"Read targeted mailboxes through mail APIs."},{t:"T1213.002",a:"Pull documents from SharePoint sites tied to {jewel}."},{t:"T1560.001",a:"Stage password-protected archives."}]},
   {n:"Exfiltration & cleanup",s:[{t:"T1030",a:"Exfiltrate in small chunks to stay under volume alarms.",alt:["T1041"]},{t:"T1070.004",a:"Delete staging archives and tools."},{t:"T1685.005",a:"Clear Windows event logs on touched servers.",p:.5}]}
  ]},
 infostealer_saas:{nm:"Infostealer credentials → cloud data-platform theft",short:"SaaS data theft",
  mw:{financial:5,insider:1.5,hacktivism:1},
  inj:["The data-platform provider emails that a service user signed in from an unfamiliar hosting provider.", "A contractor says their personal laptop was infected by a cracked-software download.", "Query history shows full-table exports from customer tables at 3 a.m.", "A forum post offers a sample of your customer records."],
  sum:"A financially-motivated crew buys infostealer logs harvested from a contractor's personal device, signs straight into a cloud data warehouse that lacks MFA, bulk-exports customer records, and extorts the victim without ever touching an endpoint.",
  sumBy:{hacktivism:"A hacktivist crew buys infostealer logs harvested from a contractor's personal device, signs straight into a cloud data warehouse that lacks MFA, bulk-exports customer records, and leaks them publicly without ever touching an endpoint."},
  tools:["dataexport","rclone"],
  phases:[
   {n:"Access acquisition",s:[{t:"T1597.002",a:"Buy infostealer logs that include credentials for {saas}."},{t:"T1555.003",a:"(Upstream) stealer malware harvested saved browser passwords from a contractor laptop."}]},
   {n:"Sign-in",s:[{t:"T1078.004",a:"Sign in to {saas} with a service user that has no MFA."},{t:"T1059.009",a:"Drive the platform with its CLI/API from VPS infrastructure."}]},
   {n:"Discovery",s:[{t:"T1087.004",a:"List users, roles and network policies."},{t:"T1619",a:"Enumerate stages, shares and storage objects.",alt:["T1526"]}]},
   {n:"Bulk collection",s:[{t:"T1213.006",a:"Run large SELECT exports against tables containing {jewel}."},{t:"T1119",a:"Script the export of every table matching keywords."},{t:"T1530",a:"Copy staged exports out of cloud storage."}]},
   {n:"Exfiltration & extortion",nBy:{hacktivism:"Exfiltration & leak"},s:[{t:"T1537",a:"Write exports to an attacker-controlled storage account.",alt:["T1567.002"]},{t:"T1657",a:"Demand payment and post samples to a leak forum.",nmo:["hacktivism"]},{t:"T1567",a:"Leak samples on public channels to embarrass the victim.",mo:["hacktivism"]}]}
  ]},
 ransom_esxi:{nm:"Affiliate ransomware with BYOVD and hypervisor encryption",short:"Ransomware (ESXi)",
  mw:{financial:6,destructive:1},
  inj:["A domain controller logs a burst of queries for admin and backup groups from a VPN address.", "EDR goes silent on several servers at once.", "A new executable appears on a file share and is copied to many servers.", "The firewall shows hundreds of gigabytes uploaded to a cloud-storage service overnight."],
  sum:"A ransomware affiliate enters through a VPN account without MFA, uses legitimate RMM tooling, blinds EDR with a signed-but-vulnerable driver, steals data with Rclone, then encrypts both Windows servers and the ESXi hypervisors so recovery takes weeks.",
  tools:["rmm","adrecon","impacket","mimikatz","rclone","archiver","byovd"],
  phases:[
   {n:"Initial access",s:[{t:"T1110.003",a:"Password-spray the login page of {edge}.",p:.5},{t:"T1133",a:"Log in to {edge} with a valid account lacking MFA.",alt:["T1190"]},{t:"T1219",a:"Install a remote-access tool as backup access."}]},
   {n:"Discovery & credentials",s:[{t:"T1087.002",a:"Run AD reconnaissance to find admins and backup servers."},{t:"T1482",a:"Enumerate domain trusts."},{t:"T1046",a:"Scan for RDP, SMB, and ESXi management ports."},{t:"T1003.001",a:"Dump LSASS on {srv}."},{t:"T1558.003",a:"Kerberoast service accounts.",p:.6}]},
   {n:"Defense impairment",s:[{t:"T1543.003",a:"Install a known-vulnerable signed kernel driver as a service."},{t:"T1068",a:"Use the driver to gain kernel access."},{t:"T1685",a:"Terminate EDR processes from the kernel."}]},
   {n:"Lateral movement",s:[{t:"T1021.001",a:"RDP between servers with stolen admin credentials."},{t:"T1021.002",a:"Push tools over admin shares.",alt:["T1550.002"]},{t:"T1570",a:"Stage the encryptor on a file share for distribution."}]},
   {n:"Double extortion",s:[{t:"T1560.001",a:"Archive {jewel} with WinRAR/7-Zip."},{t:"T1567.002",a:"Upload archives with Rclone to cloud storage."}]},
   {n:"Impact",s:[{t:"T1490",a:"Delete shadow copies and backup catalogs."},{t:"T1489",a:"Stop database, backup and mail services."},{t:"T1021.004",a:"Enable SSH on {hyp} and log in as root."},{t:"T1529",a:"Power off all guest VMs on {hyp}."},{t:"T1486",a:"Encrypt VM disks and Windows file shares."},{t:"T1685.005",a:"Clear Windows event logs.",p:.6},{t:"T1657",a:"Post the victim to a leak site and negotiate."}]}
  ]},
 aitm_bec:{nm:"AiTM phishing → business email compromise",short:"AiTM / BEC",
  mw:{financial:5,espionage:1},
  inj:["A user reports a sign-in page that looked right but asked for MFA twice.", "Mail admins find an inbox rule moving messages from the bank and a vendor to RSS Feeds.", "Audit logs show the global address list exported from an unfamiliar IP address.", "A vendor calls to ask why last month's invoice was paid to an account they don't own."],
  injBy:{espionage: ["A user reports a sign-in page that looked right but asked for MFA twice.", "Mail admins find an inbox rule that hides security alerts and replies from IT.", "Audit logs show the global address list exported from an unfamiliar IP address.", "A partner asks why one of your staff sent them a document-share link that leads to a sign-in page."]},
  sum:"A phishing-as-a-service kit proxies the real sign-in page, stealing the session cookie and bypassing MFA. The operator hides replies with inbox rules, studies invoice threads, and redirects a large payment to a mule account. The mailbox is then used to phish partners.",
  sumBy:{espionage:"A phishing-as-a-service kit proxies the real sign-in page, stealing the session cookie and bypassing MFA. The operator hides security alerts with inbox rules, reads and forwards mail and documents about the target's programs, and then uses the trusted mailbox to phish partners. No payment is touched: the mail is the prize."},
  tools:["phishkit"],
  phases:[
   {n:"Lure",s:[{t:"T1583.001",a:"Register a domain that imitates the sign-in page of {idp}, hidden behind a CAPTCHA."},{t:"T1566.002",a:"Email finance staff a shared-document lure.",aBy:{espionage:"Email staff who work on {jewel} a shared-document lure."}}]},
   {n:"Session theft",s:[{t:"T1557",a:"Proxy the real sign-in page of {idp} through a reverse proxy."},{t:"T1539",a:"Capture the post-MFA session cookie."},{t:"T1550.004",a:"Replay the cookie from operator infrastructure."}]},
   {n:"Mailbox foothold",s:[{t:"T1564.008",a:"Create inbox rules that move replies from the bank and vendor to RSS Feeds.",aBy:{espionage:"Create inbox rules that move security alerts and replies from IT to RSS Feeds."}},{t:"T1114.003",a:"Forward invoice-related mail to an external address.",p:.5,aBy:{espionage:"Forward mail that matches project keywords to an external address."}},{t:"T1098.002",a:"Grant a second account delegate access.",p:.4},{t:"T1528",a:"Have the user consent to a mail-reading OAuth app for persistence.",ms:3,p:.4}]},
   {n:"Reconnaissance in mail",s:[{t:"T1087.003",a:"Pull the global address list."},{t:"T1114.002",a:"Read payment threads to learn approval patterns.",aBy:{espionage:"Search mail for threads, attachments and contacts tied to {jewel}."}}]},
   {n:"Fraud & spread",nBy:{espionage:"Collection & spread"},s:[{t:"T1684.001",a:"Reply in-thread as the vendor's contact with new bank details.",nmo:["espionage"]},{t:"T1657",a:"Redirect a pending payment to a mule account.",nmo:["espionage"]},{t:"T1213.002",a:"Pull documents tied to {jewel} from SharePoint and OneDrive with the stolen session.",mo:["espionage"]},{t:"T1534",a:"Phish partners from the trusted mailbox."}]}
  ]},
 supply_chain:{nm:"Software supply-chain compromise",short:"Supply chain",
  mw:{espionage:4,financial:2.5},
  inj:["A researcher reports that a dependency you use published a version with an obfuscated install script.", "CI logs show the build runner calling an unfamiliar domain during package install.", "Secret scanning finds your package-registry token in a public paste.", "The cloud team sees API calls with a CI token from outside your build network."],
  sum:"The operator poisons an open-source package or a vendor build pipeline. The malicious install script fingerprints the host, steals CI tokens, cloud keys and signing keys, and uses legitimate developer platforms as dead drops. Downstream victims are selected for follow-on access.",
  tools:["custom_implant","tokenstealer"],
  phases:[
   {n:"Preparation",s:[{t:"T1593.003",a:"Find maintainers, CI configs and leaked tokens in public repositories."},{t:"T1587.001",a:"Build an obfuscated malicious package."}]},
   {n:"Compromise",s:[{t:"T1195.001",a:"Publish a trojanized dependency consumed by {repo}.",alt:["T1195.002"]},{t:"T1059.007",a:"Run a malicious install script during the build.",alt:["T1059.006"]},{t:"T1027.013",a:"Decode an embedded encrypted payload at install time."}]},
   {n:"Secret theft",s:[{t:"T1082",a:"Fingerprint the build runner and cloud environment."},{t:"T1552.001",a:"Read environment variables and config files for secrets."},{t:"T1528",a:"Steal CI/CD and package-registry tokens."},{t:"T1552.004",a:"Copy code-signing and SSH keys.",p:.6}]},
   {n:"Command & control",s:[{t:"T1102",a:"Post stolen secrets to a developer-platform dead drop."},{t:"T1071.001",a:"Beacon to HTTPS infrastructure for second-stage tasking."}]},
   {n:"Follow-on access",s:[{t:"T1098.001",a:"Add credentials to a cloud service principal.",p:.6},{t:"T1213.003",a:"Clone private repositories, including {jewel}."},{t:"T1553.002",a:"Sign a malicious update with the stolen key.",ms:5,p:.6},{t:"T1567.001",a:"Push stolen source to an external repository.",alt:["T1041"]}]}
  ]},
 ot_preposition:{nm:"IT-to-OT pre-positioning for disruptive effects",short:"OT pre-positioning",
  mw:{destructive:6,espionage:3},
  inj:["The OT team finds an RDP session to the engineering jump host from an IT account nobody recognizes.", "Controller program uploads appear in the engineering workstation's history with no work order.", "A national CERT shares indicators for a state actor pre-positioning in your sector.", "Operators see HMI values that don't match field readings."],
  sum:"A state-nexus operator living off the land in IT reaches the engineering jump host, maps the control network, and pulls controller programs and HMI projects. In an escalation scenario, the same access is used to change set points, suppress alarms and stop the process.",
  tools:["lotl","tunnel","impacket"],dom:"ics",
  phases:[
   {n:"IT foothold",s:[{t:"T1190",a:"Exploit {edge} on the corporate perimeter.",alt:["T1133"]},{t:"T1078.002",a:"Use harvested domain credentials; minimal malware."},{t:"T1090.003",a:"Relay through compromised SOHO devices.",ms:4}]},
   {n:"Reach the OT boundary",s:[{t:"T1087.002",a:"Find OT engineers and jump-host administrators."},{t:"T1021.001",a:"RDP to the engineering jump host in the DMZ."},{t:"T0886",a:"Use the remote-access path into {ot}.",alt:["T0822"]}]},
   {n:"Control-system discovery",s:[{t:"T0846",a:"Enumerate PLCs, HMIs and historians."},{t:"T0888",a:"Query controllers for model and firmware."},{t:"T0861",a:"Identify the tags that control {jewel}."},{t:"T0845",a:"Upload controller programs to study the logic."},{t:"T0882",a:"Steal network diagrams and HMI projects."}]},
   {n:"Pre-positioning",s:[{t:"T0801",a:"Monitor process state to understand normal operations."},{t:"T0869",a:"Maintain C2 over protocols already allowed across the boundary."}]},
   {n:"Effects (escalation scenario)",s:[{t:"T0878",a:"Suppress alarms on the HMI.",p:.8},{t:"T0836",a:"Change set points on the controllers for {jewel}."},{t:"T1692.001",a:"Send unauthorized command messages to field devices.",p:.6},{t:"T0816",a:"Stop or restart controllers.",p:.6},{t:"T0815",a:"Wipe HMI workstations to deny operators visibility."},{t:"T0826",a:"Cause a loss of service."}]}
  ]},
 msp_rmm:{nm:"Managed-service-provider compromise → downstream deployment",short:"MSP / RMM abuse",
  mw:{financial:4,espionage:2},
  inj:["Your MSP says one of its technician accounts was used from an unfamiliar country.","The RMM console shows a script pushed to every endpoint outside the change window.","Endpoint protection was turned off on many machines by the RMM agent."],
  sum:"The operator compromises a managed-service provider and uses its RMM and deployment tooling, which every customer already trusts, to push payloads into the victim. Because the activity comes from an approved tool, it blends into normal administration.",
  tools:["rmm","adrecon","rclone"],
  phases:[
   {n:"Upstream compromise",s:[{t:"T1078",a:"Steal an MSP technician's RMM credentials."},{t:"T1199",a:"Use the MSP's standing access into the victim."}]},
   {n:"Execution through trusted tooling",s:[{t:"T1072",a:"Push scripts to {ws} and {srv} through the RMM platform."},{t:"T1219",a:"Install a second remote-access tool for redundancy."},{t:"T1059.001",a:"Run PowerShell from the RMM agent."}]},
   {n:"Discovery & escalation",s:[{t:"T1087.002",a:"Enumerate admins and backup operators."},{t:"T1003.001",a:"Dump credentials on a server."},{t:"T1484.001",a:"Use Group Policy to push changes domain-wide.",p:.6}]},
   {n:"Objective",s:[{t:"T1685",a:"Disable endpoint protection through the RMM agent."},{t:"T1048.003",a:"Exfiltrate data to a staging server.",alt:["T1567.002"]},{t:"T1490",a:"Delete backups and shadow copies.",p:.7,nmo:["espionage"]},{t:"T1486",a:"Deploy the encryptor through the RMM platform.",p:.7,nmo:["espionage"]}]}
  ]},
 insider_itworker:{nm:"Fraudulent remote hire / malicious insider",short:"Insider / fake IT worker",
  mw:{insider:6,financial:1.5,espionage:1.5},
  inj:["HR finds that the new hire's references lead to numbers that don't answer.","The laptop shipped to the new hire reports from a different state than their home address.","Git logs show the contractor cloning repositories outside their project."],
  sum:"A worker hired under a synthetic identity receives a company laptop that is actually hosted in a 'laptop farm' and controlled remotely. They do enough real work to stay employed while quietly copying source code and secrets, and may extort the company after being let go.",
  tools:["rmm","tunnel"],
  phases:[
   {n:"Placement",s:[{t:"T1585",a:"Create a synthetic identity with stolen personal data."},{t:"T1585.001",a:"Build a credible professional profile and references."},{t:"T1078",a:"Receive legitimately issued credentials as a new hire."}]},
   {n:"Remote control",s:[{t:"T1219",a:"Install remote-desktop software on the company laptop."},{t:"T1090.003",a:"Route access through residential proxies so logins look domestic."},{t:"T1133",a:"Connect to the corporate VPN through the laptop."}]},
   {n:"Collection",s:[{t:"T1213.003",a:"Clone repositories beyond assigned projects, including {jewel}."},{t:"T1552.001",a:"Collect API keys and secrets from code and config."},{t:"T1213",a:"Copy internal documentation."}]},
   {n:"Exfiltration & leverage",s:[{t:"T1567.001",a:"Push code to personal repositories.",alt:["T1567"]},{t:"T1052.001",a:"Copy data to USB at the laptop farm.",p:.3},{t:"T1657",a:"Threaten to leak stolen code after termination.",p:.6,nmo:["espionage"]}]}
  ]},
 wiper_pseudo:{nm:"Destructive wiper disguised as ransomware",short:"Pseudo-ransomware wiper",
  mw:{destructive:5,influence:1.5,hacktivism:1},
  inj:["A new Group Policy object with a scheduled task was created overnight.","A ransom note appears on servers, but the contact address in it bounces.","Forensics says the 'encrypted' files were overwritten and no key will recover them."],
  sum:"A state-nexus effects team pre-positions over weeks, then uses Group Policy to deploy a wiper that shows a ransom note but has no working decryptor. The goal is disruption and deniability, not money.",
  tools:["lotl","impacket","wiper"],
  phases:[
   {n:"Access",s:[{t:"T1190",a:"Exploit an internet-facing server.",alt:["T1078"]},{t:"T1505.003",a:"Maintain a web shell for re-entry."}]},
   {n:"Spread",s:[{t:"T1087.002",a:"Map domain controllers and file servers."},{t:"T1047",a:"Execute remotely over WMI."},{t:"T1003.003",a:"Steal the AD database for domain-wide access."}]},
   {n:"Prepare destruction",s:[{t:"T1484.001",a:"Create a Group Policy that deploys a scheduled task."},{t:"T1053.005",a:"Schedule the wiper to fire simultaneously."},{t:"T1685",a:"Disable security tools via the same policy."},{t:"T1490",a:"Delete shadow copies and backups."}]},
   {n:"Destruction",s:[{t:"T1485",a:"Overwrite files and boot records."},{t:"T1486",a:"Display a ransom note with no working decryption."},{t:"T1529",a:"Force reboot to make the damage permanent."},{t:"T1531",a:"Reset admin passwords to slow recovery."},{t:"T1685.005",a:"Clear event logs."}]}
  ]},
 hacktivist:{nm:"Hacktivist disruption & exposed-OT tampering",short:"Hacktivist disruption",
  mw:{hacktivism:6,influence:2,destructive:1},
  inj:["A hacktivist channel names your organization as its next target.","The public website shows the group's message.","Customer service is flooded with calls about a video the group posted."],
  sum:"A hacktivist persona (sometimes a front for a state) floods public services, defaces websites, and logs in to internet-exposed HMIs using default passwords to change settings, then posts videos to amplify fear.",
  tools:["ddos","defacement"],
  phases:[
   {n:"Targeting",s:[{t:"T1595.002",a:"Scan for internet-exposed HMIs and vulnerable websites."},{t:"T1583.005",a:"Rent a DDoS botnet."}]},
   {n:"Disruption",s:[{t:"T1498.001",a:"Flood public-facing services.",alt:["T1499.002"]},{t:"T1190",a:"Exploit a CMS on the public website."},{t:"T1491.002",a:"Deface the public website with the group's message."}]},
   {n:"Exposed-OT tampering",ot:1,s:[{t:"T0883",a:"Reach an internet-accessible HMI for {ot}."},{t:"T1694.001",a:"Log in with vendor default credentials."},{t:"T0836",a:"Change set points and post screenshots."},{t:"T0826",a:"Force a manual-operations fallback.",p:.6}]},
   {n:"Amplification",s:[{t:"T1213",a:"Grab whatever documents are reachable.",p:.6},{t:"T1567",a:"Leak files and video to public channels."}]}
  ]},
 cloud_keys:{nm:"Leaked cloud keys → control-plane abuse",short:"Cloud control-plane abuse",
  mw:{financial:4,hacktivism:1,espionage:1.5},
  inj:["A code-scanning service emails that an access key was committed to a public repository.", "Cloud audit logs show the key listing every instance and bucket from a hosting provider you don't use.", "The audit trail stopped logging in one region last night.", "Cloud billing alerts on large instances in a region you don't use."],
  injBy:{espionage: ["A code-scanning service emails that an access key was committed to a public repository.", "Cloud audit logs show the key listing every instance and bucket from a hosting provider you don't use.", "The audit trail stopped logging in one region last night.", "Storage logs show a snapshot shared with an unknown external account."]},
  sum:"An access key leaked in a public repository (or reached through SSRF to the metadata service) gives the operator API access to the cloud account. They enumerate, create persistent identities, blind CloudTrail, then mine cryptocurrency or delete data and backups for ransom.",
  sumBy:{espionage:"An access key leaked in a public repository (or reached through SSRF to the metadata service) gives the operator API access to the cloud account. They enumerate, create persistent identities, blind CloudTrail, then quietly copy data and share snapshots out of the account."},
  tools:["cloudcli"],
  phases:[
   {n:"Key discovery",s:[{t:"T1593.003",a:"Scan public repositories for access keys."},{t:"T1552.001",a:"Extract a long-lived key from committed config.",alt:["T1552.005"]}]},
   {n:"Access",s:[{t:"T1078.004",a:"Call cloud APIs with the stolen key."},{t:"T1059.009",a:"Automate with the cloud CLI from VPS hosts."}]},
   {n:"Discovery",s:[{t:"T1580",a:"Enumerate instances, networks and IAM."},{t:"T1619",a:"List buckets holding {jewel}."}]},
   {n:"Persistence & impairment",s:[{t:"T1136.003",a:"Create a new IAM user with console access."},{t:"T1098.001",a:"Add access keys to existing users."},{t:"T1685.002",a:"Stop or narrow the audit trail.",ms:3}]},
   {n:"Impact",nBy:{espionage:"Collection"},s:[{t:"T1578.002",a:"Launch large instances in unused regions.",p:.6,nmo:["espionage"]},{t:"T1496.001",a:"Mine cryptocurrency on victim compute.",p:.6,nmo:["espionage"]},{t:"T1530",a:"Copy data out of storage."},{t:"T1537",a:"Share snapshots to an attacker account.",p:.6},{t:"T1485.001",a:"Set lifecycle rules to delete data and backups, then demand payment.",p:.5,nmo:["espionage"]}]}
  ]},
 mobile_exec:{nm:"Executive mobile targeting & SIM swap",short:"Mobile / executive targeting",
  mw:{espionage:3,financial:2},dom:"mobile",
  inj:["An executive's phone suddenly shows no service.","The carrier confirms a SIM change for the executive's number that the executive didn't ask for.","The executive's mailbox shows a sign-in from a new device while they were on a flight."],
  sum:"Operators target executives' phones: smishing or a one-click exploit leads to SMS and notification interception, and a SIM swap defeats SMS-based MFA on corporate accounts. Espionage variants add location tracking and mail theft.",
  tools:["mobilespy"],
  phases:[
   {n:"Targeting",s:[{t:"T1593.001",a:"Identify executives and assistants and their phone numbers."}]},
   {n:"Device compromise",s:[{t:"T1660",a:"Send a smishing lure impersonating a delivery or IT notice.",alt:["T1456"]},{t:"T1404",a:"Escalate on the device to install surveillance tooling.",ms:5,p:.6}]},
   {n:"Interception",s:[{t:"T1636.004",a:"Read SMS messages including OTPs."},{t:"T1517",a:"Read notifications from authenticator and messaging apps."},{t:"T1430",a:"Track the executive's location.",p:.5}]},
   {n:"Account takeover",s:[{t:"T1451",a:"Port the executive's number via the carrier.",p:.6},{t:"T1111",a:"Receive SMS MFA codes for corporate sign-in."},{t:"T1078.004",a:"Sign in to {idp} as the executive."},{t:"T1114.002",a:"Read the executive's mailbox."}]}
  ]},
 spearphish_classic:{nm:"Spearphishing → implant → targeted collection",short:"Spearphish & collect",
  mw:{espionage:4,influence:2,financial:1},
  inj:["A user forwards a password-protected archive from a conference organizer they don't know.", "EDR flags a signed binary loading a DLL from the user's Downloads folder.", "A server logs a WinRM sign-in from a workstation that has never managed it.", "Proxy logs show steady uploads to a newly registered domain."],
  sum:"A classic intrusion: a tailored archive lure leads to DLL side-loading of a custom implant, careful credential theft, and slow collection of documents and mail related to the target's programs.",
  tools:["custom_implant","adrecon","archiver"],
  phases:[
   {n:"Delivery",s:[{t:"T1598.003",a:"Harvest credentials from a pretext survey.",p:.4},{t:"T1566.001",a:"Email a password-protected archive with an LNK lure."},{t:"T1204.002",a:"Rely on the target opening the lure."}]},
   {n:"Execution & persistence",s:[{t:"T1574.001",a:"Side-load a malicious DLL next to a signed binary."},{t:"T1547.001",a:"Persist via a Run key."},{t:"T1027",a:"Keep the payload encrypted on disk."},{t:"T1071.001",a:"Beacon over HTTPS to redirectors."}]},
   {n:"Credentials & discovery",s:[{t:"T1059.001",a:"Run reconnaissance from PowerShell."},{t:"T1087.002",a:"Enumerate users and groups."},{t:"T1003.001",a:"Access LSASS memory.",alt:["T1558.003"]}]},
   {n:"Lateral movement",s:[{t:"T1021.006",a:"Move to {srv} with WinRM.",alt:["T1021.002"]},{t:"T1055",a:"Inject into a trusted process on the new host.",p:.6}]},
   {n:"Collection & exfiltration",s:[{t:"T1005",a:"Collect files related to {jewel}."},{t:"T1074.001",a:"Stage files in a temp folder."},{t:"T1560.001",a:"Compress and encrypt the staging folder."},{t:"T1041",a:"Exfiltrate over the C2 channel."},{t:"T1070.004",a:"Delete staged archives."}]}
  ]}
};

/* Dual-use and fictional tooling per archetype. Real tool names are dual-use software commonly reported in intrusions. */
const TOOLKIT={
 rmm:{n:"Commercial RMM / remote desktop",c:"Legitimate remote-management software abused as a backdoor",t:"T1219"},
 tunnel:{n:"Tunnel client (e.g., reverse SSH / cloud tunnel)",c:"Protocol tunneling to reach internal services",t:"T1572"},
 adrecon:{n:"AdFind / BloodHound-style collectors",c:"Active Directory reconnaissance",t:"T1087.002"},
 rclone:{n:"Rclone",c:"Bulk sync to cloud storage for exfiltration",t:"T1567.002"},
 impacket:{n:"Impacket",c:"SMB/WMI remote execution and secrets dumping",t:"T1021.002"},
 mimikatz:{n:"Mimikatz-class dumper",c:"Credential extraction from LSASS",t:"T1003.001"},
 archiver:{n:"WinRAR / 7-Zip",c:"Password-protected staging archives",t:"T1560.001"},
 byovd:{n:"Vulnerable signed driver",c:"Bring-your-own-vulnerable-driver EDR killer",t:"T1068"},
 phishkit:{n:"AiTM phishing kit (phishing-as-a-service)",c:"Reverse-proxy credential and cookie theft",t:"T1557"},
 dataexport:{n:"Data-platform CLI / SQL client",c:"Bulk export from cloud data warehouses",t:"T1213.006"},
 tokenstealer:{n:"Install-script secret stealer",c:"Reads CI variables, cloud keys and tokens",t:"T1552.001"},
 lotl:{n:"Living-off-the-land binaries",c:"Built-in admin tools only (netsh, wmic, ntdsutil)",t:"T1047"},
 wiper:{n:"Custom wiper",c:"Overwrites files and boot records; fake ransom note",t:"T1485"},
 ddos:{n:"Booter / botnet service",c:"Volumetric and layer-7 flooding",t:"T1498.001"},
 defacement:{n:"CMS exploit kit",c:"Website defacement",t:"T1491.002"},
 cloudcli:{n:"Cloud provider CLI",c:"Scripted control-plane abuse",t:"T1059.009"},
 mobilespy:{n:"Mobile surveillance implant",c:"SMS, notification and location collection",t:"T1636.004"},
 custom_implant:{n:"Custom implant",c:"Bespoke backdoor",t:"T1071.001",custom:1}
};
const TOOL_ADJ=["Ghost","Null","Shade","Rift","Ember","Frost","Hollow","Static","Salt","Cinder","Murk","Vapor","Quill","Onyx"];
const TOOL_N=["Loader","Beacon","Dropper","Stinger","Relay","Harvest","Crawl","Siphon","Latch","Warden","Cipher","Husk","Probe","Anchor"];
const CUSTOM_KINDS=[{k:"Downloader / loader",t:"T1105"},{k:"Modular backdoor",t:"T1071.001"},{k:"Appliance web-shell implant",t:"T1505.003"},{k:"Credential stealer",t:"T1555.003"},{k:"DNS-tunneling backdoor",t:"T1071.004"},{k:"Reflective loader",t:"T1055"}];
