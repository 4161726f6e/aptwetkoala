/* ============ Seeded PRNG (mulberry32) ============ */
function xmur3(str){let h=1779033703^str.length;for(let i=0;i<str.length;i++){h=Math.imul(h^str.charCodeAt(i),3432918353);h=h<<13|h>>>19;}return function(){h=Math.imul(h^h>>>16,2246822507);h=Math.imul(h^h>>>13,3266489909);return (h^=h>>>16)>>>0;}}
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;}}
let RND=Math.random;
function pick(a){return a[Math.floor(RND()*a.length)]}
function pickN(a,n){const c=[...a],o=[];while(o.length<n&&c.length)o.push(c.splice(Math.floor(RND()*c.length),1)[0]);return o}
function ri(a,b){return Math.floor(RND()*(b-a+1))+a}
function chance(p){return RND()<p}
/* weighted pick: obj {key:weight} */
function wpick(obj){const ks=Object.keys(obj).filter(k=>obj[k]>0);const tot=ks.reduce((s,k)=>s+obj[k],0);let r=RND()*tot;for(const k of ks){r-=obj[k];if(r<=0)return k;}return ks[ks.length-1];}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function deamp(s){return String(s).replace(/&amp;/g,'&');}

/* ATT&CK data version this console is aligned to (techniques, names and tactic membership validated against STIX) */
const ATTACK_VERSION="20";
const NAV_VERSION="5.3.2";
const LAYER_VERSION="4.5";

/* ============ Identity generation ============ */
const ADJ=["SODDEN","GLACIAL","EMBER","HOLLOW","VELVET","IRON","SILENT","CRIMSON","ASHEN","SALT","MONSOON","DRIFTING","LANTERN","COBALT","FERAL","SUNKEN","STATIC","BRINE","MOLTEN","OBSIDIAN","PALLID","TIDAL","RUSTED","VESPER","GRAVEL","SABLE","MURMUR","THISTLE"];
const ANIM=["KOALA","HERON","MAMBA","LYNX","PETREL","JACKAL","MANTIS","VIPER","CRANE","BADGER","MARMOT","SERVAL","CARACAL","ELAND","TAPIR","OSPREY","MARLIN","WEEVIL","MAGPIE","GECKO","NUMBAT","FOSSA","SHRIKE","QUOKKA"];
const GREEK=["Alpha","Beta","Gamma","Delta","Sigma","Omega","Theta","Kappa","Lambda","Zephyr"];
/* Alias schemes are deliberately NOT real vendor schemes (UNC####, TA###, Storm-####, APT-C-##),
   whose numeric ranges contain real tracked clusters. Every alias carries a WK/SYN prefix. */
function makeAliases(){
  const a=["WK-CL-"+ri(1000,9999),"SYN-TA-"+String(ri(1,999)).padStart(3,'0')];
  if(chance(.5)) a.push("Cluster-"+pick(GREEK)+"-"+ri(10,99));
  if(chance(.35)) a.push("SIM-"+pick(["NIMBUS","HAZE","TEMPEST","SQUALL","GALE"])+"-"+ri(100,999));
  return a;
}

const MOTIVES={
  espionage:{name:"Cyber Espionage",sponsor:"State-nexus intelligence collection",severity:"HIGH",goalTxt:"long-dwell intelligence collection against strategic targets"},
  financial:{name:"Financial Crime",sponsor:"Organized cybercriminal ecosystem (initial-access brokers, affiliates, extortion crews)",severity:"HIGH",goalTxt:"monetization via extortion, fraud and data theft"},
  destructive:{name:"Sabotage / Destructive",sponsor:"State-nexus effects operation",severity:"CRITICAL",goalTxt:"disruption or destruction of operational systems"},
  hacktivism:{name:"Hacktivism",sponsor:"Ideologically-motivated collective (sometimes a state-aligned front)",severity:"MEDIUM",goalTxt:"public messaging, disruption, defacement and hack-and-leak"},
  influence:{name:"Influence Operations",sponsor:"State-aligned information operation",severity:"MEDIUM",goalTxt:"narrative shaping via compromise, exfiltration and selective disclosure"},
  insider:{name:"Insider / Fraudulent Access",sponsor:"Malicious or fraudulently-hired insider, sometimes state-directed revenue generation",severity:"HIGH",goalTxt:"abuse of legitimately granted access for theft, fraud or extortion"}
};
const REGIONS=["North America","Western Europe","East Asia","South Asia","Middle East","Latin America","Southeast Asia","Eastern Europe","Oceania","Sub-Saharan Africa"];
// 'a' or 'an' for the phrase that follows (spelling heuristic, good for this app's own phrases)
const aan=w=>/^[aeiou]/i.test(String(w).trim())?'an':'a';
const SOPH_LABEL={2:"Established",3:"Advanced",4:"Advanced+",5:"Elite"};

/* ============ ATT&CK v20 tactic model ============ */
const DOMAINS={
  enterprise:{nm:"Enterprise",nav:"enterprise-attack",tactics:[
    ["reconnaissance","Reconnaissance"],["resource-development","Resource Development"],["initial-access","Initial Access"],
    ["execution","Execution"],["persistence","Persistence"],["privilege-escalation","Privilege Escalation"],
    ["stealth","Stealth"],["defense-impairment","Defense Impairment"],["credential-access","Credential Access"],
    ["discovery","Discovery"],["lateral-movement","Lateral Movement"],["collection","Collection"],
    ["command-and-control","Command and Control"],["exfiltration","Exfiltration"],["impact","Impact"]]},
  ics:{nm:"ICS / OT",nav:"ics-attack",tactics:[
    ["initial-access","Initial Access"],["execution","Execution"],["persistence","Persistence"],["privilege-escalation","Privilege Escalation"],
    ["evasion","Evasion"],["discovery","Discovery"],["lateral-movement","Lateral Movement"],["collection","Collection"],
    ["command-and-control","Command and Control"],["inhibit-response-function","Inhibit Response Function"],
    ["impair-process-control","Impair Process Control"],["impact","Impact"]]},
  mobile:{nm:"Mobile",nav:"mobile-attack",tactics:[
    ["initial-access","Initial Access"],["execution","Execution"],["persistence","Persistence"],["privilege-escalation","Privilege Escalation"],
    ["defense-evasion","Defense Evasion"],["credential-access","Credential Access"],["discovery","Discovery"],["lateral-movement","Lateral Movement"],
    ["collection","Collection"],["command-and-control","Command and Control"],["exfiltration","Exfiltration"],["impact","Impact"]]}
};
function tacName(dom,t){const r=DOMAINS[dom].tactics.find(x=>x[0]===t);return r?r[1]:t;}
