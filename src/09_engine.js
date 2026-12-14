/* ============ External references ============ */
function attackURL(id){const p=id.split('.');return "https://attack.mitre.org/techniques/"+p[0]+(p[1]?"/"+p[1]:"")+"/";}
function atomicURL(id){return "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/"+id+"/"+id+".md";}
function hasAtomic(id){return ATOMIC_OK.has(id);}
function mitURL(m){return "https://attack.mitre.org/mitigations/"+m+"/";}
function uuidFrom(str){const r=mulberry32(xmur3(str)());const h="0123456789abcdef";let s="";for(let i=0;i<32;i++){let v=Math.floor(r()*16);if(i===12)v=4;if(i===16)v=(v&3)|8;s+=h[v];if([8,12,16,20].includes(i+1))s+='-';}return s;}
function T(id){const r=TECH[id];return {id,nm:r[0],dom:r[1],d:r[2],det:r[3],mit:r[4],src:r[5]};}
function fill(s,ctx){return String(s).replace(/\{(\w+)\}/g,(m,k)=>ctx[k]!==undefined?ctx[k]:m);}

/* ============ Maturity-aware coverage model ============
   A technique's visibility at maturity level L = max over its telemetry sources of availability(L, source)
   scaled by 1.0 when a packaged, validated rule exists and 0.6 when only strategy guidance exists. */
function srcAvail(level,k,pure){const c=covEff();if(!pure&&c.mode==='custom')return c.src[k]!==undefined?c.src[k]:0;const a=MATURITY[level].av;return a[k]!==undefined?a[k]:0;}
/* Your own coverage wins over the estimate: an imported layer score first, then your telemetry ticks, then the maturity profile.
   pure=true asks for the maturity estimate alone (used by the maturity ladder). */
function techCov(id,level,boost,pure){
  const t=T(id);let best=0,bestSrc=t.src[0];
  t.src.forEach(k=>{const v=(boost&&boost.k===k)?boost.v:srcAvail(level,k,pure);if(v>best){best=v;bestSrc=k;}});
  const est=Math.round(best*(DET[id]?1:0.6)*100);
  if(!pure){const L=layerScore(id);if(L!==null)return {score:L,src:bestSrc,packaged:!!DET[id],origin:'layer',est};}
  return {score:est,src:bestSrc,packaged:!!DET[id],origin:(!pure&&covEff().mode==='custom')?'telemetry':'maturity',est};
}
function covOf(ids,level,boost,pure){if(!ids.length)return 0;return Math.round(ids.reduce((s,id)=>s+techCov(id,level,boost,pure).score,0)/ids.length);}
function visLabel(score){return score>=55?{t:"Likely detected",c:"var(--jade)"}:score>=30?{t:"Possible with tuning",c:"var(--amber)"}:{t:"Likely missed",c:"var(--ember)"};}
function uplift(ids,level){
  const custom=covEff().mode==='custom',next=Math.min(5,level+1),keys=new Set();ids.forEach(id=>T(id).src.forEach(k=>keys.add(k)));
  const base=covOf(ids,level);const out=[];
  keys.forEach(k=>{const cur=srcAvail(level,k);const tgt=custom?.9:Math.max(srcAvail(next,k,true),level>=4?.9:.75);if(tgt<=cur+.02)return;
    const g=covOf(ids,level,{k,v:tgt})-base;if(g>0)out.push({k,gain:g,n:SRC[k].n,how:SRC[k].how});});
  return out.sort((a,b)=>b.gain-a.gain).slice(0,4);
}

/* ============ Configuration (resolved deterministically from the seed) ============ */
const MOT_KEYS=Object.keys(MOTIVES);
function resolveConfig(raw){
  const seedStr=(String(raw.s||'').replace(/[^A-Za-z0-9_-]/g,'').slice(0,64))||(Date.now().toString(36)+Math.floor(Math.random()*1e6).toString(36));
  RND=mulberry32(xmur3(seedStr+'|cfg')());
  let ind=IND[raw.i]?raw.i:'auto', mot=MOTIVES[raw.m]?raw.m:'auto', arch=ARCH[raw.a]?raw.a:'auto';
  if(ind==='auto') ind=pick(Object.keys(IND).filter(k=>k!=='generic'));
  const I=IND[ind];
  if(mot==='auto'){
    const w={};MOT_KEYS.forEach(m=>{w[m]=arch!=='auto'?(ARCH[arch].mw[m]||0):(I.mw[m]||.4);});
    if(!Object.values(w).some(v=>v>0)) MOT_KEYS.forEach(m=>w[m]=1);
    mot=wpick(w);
  }
  if(arch==='auto'){
    const w={};Object.keys(ARCH).forEach(a=>{w[a]=(ARCH[a].mw[mot]||0)*((I.aw[a]||.6));});
    if(!Object.values(w).some(v=>v>0)) Object.keys(ARCH).forEach(a=>w[a]=1);
    arch=wpick(w);
  }
  let soph=parseInt(raw.t,10); if(!(soph>=2&&soph<=5)) soph=ri(2,5);
  let region=REGIONS.includes(raw.r)?raw.r:pick(REGIONS);
  let level=parseInt(raw.l,10); if(!(level>=1&&level<=5)) level=3;
  return {seedStr,ind,mot,arch,soph,region,level};
}

/* ============ Generation ============ */
// A step applies to a motivation unless it lists others (mo) or excludes this one (nmo)
const forMot=(st,m)=>(!st.mo||st.mo.includes(m))&&!(st.nmo&&st.nmo.includes(m));
// The pattern as this motivation runs it: summary and injects can differ (e.g. espionage on the BEC pattern takes mail, not money)
function archFor(k,m){const a=ARCH[k];return Object.assign({},a,{key:k,sum:(a.sumBy&&a.sumBy[m])||a.sum,inj:(a.injBy&&a.injBy[m])||a.inj||[]});}
let CURRENT=null;
function generate(cfg){
  RND=mulberry32(xmur3([cfg.seedStr,cfg.mot,cfg.arch,cfg.ind,cfg.soph,cfg.region].join('|'))());
  const M=MOTIVES[cfg.mot],A=archFor(cfg.arch,cfg.mot),I=IND[cfg.ind],soph=cfg.soph;
  const codename=pick(ADJ)+" "+pick(ANIM);
  const desig="WK-SIM-"+ri(100,999);
  const aliases=makeAliases();
  const firstSeen=ri(2016,2026)+"-Q"+ri(1,4);
  const confidence=["Low","Moderate","Moderate","High"][soph-2];
  const confPct={Low:38,Moderate:64,High:87}[confidence];
  const ext=(codename.split(" ")[1].toLowerCase().slice(0,5))+ri(2,9);
  const user=pick(FIRST);
  /* infrastructure (all reserved / documentation ranges) */
  const words=["cdn","update","mail","sync","secure","cloud","api","vault","report","portal","assets","gateway","sso","login","docs"];
  const tlds=["example","test","invalid"];
  const dom=()=>pick(words)+"-"+pick(words)+(chance(.5)?ri(2,99):"")+"[.]"+pick(tlds);
  const ip4=()=>pick(["192.0.2.","198.51.100.","203.0.113."])+ri(2,254);
  const ip6=()=>"2001:db8:"+ri(1,65535).toString(16)+"::"+ri(1,4095).toString(16);
  const hex=n=>{let s="";for(let i=0;i<n;i++)s+="0123456789abcdef"[Math.floor(RND()*16)];return s;};
  const c2=[dom(),dom()];
  const iocs=[];
  c2.forEach(v=>iocs.push({t:"C2 domain",v,c:"val-c"}));
  if(cfg.arch==='aitm_bec'||cfg.arch==='idp_takeover') iocs.push({t:"Phishing domain",v:I.dom.split('.')[0].replace(/-.*/,'')+"-sso-"+pick(["login","verify","auth"])+"[.]"+pick(tlds),c:"val-c"});
  for(let i=0;i<ri(2,3);i++) iocs.push({t:"IPv4",v:ip4().replace(/\.(\d+)$/,"[.]$1"),c:"val-c"});
  iocs.push({t:"IPv6",v:ip6(),c:"val-c"});
  iocs.push({t:"ASN (hosting)",v:"AS"+ri(64496,64511),c:""});
  iocs.push({t:"JA4 (TLS client)",v:"t13d"+ri(10,19)+ri(10,19)+"h2_"+hex(12)+"_"+hex(12),c:""});
  for(let i=0;i<ri(2,3);i++) iocs.push({t:"SHA-256",v:hex(64),c:""});
  if(['idp_takeover','aitm_bec','mobile_exec'].includes(cfg.arch)) iocs.push({t:"Caller ID / SMS sender",v:"+1-555-01"+String(ri(0,99)).padStart(2,'0'),c:""});
  if(['aitm_bec','spearphish_classic','idp_takeover'].includes(cfg.arch)) iocs.push({t:"Sender address",v:pick(["it-support","payroll","docs-share","accounts"])+"@"+dom(),c:"val-c"});
  if(['ransom_esxi','wiper_pseudo','msp_rmm'].includes(cfg.arch)) iocs.push({t:"Ransom file extension",v:"."+ext,c:""});
  const ctx={H:I.pfx,D:I.dom,U:user,C2:c2[0],IP:iocs.find(x=>x.t==="IPv4").v,EXT:ext};
  const env=Object.assign({},ENV_DEF,I.env||{});
  const jewel=pick(I.jewels);
  const tctx=Object.assign({},env,{jewel});

  /* campaign: ordered steps from the archetype, gated by sophistication and probability */
  const steps=[];let lastPos={};
  A.phases.forEach((ph,pi)=>{
    if(ph.ot&&!I.ot) return;
    ph.s.forEach(st=>{
      if(!forMot(st,cfg.mot)) return;
      if(st.ms&&soph<st.ms) return;
      const p=st.p===undefined?1:Math.min(1,st.p+(soph-3)*.08);
      if(!chance(p)) return;
      const id=st.alt?pick([st.t,...st.alt]):st.t;
      const t=T(id);
      const order=DOMAINS[t.dom].tactics.map(x=>x[0]);
      const tacs=(TT[id]||[]).filter(x=>order.includes(x)).sort((a,b)=>order.indexOf(a)-order.indexOf(b));
      const lp=lastPos[t.dom]||0;
      let tac=tacs.find(x=>order.indexOf(x)>=lp)||tacs[0]||order[0];
      lastPos[t.dom]=order.indexOf(tac);
      steps.push({phase:(ph.nBy&&ph.nBy[cfg.mot])||ph.n,pi,id,nm:t.nm,dom:t.dom,tac,tacNm:tacName(t.dom,tac),a:fill((st.aBy&&st.aBy[cfg.mot])||st.a,tctx),t});
    });
  });
  /* tradecraft extras for higher tiers (stealth hygiene) */
  if(soph>=4 && steps.some(s=>s.dom==='enterprise')){
    pickN(["T1027","T1036","T1070.004"].filter(x=>!steps.some(s=>s.id===x)),soph-3).forEach(id=>{
      const t=T(id);steps.push({phase:"Tradecraft (throughout)",pi:99,id,nm:t.nm,dom:'enterprise',tac:'stealth',tacNm:'Stealth',a:t.d,t,extra:1});
    });
  }
  const flat=[];const seen=new Set();
  steps.forEach(s=>{const k=s.dom+'|'+s.id;if(!seen.has(k)){seen.add(k);flat.push(s);}});
  const domains=[...new Set(flat.map(s=>s.dom))].sort((a,b)=>['enterprise','ics','mobile'].indexOf(a)-['enterprise','ics','mobile'].indexOf(b));

  /* arsenal */
  const custom=[],dual=[];const used=new Set();
  A.tools.forEach(k=>{const tk=TOOLKIT[k];if(tk.custom){const n=soph>=4?2:1;for(let i=0;i<n;i++){let nm;do{nm=pick(TOOL_ADJ)+pick(TOOL_N);}while(used.has(nm));used.add(nm);const kind=i===0&&cfg.arch==='edge_espionage'?CUSTOM_KINDS[2]:pick(CUSTOM_KINDS);custom.push({n:nm,kind:kind.k,tag:kind.t});}}else dual.push(tk);});
  if(soph>=4&&!custom.length&&chance(.6)){const nm=pick(TOOL_ADJ)+pick(TOOL_N);const kind=pick(CUSTOM_KINDS);custom.push({n:nm,kind:kind.k,tag:kind.t});}

  const sectors=[{name:I.nm,weight:100}];
  pickN(Object.keys(IND).filter(k=>k!==cfg.ind&&k!=='generic'&&(IND[k].aw[cfg.arch]||0)>=2),ri(2,4)).forEach(k=>sectors.push({name:IND[k].nm,weight:ri(40,85)}));
  sectors.sort((a,b)=>b.weight-a.weight);
  const regions=[cfg.region,...pickN(REGIONS.filter(r=>r!==cfg.region),ri(1,3))];

  const severity=(cfg.mot==='destructive'||(I.ot&&cfg.arch==='ot_preposition'))?"CRITICAL":(cfg.mot==='hacktivism'||cfg.mot==='influence')?"MEDIUM":"HIGH";
  const profileId=uuidFrom(cfg.seedStr+'|adv|'+cfg.arch);
  CURRENT=Object.assign({},cfg,{M,A,I,env,jewel,codename,desig,aliases,firstSeen,confidence,confPct,ext,user,c2,iocs,ctx,steps,flat,domains,custom,dual,sectors,regions,severity,profileId,redirs:ri(2,3),c2s:ri(2,3)});
  CURRENT.tabletop=buildTabletop(CURRENT);
  return CURRENT;
}

/* ============ Tabletop generator ============ */
const DWELL={idp_takeover:[0,1,2,4,6,9],edge_espionage:[0,2,10,25,60,90],infostealer_saas:[0,1,2,3,5],ransom_esxi:[0,2,4,6,8,10],aitm_bec:[0,0,1,5,12],supply_chain:[0,14,15,16,40],ot_preposition:[0,20,60,120,200],msp_rmm:[0,1,2,3],insider_itworker:[0,30,90,180],wiper_pseudo:[0,15,30,31],hacktivist:[0,1,1,2],cloud_keys:[0,0,1,2,3],mobile_exec:[0,1,3,6],spearphish_classic:[0,1,7,20,45]};
const CSF_FN={Targeting:"Identify",Preparation:"Identify"};
function phaseCSF(i,n){return i===0?"Identify / Protect":i<n-2?"Detect":i===n-2?"Respond":"Respond / Recover";}
function buildTabletop(d){
  const phases=[...new Set(d.steps.filter(s=>!s.extra).map(s=>s.phase))];
  const days=DWELL[d.arch]||phases.map((_,i)=>i*3);
  const first=d.steps.find(s=>techCov(s.id,d.level).score>=55);
  const rng=mulberry32(xmur3(d.seedStr+'|ttx')());
  const patInj=[...(d.A.inj||[])],indInj=[...d.I.inj],genInj=[...IND.generic.inj];
  const out=phases.map((ph,i)=>{
    const st=d.steps.filter(s=>s.phase===ph);
    const day=days[Math.min(i,days.length-1)]+(i>=days.length?(i-days.length+1)*2:0);
    const detected=st.filter(s=>techCov(s.id,d.level).score>=55);
    const pool=indInj.length?indInj:genInj;const inj=i===0?null:patInj.length?patInj.shift():pool.length?pool.splice(Math.floor(rng()*pool.length),1)[0]:null;
    let evidence=detected.length?`${covEff().mode==='custom'||covEff().layer?'With your coverage':'At your maturity'}, ${detected.length} of ${st.length} behaviors here would likely raise an alert (e.g., ${detected[0].nm}).`:`${covEff().mode==='custom'||covEff().layer?'With your coverage':'At your maturity'}, nothing in this phase is likely to alert. Ask: how would you find out?`;
    const q=[];
    if(i===0) q.push("Who owns the decision to isolate systems or disable accounts, and are they reachable out of hours?");
    if(st.some(s=>/T1566\.004|T1621|T1556\.006/.test(s.id)||(/T1684/.test(s.id)&&d.arch!=='aitm_bec'))) q.push("How does the help desk verify identity before an MFA reset, and who can override it?");
    if(st.some(s=>/T1486|T1485|T1490|T1529/.test(s.id))) q.push("When did you last restore from immutable or offline backups, and how long would the crown jewels take?");
    if(st.some(s=>s.dom==='ics')) q.push("At what point do operators move to manual control, and who authorizes cutting IT/OT connectivity?");
    if(st.some(s=>/T1657/.test(s.id))) q.push(d.arch==='aitm_bec'?"If a payment has gone to the fraudster's account, who calls your bank to ask for a recall, how quickly, and who warns the vendor?":"What is your position on extortion payments, and who must be consulted (counsel, insurer, sanctions screening)?");
    if(st.some(s=>/T1567|T1537|T1041|T1030|T1048/.test(s.id))) q.push("Can you tell what data left, and does that start a regulatory clock?");
    if(!q.length) q.push("What evidence would you collect now, and from which systems?");
    return {phase:ph,day,csf:phaseCSF(i,phases.length),steps:st,inj,evidence,q};
  });
  return {phases:out,first,regs:d.I.reg};
}
