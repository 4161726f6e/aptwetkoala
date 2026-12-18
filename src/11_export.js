/* ============ Sigma ============ */
const RULE_DATE="2026-12-13";
function ruleName(id,d){return "wk_"+id.toLowerCase().replace('.','_')+"_"+d.seedStr.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,12);}
/* hard=true builds the hardened version from HARD[id] (08b_variants.js), with its own id and name. */
function buildSigma(id,d,hard){
  const p=hard?Object.assign({},DET[id],HARD[id]):DET[id],t=T(id),s=d.flat.find(x=>x.id===id);const tac=(s?s.tac:(TT[id]||['execution'])[0]);
  const ls=Object.entries(p.ls).map(([k,v])=>`    ${k}: ${v}`).join('\n');
  const det=fill(p.det,d.ctx).split('\n').map(l=>'    '+l).join('\n');
  return `title: ${t.nm} - ${id}${hard?' hardened':''} (WetKoala training)
id: ${uuidFrom(d.seedStr+(hard?'|hard|':'|')+id)}
name: ${ruleName(id,d)}${hard?'_hard':''}
status: experimental
description: ${hard?'Hardened version of '+ruleName(id,d)+'. ':''}Training detection for behavior consistent with ${t.nm} (${id}) from a fictional WetKoala scenario. Validate and tune before production use.
references:
    - ${attackURL(id)}
author: WetKoala Emulation Console (synthetic)
date: ${RULE_DATE}
tags:
    - attack.${tac}
    - attack.${id.toLowerCase()}
logsource:
${ls}
detection:
${det}
    condition: ${p.cond}
falsepositives:
${p.fp.map(f=>'    - '+f).join('\n')}
level: ${p.lvl}`;
}
function buildCorr(id,d){
  const p=DET[id];if(!p.corr)return null;const c=p.corr;
  return `title: ${c.name} - ${id} (WetKoala training)
id: ${uuidFrom(d.seedStr+'|corr|'+id)}
status: experimental
description: Threshold correlation built on ${ruleName(id,d)}. Tune the threshold to your baseline.
author: WetKoala Emulation Console (synthetic)
date: ${RULE_DATE}
correlation:
    type: event_count
    rules:
        - ${ruleName(id,d)}
    group-by:
${c.group.map(g=>'        - '+g).join('\n')}
    timespan: ${c.timespan}
    condition:
        gte: ${c.gte}
level: ${p.lvl==='critical'?'critical':'high'}`;
}
function sigmaPack(d){
  const seen=new Set(),docs=[];
  d.steps.forEach(s=>{if(DET[s.id]&&!seen.has(s.id)){seen.add(s.id);docs.push(buildSigma(s.id,d));const c=buildCorr(s.id,d);if(c)docs.push(c);}});
  return `# Sigma rule pack - ${d.codename} (${d.desig}) - FICTIONAL TRAINING SCENARIO\n# ${seen.size} rules (+ correlations) for ATT&CK v${ATTACK_VERSION}. Seed ${d.seedStr}.\n# Checked with pySigma 2.x; correlations need a backend that supports Sigma correlation rules.\n# Test data: Sample Logs (NDJSON) has matching (wk_expect: fire) and near-miss (wk_expect: quiet) events for every rule here.\n# Convert, e.g.: sigma convert -t splunk --without-pipeline ${d.codename.replace(/ /g,'_')}_sigma_pack.yml\n---\n`+docs.join('\n---\n')+'\n';
}
/* ============ Navigator ============ */
function navigatorLayer(d,dom){
  dom=dom||'enterprise';
  const techniques=d.flat.filter(s=>s.dom===dom).map(s=>{const cv=techCov(s.id,d.level);return {techniqueID:s.id,tactic:s.tac,score:cv.score,comment:s.a,enabled:true,metadata:[{name:"phase",value:s.phase},{name:"telemetry",value:SRC[cv.src].n},{name:"packaged_rule",value:cv.packaged?"yes":"no"}],showSubtechniques:true};});
  return JSON.stringify({name:d.codename+" ("+d.desig+") - SIMULATED",versions:{layer:LAYER_VERSION,navigator:NAV_VERSION,attack:ATTACK_VERSION},domain:DOMAINS[dom].nav,
    description:"Fictional WetKoala scenario: "+d.A.nm+" against "+d.I.nm+". Scores are visibility of this actor's techniques based on "+covBasis(d)+". Seed "+d.seedStr+".",
    sorting:0,hideDisabled:false,techniques,gradient:{colors:["#ff5c4d","#f5a623","#3fc08a"],minValue:0,maxValue:100},
    legendItems:[{label:"Likely missed",color:"#ff5c4d"},{label:"Possible with tuning",color:"#f5a623"},{label:"Likely detected",color:"#3fc08a"}]},null,2);
}
/* ============ JSON / CSV ============ */
function dossierJSON(d){
  return {disclaimer:"SIMULATED / FICTITIOUS - for authorized adversary-emulation and training only.",attack_version:ATTACK_VERSION,seed:d.seedStr,share_link:shareURL(d),
    codename:d.codename,designation:d.desig,aliases:d.aliases,motivation:d.M.name,archetype:{key:d.arch,name:d.A.nm,summary:d.A.sum},industry:{key:d.ind,name:d.I.nm,crown_jewels:d.I.jewels,regulatory_clocks:d.I.reg.map(r=>({rule:r[0],clock:r[1]})),note:REG_DISCLAIMER},
    sophistication:{tier:d.soph,label:SOPH_LABEL[d.soph]},severity:d.severity,attribution_confidence:d.confidence,first_seen:d.firstSeen,
    targeting:{sectors:d.sectors.map(s=>s.name),regions:d.regions},
    defender_maturity:{level:d.level,name:MATURITY[d.level].nm,nist_csf:MATURITY[d.level].csf,coverage_basis:covBasis(d),estimated_visibility_pct:covOf(d.flat.map(s=>s.id),d.level),ladder:[1,2,3,4,5].map(l=>({level:l,pct:covOf(d.flat.map(s=>s.id),l,null,true)}))},
    emulation_plan:d.steps.map((s,i)=>({step:i+1,phase:s.phase,domain:s.dom,tactic:s.tac,technique_id:s.id,technique:s.nm,action:s.a,visibility_pct:techCov(s.id,d.level).score,visibility_source:originText(techCov(s.id,d.level).origin),atomic_test:hasAtomic(s.id),packaged_rule:!!DET[s.id]})),
    arsenal:{custom:d.custom.map(x=>({name:x.n,kind:x.kind,attack_ref:x.tag})),dual_use:d.dual.map(x=>({name:x.n,use:x.c,attack_ref:x.t}))},
    indicators:d.iocs.map(x=>({type:x.t,value:x.v})),
    tabletop:d.tabletop.phases.map(p=>({phase:p.phase,day:p.day,csf:p.csf,inject:p.inj,questions:p.q}))};
}
function csvEsc(v){v=(v==null?'':String(v));if(/^[=+\-@\t\r]/.test(v))v="'"+v;return /[",\n\r]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;}
function toCSV(h,rows){return [h.map(csvEsc).join(','),...rows.map(r=>r.map(csvEsc).join(','))].join('\r\n')+'\r\n';}
function ttpCSV(d){
  const H=["step","phase","domain","tactic","technique_id","technique_name","action","visibility_pct_at_level","maturity_level","primary_telemetry","packaged_rule","mitigations","has_atomic","attack_url","atomic_url"];
  return toCSV(H,d.steps.map((s,i)=>{const cv=techCov(s.id,d.level);return [i+1,s.phase,s.dom,s.tacNm,s.id,s.nm,s.a,cv.score,d.level,SRC[cv.src].n,cv.packaged?"yes":"no",s.t.mit.map(m=>m+' '+(MIT[m]||'')).join('; '),hasAtomic(s.id)?"yes":"no",attackURL(s.id),hasAtomic(s.id)?atomicURL(s.id):""];}));
}
function iocCSV(d){return toCSV(["indicator_type","value","status","note"],d.iocs.map(x=>[x.t,x.v,"SIMULATED","Fictitious; documentation/reserved ranges; safe for lab use"]));}
/* ============ Atomic / Caldera ============ */
function atomicPlan(d){
  const cov=[...new Set(d.steps.map(s=>s.id).filter(hasAtomic))];
  let m=`# ${d.codename} (${d.desig}) - Atomic Red Team test plan\n> FICTIONAL adversary. Execute only in an isolated, authorized lab.\n\n- Pattern: ${d.A.nm}\n- Target profile: ${d.I.nm}\n- Tier ${d.soph} (${SOPH_LABEL[d.soph]}) · seed ${d.seedStr}\n\n## Ordered emulation\n`;
  d.steps.forEach((s,i)=>{m+=`${String(i+1).padStart(2,'0')}. [${s.tacNm}] ${s.id} - ${s.nm}: ${s.a}\n`+(hasAtomic(s.id)?`    run: Invoke-AtomicTest ${s.id} -ShowDetailsBrief   (pick the test that matches the action)\n    ref: ${atomicURL(s.id)}\n`:`    no Atomic Red Team test for this technique; use a vetted manual procedure${s.dom!=='enterprise'?' ('+DOMAINS[s.dom].nm+')':''}\n`);});
  if(cov.length){m+="\n## Invoke-Atomic batch (techniques with tests)\n```powershell\n";m+=cov.map(id=>`Invoke-AtomicTest ${id} -GetPrereqs`).join('\n')+'\n'+cov.map(id=>`Invoke-AtomicTest ${id}`).join('\n')+'\n'+cov.map(id=>`Invoke-AtomicTest ${id} -Cleanup`).join('\n')+"\n```\n";}
  return m+`\nReferences: MITRE ATT&CK v${ATTACK_VERSION} · Atomic Red Team · Invoke-AtomicRedTeam.\n`;
}
function calderaProfile(d){
  const ab=d.steps.filter(s=>s.dom==='enterprise').map(s=>({s,id:uuidFrom(d.seedStr+'|ab|'+s.id+'|'+s.phase)}));
  const plat=s=>['T1021.004','T1529','T1059.004','T1675','T1059.007','T1059.006'].includes(s.id)?'linux':'windows';
  let y=`# MITRE Caldera adversary - FICTIONAL (${d.codename})\n# Document 1 -> data/adversaries/${d.profileId}.yml in your plugin.\n# Each later document -> data/abilities/<tactic>/<ability id>.yml\n# Abilities are inert stubs: replace the command with a vetted procedure or Atomic test.\n`;
  y+=`id: ${d.profileId}\nname: "${d.codename} (SIMULATED ${d.desig})"\ndescription: "Fictional ${d.A.short} actor, Tier ${d.soph}. Seed ${d.seedStr}."\nobjective: 495a9828-cab1-44dd-a0ca-66e58177d8cc\ntags:\n  - wetkoala\n  - simulated\natomic_ordering:\n`+ab.map(a=>`  - ${a.id}`).join('\n')+'\n';
  ab.forEach(({s,id})=>{const p=plat(s);
    y+=`---\n- id: ${id}\n  name: "${s.nm.replace(/"/g,'')}"\n  description: "${s.a.replace(/"/g,'')} [SIMULATED]"\n  tactic: ${s.tac}\n  technique:\n    attack_id: ${s.id}\n    name: "${s.nm.replace(/"/g,'')}"\n  platforms:\n    ${p}:\n      ${p==='windows'?'psh':'sh'}:\n        command: |\n          ${p==='windows'?'Write-Host':'echo'} "[SIMULATED] ${s.id} ${s.nm.replace(/"/g,'')}${hasAtomic(s.id)?' - see Invoke-AtomicTest '+s.id:''}"\n`;});
  const skipped=d.steps.filter(s=>s.dom!=='enterprise');
  if(skipped.length) y+=`# Not exported (${skipped.map(s=>s.id).join(', ')}): ICS and mobile steps need dedicated plugins.\n`;
  return y;
}
/* ============ Worksheet and tabletop ============ */
function worksheet(d){
  let m=`# ${d.codename} (${d.desig}) - Detection engineering worksheet\n> FICTIONAL adversary. Loop: confirm telemetry -> author detection -> emulate -> verify alert -> tune.\n\n- Pattern: ${d.A.nm} · Target: ${d.I.nm}\n- Maturity: L${d.level} ${MATURITY[d.level].nm} · estimated visibility ${covOf(d.flat.map(s=>s.id),d.level)}% (${covBasis(d)})\n- Test data: the Sample Logs (NDJSON) download has events for every packaged rule. \`wk_expect: fire\` events should match, \`wk_expect: quiet\` near misses should not. Splunk: upload the file with sourcetype _json. Sentinel or another SIEM: ingest it into a custom table, then map the field names your rules expect.\n\n`;
  d.steps.forEach((s,i)=>{const p=DET[s.id],cv=techCov(s.id,d.level);
    m+=`### ${String(i+1).padStart(2,'0')}. ${s.id} - ${s.nm} [${s.tacNm}]\n- Action: ${s.a}\n- Visibility: ${cv.score}% (${visLabel(cv.score).t}, ${originText(cv.origin)})\n- Telemetry:\n`+s.t.src.map(k=>`    - [ ] ${SRC[k].n}`).join('\n')+'\n';
    if(p){m+="- Synthetic event:\n    `"+fill(p.log,d.ctx)+"`\n- Sigma:\n```yaml\n"+buildSigma(s.id,d)+"\n```\n- KQL:\n```kusto\n"+fill(p.kql,d.ctx)+"\n```\n- SPL:\n```\n"+fill(p.spl,d.ctx)+"\n```\n";}
    else m+=`- No packaged rule. Strategy: ${s.t.det}\n`;
    m+=(hasAtomic(s.id)?`- Validate: \`Invoke-AtomicTest ${s.id}\`\n`:`- Validate: no Atomic test; use a vetted procedure\n`)+`- [ ] Alert fired  - [ ] Triage playbook exists  - Time to detect: ____\n\n`;});
  return m;
}
function tabletopMD(d){
  const tt=d.tabletop,L=MATURITY[d.level];
  let m=`# Tabletop exercise: ${d.codename} vs. ${d.I.nm}\n> Fictional scenario for training. Pattern: ${d.A.nm}.\n\n## Setup\n- Defender maturity: L${d.level} ${L.nm} (${L.csf})\n- Recommended format: ${L.exercise}\n- Crown jewels in play: ${d.I.jewels.join(', ')}\n- ${tt.first?`First likely detection: ${tt.first.id} ${tt.first.nm} (${tt.first.phase})`:'No step is likely to alert at this maturity'}\n\n## Scenario summary\n${d.A.sum}\n\n## Timeline\n`;
  tt.phases.forEach(p=>{m+=`### T+${p.day} days - ${p.phase}  (NIST CSF 2.0: ${p.csf})\n`+p.steps.map(s=>`- ${s.a} (${s.id})`).join('\n')+`\n\n**What the defenders see:** ${p.evidence}\n\n`+(p.inj?`**Inject:** ${p.inj}\n\n`:'')+`**Discussion:**\n`+p.q.map(q=>`- ${q}`).join('\n')+'\n\n';});
  m+=`## Regulatory clocks to discuss\n`+tt.regs.map(r=>`- **${r[0]}:** ${r[1]}`).join('\n')+`\n\n_${REG_DISCLAIMER}_\n\n## Hot wash\n- Where did we first know? Where could we have known?\n- Which decision took longest, and who was missing?\n- Top three telemetry or process fixes, with owners and dates.\n`;
  return m;
}
/* ============ Detection challenge ============ */
let CH={q:[],i:0,score:0,answered:false};
function initChallenge(d){const pool=[...new Map(d.steps.filter(s=>DET[s.id]).map(s=>[s.id,s])).values()];CH.q=pickNLocal(pool,Math.min(6,pool.length),d.seedStr+'|ch');CH.i=0;CH.score=0;CH.answered=false;renderCh();}
function pickNLocal(a,n,seed){const r=mulberry32(xmur3(seed)());const c=[...a],o=[];while(o.length<n&&c.length)o.push(c.splice(Math.floor(r()*c.length),1)[0]);return o;}
function renderCh(){
  const box=document.getElementById('chGame');if(!box)return;const d=CURRENT;
  if(!CH.q.length){box.innerHTML='<div class="ch-done" style="color:var(--faint)">This scenario has too few packaged rules for a challenge. Try another seed or pattern.</div>';return;}
  if(CH.i>=CH.q.length){const pct=Math.round(CH.score/CH.q.length*100);box.innerHTML=`<div class="ch-done"><div class="big" style="color:${covColor(pct)}">${CH.score} / ${CH.q.length}</div><div style="color:var(--muted);font-size:13px">${pct>=70?'Strong telemetry triage.':pct>=40?'Solid start. Review the misses.':'Keep practicing with the Detection Lab above.'}</div><button class="ch-restart" onclick="DE.restart()">↻ New question set</button></div>`;return;}
  const t=CH.q[CH.i];
  const others=[...new Map(d.flat.filter(x=>x.id!==t.id).map(x=>[x.id,x])).values()];
  const opts=pickNLocal([t,...pickNLocal(others,3,d.seedStr+'|d'+CH.i+'|'+CH.score)],4,d.seedStr+'|o'+CH.i);
  box.innerHTML=`<div class="ch-q"><div class="ch-bar"><span>QUESTION ${CH.i+1} / ${CH.q.length}</span><span class="sc">SCORE ${CH.score}</span></div>
    <div class="ch-prompt"><b>Which technique produced this telemetry?</b> Read the event, then pick the ATT&amp;CK technique a detection would map to.</div>
    <div class="ch-log">${esc(fill(DET[t.id].log,d.ctx))}</div><div class="ch-opts">${opts.map(o=>`<button class="ch-opt" data-id="${o.id}" onclick="DE.answer('${o.id}')"><span class="oid">${o.id}</span>${esc(o.nm)}</button>`).join('')}</div><div id="chFb"></div></div>`;
  CH.answered=false;
}
const DE={
  answer(id){if(CH.answered)return;CH.answered=true;const t=CH.q[CH.i],ok=t.id===id;if(ok)CH.score++;
    document.querySelectorAll('.ch-opt').forEach(b=>{b.disabled=true;if(b.dataset.id===t.id)b.classList.add('correct');else if(b.dataset.id===id)b.classList.add('wrong');});
    const p=DET[t.id];
    document.getElementById('chFb').innerHTML=`<div class="ch-fb ${ok?'ok':'no'}">${ok?'✓ Correct.':'✗ Not quite.'} This is <b>${t.id} ${esc(t.nm)}</b> (${t.tacNm}). The source is <b>${esc(SRC[p.src[0]].n)}</b>; the packaged rule matches on <code>${esc(p.cond)}</code> in its Sigma logic.</div><button class="ch-next" onclick="DE.next()">${CH.i+1>=CH.q.length?'See results':'Next question'} →</button>`;},
  next(){CH.i++;renderCh();},restart(){CH.q=pickNLocal(CH.q.concat(),CH.q.length,CURRENT.seedStr+'|r'+Date.now());CH.i=0;CH.score=0;renderCh();}
};
if(typeof window!=='undefined')window.DE=DE;
/* ============ Download / clipboard ============ */
function download(text,fname,msg,mime){const b=new Blob([text],{type:(mime||'application/json')+';charset=utf-8'});const u=URL.createObjectURL(b);const a=document.createElement('a');a.href=u;a.download=fname;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),4000);toast(msg);}
function copy(text,msg){if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(()=>toast(msg),()=>toast('Copy blocked by browser'));}else toast('Copy not supported here');}
let tT;function toast(m){const t=document.getElementById('toast');t.textContent='✓ '+m;t.classList.add('show');clearTimeout(tT);tT=setTimeout(()=>t.classList.remove('show'),2200);}
