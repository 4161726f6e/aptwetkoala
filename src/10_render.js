/* ============ Render ============ */
const SEV_COLOR={CRITICAL:"var(--ember)",HIGH:"var(--amber)",MEDIUM:"var(--cyan)"};
function ringSVG(pct,color){
  const r=24,c=2*Math.PI*r,off=c*(1-pct/100);
  return `<svg class="ring" viewBox="0 0 58 58"><circle cx="29" cy="29" r="24" fill="none" stroke="var(--line)" stroke-width="6"/>
    <circle cx="29" cy="29" r="24" fill="none" stroke="${color}" stroke-width="6" stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${off}" transform="rotate(-90 29 29)"/>
    <text x="29" y="33" text-anchor="middle" font-family="var(--mono)" font-size="13" font-weight="600" fill="var(--text)">${pct}</text></svg>`;
}
function covColor(v){return v>=55?'var(--jade)':v>=30?'var(--amber)':'var(--ember)';}
function infraGraph(d){
  const W=760,H=250,cx=90,cy=H/2;let s=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Command and control infrastructure graph">`;
  const col={actor:"#F5A623",redir:"#4FD1E0",c2:"#FF5C4D",victim:"#3FC08A"};const redirX=300,c2X=520,vicX=690;const redY=[],c2Y=[];
  for(let i=0;i<d.redirs;i++)redY.push(40+(H-80)*(d.redirs===1?.5:i/(d.redirs-1)));
  for(let i=0;i<d.c2s;i++)c2Y.push(40+(H-80)*(d.c2s===1?.5:i/(d.c2s-1)));
  const vicY=[cy-45,cy,cy+45];
  const line=(x1,y1,x2,y2,c)=>`<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${c}" stroke-width="1.2" stroke-opacity=".45"/>`;
  redY.forEach(y=>s+=line(cx+16,cy,redirX,y,col.redir));redY.forEach(y=>c2Y.forEach(cyy=>s+=line(redirX,y,c2X,cyy,col.c2)));c2Y.forEach(y=>vicY.forEach(vy=>s+=line(c2X,y,vicX,vy,col.victim)));
  const node=(x,y,r,c,label,sub)=>`<g><circle cx="${x}" cy="${y}" r="${r}" fill="${c}" fill-opacity=".14" stroke="${c}" stroke-width="1.5"/><circle cx="${x}" cy="${y}" r="3" fill="${c}"/>
    <text x="${x}" y="${y-r-7}" text-anchor="middle" font-family="var(--mono)" font-size="9" fill="${c}" letter-spacing="1">${label}</text>
    ${sub?`<text x="${x}" y="${y+r+15}" text-anchor="middle" font-family="var(--mono)" font-size="8" fill="var(--faint)">${sub}</text>`:""}</g>`;
  const relay=['edge_espionage','ot_preposition','insider_itworker'].includes(d.arch);
  s+=node(cx,cy,16,col.actor,"ACTOR",d.codename.split(" ")[0]);
  redY.forEach((y,i)=>s+=node(redirX,y,11,col.redir,relay?"ORB RELAY":"REDIRECTOR",relay?"SOHO-"+(i+1):"T"+(i+1)));
  c2Y.forEach((y,i)=>s+=node(c2X,y,12,col.c2,d.arch==='supply_chain'?"DEAD DROP":"C2 NODE","tier-"+(i+1)));
  vicY.forEach((y,i)=>s+=node(vicX,y,9,col.victim,i===1?"VICTIM":"",i===1?d.I.pfx:""));
  return s+`</svg>`;
}
function matrixHTML(d,dom){
  const level=d.level;let m='';
  DOMAINS[dom].tactics.forEach(([tid,tnm])=>{
    const used=d.flat.filter(s=>s.dom===dom&&s.tac===tid);
    m+=`<div class="mcol"><div class="th">${tnm}<b>${used.length} technique${used.length!==1?'s':''}</b></div>`;
    used.forEach(s=>{
      const cv=techCov(s.id,level);
      const atom=hasAtomic(s.id)?`<a class="atom" href="${atomicURL(s.id)}" target="_blank" rel="noopener" title="Atomic Red Team tests">⚛ atomic</a>`:`<span class="atom none">no atomic test</span>`;
      m+=`<div class="tech" style="border-left-color:${covColor(cv.score)}" title="${esc(s.t.d)} · visibility ${cv.score}% (${originText(cv.origin)})">
        <a class="tid" href="${attackURL(s.id)}" target="_blank" rel="noopener">${s.id} ↗</a><div class="tnm">${esc(s.nm)}</div>${atom}</div>`;
    });
    m+=`</div>`;
  });
  return m;
}
/* Roles and tabs: the same dossier, opened where each team starts */
const ROLES={
  red:{nm:'Red team',line:'Run the plan top-down, then take it to Caldera or Atomic Red Team.',tab:'plan',tabs:['plan','overview'],order:['red','exercise','blue'],col:'var(--ember)'},
  blue:{nm:'Blue team',line:'Check what you would see, test the rules on the sample logs and close the gaps.',tab:'detect',tabs:['detect','exercise'],order:['blue','exercise','red'],col:'var(--cyan)'},
  purple:{nm:'Purple lead',line:'Run each step with both teams and score it as you go.',tab:'exercise',tabs:['plan','detect','exercise'],order:['exercise','red','blue'],col:'var(--violet)'},
  teach:{nm:'Instructor',line:'Set the scenario, run the tabletop and the detection challenge, then share the link.',tab:'exercise',tabs:['overview','exercise','report'],order:['exercise','blue','red'],col:'var(--jade)'}
};
const TABS=[['overview','Overview'],['plan','Plan'],['detect','Detect'],['exercise','Exercise'],['report','Report']];
let ROLE=null,TAB='overview';
function roleLoad(){try{const r=localStorage.getItem('wk_role');if(r&&ROLES[r])ROLE=r;}catch(e){}if(ROLE)TAB=ROLES[ROLE].tab;}
function roleSet(r,keepTab){ROLE=ROLES[r]?r:null;try{if(ROLE)localStorage.setItem('wk_role',ROLE);else localStorage.removeItem('wk_role');}catch(e){}if(ROLE&&!keepTab)TAB=ROLES[ROLE].tab;paintRoles();}
function paintRoles(){const intro=document.getElementById('intro');if(intro)intro.classList.toggle('hide',!!CURRENT);const box=document.getElementById('roles');if(!box)return;box.classList.toggle('compact',!!CURRENT);box.querySelectorAll('[data-role]').forEach(b=>{const on=b.dataset.role===ROLE;b.classList.toggle('on',on);b.setAttribute('aria-pressed',on?'true':'false');});}
function fillIntro(){const n={ind:Object.keys(IND).length,arch:Object.keys(ARCH).length,tech:Object.keys(TECH).length,det:Object.keys(DET).length,mat:Object.keys(MATURITY).length,dom:Object.keys(DOMAINS).length};
  document.querySelectorAll('#intro [data-n]').forEach(el=>{const v=n[el.dataset.n];if(Number.isFinite(v))el.textContent=String(v);});}
function tabSet(t,scroll){if(!TABS.some(x=>x[0]===t))return;TAB=t;document.querySelectorAll('#content [data-tab]').forEach(b=>{const on=b.dataset.tab===t;b.classList.toggle('on',on);b.setAttribute('aria-selected',on?'true':'false');});
  document.querySelectorAll('#content [data-panel]').forEach(p=>p.classList.toggle('on',p.dataset.panel===t));
  if(scroll){const bar=document.querySelector('#content .tabbar');if(bar&&bar.getBoundingClientRect&&bar.getBoundingClientRect().top<0&&bar.scrollIntoView)try{bar.scrollIntoView({block:'start'});}catch(e){}}}
function render(d){
  if(EX.key!==exScenarioKey(d))exLoad(d);
  document.getElementById('empty').style.display='none';
  const c=document.getElementById('content');c.style.display='block';
  document.getElementById('dossier').classList.add('show');
  document.getElementById('stStamp').textContent=d.desig+' · SEED '+d.seedStr.toUpperCase();
  const sevC=SEV_COLOR[d.severity],L=MATURITY[d.level],ids=d.flat.map(s=>s.id);
  const aliasChips=d.aliases.map(a=>`<span class="chip k">${a}</span>`).join('');
  const matrices=d.domains.map(dom=>`<div class="card col-12"><h3>ATT&amp;CK ${DOMAINS[dom].nm} Matrix<span class="idx">v${ATTACK_VERSION} · ${d.flat.filter(s=>s.dom===dom).length} TECHNIQUES · BORDER = VISIBILITY AT L${d.level}</span></h3>
      <div class="matrix-scroll"><div class="matrix">${matrixHTML(d,dom)}</div></div></div>`).join('');
  /* emulation plan, grouped by the pattern's phases (was Playbook + Plan) */
  const phases=[...new Set(d.steps.map(s=>s.phase))];
  const stepHTML=s=>{
    const i=d.steps.indexOf(s),cv=techCov(s.id,d.level),v=visLabel(cv.score);
    const ref=hasAtomic(s.id)?`<a class="steplink" href="${atomicURL(s.id)}" target="_blank" rel="noopener">⚛ Atomic test</a>`:`<span class="steplink off">no Atomic test</span>`;
    return `<div class="step"><div class="num">${String(i+1).padStart(2,'0')}</div><div class="body"><div class="phase">${s.tacNm}${s.dom!=='enterprise'?' · '+DOMAINS[s.dom].nm:''}</div>
      <div class="act">${esc(s.nm)}</div><div class="det">${esc(s.a)} <a class="tcode" href="${attackURL(s.id)}" target="_blank" rel="noopener">${s.id} ↗</a> ${ref}
      <span class="vis" style="color:${v.c};border-color:${v.c}" title="${cv.score}% from ${originText(cv.origin)}">${v.t}</span>${cv.origin!=='maturity'?`<span class="orig">${originText(cv.origin)}</span>`:''}</div></div></div>`;
  };
  const plan=phases.map((ph,pi)=>{
    const st=d.steps.filter(s=>s.phase===ph);
    const mits=[...new Set(st.flatMap(s=>s.t.mit))].slice(0,4);
    return `<div class="pphase"><div class="ph-h"><span class="ph-n">${String(pi+1).padStart(2,'0')}</span><span class="ph-nm">${esc(ph)}</span><span class="ph-cnt">${st.length} ${st.length===1?'step':'steps'}</span></div>
      <div class="plan">${st.map(stepHTML).join('')}</div>
      <div class="ph-lines"><div class="ph-line det"><span class="k">Detect</span><span>${esc(st[0].t.det)}</span></div>
      <div class="ph-line mit"><span class="k">Mitigate</span><span>${mits.map(m=>`<a href="${mitURL(m)}" target="_blank" rel="noopener">${m}</a> ${esc(MIT[m]||'')}`).join(' · ')}</span></div></div></div>`;
  }).join('');
  let arsenal='';
  d.custom.forEach(t=>{arsenal+=`<div class="tool"><div class="ti" style="color:var(--violet)">EXE</div><div style="flex:1"><div class="tn">${t.n} <small>${t.tag}</small></div><div class="tc">${t.kind} (fictional)</div></div><span class="pill custom">Custom</span></div>`;});
  d.dual.forEach(t=>{arsenal+=`<div class="tool"><div class="ti" style="color:var(--cyan)">SYS</div><div style="flex:1"><div class="tn">${esc(t.n)} <small>${t.t}</small></div><div class="tc">${esc(t.c)}</div></div><span class="pill dual">Dual-use</span></div>`;});
  const iocRows=d.iocs.map(x=>`<tr><td class="ty">${x.t}</td><td class="${x.c}">${esc(x.v)}</td></tr>`).join('');
  const sectorBars=d.sectors.map(s=>`<div class="bar"><div class="bl"><span>${esc(s.name)}</span><b>${s.weight}%</b></div><div class="bt"><div class="bf" style="width:0" data-w="${s.weight}"></div></div></div>`).join('');
  const geoChips=d.regions.map(r=>`<span class="g">◈ ${r}</span>`).join('');
  const regRows=d.I.reg.map(r=>`<li><b>${esc(r[0])}</b><span>${esc(r[1])}</span></li>`).join('');
  /* coverage */
  const overall=covOf(ids,d.level);
  const ladder=(covActive()?`<div class="bar cur"><div class="bl"><span>Yours · ${esc(covBasis(d))}</span><b>${overall}%</b></div><div class="bt"><div class="bf" style="width:0;background:${covColor(overall)}" data-w="${overall}"></div></div></div>`:'')+[1,2,3,4,5].map(l=>{const v=covOf(ids,l,null,true);return `<div class="bar${l===d.level&&!covActive()?' cur':''}"><div class="bl"><span>L${l} · ${MATURITY[l].nm}${l===d.level?' (selected)':''}</span><b>${v}%</b></div><div class="bt"><div class="bf" style="width:0;background:${covColor(v)}" data-w="${v}"></div></div></div>`;}).join('');
  const ups=uplift(ids,d.level);
  const upHTML=ups.length?ups.map(u=>`<li><b>+${u.gain} pts</b> ${esc(u.n)}<span>${esc(u.how)}</span></li>`).join(''):'<li style="color:var(--jade)">No single telemetry source moves coverage much at this level; focus on detection quality and response speed.</li>';
  const tacCov=d.domains.flatMap(dom=>DOMAINS[dom].tactics.map(([tid,tnm])=>({tnm:(d.domains.length>1?DOMAINS[dom].nm+' · ':'')+tnm,ids:d.flat.filter(s=>s.dom===dom&&s.tac===tid).map(s=>s.id)})).filter(x=>x.ids.length));
  const covBars=tacCov.map(t=>{const v=covOf(t.ids,d.level);return `<div class="bar"><div class="bl"><span>${t.tnm}</span><b>${v}%</b></div><div class="bt"><div class="bf" style="width:0;background:${covColor(v)}" data-w="${v}"></div></div></div>`;}).join('');
  /* pyramid */
  const cnt=f=>d.iocs.filter(f).length;
  const pyr=[{t:"TTPs",c:d.flat.filter(s=>!DET[s.id]||DET[s.id].pyr==='TTP').length,pain:"Tough!",w:38,col:"var(--jade)"},{t:"Tools",c:d.custom.length+d.dual.length,pain:"Challenging",w:52,col:"#7fd0a0"},
    {t:"Network / Host Artifacts",c:d.flat.filter(s=>DET[s.id]&&DET[s.id].pyr==='Artifact').length+cnt(x=>/JA4|extension|Caller|Sender/.test(x.t)),pain:"Annoying",w:66,col:"var(--amber)"},
    {t:"Domain Names",c:cnt(x=>/domain/i.test(x.t)),pain:"Simple",w:80,col:"#ff9a5c"},{t:"IP Addresses",c:cnt(x=>/IPv|ASN/.test(x.t)),pain:"Easy",w:90,col:"#ff7a5c"},{t:"Hash Values",c:cnt(x=>x.t==='SHA-256'),pain:"Trivial",w:100,col:"var(--ember)"}];
  const pyrHTML=pyr.map(p=>`<div class="ptier" style="width:${p.w}%;background:linear-gradient(90deg,${p.col}22,${p.col}0d);border-color:${p.col}66"><span class="pt-l">${p.t}</span><span class="pt-r"><b style="color:${p.col}">${p.c}</b> · ${p.pain}</span></div>`).join('');
  /* evasion variants: how many forms of each attack the Sigma rule still catches, for this actor's tier */
  const rob=robustSum(d.steps.filter(s=>DET[s.id]).map(s=>s.id),d.soph);
  const robHTML=(id)=>{const r=robust(id,d.soph);if(!r||!r.tested)return '';const nm=(EVT[id]&&EVT[id].nm.length)||0,more=varFor(id).length-r.tested;
    const forms=r.forms.map(v=>`<li class="${v.caught?'hit':'miss'}"><b>${v.caught?'✓':'✗'}</b><span class="vc">${esc(VAR_CLASS[v.c].nm)}</span> ${esc(v.why)} <a href="${esc(v.ref)}" target="_blank" rel="noopener">source</a>${v.caught?'':`<em>Fix: ${esc(VAR_CLASS[v.c].fix)}</em>`}${HARD[id]?`<span class="vh">${v.hard?'hardened ✓':'hardened ✗'}</span>`:''}</li>`).join('');
    const hard=HARD[id]?`<div class="lab-sec"><span class="k">Hardened rule (not in the rule pack)</span><div class="strategy">${esc(HARD[id].why)} It ${robustText({caught:r.hard,tested:r.tested})}, and 0 of ${nm} near misses fire. False positives to expect: ${esc(HARD[id].fp.join('; '))}.</div><pre class="hardpane">${esc(buildSigma(id,d,true))}</pre></div>`:'';
    return `<div class="lab-sec"><span class="k">Evasion variants · Tier ${d.soph} actor</span><div class="rob-sum">The Sigma rule <b>${robustText(r)}</b> this actor would use, and 0 of ${nm} near misses fire.${more>0?` ${more} more form${more===1?' is':'s are'} used by higher-tier actors.`:''}</div>
      <ul class="varlist">${forms}</ul><div class="lab-note">These are other ways to do the same attack, written as log events and checked against the Sigma rule before every release. They have not yet been replayed on a Windows lab host. The count covers the forms WetKoala tests, not every way round the rule; KQL and SPL may catch different forms.</div></div>${hard}`;};
  /* detection lab */
  const lab=d.steps.map((s,i)=>{
    const prof=DET[s.id],cv=techCov(s.id,d.level),col=covColor(cv.score);
    const custom=covEff().mode==='custom';const sources=s.t.src.map(k=>`<li>${esc(SRC[k].n)} <em style="color:var(--faint)">· ${custom?'yours: '+COV_STATE_NM[stateOf(srcAvail(d.level,k))].toLowerCase():'L'+d.level+' availability '+Math.round(srcAvail(d.level,k)*100)+'%'}</em></li>`).join('');
    const head=`<summary><span class="lab-dot" style="background:${col}"></span><span class="lab-id">${s.id}</span><span class="lab-nm">${esc(s.nm)}</span><span class="lab-tac">${s.tacNm}</span><span class="lab-cov" style="color:${col}" title="from ${originText(cv.origin)}">${cv.score}%</span>${(r=>r&&r.tested?`<span class="lab-rob" title="The Sigma rule ${robustText(r)} a Tier ${d.soph} actor would use">${r.caught}/${r.tested} forms</span>`:'')(robust(s.id,d.soph))}</summary>`;
    const mits=s.t.mit.map(m=>`<a href="${mitURL(m)}" target="_blank" rel="noopener">${m}</a> ${esc(MIT[m]||'')}`).join(' · ');
    if(prof){
      return `<details class="lab">${head}<div class="lab-body">
        <div class="lab-sec"><span class="k">Required telemetry</span><ul class="srclist">${sources}</ul></div>
        <div class="lab-sec"><span class="k">Synthetic telemetry (this event matches the rule)</span><div class="logsample">${esc(fill(prof.log,d.ctx))}</div></div>
        <div class="labtabs"><input type="radio" id="ts${i}" name="tab${i}" checked><label for="ts${i}">Sigma</label><input type="radio" id="tk${i}" name="tab${i}"><label for="tk${i}">KQL (Sentinel / Defender)</label><input type="radio" id="tp${i}" name="tab${i}"><label for="tp${i}">Splunk SPL</label>
          <pre class="pane">${esc(buildSigma(s.id,d))}</pre><pre class="pane">${esc(fill(prof.kql,d.ctx))}</pre><pre class="pane">${esc(fill(prof.spl,d.ctx))}</pre></div>
        ${robHTML(s.id)}
        <div class="lab-sec"><span class="k">Mitigations</span><div class="strategy">${mits}</div></div>
        ${hasAtomic(s.id)?`<div class="lab-val">Close the loop: run <code>Invoke-AtomicTest ${s.id}</code> in an isolated lab, confirm the rule fires, then tune false positives.</div>`:`<div class="lab-note">No Atomic Red Team test exists for ${s.id}. Validate with a vetted manual procedure or BAS content.</div>`}
      </div></details>`;
    }
    return `<details class="lab">${head}<div class="lab-body"><div class="lab-sec"><span class="k">Suggested telemetry</span><ul class="srclist">${sources}</ul></div>
      <div class="lab-sec"><span class="k">Detection strategy</span><div class="strategy">${esc(s.t.det)}</div></div>
      <div class="lab-sec"><span class="k">Mitigations</span><div class="strategy">${mits}</div></div>
      <div class="lab-note">No packaged rule for this technique${s.dom!=='enterprise'?' ('+DOMAINS[s.dom].nm+' telemetry varies by vendor)':''}. Good exercise: author one, then validate with ${hasAtomic(s.id)?`<code>Invoke-AtomicTest ${s.id}</code>`:'a vetted test'}.</div></div></details>`;
  }).join('');
  /* tabletop */
  const tt=d.tabletop;
  const ttHTML=tt.phases.map(p=>`<div class="tt-row"><div class="tt-day">T+${p.day}d<small>${p.csf}</small></div><div class="tt-body"><div class="tt-ph">${esc(p.phase)}</div>
    <div class="tt-ev">${esc(p.evidence)}</div>${p.inj?`<div class="tt-inj"><b>Inject:</b> ${esc(p.inj)}</div>`:''}<ul class="tt-q">${p.q.map(q=>`<li>${esc(q)}</li>`).join('')}</ul></div></div>`).join('');
  const firstTxt=tt.first?`First likely detection (${esc(covBasis(d))}): <b>${tt.first.id} ${esc(tt.first.nm)}</b> (${esc(tt.first.phase)}).`:`With ${esc(covBasis(d))}, no step is likely to raise an alert; the first signal may be the adversary's own announcement.`;
  /* narrative */
  const ia=d.steps.find(s=>s.tac==='initial-access');const imp=[...d.steps].reverse().find(s=>s.tac==='impact'||s.tac==='exfiltration'||s.tac==='collection');
  const report=`<span class="hd">═══ THREAT INTELLIGENCE ASSESSMENT (SIMULATED) ═══</span>

<span class="hd">SUBJECT:</span>  ${d.codename} (${d.desig})
<span class="hd">CLASS:</span>    ${d.M.name} · Tier ${d.soph} ${SOPH_LABEL[d.soph]}
<span class="hd">PATTERN:</span>  ${esc(d.A.nm)}
<span class="hd">CONF:</span>     ${d.confidence} · First observed ${d.firstSeen}

<span class="hd">SUMMARY</span>
${d.codename} is ${aan(SOPH_LABEL[d.soph])} ${SOPH_LABEL[d.soph].toLowerCase()}-tier cluster assessed to conduct ${d.M.goalTxt}, attributed with ${d.confidence.toLowerCase()} confidence to ${aan(d.M.sponsor)} ${d.M.sponsor.toLowerCase()}. Recent activity concentrates on <span class="tk">${esc(d.I.nm)}</span> organizations in ${d.regions.slice(0,2).join(' and ')}.

<span class="hd">TRADECRAFT</span>
${esc(d.A.sum)}
${ia?`Initial access in observed intrusions: <span class="tk">${esc(ia.nm)}</span> (${ia.id}). `:''}${imp?`Objectives culminate in <span class="tk">${esc(imp.nm)}</span> (${imp.id}).`:''}

<span class="hd">ARSENAL</span>
${d.custom.length?'Custom capabilities: '+d.custom.map(x=>x.n).join(', ')+'. ':''}Dual-use tooling: ${d.dual.map(x=>x.n).join('; ')||'built-in administration tools only'}.

<span class="hd">DEFENDER OUTLOOK (${esc(covBasis(d))})</span>
Estimated visibility across mapped behaviors: ${overall}%. ${firstTxt.replace(/<[^>]+>/g,'')}

<span class="hd">— END OF ASSESSMENT · FICTIONAL ACTOR · FOR EXERCISES ONLY —</span>`;
  const R=ROLE?ROLES[ROLE]:null;
  const XG={
    red:['Emulate','For the red team',`<button class="xbtn" id="xAtomic">${dl()} Atomic Test Plan</button><button class="xbtn" id="xCaldera">${dl()} Caldera Adversary (YAML)</button>NAVBTNS<button class="xbtn" id="xCsvT">${dl()} TTP Table (CSV)</button>`],
    blue:['Detect','For the blue team',`<button class="xbtn" id="xSigma">${dl()} Sigma Rule Pack</button><button class="xbtn" id="xLogs">${dl()} Sample Logs (NDJSON)</button><button class="xbtn" id="xWork">${dl()} Detection Worksheet</button><button class="xbtn" id="xCsvI">${dl()} IOCs (CSV)</button><button class="xbtn" id="xIoc">${cp()} Copy IOCs (defanged)</button>`],
    exercise:['Exercise and report','For everyone in the room',`<button class="xbtn" id="xTTX">${dl()} Tabletop Exercise</button><button class="xbtn" id="xReport">${cp()} Copy Intel Report</button><button class="xbtn" id="xJson">${dl()} Full Dossier (JSON)</button>`]
  };
  const navBtns=d.domains.map(dom=>`<button class="xbtn" data-nav="${dom}">${dl()} Navigator: ${DOMAINS[dom].nm}</button>`).join('');
  const xGroups=(R?R.order:['red','blue','exercise']).map((k,n)=>`<div class="xg${R&&n===0?' mine':''}"><div class="xg-h">${XG[k][0]}<small>${R&&n===0?'Your role':XG[k][1]}</small></div><div class="xg-b">${XG[k][2].replace('NAVBTNS',navBtns)}</div></div>`).join('');
  const tabHint={overview:`${d.flat.length} techniques`,plan:`${d.steps.length} steps`,detect:`${overall}% visible`,exercise:`${tt.phases.length} phases`,report:`${d.iocs.length} IOCs`};
  const tabBar=`<div class="tabbar" role="tablist" aria-label="Dossier sections">${TABS.map(([k,nm])=>`<button class="tab${R&&R.tabs.includes(k)?' sug':''}" role="tab" data-tab="${k}" aria-selected="false">${nm}<small>${tabHint[k]}</small></button>`).join('')}</div>`;
  c.innerHTML=`
  <div class="casefile"><div class="cf-top"><div>
    <span class="desig" style="display:block;font-family:var(--mono);font-size:12px;letter-spacing:3px;color:var(--amber);text-transform:uppercase;margin-bottom:10px">${d.desig} · SYNTHETIC ADVERSARY DOSSIER</span>
    <h1 class="codename">${d.codename}</h1><div class="aliases"><span class="chip">aka</span>${aliasChips}</div></div>
    <div class="cf-meta"><div><span class="sev-tag" style="background:${sevC}22;color:${sevC};border:1px solid ${sevC}55">${d.severity} SEVERITY</span></div>
      <div>Motivation: <b>${d.M.name}</b></div><div>Pattern: <b>${esc(d.A.short)}</b></div><div>Target: <b>${esc(d.I.nm)}</b></div><div>First seen: <b>${d.firstSeen}</b></div></div></div>
    <div class="gauges">
      <div class="gauge">${ringSVG(d.soph*20,sevC)}<div class="gtxt"><div class="lbl">Sophistication</div><div class="val">Tier ${d.soph}<small>${SOPH_LABEL[d.soph]}</small></div></div></div>
      <div class="gauge">${ringSVG(d.confPct,'var(--cyan)')}<div class="gtxt"><div class="lbl">Attribution Conf.</div><div class="val">${d.confidence}</div></div></div>
      <div class="gauge">${ringSVG(Math.min(100,d.flat.length*4),'var(--amber)')}<div class="gtxt"><div class="lbl">TTP Breadth</div><div class="val">${d.flat.length}<small>${d.steps.length} plan steps · ${d.domains.map(x=>DOMAINS[x].nm).join(' + ')}</small></div></div></div>
      <div class="gauge">${ringSVG(overall,covColor(overall))}<div class="gtxt"><div class="lbl">Your Visibility</div><div class="val">${overall}%<small>${esc(covBasis(d))}</small></div></div></div>
    </div>
    <div class="exportbar" style="margin-top:20px">
      <button class="xbtn primary" id="xShare">${cp()} Copy share link</button>
      <details class="xmenu"><summary class="xbtn">${dl()} Export<span class="caret">▾</span></summary><div class="xgroups">${xGroups}</div></details>
      ${R?`<span class="roleline" style="--rc:${R.col}"><b>${R.nm}:</b> ${esc(R.line)}</span>`:''}
    </div></div>
  ${tabBar}
  <div class="grid panel" data-panel="overview" role="tabpanel">
    <div class="card col-6"><h3>Diamond Model<span class="idx">ADVERSARY · CAPABILITY · INFRA · VICTIM</span></h3><div class="diamond">
      <div class="dq"><div class="t">Adversary</div><div class="v">${d.codename}<small>${d.M.sponsor}</small></div></div>
      <div class="dq"><div class="t">Capability</div><div class="v">${d.custom.length} custom · ${d.dual.length} dual-use<small>${esc([...d.custom.map(x=>x.n),...d.dual.map(x=>x.n)].slice(0,4).join(', '))}</small></div></div>
      <div class="dq"><div class="t">Infrastructure</div><div class="v">${['edge_espionage','ot_preposition','insider_itworker'].includes(d.arch)?'Relay network → C2':'Tiered redirectors → C2'}<small>${d.redirs} relays · ${d.c2s} C2 nodes · documentation-range addresses</small></div></div>
      <div class="dq"><div class="t">Victim</div><div class="v">${esc(d.I.nm)}<small>Crown jewel: ${esc(d.jewel)}</small></div></div></div></div>
    <div class="card col-6 infra"><h3>C2 Infrastructure<span class="idx">SIMULATED</span></h3>${infraGraph(d)}</div>
    ${matrices}
    <div class="card col-5"><h3>Targeted Sectors<span class="idx">RELATIVE PRIORITY</span></h3><div class="bars">${sectorBars}</div><h3 style="margin-top:20px">Geography</h3><div class="geo">${geoChips}</div></div>
    <div class="card col-7"><h3>Regulatory Clocks<span class="idx">${esc(d.I.nm.toUpperCase())}</span></h3><ul class="reglist">${regRows}</ul><div class="pyr-note">${REG_DISCLAIMER}</div></div>
  </div>
  <div class="grid panel" data-panel="plan" role="tabpanel">
    <div class="card col-12"><h3>Emulation Plan<span class="idx" style="color:var(--amber)">${esc(d.A.nm.toUpperCase())} · EXECUTE TOP-DOWN · VISIBILITY AT L${d.level}</span></h3><div class="arch-sum">${esc(d.A.sum)}</div><div class="pplan">${plan}</div></div>
    <div class="card col-6"><h3>Arsenal<span class="idx">${d.custom.length+d.dual.length} ${d.custom.length+d.dual.length===1?'ENTRY':'ENTRIES'}</span></h3>${arsenal}</div>
    <div class="card col-6"><h3>Target Environment<span class="idx">${esc(d.I.pfx)}</span></h3>
      <div class="envlist"><div><span>Crown jewels</span>${esc(d.I.jewels.join(' · '))}</div><div><span>Edge</span>${esc(d.env.edge)}</div><div><span>Identity</span>${esc(d.env.idp)}</div><div><span>SaaS / data</span>${esc(d.env.saas)}</div>${d.I.ot?`<div><span>OT</span>${esc(d.env.ot)}</div>`:''}<div><span>Lab domain</span>${esc(d.I.dom)}</div></div></div>
  </div>
  <div class="grid panel" data-panel="detect" role="tabpanel">
    ${envCardHTML(d)}
    <div class="card col-12" style="border-color:rgba(63,192,138,.3)"><h3 style="color:var(--jade)">Defender Maturity · L${d.level} ${L.nm}<span class="idx">${L.csf} · ${L.cmm}</span></h3>
      <div class="mat-grid"><div><div class="mat-k">Typical team</div><div class="mat-v">${esc(L.team)}</div><div class="mat-k">Typical tooling</div><div class="mat-v">${esc(L.tools)}</div><div class="mat-k">Right exercise for this level</div><div class="mat-v">${esc(L.exercise)}</div></div>
      <div><div class="mat-k">Coverage of this campaign by maturity level</div><div class="bars ladder">${ladder}</div></div>
      <div><div class="mat-k">Highest-value telemetry investments from L${d.level}</div><ul class="gaplist uplift">${upHTML}</ul></div></div>
      <div class="pyr-note">Model: each behavior's visibility is the best of its telemetry sources' typical availability at that level, discounted 40% where no packaged rule exists. It is a planning heuristic, not a measurement. Validate with the emulation plan.</div></div>
    <div class="card col-5"><h3>Coverage by Tactic<span class="idx">${covActive()?'YOUR COVERAGE':'AT L'+d.level}</span></h3><div class="cov-top">${ringSVG(overall,covColor(overall))}<div><div class="cov-big">${overall}%</div><div class="cov-sub">estimated visibility of<br>this campaign (${esc(covBasis(d))})</div></div></div>${rob.tested?`<div class="cov-rob">Rule robustness: the ${rob.rules} packaged Sigma rule${rob.rules===1?'':'s'} with evasion variants catch${rob.rules===1?'es':''} <b>${rob.caught} of ${rob.tested}</b> forms this Tier ${d.soph} actor would use. The coverage figure above does not count this yet.</div>`:''}<div class="bars" style="margin-top:16px">${covBars}</div></div>
    <div class="card col-7"><h3>Pyramid of Pain<span class="idx">WHERE DETECTION HURTS THE ADVERSARY MOST</span></h3><div class="pyramid">${pyrHTML}</div>
      <div class="pyr-note">Detections on <b style="color:var(--jade)">TTPs</b> and <b>tools</b> force the adversary to retool; those on <b style="color:var(--ember)">hashes, IPs and domains</b> are trivially swapped.</div></div>
    <div class="card col-12"><h3>Detection Lab<span class="idx">${d.steps.length} STEPS · ${d.steps.filter(s=>DET[s.id]).length} WITH PACKAGED RULES</span></h3><div class="lab-note" style="margin:-4px 0 12px">Test the rules without a live attack: <b>Sample Logs (NDJSON)</b> in the export bar has events for every packaged rule in this scenario. Events marked <code>wk_expect: fire</code> should match the rule and <code>wk_expect: quiet</code> are near misses that should not. Each Sigma rule is run against its own events before every release.${rob.tested?` Rules with <b>forms</b> beside their score also have <code>wk_expect: variant</code> events: other forms of the same attack, with <code>wk_packaged_catches</code> saying whether the rule catches each one. In this scenario those rules catch ${rob.caught} of ${rob.tested} forms.`:''}</div><div class="lablist">${lab}</div></div>
  </div>
  <div class="grid panel" data-panel="exercise" role="tabpanel">
    <div class="card col-12" id="scCard"><h3>Exercise Scorecard<span class="idx">RED AND BLUE RESULTS · ${d.steps.length} STEPS · SAVED IN THIS BROWSER</span></h3>${scorecardHTML(d)}</div>
    <div class="card col-12"><h3>Tabletop Exercise<span class="idx">${tt.phases.length} PHASES · NIST CSF 2.0 FUNCTIONS</span></h3><div class="tt-first">${firstTxt}</div><div class="tt">${ttHTML}</div></div>
    <div class="card col-12"><h3>Detection Challenge<span class="idx">IDENTIFY THE TECHNIQUE FROM ITS TELEMETRY</span></h3><div id="chGame"></div></div>
  </div>
  <div class="grid panel" data-panel="report" role="tabpanel">
    <div class="card col-8"><h3>Campaign Narrative<span class="idx">INTEL REPORT</span></h3><div class="report">${report}</div></div>
    <div class="card col-4"><h3>Indicators of Compromise<span class="idx">FICTITIOUS</span></h3><table class="ioc"><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>${iocRows}</tbody></table>
      <div style="font-family:var(--mono);font-size:10px;color:var(--faint);margin-top:12px;line-height:1.6">Defanged. IPv4 from RFC 5737, IPv6 from RFC 3849 (2001:db8::/32), ASNs from RFC 5398, reserved TLDs (RFC 2606), 555-01xx fictional numbers. Never resolves to live infrastructure.</div></div>
  </div>
`;
  requestAnimationFrame(()=>{document.querySelectorAll('.bf').forEach(b=>b.style.width=b.dataset.w+'%');});
  const fn=s=>d.codename.replace(/ /g,'_')+'_'+s;
  document.querySelectorAll('[data-nav]').forEach(b=>b.onclick=()=>download(navigatorLayer(d,b.dataset.nav),fn(b.dataset.nav+'_navigator.json'),'Navigator layer downloaded'));
  document.getElementById('xShare').onclick=()=>copy(shareURL(d),'Share link copied');
  document.getElementById('xSigma').onclick=()=>download(sigmaPack(d),fn('sigma_pack.yml'),'Sigma rule pack downloaded','text/yaml');
  document.getElementById('xWork').onclick=()=>download(worksheet(d),fn('detection_worksheet.md'),'Detection worksheet downloaded','text/markdown');
  document.getElementById('xTTX').onclick=()=>download(tabletopMD(d),fn('tabletop.md'),'Tabletop exercise downloaded','text/markdown');
  document.getElementById('xAtomic').onclick=()=>download(atomicPlan(d),fn('atomic_plan.md'),'Atomic test plan downloaded','text/markdown');
  document.getElementById('xCaldera').onclick=()=>download(calderaProfile(d),fn('caldera.yml'),'Caldera adversary downloaded','text/yaml');
  document.getElementById('xJson').onclick=()=>download(JSON.stringify(dossierJSON(d),null,2),fn('dossier.json'),'Dossier JSON downloaded');
  document.getElementById('xLogs').onclick=()=>{const t=sampleLogs(d);if(!t){toast('No packaged rules in this scenario, so there are no sample logs');return;}download(t,fn('sample_logs.ndjson'),'Sample logs downloaded','application/x-ndjson');};
  document.getElementById('xCsvT').onclick=()=>download(ttpCSV(d),fn('ttps.csv'),'TTP table CSV downloaded','text/csv');
  document.getElementById('xCsvI').onclick=()=>download(iocCSV(d),fn('iocs.csv'),'IOC CSV downloaded','text/csv');
  document.getElementById('xIoc').onclick=()=>copy(d.iocs.map(x=>x.t+': '+x.v).join('\n'),'IOCs copied');
  document.getElementById('xReport').onclick=()=>copy(document.querySelector('.report').innerText,'Intel report copied');
  document.querySelectorAll('#content [data-tab]').forEach(b=>b.onclick=()=>tabSet(b.dataset.tab,true));
  document.querySelectorAll('#content .xmenu .xg-b .xbtn').forEach(b=>b.addEventListener('click',()=>{const m=b.closest('.xmenu');if(m)m.open=false;}));
  tabSet(TAB);paintRoles();
  wireEnv(d);wireScorecard(d);
  initChallenge(d);
}
function dl(){return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0 4-4m-4 4-4-4M5 21h14"/></svg>`}
function cp(){return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>`}
