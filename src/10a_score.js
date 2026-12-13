/* ============ Exercise scorecard (v3) ============
   Red records what ran and when; blue records what they saw and when. Saved per scenario in this browser.
   Each side carries its own update time (u), so merging a red file and a blue file keeps the newer half of every step. */
const EX_RED=[['notrun','Not run'],['executed','Executed'],['blocked','Blocked'],['failed','Failed']];
const EX_BLUE=[['none','Nothing seen'],['telemetry','Telemetry only'],['logged','Logged in SIEM'],['alerted','Alerted'],['prevented','Prevented']];
const EX_SCORE={none:0,telemetry:25,logged:50,alerted:85,prevented:100};
const EX_PREFIX='wetkoala.exercise.v1.';
const EX_MAX_BYTES=1024*1024;
const DT_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/;
let EX={key:'',steps:{}};
function exScenarioKey(d){return [d.seedStr,d.mot,d.arch,d.ind,d.soph,d.region].join('|');}
function exStepKey(s,i){return String(i+1).padStart(2,'0')+'|'+s.id;}
function exBlankSide(side){return side==='red'?{st:'notrun',at:'',n:'',u:0}:{out:'none',at:'',n:'',u:0};}
function exGet(k){return EX.steps[k]||{red:exBlankSide('red'),blue:exBlankSide('blue')};}
function exCleanSide(side,v){
  const o=exBlankSide(side);if(!v||typeof v!=='object')return o;
  if(side==='red'&&EX_RED.some(x=>x[0]===v.st))o.st=v.st;
  if(side==='blue'&&EX_BLUE.some(x=>x[0]===v.out))o.out=v.out;
  if(typeof v.at==='string'&&DT_RE.test(v.at))o.at=v.at;
  if(typeof v.n==='string')o.n=v.n.replace(/[\u0000-\u0008\u000b-\u001f]/g,' ').slice(0,2000);
  const u=Number(v.u);if(Number.isFinite(u)&&u>0)o.u=Math.floor(u);
  return o;
}
function exCleanSteps(steps,d){
  const valid=new Set(d.steps.map(exStepKey)),out={};let unknown=0;
  if(!steps||typeof steps!=='object')return {out,unknown};
  Object.keys(steps).forEach(k=>{if(!valid.has(k)){unknown++;return;}const v=steps[k]||{};out[k]={red:exCleanSide('red',v.red),blue:exCleanSide('blue',v.blue)};});
  return {out,unknown};
}
function exLoad(d){EX={key:exScenarioKey(d),steps:{}};try{const s=localStorage.getItem(EX_PREFIX+EX.key);if(s){EX.steps=exCleanSteps(JSON.parse(s).steps,d).out;}}catch(e){}}
function exSave(){try{localStorage.setItem(EX_PREFIX+EX.key,JSON.stringify({v:1,steps:EX.steps}));}catch(e){}}
function exClear(){EX.steps={};try{localStorage.removeItem(EX_PREFIX+EX.key);}catch(e){}}
function exSet(k,side,field,val){const r=exGet(k);const c=exCleanSide(side,Object.assign({},r[side],{[field]:val}));c.u=Date.now();EX.steps[k]=Object.assign({red:r.red,blue:r.blue},{[side]:c});exSave();}
function exMerge(inc){let n=0;Object.keys(inc).forEach(k=>{const cur=exGet(k),m={red:cur.red,blue:cur.blue};
  ['red','blue'].forEach(sd=>{if(inc[k][sd].u>cur[sd].u){m[sd]=inc[k][sd];n++;}});EX.steps[k]=m;});exSave();return n;}
function exExport(d){return JSON.stringify({wetkoala_exercise:1,exported:new Date().toISOString(),scenario:{key:exScenarioKey(d),seed:d.seedStr,codename:d.codename,designation:d.desig,share_link:shareURL(d)},steps:EX.steps},null,2);}
function exImport(text,d){
  if(typeof text!=='string'||text.length>EX_MAX_BYTES)throw new Error('The file is larger than 1 MB');
  let o;try{o=JSON.parse(text);}catch(e){throw new Error('The file is not valid JSON');}
  if(!o||typeof o!=='object'||o.wetkoala_exercise!==1||!o.scenario||typeof o.scenario!=='object')throw new Error('This is not a WetKoala results file');
  if(o.scenario.key!==exScenarioKey(d))throw new Error('These results are for another scenario (seed '+String(o.scenario.seed||'?').slice(0,64)+'). Open that scenario first.');
  const c=exCleanSteps(o.steps,d);return {merged:exMerge(c.out),unknown:c.unknown};
}
/* ---- metrics ---- */
function exRan(r){return r.red.st==='executed'||r.red.st==='blocked';}
function exDetected(r){return r.blue.out==='alerted'||r.blue.out==='prevented';}
function exTTD(r){if(!r.red.at||!r.blue.at)return null;const a=Date.parse(r.red.at),b=Date.parse(r.blue.at);if(!Number.isFinite(a)||!Number.isFinite(b))return null;return Math.round((b-a)/60000);}
function fmtMin(m){if(m===null||m===undefined)return '—';if(m<0)return 'check times';if(m<60)return m+' min';if(m<1440)return Math.floor(m/60)+' h '+String(m%60).padStart(2,'0')+' min';return (m/1440).toFixed(1)+' days';}
function exRows(d){return d.steps.map((s,i)=>{const k=exStepKey(s,i),r=exGet(k),cv=techCov(s.id,d.level);const ran=exRan(r),det=ran&&exDetected(r);
  return {s,i,k,r,cv,exp:cv.score>=55,ran,det,vis:ran&&r.blue.out!=='none',ttd:det?exTTD(r):null};});}
function exVerdict(x){if(!x.ran)return 'Not run';if(x.det===x.exp)return 'As expected';return x.det?'Better than expected':'Worse than expected';}
function exStats(d){
  const rows=exRows(d),ran=rows.filter(x=>x.ran),det=ran.filter(x=>x.det),t=det.map(x=>x.ttd).filter(v=>v!==null&&v>=0);
  return {rows,n:rows.length,ran:ran.length,det:det.length,vis:ran.filter(x=>x.vis).length,
    blocked:rows.filter(x=>x.r.red.st==='blocked').length,failed:rows.filter(x=>x.r.red.st==='failed').length,notrun:rows.filter(x=>x.r.red.st==='notrun').length,
    worse:ran.filter(x=>exVerdict(x)==='Worse than expected').length,better:ran.filter(x=>exVerdict(x)==='Better than expected').length,
    mean:t.length?Math.round(t.reduce((a,b)=>a+b,0)/t.length):null,worst:t.length?Math.max(...t):null,nT:t.length};
}
function pct(a,b){return b?Math.round(a/b*100):0;}
/* What would close a gap: the packaged rule if there is one, and the first telemetry source not yet alerting. */
function fixFor(id,d){const t=T(id);const k=t.src.find(x=>srcAvail(d.level,x)<.9)||t.src[0];
  return {k,src:SRC[k].n,rule:!!DET[id],text:(DET[id]?'deploy the packaged rule '+ruleName(id,d)+' (Sigma pack)':'author a rule (none packaged)')+' and make sure '+SRC[k].n+' is collected and alerting'};}
/* ---- exports ---- */
function mdCell(v){return String(v==null?'':v).replace(/\|/g,'\\|').replace(/[\r\n]+/g,' ');}
function aarMD(d){
  const st=exStats(d);
  let m=`# After-action report: ${d.codename} (${d.desig})\n> FICTIONAL WetKoala scenario, for authorized exercises. Seed ${d.seedStr}. Generated ${new Date().toISOString().slice(0,16).replace('T',' ')} UTC.\n\n`;
  m+=`- Pattern: ${d.A.nm} · Target profile: ${d.I.nm}\n- Expected results based on: ${covBasis(d)}\n- Scenario link: ${shareURL(d)}\n\n## Summary\n`;
  m+=`- Steps attempted: ${st.ran} of ${st.n} (${st.blocked} blocked, ${st.failed} failed, ${st.notrun} not run)\n`;
  m+=`- Detected (alerted or prevented): ${st.det} of ${st.ran} attempted (${pct(st.det,st.ran)}%)\n`;
  m+=`- Seen at all (telemetry, logs, alert or prevention): ${st.vis} of ${st.ran} (${pct(st.vis,st.ran)}%)\n`;
  m+=`- Time to detect: mean ${fmtMin(st.mean)}, worst ${fmtMin(st.worst)} (from ${st.nT} detected step${st.nT===1?'':'s'} with both times recorded)\n`;
  m+=`- Against expectations: ${st.worse} worse, ${st.better} better\n\n## By tactic\n| Tactic | Attempted | Detected | Rate |\n|---|---|---|---|\n`;
  const tac={};st.rows.forEach(x=>{const k=(d.domains.length>1?DOMAINS[x.s.dom].nm+' · ':'')+x.s.tacNm;tac[k]=tac[k]||{a:0,d:0};if(x.ran){tac[k].a++;if(x.det)tac[k].d++;}});
  Object.keys(tac).forEach(k=>{const v=tac[k];m+=`| ${mdCell(k)} | ${v.a} | ${v.d} | ${v.a?pct(v.d,v.a)+'%':'n/a'} |\n`;});
  m+=`\n## Expected vs observed\n| # | Technique | Expected | Observed | Time to detect | Verdict |\n|---|---|---|---|---|---|\n`;
  st.rows.forEach(x=>{const ob=x.ran?(EX_BLUE.find(b=>b[0]===x.r.blue.out)||['',''])[1]:(EX_RED.find(b=>b[0]===x.r.red.st)||['',''])[1];
    m+=`| ${x.i+1} | ${x.s.id} ${mdCell(x.s.nm)} | ${visLabel(x.cv.score).t} (${x.cv.score}%) | ${mdCell(ob)} | ${x.det?fmtMin(x.ttd):'—'} | ${exVerdict(x)} |\n`;});
  const gaps=st.rows.filter(x=>x.ran&&!x.det);
  m+=`\n## Gaps to close\n`;
  if(!gaps.length)m+=st.ran?'Every attempted step was detected.\n':'No steps recorded as attempted yet.\n';
  gaps.forEach(x=>{m+=`- **${x.s.id} ${x.s.nm}** (step ${x.i+1}, ${x.s.tacNm}): ${(EX_BLUE.find(b=>b[0]===x.r.blue.out)||['',''])[1].toLowerCase()}. To close it, ${fixFor(x.s.id,d).text}.\n`;});
  const notes=st.rows.filter(x=>x.r.red.n||x.r.blue.n);
  if(notes.length){m+=`\n## Notes\n`;notes.forEach(x=>{m+=`- **Step ${x.i+1} ${x.s.id}**`+(x.r.red.n?` · Red: ${mdCell(x.r.red.n)}`:'')+(x.r.blue.n?` · Blue: ${mdCell(x.r.blue.n)}`:'')+`\n`;});}
  return m+`\n## Hot wash\n- Which gap above matters most to the crown jewels (${d.I.jewels.join(', ')})?\n- Owner and date for each fix, then re-run those steps.\n`;
}
function observedLayer(d,dom){
  dom=dom||'enterprise';const rows=exRows(d).filter(x=>x.s.dom===dom),best={};
  rows.forEach(x=>{if(!x.ran)return;const sc=EX_SCORE[x.r.blue.out];if(!best[x.s.id]||sc>best[x.s.id].sc)best[x.s.id]={sc,x};});
  const techniques=Object.keys(best).map(id=>{const {sc,x}=best[id];return {techniqueID:id,tactic:x.s.tac,score:sc,comment:(EX_BLUE.find(b=>b[0]===x.r.blue.out)||['',''])[1]+(x.det&&x.ttd!==null&&x.ttd>=0?' in '+fmtMin(x.ttd):''),enabled:true,
    metadata:[{name:"red_status",value:x.r.red.st},{name:"blue_outcome",value:x.r.blue.out},{name:"expected_pct",value:String(x.cv.score)}],showSubtechniques:false};});
  return JSON.stringify({name:d.codename+" ("+d.desig+") - OBSERVED RESULTS",versions:{layer:LAYER_VERSION,navigator:NAV_VERSION,attack:ATTACK_VERSION},domain:DOMAINS[dom].nav,
    description:"Exercise results for a fictional WetKoala scenario. 0 nothing seen, 25 telemetry only, 50 logged, 85 alerted, 100 prevented. Seed "+d.seedStr+".",
    sorting:0,hideDisabled:false,techniques,gradient:{colors:["#ff5c4d","#f5a623","#3fc08a"],minValue:0,maxValue:100},
    legendItems:[{label:"Nothing seen",color:"#ff5c4d"},{label:"Logged",color:"#f5a623"},{label:"Alerted or prevented",color:"#3fc08a"}]},null,2);
}
/* Column layout modelled on purple-team trackers such as VECTR; check the mapping against your tracker's import before relying on it. */
function exCSV(d){
  const H=["Campaign","Test Case","Phase","Tactic","MITRE ID","Technique","Red Status","Outcome","Expected","Execution Time","Detection Time","Time to Detect (min)","Red Notes","Blue Notes"];
  return toCSV(H,exRows(d).map(x=>[d.codename+' ('+d.desig+')',String(x.i+1).padStart(2,'0')+' '+x.s.nm,x.s.phase,x.s.tacNm,x.s.id,x.s.nm,(EX_RED.find(b=>b[0]===x.r.red.st)||['',''])[1],x.ran?(EX_BLUE.find(b=>b[0]===x.r.blue.out)||['',''])[1]:'',visLabel(x.cv.score).t,x.r.red.at,x.r.blue.at,x.det&&x.ttd!==null?x.ttd:'',x.r.red.n,x.r.blue.n]));
}
/* ---- UI ---- */
function localNow(){const t=new Date(),p=n=>String(n).padStart(2,'0');return t.getFullYear()+'-'+p(t.getMonth()+1)+'-'+p(t.getDate())+'T'+p(t.getHours())+':'+p(t.getMinutes());}
function exRowClass(x){return !x.ran?'':x.det?'det':x.vis?'part':'miss';}
function exSumHTML(d){const st=exStats(d);
  const box=(v,l)=>`<div class="sc-stat"><b>${v}</b><span>${l}</span></div>`;
  return box(st.ran+' / '+st.n,'steps attempted')+box(st.ran?pct(st.det,st.ran)+'%':'—','detected')+box(st.ran?pct(st.vis,st.ran)+'%':'—','seen at all')+box(fmtMin(st.mean),'mean time to detect')+box(fmtMin(st.worst),'worst time to detect')+box(st.worse,'worse than expected');}
function scorecardHTML(d){
  const opts=(list,v)=>list.map(([k,n])=>`<option value="${k}"${k===v?' selected':''}>${n}</option>`).join('');
  const rows=exRows(d).map(x=>`<div class="sc-row ${exRowClass(x)}" data-k="${esc(x.k)}"><div class="sc-n">${String(x.i+1).padStart(2,'0')}</div>
    <div class="sc-t"><b>${x.s.id}</b>${esc(x.s.nm)}<small>${esc(x.s.tacNm)} · expected: ${visLabel(x.cv.score).t} (${originText(x.cv.origin)})</small></div>
    <div class="sc-side"><select data-f="red.st" aria-label="Red status, step ${x.i+1}">${opts(EX_RED,x.r.red.st)}</select><span class="sc-time"><input type="datetime-local" data-f="red.at" value="${esc(x.r.red.at)}" aria-label="Executed at, step ${x.i+1}"><button class="sc-now" data-now="red.at" title="Set to now">now</button></span></div>
    <div class="sc-side"><select data-f="blue.out" aria-label="Blue outcome, step ${x.i+1}">${opts(EX_BLUE,x.r.blue.out)}</select><span class="sc-time"><input type="datetime-local" data-f="blue.at" value="${esc(x.r.blue.at)}" aria-label="Detected at, step ${x.i+1}"><button class="sc-now" data-now="blue.at" title="Set to now">now</button></span></div>
    <div class="sc-ttd">${x.det?fmtMin(x.ttd):'—'}</div>
    <div class="sc-notes"><input type="text" data-f="red.n" maxlength="2000" placeholder="Red notes" value="${esc(x.r.red.n)}" aria-label="Red notes, step ${x.i+1}"><input type="text" data-f="blue.n" maxlength="2000" placeholder="Blue notes" value="${esc(x.r.blue.n)}" aria-label="Blue notes, step ${x.i+1}"></div></div>`).join('');
  return `<div class="env-intro">Run the emulation plan, then record each step here: red sets what ran and when, blue sets what they saw and when. Time to detect is worked out for you. Results stay in this browser; export them to merge red and blue files or to keep a record.</div>
    <div class="sc-sum" id="scSum">${exSumHTML(d)}</div>
    <div class="exportbar">
      <button class="xbtn sm" id="scAAR">${dl()} After-action report</button><button class="xbtn sm" id="scLayer">${dl()} Observed results layer</button>
      <button class="xbtn sm" id="scCSV">${dl()} Results CSV (VECTR-style)</button><button class="xbtn sm" id="scExp">${dl()} Export results (JSON)</button>
      <button class="xbtn sm" id="scImpBtn">Import and merge results</button><input type="file" id="scFile" accept=".json,application/json" hidden>
      <button class="xbtn sm warn" id="scClear">Clear results</button></div>
    <div class="env-status" id="scMsg" hidden></div>
    <div class="sc-table" id="scTable"><div class="sc-row sc-head"><div>#</div><div>Step</div><div>Red: status and time run</div><div>Blue: outcome and time seen</div><div>Time to detect</div></div>${rows}</div>`;
}
function scMsg(t,err){const m=document.getElementById('scMsg');if(!m)return;m.hidden=false;m.className='env-status'+(err?' err':'');m.textContent=t;}
function exRefreshRow(d,k){const row=document.querySelector('#scTable .sc-row[data-k="'+k.replace(/"/g,'')+'"]');const x=exRows(d).find(y=>y.k===k);if(!row||!x)return;
  row.className='sc-row '+exRowClass(x);row.querySelector('.sc-ttd').textContent=x.det?fmtMin(x.ttd):'—';document.getElementById('scSum').innerHTML=exSumHTML(d);}
function wireScorecard(d){
  const tb=document.getElementById('scTable');if(!tb)return;
  const apply=el=>{const row=el.closest('.sc-row');if(!row||!el.dataset.f)return;const [side,field]=el.dataset.f.split('.');exSet(row.dataset.k,side,field,el.value);exRefreshRow(d,row.dataset.k);};
  tb.addEventListener('change',e=>apply(e.target));
  tb.addEventListener('click',e=>{const b=e.target.closest('.sc-now');if(!b)return;const inp=b.parentNode.querySelector('input');inp.value=localNow();apply(inp);
    const row=b.closest('.sc-row'),sel=row.querySelector(b.dataset.now==='red.at'?'select[data-f="red.st"]':'select[data-f="blue.out"]');
    if(b.dataset.now==='red.at'&&sel.value==='notrun'){sel.value='executed';apply(sel);}});
  const fn=s=>d.codename.replace(/ /g,'_')+'_'+s;
  document.getElementById('scAAR').onclick=()=>download(aarMD(d),fn('after_action_report.md'),'After-action report downloaded','text/markdown');
  document.getElementById('scLayer').onclick=()=>{d.domains.forEach(dom=>download(observedLayer(d,dom),fn(dom+'_observed_navigator.json'),'Observed results layer downloaded'));};
  document.getElementById('scCSV').onclick=()=>download(exCSV(d),fn('exercise_results.csv'),'Results CSV downloaded','text/csv');
  document.getElementById('scExp').onclick=()=>download(exExport(d),fn('exercise_results.json'),'Results exported');
  const file=document.getElementById('scFile');
  document.getElementById('scImpBtn').onclick=()=>file.click();
  file.onchange=()=>{const f=file.files&&file.files[0];file.value='';if(!f)return;
    if(f.size>EX_MAX_BYTES){scMsg('That file is larger than 1 MB, so it was not read.',true);return;}
    const rd=new FileReader();rd.onload=()=>{try{const r=exImport(String(rd.result),d);rerender();scMsg('Merged '+r.merged+' newer red or blue entr'+(r.merged===1?'y':'ies')+(r.unknown?'; skipped '+r.unknown+' steps that are not in this scenario':'')+'.');}catch(err){scMsg(err.message,true);}};
    rd.onerror=()=>scMsg('Could not read that file.',true);rd.readAsText(f);};
  let armed=0;const clr=document.getElementById('scClear');
  clr.onclick=()=>{if(Date.now()-armed<5000){exClear();rerender();scMsg('Results cleared for this scenario.');return;}armed=Date.now();clr.textContent='Click again to clear';setTimeout(()=>{if(clr.isConnected)clr.textContent='Clear results';},5000);};
}
