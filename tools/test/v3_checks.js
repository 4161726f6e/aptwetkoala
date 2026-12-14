/* v3 feature checks: your own coverage, layer import, share links, exercise scorecard, sample logs.
   Called from run.js. Each check pushes a message on failure. */
module.exports.run=async function({page,textProblems}){
  const fails=[],errs=[];let n=0;
  const ok=(cond,msg)=>{n++;if(!cond)fails.push(msg);};
  const tick=()=>new Promise(r=>setTimeout(r,400));
  const URL0='https://aptwetkoala.com/#s=v3test&m=espionage&a=edge_espionage&i=finance&l=3&t=4&r=Western+Europe';
  const A=page(URL0);const E=A.E;errs.push(...A.errs);
  ok(E('!!CURRENT&&!!document.getElementById("envCard")&&!!document.getElementById("scCard")'),'v3 cards render');

  /* ---- coverage: maturity baseline, then your telemetry ---- */
  const ids=E('JSON.stringify([...new Set(CURRENT.flat.map(s=>s.id))])');const ID=JSON.parse(ids);
  ok(E('covOf(CURRENT.flat.map(s=>s.id),3)===covOf(CURRENT.flat.map(s=>s.id),3,null,true)'),'maturity mode equals the pure estimate');
  ok(E('techCov(CURRENT.flat[0].id,3).origin')==='maturity','origin is maturity by default');
  ok(!E('document.querySelector(".ladder").textContent.includes("Yours")'),'no "Yours" bar in maturity mode');
  // a select change switches to your telemetry and saves it
  E(`const sel=document.querySelector('#envCard select[data-src]');sel.value='2';sel.dispatchEvent(new Event('change'));`);
  ok(E('COV.mode')==='custom','editing a telemetry source switches to your telemetry');
  ok(E('!!localStorage.getItem(COV_KEY)'),'coverage saved to localStorage');
  ok(E('document.querySelector(".ladder").textContent.includes("Yours")'),'"Yours" bar shows in custom mode');
  E(`COV.mode='custom';SRC_KEYS.forEach(k=>COV.src[k]=.9);covSave();rerender();`);
  const pk=E('CURRENT.flat.map(s=>s.id).find(id=>DET[id])'),npk=E('CURRENT.flat.map(s=>s.id).find(id=>!DET[id])');
  ok(E(`techCov('${pk}',3).score`)===90&&E(`techCov('${pk}',3).origin`)==='telemetry','all alerting: packaged rule scores 90 from your telemetry');
  if(npk)ok(E(`techCov('${npk}',3).score`)===54,'all alerting: unpackaged technique scores 54');
  ok(E('blindSpots(CURRENT).length')===0,'no blind spots when everything alerts');
  ok(E('techCov(CURRENT.flat[0].id,1,null,true).score')===E('Math.round(Math.max(...T(CURRENT.flat[0].id).src.map(k=>srcAvail(1,k,true)))*(DET[CURRENT.flat[0].id]?1:.6)*100)'),'ladder stays on the maturity estimate');
  E(`SRC_KEYS.forEach(k=>COV.src[k]=0);covSave();rerender();`);
  ok(E('blindSpots(CURRENT).length')===ID.length,'nothing collected: every technique is a blind spot');
  ok(E('document.querySelectorAll("#envCard .gaplist li").length')===1+Math.min(8,ID.length)+(ID.length>8?1:0),'gap list shows a summary, up to 8 gaps and a count');
  ok(E('uplift(CURRENT.flat.map(s=>s.id),3).length')>0,'uplift suggests sources in custom mode');
  // text checks in custom mode
  textProblems(E(`(()=>{const w=document.createTreeWalker(document.getElementById('content'),NodeFilter.SHOW_TEXT);const a=[];while(w.nextNode())a.push(w.currentNode.nodeValue);return a.join(' ¦ ');})()`)).forEach(p=>fails.push('custom mode text: '+p));
  // back to the estimate through the radio
  E(`const r=document.querySelector('#envCard input[name="covMode"][value="maturity"]');r.checked=true;r.dispatchEvent(new Event('change'));`);
  ok(E('COV.mode')==='maturity'&&E('techCov(CURRENT.flat[0].id,3).origin')==='maturity','radio returns to the maturity estimate');

  /* ---- layer import ---- */
  const lay=E(`navigatorLayer(CURRENT,'enterprise')`);
  const expect=E(`JSON.stringify(Object.fromEntries(CURRENT.flat.filter(s=>s.dom==='enterprise').map(s=>[s.id,techCov(s.id,3).score])))`);
  E(`COV.layer=parseLayer(${JSON.stringify(lay)});rerender();`);
  const got=E(`JSON.stringify(Object.fromEntries(CURRENT.flat.filter(s=>s.dom==='enterprise').map(s=>[s.id,techCov(s.id,3).score])))`);
  ok(got===expect,'our exported layer re-imports to the same scores');
  ok(E(`CURRENT.flat.filter(s=>s.dom==='enterprise').every(s=>techCov(s.id,3).origin==='layer')`),'imported scores are labelled as your layer');
  ok(E('document.getElementById("envCard").textContent.includes("Layer in use")'),'layer status shows');
  // hostile and malformed layers
  const bad=['[]','{"techniques":"x"}','not json','{"techniques":[]}','{"techniques":[{"techniqueID":"T1059","score":"high"}]}'];
  bad.forEach(b=>ok(E(`(()=>{try{parseLayer(${JSON.stringify(b)});return false;}catch(e){return true;}})()`),'rejects malformed layer '+b));
  ok(E(`(()=>{try{parseLayer('x'.repeat(LAYER_MAX_BYTES+1));return false;}catch(e){return /2 MB/.test(e.message);}})()`),'rejects an oversized layer');
  const hostile=JSON.stringify({name:'<img src=x onerror="window.__pwn=1">Evil</script>',domain:'<b>x</b>',gradient:{minValue:0,maxValue:4},
    techniques:[{techniqueID:'T1566',score:4,comment:'<script>window.__pwn=2</script>'},{techniqueID:'__proto__',score:1},{techniqueID:"T1059.001'><svg onload=alert(1)>",score:3},{techniqueID:'t1003',score:2,tactic:'x'},{techniqueID:'T1003',score:1},{techniqueID:'T1110',score:3,enabled:false}]});
  E(`COV.layer=parseLayer(${JSON.stringify(hostile)});covSave();rerender();`);
  ok(E('COV.layer.n')===2&&E('COV.layer.skipped')===3,'hostile layer: only valid IDs kept, others counted as skipped');
  ok(E('COV.layer.scores.T1566')===100&&E('COV.layer.scores.T1003')===50,'gradient normalised; highest score kept for repeated IDs');
  ok(E('!document.querySelector("#content img")&&!document.querySelector("#content script")&&!document.querySelector("#envCard b svg")'),'hostile layer name and comments are not rendered as HTML');
  ok(E('window.__pwn===undefined'),'hostile layer ran no script');
  ok(E('document.getElementById("envCard").textContent.includes("<img src=x")'),'hostile layer name shown as plain text');
  const sub=E(`Object.keys(TECH).find(id=>/^T1566\\./.test(id))`);
  if(sub)ok(E(`techCov('${sub}',3).score`)===100&&E(`techCov('${sub}',3).origin`)==='layer','sub-technique falls back to its parent score');
  // the UI file input path (FileReader)
  E(`window.__f=new File([${JSON.stringify(lay)}],'cov.json',{type:'application/json'});const fi=document.getElementById('covFile');Object.defineProperty(fi,'files',{value:[window.__f],configurable:true});fi.dispatchEvent(new Event('change'));`);
  await tick();
  ok(E('document.getElementById("covMsg").textContent').startsWith('Imported'),'file input imports a layer: '+E('document.getElementById("covMsg")&&document.getElementById("covMsg").textContent'));
  E(`(()=>{const fi=document.getElementById('covFile');Object.defineProperty(fi,'files',{value:[new File(['{"oops":1}'],'x.json')],configurable:true});fi.dispatchEvent(new Event('change'));})()`);
  await tick();
  ok(/not a Navigator layer/.test(E('document.getElementById("covMsg").textContent')),'file input reports a bad layer');
  // junk in storage is cleaned
  E(`localStorage.setItem(COV_KEY,JSON.stringify({mode:'custom',share:'yes',src:{edr:5,proc:.45,nope:.9},layer:{name:'n',scores:{bad:1,T1003:500,T1059:40,'T1059.001':-1}}}));covLoad();`);
  ok(E('JSON.stringify(COV.src)')==='{"proc":0.45}'&&E('COV.share')===false&&E('JSON.stringify(COV.layer.scores)')==='{"T1059":40}','stored coverage is validated on load');
  // forget
  E(`covForget();rerender();`);
  ok(E('localStorage.getItem(COV_KEY)')===null&&E('COV.mode')==='maturity'&&!E('COV.layer'),'forget clears saved coverage');

  /* ---- share links ---- */
  E(`COV.mode='custom';SRC_KEYS.forEach((k,i)=>COV.src[k]=COV_STATES[i%3]);COV.layer=parseLayer(${JSON.stringify(lay)});COV.share=false;covSave();`);
  ok(!/[#&]c=/.test(E('shareURL(CURRENT)')),'telemetry stays out of share links unless you opt in');
  E(`COV.share=true;covSave();`);
  const link=E('shareURL(CURRENT)');const cpar=new URLSearchParams(link.split('#')[1]).get('c');
  ok(/^[012]+$/.test(cpar||'')&&cpar.length===E('SRC_KEYS.length'),'opted-in link carries only the telemetry ticks');
  ok(link.length<500,'layer is never in the link');
  const senderOverall=E(`(()=>{const l=COV.layer;COV.layer=null;const v=covOf(CURRENT.flat.map(s=>s.id),3);COV.layer=l;return v;})()`);
  const B=page(link);errs.push(...B.errs);
  ok(B.E('!!COV_LINK')&&B.E('COV.mode')==='maturity','link telemetry is applied without touching the saved profile');
  ok(B.E('covOf(CURRENT.flat.map(s=>s.id),CURRENT.level)')===senderOverall,'link reproduces the sender telemetry scores');
  ok(B.E('!!document.getElementById("covLinkKeep")'),'link banner offers to keep or drop');
  B.E(`document.getElementById('covLinkKeep').click();`);
  ok(B.E('!COV_LINK&&COV.mode==="custom"&&!!localStorage.getItem(COV_KEY)'),'"Save these as mine" stores the link telemetry');
  const C=page(URL0.replace('#','#c=999&'));errs.push(...C.errs);
  ok(C.E('COV_LINK===null'),'a malformed c parameter is ignored');

  /* ---- exercise scorecard ---- */
  const S=page(URL0);const X=S.E;errs.push(...S.errs);
  const setRow=(i,f,v)=>X(`(()=>{const row=document.querySelectorAll('#scTable .sc-row:not(.sc-head)')[${i}];const el=row.querySelector('[data-f="${f}"]');el.value=${JSON.stringify(v)};el.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  setRow(0,'red.st','executed');setRow(0,'red.at','2026-03-02T10:00');setRow(0,'blue.out','alerted');setRow(0,'blue.at','2026-03-02T10:25');
  ok(X(`document.querySelectorAll('#scTable .sc-row:not(.sc-head)')[0].querySelector('.sc-ttd').textContent`)==='25 min','time to detect is worked out (25 min)');
  setRow(1,'red.st','executed');setRow(1,'red.at','2026-03-02T10:30');setRow(1,'blue.out','alerted');setRow(1,'blue.at','2026-03-02T10:45');
  setRow(2,'red.st','executed');setRow(2,'blue.out','none');
  setRow(3,'red.st','blocked');setRow(3,'blue.out','prevented');
  setRow(4,'red.st','failed');
  // hand-worked: attempted 4 (3 executed + 1 blocked); detected 3 (two alerted with times 25 and 15, one prevented without times); seen 3
  const st=JSON.parse(X('JSON.stringify((({ran,det,vis,mean,worst,nT,blocked,failed})=>({ran,det,vis,mean,worst,nT,blocked,failed}))(exStats(CURRENT)))'));
  ok(st.ran===4&&st.det===3&&st.vis===3&&st.mean===20&&st.worst===25&&st.nT===2&&st.blocked===1&&st.failed===1,'stats match the hand-worked example: '+JSON.stringify(st));
  const aar=X('aarMD(CURRENT)');
  ok(aar.includes('Detected (alerted or prevented): 3 of 4 attempted (75%)')&&aar.includes('mean 20 min, worst 25 min'),'after-action report totals');
  ok(/## Gaps to close\n- \*\*/.test(aar),'after-action report lists the missed step with a fix');
  ok(X('document.getElementById("scSum").textContent').includes('75%'),'summary strip updates');
  // notes are text, and CSV guards against formulas
  setRow(2,'red.n','=HYPERLINK("x") <script>window.__pwn=3</script>');setRow(2,'blue.n','pipe | here');
  X('rerender()');
  ok(X('!document.querySelector("#scTable script")&&window.__pwn===undefined'),'notes are not rendered as HTML');
  ok(X('document.querySelectorAll("#scTable [data-f=\\"red.n\\"]")[2].value').startsWith('=HYPERLINK'),'notes survive a re-render');
  ok(X('exCSV(CURRENT)').includes(`"'=HYPERLINK(""x"")`),'CSV neutralises formulas in notes');
  ok(X('aarMD(CURRENT)').includes('pipe \\| here'),'pipes are escaped in the Markdown tables');
  const obs=JSON.parse(X(`observedLayer(CURRENT,'enterprise')`));
  ok(obs.techniques.length>=4&&obs.techniques.every(t=>[0,25,50,85,100].includes(t.score)),'observed layer uses the outcome scores');
  // persistence and round trip
  X(`EX={key:'',steps:{}};render(CURRENT);`);
  ok(X('exStats(CURRENT).det')===3,'results persist in localStorage');
  const dump=X('exExport(CURRENT)');const before=X('JSON.stringify(EX.steps)');
  X(`exClear();rerender();`);ok(X('exStats(CURRENT).ran')===0,'clear empties the scorecard');
  X(`exImport(${JSON.stringify(dump)},CURRENT)`);ok(X('JSON.stringify(EX.steps)')===before,'export, clear, import round trip is exact');
  // the two-click clear button
  X(`document.getElementById('scClear').click();`);ok(X('exStats(CURRENT).ran')===4,'one click does not clear');
  X(`document.getElementById('scClear').click();`);ok(X('exStats(CURRENT).ran')===0,'second click clears');
  // red and blue in separate browsers, merged in a third
  const R=page(URL0),Bl=page(URL0),M=page(URL0);errs.push(...R.errs,...Bl.errs,...M.errs);
  R.E(`exSet('01|'+CURRENT.steps[0].id,'red','st','executed');exSet('01|'+CURRENT.steps[0].id,'red','at','2026-03-02T09:00');exSet('02|'+CURRENT.steps[1].id,'red','st','blocked');`);
  Bl.E(`exSet('01|'+CURRENT.steps[0].id,'blue','out','logged');exSet('01|'+CURRENT.steps[0].id,'blue','at','2026-03-02T09:40');exSet('02|'+CURRENT.steps[1].id,'blue','out','prevented');exSet('02|'+CURRENT.steps[1].id,'blue','n','EDR blocked it');`);
  M.E(`exImport(${JSON.stringify(R.E('exExport(CURRENT)'))},CURRENT);exImport(${JSON.stringify(Bl.E('exExport(CURRENT)'))},CURRENT);`);
  const m1=JSON.parse(M.E(`JSON.stringify(exGet('01|'+CURRENT.steps[0].id))`)),m2=JSON.parse(M.E(`JSON.stringify(exGet('02|'+CURRENT.steps[1].id))`));
  ok(m1.red.st==='executed'&&m1.red.at==='2026-03-02T09:00'&&m1.blue.out==='logged'&&m1.blue.at==='2026-03-02T09:40'&&m2.red.st==='blocked'&&m2.blue.out==='prevented'&&m2.blue.n==='EDR blocked it','red and blue halves merge without loss');
  M.E(`exImport(${JSON.stringify(R.E('exExport(CURRENT)'))},CURRENT)`);
  ok(JSON.parse(M.E(`JSON.stringify(exGet('01|'+CURRENT.steps[0].id))`)).blue.out==='logged','re-importing an older half changes nothing');
  ok(M.E(`(()=>{try{exImport(JSON.stringify({wetkoala_exercise:1,scenario:{key:'other',seed:'zzz'},steps:{}}),CURRENT);return '';}catch(e){return e.message;}})()`).includes('another scenario'),'results for another scenario are refused');
  ok(M.E(`(()=>{try{exImport('{"a":1}',CURRENT);return false;}catch(e){return true;}})()`),'a non-results file is refused');
  const junk=JSON.stringify({wetkoala_exercise:1,scenario:{key:M.E('exScenarioKey(CURRENT)')},steps:{'99|T9999':{red:{st:'executed',u:9e15}},['01|'+M.E('CURRENT.steps[0].id')]:{red:{st:'pwned',at:'<x>',n:5,u:9e15},blue:{out:'alerted',u:'x'}}}});
  const jr=JSON.parse(M.E(`JSON.stringify(exImport(${JSON.stringify(junk)},CURRENT))`));
  const j1=JSON.parse(M.E(`JSON.stringify(exGet('01|'+CURRENT.steps[0].id))`));
  ok(jr.unknown===1&&j1.red.st==='notrun'&&j1.red.at===''&&j1.red.n===''&&j1.blue.out==='logged','invalid values in an imported file are dropped');
  // file input path
  M.E(`(()=>{const fi=document.getElementById('scFile');Object.defineProperty(fi,'files',{value:[new File([exExport(CURRENT)],'r.json')],configurable:true});fi.dispatchEvent(new Event('change'));})()`);
  await tick();
  ok(/^Merged/.test(M.E('document.getElementById("scMsg").textContent')),'file input merges results');
  // "now" button sets a time and marks the step executed
  M.E(`document.querySelectorAll('#scTable .sc-row:not(.sc-head)')[5].querySelector('.sc-now').click();`);
  ok(M.E(`exGet('06|'+CURRENT.steps[5].id).red.st`)==='executed'&&/T\d\d:\d\d$/.test(M.E(`exGet('06|'+CURRENT.steps[5].id).red.at`)),'"now" sets the time and marks the step executed');

  /* ---- sample logs ---- */
  const lines=X('sampleLogs(CURRENT)').trim().split('\n').map(l=>JSON.parse(l));
  const pkd=JSON.parse(X('JSON.stringify([...new Set(CURRENT.flat.map(s=>s.id).filter(id=>DET[id]))])'));
  ok(pkd.every(id=>lines.some(e=>e.wk_rule===id&&e.wk_expect==='fire')&&lines.some(e=>e.wk_rule===id&&e.wk_expect==='quiet')),'sample logs: every packaged rule in the scenario has fire and quiet events');
  ok(lines.every((e,i)=>i===0||Date.parse(e['@timestamp'])>=Date.parse(lines[i-1]['@timestamp'])),'sample logs are in time order');
  ok(!/\[\.\]/.test(JSON.stringify(lines)),'sample log values are refanged reserved names');
  ok(X('sampleLogs(CURRENT)')===X('sampleLogs(CURRENT)'),'sample logs are deterministic');
  return {fails,errs,n};
};
