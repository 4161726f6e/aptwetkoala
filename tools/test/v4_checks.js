/* v4 checks: evasion variants and rule robustness (src/08b_variants.js).
   The Sigma results themselves (caught / hard) are asserted with pySigma in sigma_events.py; these checks cover
   the data model, the score maths, the sample-log labels and what the page shows. Called from run.js. */
module.exports.run=function({page,textProblems}){
  const fails=[],errs=[];let n=0;
  const ok=(cond,msg)=>{n++;if(!cond)fails.push(msg);};
  const P=page();const E=P.E;errs.push(...P.errs);
  const J=s=>JSON.parse(E(`JSON.stringify(${s})`));

  /* ---- data model ---- */
  const V=J('VAR'),C=J('Object.keys(VAR_CLASS)'),HK=J('Object.keys(HARD)'),TP=J('Object.fromEntries(Object.keys(VAR).map(id=>[id,EVT[id]&&EVT[id].tp[0]]))');
  Object.keys(V).forEach(id=>{
    ok(E(`!!DET['${id}']&&!!EVT['${id}']`),`${id}: variants belong to a packaged rule with events`);
    ok(!E(`!!DET['${id}'].corr`),`${id}: no variants on correlation rules yet`);
    V[id].forEach((v,i)=>{const tag=`${id} variant ${i+1} (${v.why})`;
      ok(C.includes(v.c),`${tag}: known class ${v.c}`);
      ok(Number.isInteger(v.ms)&&v.ms>=2&&v.ms<=5,`${tag}: ms between 2 and 5`);
      ok(typeof v.why==='string'&&v.why.length>3&&/^[A-Z]/.test(v.why),`${tag}: has a capitalised note`);
      ok(/^https:\/\/[a-z0-9.-]+\//.test(v.ref),`${tag}: public https source`);
      ok(typeof v.caught==='boolean',`${tag}: caught is true or false`);
      ok(HK.includes(id)?typeof v.hard==='boolean':v.hard===undefined,`${tag}: hard set only for hardened rules`);
      const keys=Object.keys(v.ev);
      ok(keys.length>0&&keys.some(k=>TP[id][k]!==v.ev[k]),`${tag}: differs from the match event`);
      ok(keys.every(k=>typeof v.ev[k]==='string'||typeof v.ev[k]==='number'),`${tag}: plain field values`);
      ok(!/https?:|\b(?!10\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(JSON.stringify(v.ev)),`${tag}: no URLs or non-reserved addresses`);
    });
  });
  ok(Object.values(V).reduce((s,a)=>s+a.length,0)===35,'first slice has 35 variants');

  /* ---- score maths ---- */
  const all=Object.keys(V);
  [2,3,4,5].forEach(t=>{
    all.forEach(id=>{const r=J(`robust('${id}',${t})`),exp=V[id].filter(v=>v.ms<=t);
      ok(r.tested===exp.length&&r.caught===exp.filter(v=>v.caught).length&&r.missed.length===r.tested-r.caught,`${id} tier ${t}: caught/tested/missed`);
      ok(HK.includes(id)?r.hard===exp.filter(v=>v.hard).length:r.hard===null,`${id} tier ${t}: hardened count`);});
  });
  const s5=J(`robustSum(${JSON.stringify(all)},5)`),s2=J(`robustSum(${JSON.stringify(all)},2)`);
  ok(s5.caught===11&&s5.tested===35,`all six rules catch 11 of 35 forms (got ${s5.caught} of ${s5.tested})`);
  ok(s2.caught===11&&s2.tested===19,`against a tier 2 actor they catch 11 of 19 (got ${s2.caught} of ${s2.tested})`);
  ok(E(`robust('T1219',5).hard`)===5&&E(`robust('T1003.001',5).hard`)===6,'hardened rules catch 5 of 6 and 6 of 6');
  ok(E(`robust('T1105',5)`)===null,'rules without variants have no score');
  ok(E(`robustSum(['T1219','T1219'],5).tested`)===6,'robustSum counts each rule once');
  ok(E(`robustText({caught:1,tested:1})`)==='catches 1 of 1 form'&&E(`robustText({caught:0,tested:3})`)==='catches 0 of 3 forms','robustText wording');

  /* ---- scenarios: sample logs, Sigma, page ---- */
  const arcs=E('Object.keys(ARCH)');const seen=new Set();let chipChecks=0;
  const pageText=`(()=>{const w=document.createTreeWalker(document.getElementById('content'),NodeFilter.SHOW_TEXT);const a=[];while(w.nextNode())a.push(w.currentNode.nodeValue);return a.join(' ¦ ');})()`;
  for(const a of arcs)for(const t of [2,5]){
    E(`document.getElementById('seed').value='v4';document.getElementById('arch').value='${a}';document.getElementById('industry').value='finance';document.getElementById('motive').value='auto';document.getElementById('soph').value='${t}';document.getElementById('gen').click();`);
    const tag=`${a} tier ${t}`;
    const ids=J(`[...new Set(CURRENT.steps.map(s=>s.id).filter(id=>DET[id]))]`);const vids=ids.filter(id=>V[id]);
    const lines=E('sampleLogs(CURRENT)').split('\n').filter(Boolean).map(l=>JSON.parse(l));
    vids.forEach(id=>{seen.add(id);
      const ev=lines.filter(e=>e.wk_rule===id&&e.wk_expect==='variant');
      ok(ev.length===V[id].filter(v=>v.ms<=t).length,`${tag} ${id}: one variant event per form this tier uses`);
      ok(ev.every(e=>e.wk_ms<=t&&typeof e.wk_packaged_catches==='boolean'&&C.includes(e.wk_variant)&&e.wk_variant_why),`${tag} ${id}: variant labels`);
      ok(ev.every(e=>V[id].some(v=>v.why===e.wk_variant_why&&v.caught===e.wk_packaged_catches)),`${tag} ${id}: labels match the variant list`);
      ok(HK.includes(id)?ev.every(e=>typeof e.wk_hardened_catches==='boolean'):ev.every(e=>!('wk_hardened_catches' in e)),`${tag} ${id}: hardened label only on hardened rules`);
      const rule=lines.filter(e=>e.wk_rule===id);const fi=rule.findIndex(e=>e.wk_expect==='variant');
      ok(fi>0&&rule.slice(fi).every(e=>e.wk_expect==='variant'),`${tag} ${id}: variants come after the match and near-miss events`);
      ok(!/\{(U|H|D|C2|IP|EXT)\}/.test(JSON.stringify(ev)),`${tag} ${id}: placeholders filled`);
      // match and near-miss events are the same with or without variants
      ok(E(`JSON.stringify(ruleEvents('${id}',CURRENT,0,{soph:2}).filter(e=>e.wk_expect!=='variant'))===JSON.stringify(ruleEvents('${id}',CURRENT,0,{soph:5}).filter(e=>e.wk_expect!=='variant'))`),`${tag} ${id}: variants leave match and near-miss events unchanged`);
      // page: chip and variant list
      const r=J(`robust('${id}',${t})`);
      ok(E(`[...document.querySelectorAll('details.lab')].some(x=>x.querySelector('.lab-id').textContent==='${id}'&&x.querySelector('.lab-rob')&&x.querySelector('.lab-rob').textContent==='${r.caught}/${r.tested} forms')`),`${tag} ${id}: lab chip shows ${r.caught}/${r.tested} forms`);
      ok(E(`[...document.querySelectorAll('details.lab')].find(x=>x.querySelector('.lab-id').textContent==='${id}').querySelectorAll('.varlist li').length`)===r.tested,`${tag} ${id}: lab lists each form`);
      ok(E(`[...document.querySelectorAll('details.lab')].find(x=>x.querySelector('.lab-id').textContent==='${id}').querySelectorAll('.varlist li.miss em').length`)===r.tested-r.caught,`${tag} ${id}: each missed form has a fix`);
      ok(!!E(`[...document.querySelectorAll('details.lab')].find(x=>x.querySelector('.lab-id').textContent==='${id}').querySelector('.hardpane')`)===HK.includes(id),`${tag} ${id}: hardened rule shown only where there is one`);
      chipChecks++;
    });
    ids.filter(id=>!V[id]).forEach(id=>ok(!E(`[...document.querySelectorAll('details.lab')].some(x=>x.querySelector('.lab-id').textContent==='${id}'&&x.querySelector('.lab-rob'))`),`${tag} ${id}: no chip without variants`));
    const sum=J(`robustSum(${JSON.stringify(ids)},${t})`);
    const cr=E(`(document.querySelector('.cov-rob')||{}).textContent||''`);
    ok(vids.length?cr.includes(`${sum.caught} of ${sum.tested}`)&&cr.includes(`Tier ${t}`):cr==='',`${tag}: coverage card robustness line`);
    const pack=E('sigmaPack(CURRENT)');ok(!/_hard\b/.test(pack),`${tag}: hardened rules stay out of the rule pack`);
    vids.filter(id=>HK.includes(id)).forEach(id=>{const h=E(`buildSigma('${id}',CURRENT,true)`),b=E(`buildSigma('${id}',CURRENT)`);
      ok(h.match(/^id: (.+)$/m)[1]!==b.match(/^id: (.+)$/m)[1]&&/^name: \S+_hard$/m.test(h),`${tag} ${id}: hardened rule has its own id and name`);});
    textProblems(E(pageText)).forEach(p=>fails.push(tag+': '+p));
  }
  ok(all.every(id=>seen.has(id)),`every rule with variants appears in some scenario (missing ${all.filter(id=>!seen.has(id)).join(',')})`);
  ok(chipChecks>0,'variant page checks ran');
  // coverage figures do not change in this slice
  ok(E(`techCov('T1219',3,null,true).score`)===Math.round(E(`Math.max(...T('T1219').src.map(k=>srcAvail(3,k,true)))`)*100),'coverage of a rule with variants is unchanged');
  errs.push(...P.errs);
  return {fails,errs,n};
};
