/* v3.1 checks: fixes from the read-through of seed mxnd68pffms4.
   Generates every motivation x campaign pattern and checks wording, gaps, injects and motive fit.
   Called from run.js. Each check pushes a message on failure. */
module.exports.run=function({page,textProblems}){
  const fails=[],errs=[];let n=0;
  const ok=(cond,msg)=>{n++;if(!cond)fails.push(msg);};
  const P=page();const E=P.E;errs.push(...P.errs);
  const mots=E('MOT_KEYS'),arcs=E('Object.keys(ARCH)');
  const MONEY=['T1657','T1486','T1490','T1496.001','T1485.001'];
  const pageText=`(()=>{const w=document.createTreeWalker(document.getElementById('content'),NodeFilter.SHOW_TEXT);const a=[];while(w.nextNode())a.push(w.currentNode.nodeValue);return a.join(' ¦ ');})()`;
  for(const a of arcs){
    ok(E(`ARCH['${a}'].inj.length`)>=3,`${a}: has at least 3 pattern injects`);
    for(const m of mots){
      const tag=`${m}/${a}`;
      E(`document.getElementById('seed').value='v31';document.getElementById('motive').value='${m}';document.getElementById('arch').value='${a}';document.getElementById('industry').value='telecom';document.getElementById('soph').value='4';document.getElementById('gen').click();`);
      const txt=E(pageText);
      textProblems(txt).forEach(p=>fails.push(tag+': '+p));
      // 1: articles before vowel-initial labels in the intel report
      const art=txt.match(/\ba (Established|Advanced|Elite|Organized|Ideologically|[aeio]\w*-tier)\b/i);
      ok(!art,`${tag}: wrong article "${art&&art[0]}"`);
      // 2: arsenal count agrees in number
      const ar=txt.match(/(\d+) (ENTRY|ENTRIES)\b/);
      ok(ar&&((ar[1]==='1')===(ar[2]==='ENTRY')),`${tag}: arsenal header "${ar&&ar[0]}"`);
      // 3: gaps list counts every technique that is not likely detected
      const weak=E(`new Set(CURRENT.steps.filter(s=>techCov(s.id,CURRENT.level).score<55).map(s=>s.id)).size`);
      ok(E(`blindSpots(CURRENT,55).length`)===weak,`${tag}: gaps cover every technique under 55`);
      ok(E(`document.querySelector('#envCard').textContent.includes('Gaps in this scenario (${weak})')`),`${tag}: gaps header shows ${weak}`);
      if(weak)ok(!E(`document.querySelector('#envCard .gaplist').textContent.includes('would likely raise an alert with the current')`),`${tag}: no "all clear" line while gaps exist`);
      // 4: pattern injects come first
      const tt=E('JSON.stringify(CURRENT.tabletop.phases.map(p=>p.inj))');const inj=JSON.parse(tt);
      const pat=E('JSON.stringify(CURRENT.A.inj)');const PI=JSON.parse(pat);
      ok(inj[0]===null,`${tag}: first phase has no inject`);
      inj.slice(1,1+PI.length).forEach((x,k)=>ok(x===PI[k],`${tag}: phase ${k+2} inject should come from the pattern`));
      // 5: the T1657 question fits the pattern
      const qs=E('JSON.stringify(CURRENT.tabletop.phases.flatMap(p=>p.q))');
      if(a==='aitm_bec')ok(!/extortion|help desk/i.test(qs),`${tag}: no extortion or help-desk question on BEC`);
      if(a==='aitm_bec'&&E(`CURRENT.steps.some(s=>s.id==='T1657')`))ok(/recall/.test(qs),`${tag}: BEC payment-recall question`);
      // 6: espionage on a pattern that lists it does not end in money or ransomware
      if(m==='espionage'&&E(`(ARCH['${a}'].mw.espionage||0)>0`)){
        const ids=JSON.parse(E('JSON.stringify(CURRENT.steps.map(s=>s.id))'));
        const hit=ids.filter(x=>MONEY.includes(x));
        ok(!hit.length,`${tag}: espionage plan has money or ransomware steps ${hit.join(',')}`);
        ok(!/mule account|ransomware|extorts/.test(E('CURRENT.A.sum')),`${tag}: summary fits espionage`);
      }
    }
  }
  // the reported scenario: espionage on AiTM/BEC collects mail instead of redirecting a payment
  E(`document.getElementById('seed').value='mxnd68pffms4';document.getElementById('motive').value='espionage';document.getElementById('arch').value='aitm_bec';document.getElementById('industry').value='telecom';document.getElementById('soph').value='3';document.getElementById('gen').click();`);
  ok(E(`CURRENT.steps.some(s=>s.id==='T1213.002')&&!CURRENT.steps.some(s=>s.id==='T1657'||s.id==='T1684.001')`),'mxnd68pffms4: espionage BEC ends in collection');
  ok(E(`CURRENT.steps.some(s=>s.phase==='Collection & spread')`),'mxnd68pffms4: final phase renamed');
  ok(!E(`JSON.stringify(CURRENT.tabletop.phases.map(p=>p.inj))`).includes('router'),'mxnd68pffms4: no router injects before pattern injects run out');
  errs.push(...P.errs);
  return {fails,errs,n};
};
