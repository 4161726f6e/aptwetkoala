#!/usr/bin/env node
/* WetKoala end-to-end check in jsdom.
   - Generates every industry x campaign pattern x 3 seeds (cycling maturity) and exercises every export.
   - Fails on script errors, "undefined"/"NaN" in the page, and doubled words such as "the the".
   - Runs the v3, v3.1 and v4 (evasion variants) checks.
   - Writes out/rules.json (every packaged rule with its Sigma, KQL, SPL, sample events, variants and any hardened rule) and
     out/caldera.json for the Python checks.
   Usage: node tools/test/run.js            (from the repo root, after python3 tools/build.py) */
const {JSDOM,VirtualConsole}=require('jsdom');
const fs=require('fs'),path=require('path');
const root=path.resolve(__dirname,'..','..');
const html=fs.readFileSync(path.join(root,'apt-emulation-console.html'),'utf8');
const outDir=path.join(__dirname,'out');fs.mkdirSync(outDir,{recursive:true});

function page(url){
  const errs=[];
  /* jsdom cannot follow a download link; every other jsdom error counts as a failure */
  const vc=new VirtualConsole();vc.on('jsdomError',e=>{if(!/navigation to another Document/.test(e.message))errs.push('jsdom: '+e.message);});
  const dom=new JSDOM(html,{runScripts:'dangerously',url:url||'https://aptwetkoala.com/',pretendToBeVisual:true,virtualConsole:vc});
  const w=dom.window;w.addEventListener('error',e=>errs.push(e.message));
  w.navigator.clipboard={writeText:()=>Promise.resolve()};
  w.URL.createObjectURL=()=>'blob:x';w.URL.revokeObjectURL=()=>{};
  w.__downloads=[];
  return {w,errs,E:s=>w.eval(s)};
}
const DOUBLE=[/\b(the|a|an)\s+(the|a|an)\b/i,/\b([a-z]{3,})\s+\1\b/i];
function textProblems(t){const out=[];for(const re of DOUBLE){const m=t.match(re);if(m)out.push('doubled words: "'+t.slice(Math.max(0,m.index-30),m.index+m[0].length+30).replace(/\s+/g,' ')+'"');}
  const bad=t.replace(/https?:\S*/g,'').match(/.{0,40}\b(undefined|NaN)\b|\[object Object\]/);if(bad)out.push('bad text: '+bad[0]);return out;}

const P=page();const {E}=P;
const inds=E('Object.keys(IND)'),arcs=E('Object.keys(ARCH)');
let runs=0;const fails=[];const cald=[];
const EXPORTS=E(`Array.from(document.querySelectorAll('#content button[id^="x"], .xbtns button[id^="x"]')).map(b=>b.id)`);
for(const i of inds)for(const a of arcs)for(const s of ['alpha','b7','zz9']){
  try{
    E(`document.getElementById('seed').value='${s}';document.getElementById('industry').value='${i}';document.getElementById('arch').value='${a}';document.getElementById('maturity').value='${1+runs%5}';document.getElementById('gen').click();`);
    E(`sigmaPack(CURRENT);worksheet(CURRENT);atomicPlan(CURRENT);tabletopMD(CURRENT);ttpCSV(CURRENT);iocCSV(CURRENT);JSON.stringify(dossierJSON(CURRENT));calderaProfile(CURRENT);CURRENT.domains.forEach(x=>JSON.parse(navigatorLayer(CURRENT,x)));`);
    E(`document.querySelectorAll('#content button[id^="x"]').forEach(b=>b.click());document.querySelectorAll('[data-nav]').forEach(b=>b.click());['scAAR','scLayer','scCSV','scExp'].forEach(id=>document.getElementById(id).click());`);
    E(`sampleLogs(CURRENT).split('\\n').filter(Boolean).forEach(l=>JSON.parse(l));aarMD(CURRENT);exCSV(CURRENT);CURRENT.domains.forEach(x=>JSON.parse(observedLayer(CURRENT,x)));`);
    E(`const m=document.getElementById('maturity');m.value='5';m.dispatchEvent(new Event('change'));`);
    E(`const o=document.querySelector('.ch-opt');if(o){o.click();const nx=document.querySelector('.ch-next');if(nx)nx.click();}`);
    const txt=E(`(()=>{const w=document.createTreeWalker(document.getElementById('content'),NodeFilter.SHOW_TEXT);const a=[];while(w.nextNode())a.push(w.currentNode.nodeValue);return a.join(' ¦ ');})()+'\\n'+tabletopMD(CURRENT)+'\\n'+worksheet(CURRENT)+'\\n'+atomicPlan(CURRENT)`);
    textProblems(txt).forEach(p=>fails.push([i,a,s,p]));
    if(s==='alpha')cald.push(E('calderaProfile(CURRENT)'));
    runs++;
  }catch(e){fails.push([i,a,s,String(e.stack||e).slice(0,300)]);}
}
// every packaged rule, with its sample events and every variant (tier 5), from one fixed scenario
E(`document.getElementById('seed').value='val';document.getElementById('industry').value='finance';document.getElementById('arch').value='auto';document.getElementById('gen').click();`);
const rules=E(`Object.keys(DET).map(id=>({id,sigma:buildSigma(id,CURRENT),corr:buildCorr(id,CURRENT),kql:fill(DET[id].kql,CURRENT.ctx),spl:fill(DET[id].spl,CURRENT.ctx),hard:(typeof HARD!=='undefined'&&HARD[id])?buildSigma(id,CURRENT,true):null,events:(typeof ruleEvents==='function'?ruleEvents(id,CURRENT,Date.UTC(2026,0,5,14),{soph:5}):[])}))`);
fs.writeFileSync(path.join(outDir,'rules.json'),JSON.stringify(rules,null,1));
fs.writeFileSync(path.join(outDir,'caldera.json'),JSON.stringify(cald));
// a share link restores the same scenario
const H=page('https://aptwetkoala.com/#s=abc&m=financial&a=ransom_esxi&i=healthcare&l=2&t=4&r=Western+Europe');
const c=H.E('CURRENT');const restored=c&&[c.seedStr,c.mot,c.arch,c.ind,c.level,c.soph,c.region].join(',');
if(restored!=='abc,financial,ransom_esxi,healthcare,2,4,Western Europe')fails.push(['hash','','','share link restored '+restored]);
const errs=P.errs.concat(H.errs);
const v3=require('./v3_checks.js');
const v31=require('./v31_checks.js');
const v4=require('./v4_checks.js');
v3.run({page,textProblems}).then(r=>{
  r.fails.forEach(f=>fails.push(['v3','','',f]));r.errs.forEach(e=>errs.push(e));
  const r31=v31.run({page,textProblems});r31.fails.forEach(f=>fails.push(['v3.1','','',f]));r31.errs.forEach(e=>errs.push(e));
  const r4=v4.run({page,textProblems});r4.fails.forEach(f=>fails.push(['v4','','',f]));r4.errs.forEach(e=>errs.push(e));
  console.log(`scenarios ${runs}, failures ${fails.length}, script errors ${errs.length}, rules written ${rules.length}, v3 checks ${r.n}, v3.1 checks ${r31.n}, v4 checks ${r4.n}`);
  fails.slice(0,25).forEach(f=>console.log('  FAIL',f.join(' | ')));errs.slice(0,5).forEach(e=>console.log('  ERROR',e));
  process.exit(fails.length||errs.length?1:0);
});
