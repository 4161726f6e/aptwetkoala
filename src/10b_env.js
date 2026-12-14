/* ============ Your Environment card (v3) ============ */
// Steps scoring below `under` (30 = "Likely missed", 55 = not "Likely detected"; same cut-offs as visLabel)
function blindSpots(d,under=30){
  const seen=new Set(),out=[];
  d.steps.forEach((s,i)=>{if(seen.has(s.id))return;seen.add(s.id);const cv=techCov(s.id,d.level);if(cv.score<under)out.push({s,i,cv,fix:fixFor(s.id,d)});});
  return out;
}
function envCardHTML(d){
  const c=covEff(),custom=c.mode==='custom',L=MATURITY[d.level];
  const pre=srcPrefill(d.level),cur=custom?c.src:pre;
  const used={};d.steps.forEach(s=>s.t.src.forEach(k=>{used[k]=(used[k]||0)+1;}));
  const row=k=>{const v=stateOf(cur[k]!==undefined?cur[k]:0);
    return `<div class="env-row"><div>${esc(SRC[k].n)}${used[k]?`<small>used by ${used[k]} plan step${used[k]===1?'':'s'}</small>`:''}</div>
      <select data-src="${k}" data-v="${v}" aria-label="${esc(SRC[k].n)}"${c.link?' disabled':''}>${COV_STATE_NM.map((n,i)=>`<option value="${i}"${i===v?' selected':''}>${n}</option>`).join('')}</select></div>`;};
  const rel=SRC_KEYS.filter(k=>used[k]).sort((a,b)=>used[b]-used[a]),other=SRC_KEYS.filter(k=>!used[k]);
  let status='';
  if(c.link)status=`<div class="env-status link">You are viewing telemetry settings that came with a share link. Your own saved settings are unchanged. <button class="xbtn sm" id="covLinkKeep">Save these as mine</button> <button class="xbtn sm" id="covLinkDrop">Go back to mine</button></div>`;
  else if(COV.layer){const inScen=[...new Set(d.flat.map(s=>s.id))].filter(id=>layerScore(id)!==null).length;
    status=`<div class="env-status">Layer in use: <b>${esc(COV.layer.name)}</b>${COV.layer.domain?' ('+esc(COV.layer.domain)+')':''} · ${COV.layer.n} scored techniques, ${inScen} of ${new Set(d.flat.map(s=>s.id)).size} in this scenario${COV.layer.skipped?' · '+COV.layer.skipped+' entries skipped (no score or not an ATT&amp;CK ID)':''}. Layer scores win over telemetry and the estimate.</div>`;}
  const bs=blindSpots(d),weak=blindSpots(d,55),tune=weak.filter(x=>x.cv.score>=30),nTech=new Set(d.steps.map(s=>s.id)).size;
  const gapLi=(x,kind)=>`<li><b>${String(x.i+1).padStart(2,'0')} ${x.s.id}</b>${esc(x.s.nm)} · ${kind} · ${x.cv.score}% from ${originText(x.cv.origin)}<span><br>To close it, ${esc(x.fix.text)}.</span></li>`;
  const shown=[...bs.map(x=>gapLi(x,'likely missed')),...tune.map(x=>gapLi(x,'needs tuning'))];
  const gapSum=!weak.length?'<li style="color:var(--jade)">Every step in this scenario would likely raise an alert with the current settings.</li>'
    :`<li class="gapsum"><span>Of ${nTech} technique${nTech===1?'':'s'}, ${nTech-weak.length} would likely alert as things stand, ${tune.length} would need tuning first and ${bs.length} would likely be missed.</span></li>`;
  const bsHTML=gapSum+shown.slice(0,8).join('')+(shown.length>8?`<li><span>${shown.length-8} more in the Detection Lab below.</span></li>`:'');
  return `<div class="card col-12" id="envCard"><h3>Your Environment<span class="idx">BASIS: ${esc(covBasis(d).toUpperCase())} · STAYS IN THIS BROWSER</span></h3>
    <div class="env-intro">Swap the estimate for what you actually run. Set each telemetry source to what you collect, or import an ATT&amp;CK Navigator layer of your detection coverage (from your SIEM content, DeTT&amp;CT or a vendor). Every score on this page then follows your settings. Settings are saved in this browser only and are never uploaded.</div>
    <div class="env-ctl">
      <label><input type="radio" name="covMode" value="maturity"${custom?'':' checked'}${c.link?' disabled':''}> Use the L${d.level} ${esc(L.nm)} estimate</label>
      <label><input type="radio" name="covMode" value="custom"${custom?' checked':''}${c.link?' disabled':''}> Use my telemetry</label>
      <button class="xbtn sm" id="covPrefill"${c.link?' disabled':''}>Reset my telemetry to L${d.level}</button>
      <button class="xbtn sm" id="covImportBtn">Import Navigator layer</button><input type="file" id="covFile" accept=".json,application/json" hidden>
      ${COV.layer&&!c.link?'<button class="xbtn sm" id="covLayerRm">Remove layer</button>':''}
      <button class="xbtn sm warn" id="covForget">Forget my coverage</button>
      <label title="Off by default, because a link would show your telemetry gaps to anyone who has it. Imported layers never go in links."><input type="checkbox" id="covShare"${COV.share?' checked':''}${c.link?' disabled':''}> Include my telemetry in share links</label>
    </div>${status}<div class="env-status" id="covMsg" hidden></div>
    <div class="env-cols"><div><div class="mat-k">Telemetry this scenario relies on</div><div class="env-grid">${rel.map(row).join('')}</div>
      ${other.length?`<details class="env-more"><summary>Other telemetry sources (${other.length})</summary><div class="env-grid">${other.map(row).join('')}</div></details>`:''}</div>
      <div><div class="mat-k">Gaps in this scenario (${weak.length})</div><ul class="gaplist">${bsHTML}</ul></div></div></div>`;
}
function covMsg(t,err){const m=document.getElementById('covMsg');if(!m)return;m.hidden=false;m.className='env-status'+(err?' err':'');m.textContent=t;}
function wireEnv(d){
  const card=document.getElementById('envCard');if(!card)return;
  card.querySelectorAll('input[name="covMode"]').forEach(r=>r.onchange=()=>{
    if(r.value==='custom'&&COV.mode!=='custom'&&!Object.keys(COV.src).length)COV.src=srcPrefill(d.level);
    COV.mode=r.value;covSave();rerender();});
  card.querySelectorAll('select[data-src]').forEach(sel=>sel.onchange=()=>{
    if(COV.mode!=='custom'){const keep=Object.keys(COV.src).length?COV.src:srcPrefill(d.level);COV.src=Object.assign({},keep);COV.mode='custom';}
    COV.src[sel.dataset.src]=COV_STATES[+sel.value]||0;covSave();rerender();});
  const pf=document.getElementById('covPrefill');if(pf)pf.onclick=()=>{COV.src=srcPrefill(d.level);covSave();rerender();covMsg('Telemetry reset to the L'+d.level+' estimate.'+(COV.mode==='custom'?'':' Choose "Use my telemetry" to apply it.'));};
  const file=document.getElementById('covFile');
  document.getElementById('covImportBtn').onclick=()=>file.click();
  file.onchange=()=>{const f=file.files&&file.files[0];file.value='';if(!f)return;
    if(f.size>LAYER_MAX_BYTES){covMsg('That file is larger than 2 MB, so it was not read.',true);return;}
    const rd=new FileReader();rd.onload=()=>{try{const L=parseLayer(String(rd.result));COV_LINK=null;COV.layer=L;const saved=covSave();rerender();
      covMsg('Imported '+L.n+' scored technique'+(L.n===1?'':'s')+(L.skipped?' ('+L.skipped+' entries skipped)':'')+'.'+(saved?'':' This browser would not save it, so it lasts until you close the page.'));}catch(err){covMsg(err.message,true);}};
    rd.onerror=()=>covMsg('Could not read that file.',true);rd.readAsText(f);};
  const rm=document.getElementById('covLayerRm');if(rm)rm.onclick=()=>{COV.layer=null;covSave();rerender();covMsg('Layer removed.');};
  let armed=0;const fg=document.getElementById('covForget');
  fg.onclick=()=>{if(Date.now()-armed<5000){covForget();COV_LINK=null;rerender();covMsg('Your coverage settings were removed from this browser.');return;}armed=Date.now();fg.textContent='Click again to forget';setTimeout(()=>{if(fg.isConnected)fg.textContent='Forget my coverage';},5000);};
  const sh=document.getElementById('covShare');if(sh)sh.onchange=()=>{COV.share=sh.checked;covSave();covMsg(sh.checked?'Share links now include your telemetry settings'+(COV.mode==='custom'?'':' (once you choose "Use my telemetry")')+'. Imported layers are never included.':'Share links no longer include your telemetry settings.');};
  const keep=document.getElementById('covLinkKeep');if(keep)keep.onclick=()=>{COV.src=Object.assign({},COV_LINK);COV.mode='custom';COV_LINK=null;covSave();rerender();covMsg('Saved as your telemetry settings.');};
  const drop=document.getElementById('covLinkDrop');if(drop)drop.onclick=()=>{COV_LINK=null;rerender();};
}
