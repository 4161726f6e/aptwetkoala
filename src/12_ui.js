/* ============ Controls, permalink and boot ============ */
function hashParams(d,forShare){const p=new URLSearchParams({s:d.seedStr,m:d.mot,a:d.arch,i:d.ind,l:d.level,t:d.soph,r:d.region});if(ROLE)p.set('role',ROLE);
  /* Your telemetry goes in a link only when you opted in; imported layers never do. */
  if(COV_LINK)p.set('c',covEncode(COV_LINK));else if(forShare&&COV.share&&COV.mode==='custom')p.set('c',covEncode(COV.src));return p.toString();}
function shareURL(d){return location.origin+location.pathname+'#'+hashParams(d,true);}
function rerender(){if(!CURRENT)return;const y=window.scrollY||0;CURRENT.tabletop=buildTabletop(CURRENT);try{history.replaceState(null,'','#'+hashParams(CURRENT));}catch(e){}render(CURRENT);if(y>0&&window.scrollTo)try{window.scrollTo(0,y);}catch(e){}}
function readControls(){const v=id=>document.getElementById(id).value;return {s:v('seed').trim(),m:v('motive'),a:v('arch'),i:v('industry'),l:v('maturity'),t:v('soph'),r:v('region')};}
function setControls(c){const set=(id,v)=>{const el=document.getElementById(id);if(el&&[...el.options||[]].some(o=>o.value==v))el.value=v;else if(el&&id==='seed')el.value=v||'';};set('seed',c.s);set('motive',c.m);set('arch',c.a);set('industry',c.i);set('maturity',c.l);set('soph',c.t);set('region',c.r);}
function run(raw){
  const cfg=resolveConfig(raw);
  if(raw.role&&ROLES[raw.role])roleSet(raw.role);
  COV_LINK=raw.c?covDecode(String(raw.c)):null;
  generate(cfg);
  document.getElementById('seedUsed').textContent='Seed used: '+cfg.seedStr;
  try{history.replaceState(null,'','#'+hashParams(CURRENT));}catch(e){}
  render(CURRENT);
}
function populate(){
  const opt=(id,pairs)=>{const el=document.getElementById(id);el.innerHTML='<option value="auto">Auto / Random</option>'+pairs.map(([v,n])=>`<option value="${v}">${esc(n)}</option>`).join('');};
  opt('motive',MOT_KEYS.map(k=>[k,MOTIVES[k].name]));
  opt('arch',Object.keys(ARCH).map(k=>[k,ARCH[k].nm]));
  opt('industry',Object.keys(IND).map(k=>[k,IND[k].nm]));
  opt('soph',[2,3,4,5].map(k=>[k,SOPH_LABEL[k]+' (Tier '+k+')']));
  opt('region',REGIONS.map(r=>[r,r]));
  const m=document.getElementById('maturity');m.innerHTML=[1,2,3,4,5].map(l=>`<option value="${l}"${l===3?' selected':''}>L${l} · ${MATURITY[l].nm}</option>`).join('');
}
function boot(){
  covLoad();roleLoad();fillIntro();
  document.querySelectorAll('#roles [data-role]').forEach(b=>b.addEventListener('click',()=>{roleSet(b.dataset.role);if(CURRENT)rerender();}));
  paintRoles();
  populate();
  document.getElementById('gen').addEventListener('click',()=>run(readControls()));
  document.getElementById('seed').addEventListener('keydown',e=>{if(e.key==='Enter')run(readControls());});
  document.getElementById('maturity').addEventListener('change',()=>{if(CURRENT){CURRENT.level=parseInt(document.getElementById('maturity').value,10);rerender();}});
  if(location.hash.length>2){const p=Object.fromEntries(new URLSearchParams(location.hash.slice(1)));setControls(p);run(p);}
}
if(typeof document!=='undefined'&&document.getElementById('gen'))boot();
