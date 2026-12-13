/* ============ Your own coverage (v3) ============
   Kept only in this browser (localStorage). Nothing here is ever sent anywhere.
   mode: 'maturity' uses the maturity profile; 'custom' uses your telemetry ticks.
   layer: scores from an imported ATT&CK Navigator layer; they win over both. */
const COV_KEY='wetkoala.coverage.v1';
const COV_STATES=[0,.45,.9];               /* not collected / collected, not alerting / alerting */
const COV_STATE_NM=["Not collected","Collected","Alerting"];
const SRC_KEYS=Object.keys(SRC);
let COV={mode:'maturity',src:{},layer:null,share:false};
let COV_LINK=null;                          /* telemetry from a share link, shown without touching your saved profile */
function covEff(){return COV_LINK?{mode:'custom',src:COV_LINK,layer:null,link:true}:COV;}
function covActive(){const c=covEff();return c.mode==='custom'||!!c.layer;}
function layerScore(id){const L=covEff().layer;if(!L)return null;const s=L.scores;
  if(Object.prototype.hasOwnProperty.call(s,id))return s[id];
  const p=id.split('.')[0];if(p!==id&&Object.prototype.hasOwnProperty.call(s,p))return s[p];return null;}
function originText(o){return o==='layer'?'your layer':o==='telemetry'?'your telemetry':'maturity estimate';}
function covBasis(d){const c=covEff();
  if(c.link)return 'telemetry from a shared link';
  if(c.layer&&c.mode==='custom')return 'your layer, then your telemetry';
  if(c.layer)return 'your layer, then the L'+d.level+' estimate';
  if(c.mode==='custom')return 'your telemetry';
  return 'L'+d.level+' '+MATURITY[d.level].nm+' estimate';}
function stateOf(v){return v>=.7?2:v>=.3?1:0;}
function srcPrefill(level){const o={};SRC_KEYS.forEach(k=>{o[k]=COV_STATES[stateOf(srcAvail(level,k,true))];});return o;}
function covClean(o){
  const out={mode:'maturity',src:{},layer:null,share:false};if(!o||typeof o!=='object')return out;
  if(o.mode==='custom')out.mode='custom';out.share=o.share===true;
  if(o.src&&typeof o.src==='object')SRC_KEYS.forEach(k=>{const v=+o.src[k];if(COV_STATES.includes(v))out.src[k]=v;});
  if(o.layer&&typeof o.layer==='object'&&o.layer.scores&&typeof o.layer.scores==='object'){
    const sc={};let n=0;Object.keys(o.layer.scores).forEach(id=>{const v=+o.layer.scores[id];if(/^T\d{4}(\.\d{3})?$/.test(id)&&Number.isFinite(v)&&v>=0&&v<=100&&n<20000){sc[id]=Math.round(v);n++;}});
    if(n)out.layer={name:String(o.layer.name||'Imported layer').slice(0,80),domain:String(o.layer.domain||'').slice(0,40),scores:sc,n,skipped:Math.max(0,parseInt(o.layer.skipped,10)||0)};
  }
  return out;
}
function covLoad(){try{const s=localStorage.getItem(COV_KEY);if(s)COV=covClean(JSON.parse(s));}catch(e){}}
function covSave(){try{localStorage.setItem(COV_KEY,JSON.stringify(COV));return true;}catch(e){return false;}}
function covForget(){COV={mode:'maturity',src:{},layer:null,share:false};try{localStorage.removeItem(COV_KEY);}catch(e){}}
/* Navigator layer import. The file is untrusted: size cap, schema check, IDs must look like ATT&CK IDs,
   only numbers are kept (names and comments are never shown or stored). Scores are normalised to 0-100
   with the layer's own gradient; a technique listed under several tactics keeps its highest score. */
const LAYER_MAX_BYTES=2*1024*1024;
function parseLayer(text){
  if(typeof text!=='string')throw new Error('Could not read the file');
  if(text.length>LAYER_MAX_BYTES)throw new Error('The file is larger than 2 MB');
  let j;try{j=JSON.parse(text);}catch(e){throw new Error('The file is not valid JSON');}
  if(!j||typeof j!=='object'||Array.isArray(j)||!Array.isArray(j.techniques))throw new Error('No "techniques" list found, so this is not a Navigator layer');
  if(j.techniques.length>20000)throw new Error('Too many entries (over 20,000)');
  const g=(j.gradient&&typeof j.gradient==='object')?j.gradient:{};
  let mn=Number(g.minValue),mx=Number(g.maxValue);if(!Number.isFinite(mn))mn=0;if(!Number.isFinite(mx))mx=100;if(mx<=mn){mn=0;mx=100;}
  const scores={};let skipped=0;
  j.techniques.forEach(t=>{
    if(!t||typeof t!=='object'){skipped++;return;}
    const id=String(t.techniqueID==null?'':t.techniqueID).trim().toUpperCase();
    if(!/^T\d{4}(\.\d{3})?$/.test(id)||t.enabled===false||t.score===undefined||t.score===null||t.score===''){skipped++;return;}
    const sc=Number(t.score);if(!Number.isFinite(sc)){skipped++;return;}
    const v=Math.max(0,Math.min(100,Math.round((sc-mn)/(mx-mn)*100)));
    scores[id]=Object.prototype.hasOwnProperty.call(scores,id)?Math.max(scores[id],v):v;
  });
  const n=Object.keys(scores).length;if(!n)throw new Error('No scored techniques found in the layer');
  return {name:String(j.name==null?'Imported layer':j.name).replace(/[\u0000-\u001f]/g,' ').slice(0,80),domain:String(j.domain==null?'':j.domain).slice(0,40),scores,n,skipped};
}
/* Opt-in share parameter: one base-3 digit per telemetry source, in SRC order. */
function covEncode(src){return SRC_KEYS.map(k=>String(Math.max(0,COV_STATES.indexOf(src[k]!==undefined?src[k]:0)))).join('');}
function covDecode(str){if(typeof str!=='string'||!/^[012]{1,80}$/.test(str))return null;const o={};SRC_KEYS.forEach((k,i)=>{o[k]=COV_STATES[+(str[i]||0)];});return o;}
