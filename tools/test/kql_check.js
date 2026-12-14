#!/usr/bin/env node
/* Parse every packaged KQL query with Microsoft's Kusto language service and report syntax errors.
   Usage: node tools/test/kql_check.js [tools/test/out]   (needs @kusto/language-service-next) */
const path=require('path'),fs=require('fs');
global.Bridge=require('@kusto/language-service-next/bridge.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.js');
const out=process.argv[2]||path.join(__dirname,'out');
const rules=JSON.parse(fs.readFileSync(path.join(out,'rules.json'),'utf8'));
let bad=0;
for(const r of rules){
  const diags=Kusto.Language.KustoCode.Parse(r.kql).GetSyntaxDiagnostics();
  if(diags.Count){bad++;console.log('KQL syntax error',r.id);for(let i=0;i<diags.Count;i++){const d=diags.getItem(i);console.log('   ',d.Message,'@',d.Start);}}
}
console.log('KQL checked',rules.length,'errors',bad);
process.exit(bad?1:0);
