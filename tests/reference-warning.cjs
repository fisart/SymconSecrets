const assert=require('node:assert/strict');
const html=require('node:fs').readFileSync(__dirname+'/../SecretsFrontend/page.html','utf8');
const code=html.slice(html.indexOf('function referenceNameWarning('),html.indexOf('async function review(operation,text'));
const warning={};
const show=new Function('$',html.match(/const referenceLabel=.*;/)[0]+'\n'+code+'\nreturn showReferenceWarning;')(id=>{assert.equal(id,'referenceNameWarning');return warning;});
const path=(...path)=>({scope:'global',path});
const op={kind:'nativeReferenceEdit',action:'link',source:path('Production121.ap-fischer.de','URL'),destinations:[path('121 Produktion','PW'),path('Other','URL')]};
show(op);
assert.equal(warning.hidden,false);
assert.ok(warning.textContent.includes('121 Produktion / PW will read from Global / Production121.ap-fischer.de / URL'));
assert.ok(!warning.textContent.includes('Other'));
for(const next of [{...op,source:path('original','PW'),destinations:[op.destinations[0]]},{...op,action:'copy'},{...op,source:path()},{...op,destinations:[path('list',0)]},{kind:'other'}]){
 show(next);assert.equal(warning.hidden,true);assert.equal(warning.textContent,'');
}
assert.match(html,/showReferenceWarning\(operation\);.*\$\('review'\).showModal/);
console.log('Reference review checks passed');
