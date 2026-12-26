const {chromium}=require('playwright'),assert=require('node:assert/strict');
const html=require('node:fs').readFileSync(__dirname+'/../SecretsFrontend/page.html','utf8');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined});
 try{
 const page=await browser.newPage();
 await page.setContent('<style>'+html.split('<style nonce="%%NONCE%%">')[1].split('</style>')[0]+'</style><select id="browserSourceScope"><option>global</option></select><input id="browserSourceSearch"><div class="tree" id="browserSourceList"></div><p id="browserSourceHelp"></p>');
 await page.addScriptTag({content:"const $=id=>document.getElementById(id),samePath=(a,b)=>JSON.stringify(a)===JSON.stringify(b),snapshot={global:['Location','PW','URL','User'].map(k=>({path:['Production121.ap-fischer.de',k],type:'string'}))};let browserPickerSelection=[],browserPickerMode='source';"+html.match(/const referenceLabel=.*;/)[0]+html.slice(html.indexOf('function renderBrowserPicker()'),html.indexOf('function openBrowserPicker('))});
 for(const width of [320,568,1200])for(const mode of ['source','duplicates']){
 await page.setViewportSize({width,height:680});
 await page.evaluate(m=>{browserPickerSelection=[];browserPickerMode=m;renderBrowserPicker()},mode);
 const row=page.locator('#browserSourceList label').nth(1);
 await row.locator('span').click();
 assert.equal(await row.locator('input').isChecked(),true);
 assert.equal(await page.evaluate(()=>browserPickerSelection[0].path[1]),'PW');
 const input=await row.locator('input').boundingBox(),caption=await row.locator('span').boundingBox();
 assert.ok(input.width===18&&input.height===18&&input.x+18<caption.x&&Math.abs(input.y+9-caption.y-caption.height/2)<1);
 assert.ok((await row.boundingBox()).height>=44);
 console.log(width,mode,'passed');
 }
 }finally{await browser.close()}
})();