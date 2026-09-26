// Read-only, network-blocked browser check for the synthetic two-policy reports.
const {chromium}=require('../web/node_modules/@playwright/test');
const fs=require('node:fs'),path=require('node:path');
const {pathToFileURL}=require('node:url');
(async()=>{
 const root=path.resolve(process.argv[2]||'');
 const browser=await chromium.launch({headless:true,...(process.env.PQC_REPORT_CHROME?{executablePath:process.env.PQC_REPORT_CHROME}:{})});
 try{
  for(const name of ['fail','pass']){
   const dir=path.join(root,name),r=JSON.parse(fs.readFileSync(path.join(dir,'report.json'))),p=JSON.parse(fs.readFileSync(path.join(dir,'policy-evaluation.json')));
   if(r.asset.id!=='policy-report-demo')throw Error('Synthetic fixture required');
   const page=await browser.newPage({viewport:{width:1440,height:1100},colorScheme:'light',reducedMotion:'reduce'});const errors=[];let externalRequests=0;page.on('pageerror',e=>errors.push(e.message));
   await page.route('http://**',route=>{externalRequests++;return route.abort()});await page.route('https://**',route=>{externalRequests++;return route.abort()});
   await page.goto(pathToFileURL(path.join(dir,'report.html')).href);
   const panel=page.locator('#selected-policy');
   if(await panel.locator('tbody tr').count()!==p.decisions.length)throw Error('Missing policy decisions');
   if((await panel.locator('h2 .badge').textContent()).trim()!==p.outcome)throw Error('Outcome differs');
   if(await page.locator('.hero .badge').textContent()!==r.assessment.status)throw Error('Built-in assessment changed');
   if(name==='pass'&&await panel.locator('.badge.GREEN').count())throw Error('Policy PASS shown as PQC GREEN');
   if(!await panel.textContent().then(t=>t.includes('2048')&&t.includes(name==='fail'?'3072':'2048')&&t.includes('Central approval')))throw Error('Required context missing');
   if(p.schema_version==='1.2.0'){
    const snapshot=page.locator('#evaluated-policy');await snapshot.locator(':scope > summary').click();
    const shown=await snapshot.locator('pre code').textContent();
    if(JSON.stringify(JSON.parse(shown))!==JSON.stringify(p.evaluated_policy))throw Error('Snapshot differs from executed policy');
    if(await snapshot.locator('a[href]').count())throw Error('Policy source became a navigable reference');
    for(const value of [p.evaluated_policy.name,p.evaluated_policy.issuer.name,p.evaluated_policy.source.uri])if(!(await snapshot.textContent()).includes(value))throw Error('Snapshot metadata absent');
    await snapshot.evaluate(e=>e.scrollIntoView({block:'start'}));await page.screenshot({animations:'disabled',path:path.join(dir,'evaluated-policy.png')});
   }
   await panel.evaluate(e=>e.scrollIntoView({block:'start'}));await page.screenshot({animations:"disabled",path:path.join(dir,'selected-policy-light.png')});
   await page.locator('#theme-toggle').click();await panel.evaluate(e=>e.scrollIntoView({block:'start'}));await page.screenshot({animations:"disabled",path:path.join(dir,'selected-policy-dark.png')});
   await page.setViewportSize({width:390,height:844});if(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth))throw Error('Mobile page overflow');
   await page.locator('#f-search').fill('no-observation-matches');
   await page.emulateMedia({media:'print'});await page.evaluate(()=>window.dispatchEvent(new Event('beforeprint')));
   if(await panel.locator('tbody tr:visible').count()!==p.decisions.length||await page.locator('article.finding:visible').count()!==r.findings.length)throw Error('Print omitted evidence');
   if(errors.length||externalRequests)throw Error('Browser error or external reference fetched');await page.close();
  }
  console.log('PASS: selected-policy JSON/HTML parity, observed/required values, neutral PASS, baseline unchanged, theme/mobile, complete printing');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exit(1)});
