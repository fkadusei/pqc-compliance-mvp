// Bounded public-fixture report verification: no listener or external egress.
const {chromium}=require('../web/node_modules/@playwright/test');
const fs=require('node:fs'),path=require('node:path');
const {pathToFileURL}=require('node:url');
(async()=>{
 const dir=path.resolve(process.argv[2]||'');
 const report=JSON.parse(fs.readFileSync(path.join(dir,'report.json')));
 if(report.asset.id!=='java-factory-review'||report.findings.length!==6)throw Error('Use the documented Java factory review fixture');
 const browser=await chromium.launch({headless:true,...(process.env.PQC_REPORT_CHROME?{executablePath:process.env.PQC_REPORT_CHROME}:{})});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];let external=0;
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('http://**',route=>{external++;return route.abort()});
  await page.route('https://**',route=>{external++;return route.abort()});
  await page.goto(pathToFileURL(path.join(dir,'report.html')).href);
  if(await page.locator('article.finding').count()!==6)throw Error('Finding parity failed');
  await page.locator('#expand-all').click();
  const requested=page.getByText('Requested key size (configuration only): 512 bits',{exact:true});
  if(await requested.count()!==1||!await requested.isVisible())throw Error('Requested-size qualifier missing');
  if(await page.getByText('Key size: 512 bits',{exact:true}).count())throw Error('Request shown as actual key size');
  if(await page.locator('.facts').getByText(/Estimated strength:/).count())throw Error('Factory request became strength proof');
  await page.screenshot({path:path.join(dir,'java-factory-desktop.png')});
  await page.setViewportSize({width:390,height:844});
  if(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth))throw Error('Mobile overflow');
  await requested.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(dir,'java-factory-mobile.png')});
  await page.locator('#f-search').fill('no-factory-match');
  await page.emulateMedia({media:'print'});await page.evaluate(()=>window.dispatchEvent(new Event('beforeprint')));
  if(!await requested.isVisible())throw Error('Print omitted requested-size qualification');
  if(errors.length||external)throw Error('Page error or unexpected egress');
  console.log('PASS: six-site parity, qualified requested size, no invented strength, mobile reflow, print and zero egress');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exit(1)});
