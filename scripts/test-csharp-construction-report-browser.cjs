// Public synthetic fixture only; file navigation, no listener or external egress.
const {chromium}=require('../web/node_modules/@playwright/test');
const fs=require('node:fs'),path=require('node:path');
const {pathToFileURL}=require('node:url');
(async()=>{
 const dir=path.resolve(process.argv[2]||'');
 const report=JSON.parse(fs.readFileSync(path.join(dir,'report.json')));
 if(report.asset.id!=='dotnet-c8c2'||report.findings.length!==12)throw Error('Use the C8C2 synthetic construction report');
 const browser=await chromium.launch({headless:true,...(process.env.PQC_REPORT_CHROME?{executablePath:process.env.PQC_REPORT_CHROME}:{})});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];let external=0;
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('http://**',r=>{external++;return r.abort()});
  await page.route('https://**',r=>{external++;return r.abort()});
  await page.goto(pathToFileURL(path.join(dir,'report.html')).href);
  if(await page.locator('article.finding').count()!==12)throw Error('Finding parity failed');
  await page.locator('#expand-all').click();
  for(const [label,count] of [
   ['Requested key size (configuration only): 1024 bits',2],
   ['Requested key size (configuration only): 3072 bits',1],
   ['Requested tag length (configuration only): 128 bits',2],
   ['Requested tag length (configuration only): 96 bits',1],
   ['Requested PBKDF2 iterations (configuration only): 999',1]
  ])if(await page.getByText(label,{exact:true}).count()!==count)throw Error('Requested-value qualification/count failed');
  if(await page.locator('.facts').getByText(/Estimated strength:/).count())throw Error('Requests became strength proof');
  if(await page.getByText('Key size: 1024 bits',{exact:true}).count())throw Error('Request shown as actual key');
  await page.screenshot({path:path.join(dir,'construction-desktop.png')});
  await page.setViewportSize({width:390,height:844});
  if(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth))throw Error('Mobile overflow');
  await page.screenshot({path:path.join(dir,'construction-mobile.png')});
  await page.locator('#f-search').fill('no-construction-match');
  await page.emulateMedia({media:'print'});await page.evaluate(()=>window.dispatchEvent(new Event('beforeprint')));
  if(!await page.getByText('Requested key size (configuration only): 3072 bits',{exact:true}).isVisible())throw Error('Print lost configuration qualifier');
  if(errors.length||external)throw Error('Page error or unexpected egress');
  console.log('PASS: 12 findings, qualified requests, no invented strength, mobile/print and zero egress');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exit(1)});
