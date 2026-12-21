// Run with Playwright installed and a Chromium binary available.
const { chromium } = require("playwright");
const { spawn, execFileSync } = require("child_process");
const fs=require("fs"),os=require("os"),crypto=require("crypto");
const path = require("path");
const { pathToFileURL } = require("url");
async function main(){
  const browser=await chromium.launch({headless:true,...(process.env.CHRONOFORGE_CHROMIUM?{executablePath:process.env.CHRONOFORGE_CHROMIUM}: {})});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  const caseDir=path.resolve(process.argv[2]||"demo-case");
  const check=(v,m)=>{if(!v)throw Error(m)};
  const enterpriseDir=process.argv[3]&&path.resolve(process.argv[3]);
  if(enterpriseDir){
    await page.goto(pathToFileURL(path.join(enterpriseDir,"report.html")).href);
    await page.getByRole("heading",{name:"Defender timeline alerts and detections"}).waitFor();
    await page.getByText("Indexed workspace required",{exact:true}).first().waitFor();
    const mde=spawn("chronoforge",["serve",enterpriseDir],{stdio:["ignore","pipe","pipe"]});
    try{
      const url=await new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>reject(Error("Defender workspace startup timed out")),10000);let buffer="";
        mde.stdout.on("data",chunk=>{buffer+=chunk;const m=buffer.match(/http:\/\/127\.0\.0\.1:\d+\/#[A-Za-z0-9_-]+/);if(m){clearTimeout(timer);resolve(m[0])}});
        mde.once("exit",code=>{clearTimeout(timer);reject(Error("Defender workspace exited "+code))});
      });
      await page.goto(url);
      await page.getByRole("button",{name:"View alert markers"}).click();
      await page.getByText("mde_alert",{exact:true}).waitFor();
      check(await page.locator("tbody tr").count()===1,"Defender marker pivot should return exactly one row");
      await page.locator("tbody button").first().click();
      await page.getByText("Enterprise / categories_raw",{exact:true}).waitFor();
      await page.getByText("Malware (alertCategory)",{exact:true}).waitFor();
      await page.getByRole("button",{name:"Review Defender alert context"}).click();
      await page.getByRole("heading",{name:"Explicit same alert ID (0)"}).waitFor();
      await page.getByRole("heading",{name:"Temporal context only (0)"}).waitFor();
    }finally{mde.kill()}
  }
  const udmDir=process.argv[4]&&path.resolve(process.argv[4]);
  if(udmDir){
    await page.goto(pathToFileURL(path.join(udmDir,"report.html")).href);
    await page.getByRole("button",{name:"Inspect observations"}).click();
    await page.getByText("Portable preview: 4 of 4 observations embedded.",{exact:false}).waitFor();
    check(await page.locator("tbody tr").count()===4,"offline undated preview must contain four observations");
    const udm=spawn("chronoforge",["serve",udmDir],{stdio:["ignore","pipe","pipe"]});
    try{
      const url=await new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>reject(Error("UDM workspace startup timed out")),10000);let buffer="";
        udm.stdout.on("data",chunk=>{buffer+=chunk;const m=buffer.match(/http:\/\/127\.0\.0\.1:\d+\/#[A-Za-z0-9_-]+/);if(m){clearTimeout(timer);resolve(m[0])}});
        udm.once("exit",code=>{clearTimeout(timer);reject(Error("UDM workspace exited "+code))});
      });
      await page.goto(url);
      await page.getByRole("button",{name:"Inspect observations"}).click();
      await page.getByLabel("Action class",{exact:true}).selectOption("block");
      await page.getByRole("button",{name:"Apply",exact:true}).click();
      await page.getByText("1–1 of 1",{exact:true}).waitFor();
      check(await page.locator("tbody tr").count()===1,"block filter must return exactly one observation");
      await page.locator("tbody button").first().click();
      await page.getByRole("heading",{name:"Source evidence"}).waitFor();
      await page.getByText("Untrusted source data · original values and provenance").waitFor();
      await page.screenshot({path:"viewer-undated.png",fullPage:true});
      await page.getByRole("button",{name:/^Timeline/}).click();
      await page.locator("tbody tr").first().waitFor();
      check(await page.locator("tbody tr").count()===1,"undated records must not leak into timeline");
      await page.getByRole("button",{name:"Traffic intelligence",exact:true}).click();
      await page.getByRole("heading",{name:"Evidence sample"}).waitFor();
      await page.getByLabel("Action class",{exact:true}).selectOption("block");
      await page.getByRole("button",{name:"Analyze traffic"}).click();
      await page.getByRole("heading",{name:"Evidence sample"}).waitFor();
      check(await page.getByRole("heading",{name:"Evidence sample",exact:true}).locator("xpath=../..").locator("tbody tr").count()===1,"traffic block filter should return one sample");
      await page.getByRole("button",{name:"Cross-source review",exact:true}).click();
      await page.getByRole("heading",{name:"Evidence-linked candidates"}).waitFor();
      await page.screenshot({path:"viewer-multisource.png",fullPage:true});
      await page.getByRole("button",{name:"Threat hunting",exact:true}).click();
      await page.getByLabel("Hunt specification (JSON)").fill(JSON.stringify({mode:"ioc",indicators:[{type:"ip",value:"192.0.2.1"}]}));
      await page.getByRole("button",{name:"Run hunt",exact:true}).click();
      await page.getByRole("heading",{name:"Hunt evidence",exact:true}).waitFor();
      check(await page.getByRole("heading",{name:"Hunt evidence",exact:true}).locator("xpath=../..").locator("tbody tr").count()===3,"IOC should match both principal and src asset observations");
      await page.getByLabel("Full exact-IOC index (no scope, CIDR or suffix)").check();
      await page.getByRole("button",{name:"Run hunt",exact:true}).click();
      await page.getByText("Strategy: sealed_exact_index", {exact:false}).waitFor();
      check(await page.getByRole("heading",{name:"Hunt evidence",exact:true}).locator("xpath=../..").locator("tbody tr").count()===3,"sealed index must preserve hunt evidence");
      await page.getByLabel("Full exact-IOC index (no scope, CIDR or suffix)").uncheck();
      await page.getByLabel("Hunt name",{exact:true}).fill("synthetic-browser-hunt");
      await page.getByRole("button",{name:"Save hunt",exact:true}).click();
      await page.getByText("Saved locally",{exact:true}).waitFor();
      await page.screenshot({path:"viewer-hunt.png",fullPage:true});
      await page.getByRole("heading",{name:"Hunt evidence",exact:true}).locator("xpath=../..").locator("tbody button").first().click();
      await page.getByText("Exact observation pivot active.",{exact:false}).waitFor();


    }finally{udm.kill()}
  }
  const multiDir=process.argv[5]&&path.resolve(process.argv[5]);
  if(multiDir){
    const multi=spawn("chronoforge",["serve",multiDir],{stdio:["ignore","pipe","pipe"]});
    try{
      const url=await new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>reject(Error("Multisource workspace startup timed out")),10000);let buffer="";
        multi.stdout.on("data",chunk=>{buffer+=chunk;const m=buffer.match(/http:\/\/127\.0\.0\.1:\d+\/#[A-Za-z0-9_-]+/);if(m){clearTimeout(timer);resolve(m[0])}});
        multi.once("exit",code=>{clearTimeout(timer);reject(Error("Multisource workspace exited "+code))});
      });
      await page.goto(url);
      await page.getByRole("button",{name:"Cross-source review",exact:true}).click();
      await page.getByText("shared_request_id_and_http_signature",{exact:true}).first().waitFor();
      await page.getByRole("heading",{name:"Evidence-linked candidates"}).waitFor();
      check(await page.locator("tbody tr").count()===1,"multisource fixture must return one candidate pair");
      await page.screenshot({path:"viewer-cross-source.png",fullPage:true});
      await page.getByRole("button",{name:"Traffic intelligence",exact:true}).click();
      await page.getByRole("heading",{name:"Evidence sample"}).waitFor();
      await page.screenshot({path:"viewer-traffic.png",fullPage:true});
    }finally{multi.kill()}
  }
  await page.goto(pathToFileURL(path.join(caseDir,"report.html")).href);
  await page.getByRole("heading",{name:"Investigation overview"}).waitFor();
  await page.screenshot({path:"viewer-desktop.png"});
  await page.getByRole("button",{name:/^Timeline/}).click();
  await page.locator("tbody tr").first().waitFor();
  check(await page.locator("tbody tr").count()===12,"offline preview should show 12 events");
  await page.getByLabel("Search",{exact:true}).fill("inventory");
  await page.getByRole("button",{name:"Apply",exact:true}).click();
  check(await page.locator("tbody tr").count()===2,"offline search mismatch");
  await page.getByRole("button",{name:"Reset",exact:true}).click();
  await page.locator("tbody button").first().click();
  await page.getByRole("button",{name:"Raw record"}).click();
  await page.getByText("Raw fields are untrusted evidence.",{exact:false}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:/^Correlations/}).click();
  await page.locator("tbody tr").first().waitFor();
  check(await page.locator("tbody tr").count()===5,"correlation count");
  await page.locator("tbody button").first().click();
  await page.getByText("Evidence pivot active.",{exact:false}).waitFor();
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"chronoforge-viewer-"));
  const priv=path.join(tmp,"private.pem"),pub=path.join(tmp,"public.pem"),ledger=path.join(tmp,"ledger.sqlite3"),cp=path.join(tmp,"checkpoint.json");
  const pair=crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(priv,pair.privateKey.export({type:"pkcs8",format:"pem"}),{mode:0o600});
  fs.writeFileSync(pub,pair.publicKey.export({type:"spki",format:"pem"}));
  execFileSync("chronoforge",["custody-append",caseDir,ledger,"--trusted-key",pub,"--key",priv,"--analyst","synthetic-browser-analyst","--action","annotation","--note","Synthetic signed note"]);
  execFileSync("chronoforge",["custody-checkpoint",caseDir,ledger,"--trusted-key",pub,"--key",priv,"-o",cp]);
  const server=spawn("chronoforge",["serve",caseDir,"--compare-case",caseDir,"--custody-ledger",ledger,"--trusted-key",pub,"--checkpoint",cp],{stdio:["ignore","pipe","pipe"]});
  try {
    let buffer="";
    const url=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error("server startup timed out")),10000);
      server.stdout.on("data",chunk=>{buffer+=chunk;const m=buffer.match(/http:\/\/127\.0\.0\.1:\d+\/#[A-Za-z0-9_-]+/);if(m){clearTimeout(timer);resolve(m[0])}});
      server.once("exit",code=>{clearTimeout(timer);reject(Error("server exited "+code))});
    });
    await page.goto(url);await page.getByRole("heading",{name:"Investigation overview"}).waitFor();
    await page.getByRole("button",{name:/^Timeline/}).click();
    await page.locator("tbody button").first().waitFor();await page.locator("tbody button").first().click();
    await page.getByRole("button",{name:"Notes",exact:true}).click();
    await page.getByRole("textbox",{name:"Analyst note"}).fill("Synthetic browser note");
    await page.getByRole("button",{name:"Save note"}).click();
    await page.getByText("Saved to sidecar").waitFor();
    await page.getByRole("button",{name:"Analyst notes"}).click();
    await page.getByText("Synthetic browser note").waitFor();
    await page.getByRole("button",{name:"Advanced investigation",exact:true}).click();
    await page.getByRole("heading",{name:"Multi-host correlation leads"}).waitFor();
    await page.locator("details summary").first().click();
    check(await page.locator("details[open] tbody tr").count()>0,"candidate evidence missing");
    await page.screenshot({path:"viewer-advanced.png",fullPage:true});
    const download=page.waitForEvent("download");
    await page.getByRole("button",{name:"Download technical"}).click();
    check((await download).suggestedFilename()==="chronoforge-technical.html","report download");
    await page.locator("details[open] tbody button").first().click();
    await page.getByText("Evidence pivot active.",{exact:false}).waitFor();
    await page.getByRole("button",{name:"Evidence graph",exact:true}).click();
    await page.getByRole("heading",{name:"Interactive evidence graph"}).waitFor();
    await page.locator(".graph-node circle").first().click();
    await page.getByRole("button",{name:"Inspect evidence"}).first().click();
    await page.locator(".graph-evidence tbody button").first().waitFor();
    await page.screenshot({path:"viewer-graph.png",fullPage:true});
    await page.locator(".graph-evidence tbody button").first().click();
    await page.getByText("Evidence pivot active.",{exact:false}).waitFor();
    await page.getByRole("button",{name:"Case comparison",exact:true}).click();
    await page.getByRole("heading",{name:"Case identity and coverage"}).waitFor();
    await page.getByText("Shared exact IDs",{exact:true}).waitFor();
    await page.getByRole("button",{name:"AI evidence review",exact:true}).click();
    await page.getByRole("heading",{name:"Evidence-linked review proposals"}).waitFor();
    await page.locator("details summary").first().click();
    await page.getByRole("button",{name:"Check predicate",exact:true}).first().click();
    await page.getByRole("heading",{name:/consistent_with_predicate|inconclusive|inconsistent/}).waitFor();
    await page.getByRole("button",{name:"Find related evidence",exact:true}).first().click();
    await page.getByText("Matched:",{exact:false}).first().waitFor();
    await page.screenshot({path:"viewer-ai-review.png",fullPage:true});
    await page.getByRole("button",{name:"Investigation review",exact:true}).click();
    await page.getByRole("textbox",{name:"Profile name"}).fill("browser-scope");
    await page.getByRole("button",{name:"Save current scope"}).click();
    await page.getByText("browser-scope",{exact:true}).waitFor();
    await page.getByRole("textbox",{name:"Hypothesis title"}).fill("Synthetic hypothesis");
    await page.getByRole("textbox",{name:"Analyst",exact:true}).fill("browser-analyst");
    await page.getByRole("button",{name:"Add hypothesis"}).click();
    await page.getByText("open · Synthetic hypothesis",{exact:true}).waitFor();
    await page.getByRole("button",{name:"Cases & custody",exact:true}).click();
    await page.getByRole("heading",{name:"Authorized case catalog"}).waitFor();
    await page.getByText("Verified statements",{exact:true}).waitFor();
    await page.getByText("#1 · annotation",{exact:true}).click();
    await page.getByText("Synthetic signed note",{exact:true}).waitFor();
    await page.screenshot({path:"viewer-custody.png",fullPage:true});
    await page.setViewportSize({width:390,height:844});
    await page.getByRole("button",{name:"Overview",exact:true}).click();
    await page.getByRole("heading",{name:"Investigation overview"}).waitFor();
    await page.screenshot({path:"viewer-mobile.png",fullPage:true});
    check(errors.length===0,errors.join("\n"));
  }finally{server.kill();await browser.close();fs.rmSync(tmp,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)});
