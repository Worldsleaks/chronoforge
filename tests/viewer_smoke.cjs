// Run with Playwright installed and a Chromium binary available.
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const path = require("path");
const { pathToFileURL } = require("url");
async function main(){
  const browser=await chromium.launch({headless:true});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  const caseDir=path.resolve(process.argv[2]||"demo-case");
  const check=(v,m)=>{if(!v)throw Error(m)};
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
  const server=spawn("chronoforge",["serve",caseDir],{stdio:["ignore","pipe","pipe"]});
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
    await page.setViewportSize({width:390,height:844});
    await page.getByRole("button",{name:"Overview",exact:true}).click();
    await page.getByRole("heading",{name:"Investigation overview"}).waitFor();
    await page.screenshot({path:"viewer-mobile.png",fullPage:true});
    check(errors.length===0,errors.join("\n"));
  }finally{server.kill();await browser.close()}
}
main().catch(e=>{console.error(e);process.exit(1)});
