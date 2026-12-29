import { spawn } from "node:child_process"; import fs from "node:fs"; import os from "node:os"; import path from "node:path";
const [url, sel, w] = process.argv.slice(2);
const PORT = 9805 + (process.pid % 20);
const chrome = spawn("google-chrome", ["--headless=new","--remote-debugging-port="+PORT,"--no-sandbox","--disable-gpu","--hide-scrollbars","--user-data-dir="+fs.mkdtempSync(path.join(os.tmpdir(),"c4-")),"about:blank"], {stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms)); let t=null;
for(let i=0;i<100&&!t;i++){try{const r=await fetch(`http://127.0.0.1:${PORT}/json/new?`+encodeURIComponent(url),{method:"PUT"});if(r.ok)t=await r.json();}catch{await sleep(150);}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise((res,rej)=>{ws.onopen=res;ws.onerror=rej;});
let id=0; const pend=new Map(); ws.onmessage=(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);}};
const send=(m,p={})=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method:m,params:p}));});
const ev=async(e)=>(await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true})).result?.result?.value;
await send("Runtime.enable"); await send("Emulation.setDeviceMetricsOverride",{width:Number(w),height:900,deviceScaleFactor:1,mobile:false});
await send("Page.navigate",{url:url+"?cb="+Math.random().toString(36).slice(2)}); await sleep(3000);
const out = await ev(`(()=>{const root=document.querySelector(${JSON.stringify(sel)});const rb=root.getBoundingClientRect();const bad=[];root.querySelectorAll('*').forEach(e=>{const r=e.getBoundingClientRect();if(!r.width)return;if(r.right>rb.right+0.5||r.left<rb.left-0.5){bad.push({tag:e.tagName.toLowerCase(),id:e.id||'',cls:String(e.className||'').slice(0,18),left:Math.round(r.left),right:Math.round(r.right),w:Math.round(r.width),txt:(e.textContent||'').trim().slice(0,36)});}});return {sec:{left:Math.round(rb.left),right:Math.round(rb.right),w:Math.round(rb.width)},docW:document.documentElement.scrollWidth,bodyW:document.body.scrollWidth,vw:innerWidth,n:bad.length,bad:bad.slice(0,20)};})()`);
console.log(JSON.stringify(out,null,1)); ws.close(); chrome.kill("SIGKILL");
