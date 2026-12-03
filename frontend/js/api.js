/* LinkScan – API service layer. The UI only ever calls LinkScanAPI.scan(url).

   AUTO-DETECTION: on the first call the frontend looks for the Flask API (same origin, then http://127.0.0.1:5000).
     - API found  -> real requests to  POST /api/scan  (trained model + blacklist + PostgreSQL database)
     - not found  -> DEMO results from js/engine.js (rule-based simulation, NOT the ML model), clearly labelled
   To force a mode or change the address set config.useBackend (true / false) and config.baseUrl.

   Contract of POST /api/scan  (request {"url": "..."}):
     {"url":"https://example.com","verdict":"Safe","risk_score":12,"reasons":["..."],
      optional: "details":[{sev,title,detail}], "recommendations":[...], "features":{...}, "parts":{...}, "model":{name,trained_on}} */
const LinkScanAPI={
 config:{useBackend:null,baseUrl:null,scanEndpoint:'/api/scan',healthEndpoint:'/api/health',timeoutMs:8000,detectMs:1500},
 health:null,_ready:null,
 get mode(){return this.config.useBackend?'api':'demo'},
 init(){if(this._ready)return this._ready;
  this._ready=(async()=>{const c=this.config;
   if(c.useBackend===false){this.applyModeUI();return false}
   const list=c.baseUrl!==null?[c.baseUrl]:[...new Set([location.protocol.startsWith('http')?location.origin:null,'http://127.0.0.1:5000','http://localhost:5000'].filter(Boolean))];
   for(const base of list){try{const ctl=new AbortController(),t=setTimeout(()=>ctl.abort(),c.detectMs);
     const r=await fetch(base+c.healthEndpoint,{signal:ctl.signal});clearTimeout(t);
     if(r.ok){const j=await r.json();if(j&&j.status==='ok'){c.baseUrl=base;c.useBackend=true;this.health=j;this.applyModeUI();return true}}}catch(e){}}
   c.useBackend=false;this.applyModeUI();return false})();
  return this._ready},
 applyModeUI(){const api=this.config.useBackend===true;
  document.querySelectorAll('[data-mode-badge]').forEach(el=>{el.classList.toggle('v-demo',!api);el.classList.toggle('v-safe',api);el.innerHTML=`<i class="bi ${api?'bi-cloud-check':'bi-cone-striped'}"></i>${el.dataset[api?'api':'demo']}`});
  document.querySelectorAll('[data-mode-text]').forEach(el=>{el.innerHTML=el.dataset[api?'api':'demo']||''});
  const m=this.health&&this.health.model;document.querySelectorAll('[data-model-name]').forEach(el=>{el.textContent=api&&m?m.name+(m.trained_on==='synthetic'?' (trained on synthetic demo data)':''):'rule-based demo engine'})},
 async scan(rawUrl){LinkScan.normalize(rawUrl); /* readable validation errors */
  await this.init();return this.config.useBackend?this._remote(rawUrl):this._demo(rawUrl)},
 async _demo(rawUrl){await new Promise(r=>setTimeout(r,250));const r=LinkScan.analyze(rawUrl);
  return{url:r.url,verdict:cap(r.verdict),risk_score:r.score,reasons:r.reasons.map(x=>x.title),details:r.reasons,recommendations:r.recommendations,parts:r.parts,features:r.features,mode:'demo',model:null,scanned_at:new Date().toISOString()}},
 async _remote(rawUrl){const c=this.config,ctl=new AbortController(),t=setTimeout(()=>ctl.abort(),c.timeoutMs);let res;
  try{res=await fetch(c.baseUrl+c.scanEndpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:rawUrl}),signal:ctl.signal})}
  catch(e){c.useBackend=false;this._ready=null;this.applyModeUI(); /* API went away: fall back to the labelled demo engine */
   const d=await this._demo(rawUrl);d.fallback=true;return d}finally{clearTimeout(t)}
  let d={};try{d=await res.json()}catch(e){}
  if(!res.ok)throw new Error(d.error||'The API returned an error ('+res.status+').');
  const v=String(d.verdict||'').toLowerCase();
  if(!['safe','suspicious','malicious'].includes(v)||typeof d.risk_score!=='number')throw new Error('Unexpected response format from the API.');
  const local=LinkScan.analyze(rawUrl),reasons=(d.reasons||[]).map(String);
  return{url:d.url||local.url,verdict:cap(v),risk_score:Math.round(d.risk_score),reasons,
   details:d.details||reasons.map(x=>({sev:v==='safe'?'ok':v==='malicious'?'high':'med',title:x,detail:''})),
   recommendations:d.recommendations||LinkScan.recs(v,local.features),parts:d.parts||local.parts,features:d.features||local.features,
   mode:'api',model:d.model||null,source:d.source,cached:!!d.cached,scanned_at:d.scanned_at||new Date().toISOString()}},
 async serverStats(){await this.init();if(!this.config.useBackend)return null;try{const r=await fetch(this.config.baseUrl+'/api/stats');return r.ok?r.json():null}catch(e){return null}},
 async modelInfo(){await this.init();if(!this.config.useBackend)return null;try{const r=await fetch(this.config.baseUrl+'/api/model-info');return r.ok?r.json():null}catch(e){return null}}};
document.addEventListener('DOMContentLoaded',()=>LinkScanAPI.init());
