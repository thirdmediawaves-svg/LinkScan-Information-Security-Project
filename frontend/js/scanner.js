/* URL Scanner page – validation, animated progress, result rendering. Data comes from LinkScanAPI (js/api.js). */
(function(){const $=id=>document.getElementById(id),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const STEPS=['Validating and normalising the URL','Extracting URL features','Checking the local blacklist','Calculating the risk score','Preparing the report'];
const SUM={safe:'No strong warning signs were found in this link.',suspicious:'Several warning signs were found. Treat this link with caution.',malicious:'This link matches known attack patterns. Do not open it.'};
const SEV={high:['bi-x-octagon-fill','High risk','v-malicious'],med:['bi-exclamation-triangle-fill','Warning','v-suspicious'],ok:['bi-check-circle-fill','Looks fine','v-safe']};
let busy=false;
$('samples').innerHTML=Object.entries(LinkScan.samples).map(([k,a])=>a.map(u=>`<div class="col-md-6 col-xl-4"><button type="button" class="sample-btn" data-u="${esc(u)}"><b class="${{safe:'text-success',suspicious:'text-warning',malicious:'text-danger'}[k]}">${cap(k)} sample</b>${esc(u)}</button></div>`).join('')).join('');
document.querySelectorAll('.sample-btn').forEach(b=>b.addEventListener('click',()=>{$('urlInput').value=b.dataset.u;fail('');$('urlInput').focus()}));
function fail(m){$('err').textContent=m;$('inputWrap').classList.toggle('bad',!!m)}
$('scanForm').addEventListener('submit',e=>{e.preventDefault();run($('urlInput').value)});
async function steps(){$('steps').innerHTML=STEPS.map((s,i)=>`<li id="st${i}"><i class="bi bi-circle"></i>${s}</li>`).join('');
 for(let i=0;i<STEPS.length;i++){$('st'+i).className='active';$('st'+i).firstChild.className='bi bi-arrow-repeat spin';$('pbar').style.width=((i+.6)/STEPS.length*100)+'%';await sleep(420);$('st'+i).className='done';$('st'+i).firstChild.className='bi bi-check-lg'}$('pbar').style.width='100%';await sleep(250)}
async function run(raw){if(busy)return;fail('');
 try{LinkScan.normalize(raw)}catch(er){fail(er.message);$('result').innerHTML='';return}
 busy=true;$('scanBtn').disabled=true;$('result').innerHTML='';$('progress').classList.remove('d-none');$('pbar').style.width='0%';
 const anim=steps();let res,error;try{res=await LinkScanAPI.scan(raw)}catch(e){error=e}await anim;
 $('progress').classList.add('d-none');$('scanBtn').disabled=false;busy=false;
 if(error){fail(error.message);return}
 Store.record(res);render(res)}
function render(r){const v=r.verdict.toLowerCase(),p=r.parts||{},f=r.features;
 const tiles=f?[['URL length',f.length],['Host length',f.hostLen],['Dots in host',f.dots],['Hyphens in host',f.hyphens],['Subdomains',f.subdomains],['Path depth',f.pathDepth],['IP address as host',f.isIP?'Yes':'No'],['HTTPS',f.https?'Yes':'No'],['Domain entropy',f.entropy],['Top-level domain',f.isIP?'n/a (IP address)':'.'+f.tld],['Keywords found',f.keywords.length?f.keywords.join(', '):'None'],['URL shortener',f.shortener?'Yes':'No']]:[];
 $('result').innerHTML=`<div class="cx result-hero k-${v} mb-4"><div class="row g-4 align-items-center"><div class="col-md-auto text-center">${gauge(r.risk_score,v,190)}</div>
 <div class="col"><div class="d-flex flex-wrap gap-2 mb-2">${pill(v)}${r.mode==='demo'?`<span class="pill v-demo">DEMO RESULT · rule-based simulation${r.fallback?' (API unreachable)':''}</span>`:`<span class="pill v-info"><i class="bi bi-cloud-check"></i>${r.source==='blacklist'?'Blacklist match':r.source==='safe_browsing'?'Google Safe Browsing':'Model: '+esc(r.model?r.model.name:'LinkScan API')}</span>${r.model&&r.model.trained_on==='synthetic'?'<span class="pill v-demo">Model trained on synthetic data</span>':''}${r.cached?'<span class="pill v-info">From cache</span>':''}`}</div>
 <h2 class="h3 mb-1">${cap(v)} link</h2><p class="text-muted mb-3">${SUM[v]}</p>
 <div class="mb-3"><span class="seg seg-scheme">${esc(p.scheme||'')}</span><span class="seg seg-host">${esc(p.host||r.url)}</span>${p.path?`<span class="seg seg-path">${esc(p.path)}</span>`:''}${p.query?`<span class="seg seg-query">${esc(p.query)}</span>`:''}</div>
 <div class="d-flex flex-wrap gap-2"><button class="btn btn-grad btn-sm" id="againBtn"><i class="bi bi-arrow-repeat"></i> Scan another URL</button><button class="btn btn-ghost btn-sm" id="copyBtn"><i class="bi bi-clipboard"></i> Copy report</button><a class="btn btn-ghost btn-sm" href="history.html"><i class="bi bi-clock-history"></i> View history</a></div></div></div></div>
 <div class="row g-4 mb-4"><div class="col-lg-7"><div class="cx h-100"><div class="cx-title"><h5>Why this verdict</h5><span class="small text-muted">${r.details.length} finding${r.details.length>1?'s':''}</span></div>
 ${r.details.map(x=>{const s=SEV[x.sev]||SEV.med;return `<div class="reason sev-${x.sev||'med'}"><div class="ri"><i class="bi ${s[0]}"></i></div><div><div class="fw-semibold">${esc(x.title)} <span class="pill ${s[2]} ms-1" style="font-size:.68rem;padding:.1rem .5rem">${s[1]}</span></div>${x.detail?`<div class="small text-muted">${esc(x.detail)}</div>`:''}</div></div>`}).join('')}</div></div>
 <div class="col-lg-5"><div class="cx h-100"><div class="cx-title"><h5>Security recommendations</h5></div>${(r.recommendations||[]).map(x=>`<div class="rec"><i class="bi bi-check2-circle"></i><span>${esc(x)}</span></div>`).join('')}</div></div></div>
 ${tiles.length?`<div class="cx"><div class="cx-title"><h5>Extracted URL features</h5><span class="small text-muted">computed from the link text only</span></div><div class="row g-2">${tiles.map(t=>`<div class="col-6 col-md-4 col-xl-3"><div class="tile"><small>${t[0]}</small><b>${esc(t[1])}</b></div></div>`).join('')}</div></div>`:''}`;
 animateGauges($('result'));
 $('copyBtn').onclick=async()=>{const t=`LinkScan report (${r.mode==='demo'?'DEMO result':'API result'}${r.model?', '+r.model.name:''})\nURL: ${r.url}\nVerdict: ${r.verdict}\nRisk score: ${r.risk_score}/100\nReasons:\n${r.reasons.map(x=>'- '+x).join('\n')}`;try{await navigator.clipboard.writeText(t);toast('Report copied')}catch(e){toast('Copy is blocked by the browser','danger')}};
 $('againBtn').onclick=()=>{$('result').innerHTML='';$('urlInput').value='';fail('');window.scrollTo({top:0,behavior:'smooth'});$('urlInput').focus()};
 $('result').scrollIntoView({behavior:'smooth',block:'start'})}
const P=new URLSearchParams(location.search),q=P.get('url');if(q){$('urlInput').value=q;if(P.get('auto'))run(q)}
})();
