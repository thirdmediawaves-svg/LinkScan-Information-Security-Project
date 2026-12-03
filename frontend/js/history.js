/* Scan History – table, search, filter, sort, details modal, clear with confirmation, CSV export */
(function(){const $=id=>document.getElementById(id),PAGE=10;let shown=PAGE;const dm=new bootstrap.Modal($('detailModal')),cm=new bootstrap.Modal($('confirm'));
const SEV={high:['bi-x-octagon-fill','sev-high'],med:['bi-exclamation-triangle-fill','sev-med'],ok:['bi-check-circle-fill','sev-ok']};
const EMPTY_SVG='<svg viewBox="0 0 120 120" fill="none"><circle cx="60" cy="60" r="52" stroke="#4a2f66" stroke-width="2" stroke-dasharray="4 6"/><path d="M60 28 36 38v16c0 16 10 27 24 32 14-5 24-16 24-32V38z" fill="#1e0f30" stroke="#e455ff" stroke-width="3"/><circle cx="56" cy="54" r="9" stroke="#e455ff" stroke-width="3"/><path d="m63 61 9 9" stroke="#e455ff" stroke-width="4" stroke-linecap="round"/></svg>';
function stats(all){const c=v=>all.filter(x=>x.verdict===v).length;
 $('hStats').innerHTML=[['all','Total scans',all.length,'bi-link-45deg',''],['safe','Safe',c('safe'),'bi-shield-check','g'],['suspicious','Suspicious',c('suspicious'),'bi-exclamation-triangle','a'],['malicious','Malicious',c('malicious'),'bi-shield-x','r']].map(x=>`<div class="col-6 col-lg-3"><button class="cx stat w-100 text-start border-0 cx-hover" data-f="${x[0]}" style="color:inherit"><div class="ibox ${x[4]}"><i class="bi ${x[3]}"></i></div><div><div class="val">${x[2]}</div><div class="lbl">${x[1]}</div></div></button></div>`).join('')}
function view(){const all=Store.all(),q=$('q').value.trim().toLowerCase(),f=$('f').value,s=$('s').value;stats(all);
 const h=all.filter(x=>(f==='all'||x.verdict===f)&&(!q||x.url.toLowerCase().includes(q)||titles(x).some(t=>t.toLowerCase().includes(q))||x.verdict.includes(q)));
 h.sort({new:(a,b)=>b.time-a.time,old:(a,b)=>a.time-b.time,high:(a,b)=>b.score-a.score,low:(a,b)=>a.score-b.score}[s]);
 $('count').textContent=`Showing ${Math.min(shown,h.length)} of ${h.length} matching scans (${all.length} saved)`;
 $('rows').innerHTML=h.slice(0,shown).map(x=>`<tr><td class="url-cell">${esc(x.url)}</td><td>${pill(x.verdict)}</td>
 <td><div class="d-flex align-items-center gap-2"><b style="min-width:1.8rem">${x.score}</b><div class="progress flex-grow-1" style="height:6px"><div class="progress-bar pb-${x.verdict}" style="width:${x.score}%"></div></div></div></td>
 <td class="small text-muted text-nowrap">${fmtDate(x.time)}</td>
 <td class="text-end text-nowrap"><button class="btn btn-ghost btn-sm view" data-id="${x.id}"><i class="bi bi-eye"></i> Details</button> <button class="btn btn-danger-soft btn-sm del" data-id="${x.id}" aria-label="Delete scan"><i class="bi bi-trash"></i></button></td></tr>`).join('');
 const e=$('empty');e.classList.toggle('d-none',h.length>0);$('moreBtn').classList.toggle('d-none',h.length<=shown);
 e.innerHTML=all.length?`${EMPTY_SVG}<h5>No scans match your search</h5><p class="text-muted">Try a different keyword or reset the filter.</p><button class="btn btn-ghost btn-sm" id="resetF">Reset filters</button>`:`${EMPTY_SVG}<h5>No scan history yet</h5><p class="text-muted mb-3">Every link you scan is saved here so you can review it later.</p><a class="btn btn-grad btn-sm" href="scanner.html"><i class="bi bi-search"></i> Scan your first link</a>`;
 const r=$('resetF');if(r)r.onclick=()=>{$('q').value='';$('f').value='all';shown=PAGE;view()}}
function details(x){const d=detailsOf(x);$('detailRescan').href='scanner.html?url='+encodeURIComponent(x.url)+'&auto=1';
 $('detailBody').innerHTML=`<div class="d-flex flex-wrap gap-4 align-items-center mb-3">${gauge(x.score,x.verdict,130)}<div class="flex-grow-1" style="min-width:220px"><div class="d-flex flex-wrap gap-2 mb-2">${pill(x.verdict)}<span class="pill v-demo">${x.mode==='api'?'API result':'DEMO result'}</span></div><div class="mono small text-break mb-2">${esc(x.url)}</div><div class="small text-muted">Scanned ${fmtDate(x.time)}</div></div></div>
 <h6>Findings</h6>${d.length?d.map(r=>{const s=SEV[r.sev]||SEV.med;return `<div class="reason ${s[1]}"><div class="ri"><i class="bi ${s[0]}"></i></div><div><div class="fw-semibold">${esc(r.title)}</div>${r.detail?`<div class="small text-muted">${esc(r.detail)}</div>`:''}</div></div>`}).join(''):'<p class="text-muted small">No details were stored for this scan.</p>'}
 ${x.recommendations?`<h6 class="mt-3">Recommendations</h6>${x.recommendations.map(t=>`<div class="rec"><i class="bi bi-check2-circle"></i><span>${esc(t)}</span></div>`).join('')}`:''}`;
 dm.show();setTimeout(()=>animateGauges($('detailBody')),150)}
['input','change'].forEach(ev=>[$('q'),$('f'),$('s')].forEach(el=>el.addEventListener(ev,()=>{shown=PAGE;view()})));
$('moreBtn').addEventListener('click',()=>{shown+=PAGE;view()});
$('hStats').addEventListener('click',e=>{const b=e.target.closest('[data-f]');if(b){$('f').value=b.dataset.f;shown=PAGE;view()}});
$('rows').addEventListener('click',e=>{const v=e.target.closest('.view'),d=e.target.closest('.del');
 if(v){const x=Store.all().find(y=>y.id===v.dataset.id);if(x)details(x)}
 if(d){Store.remove(d.dataset.id);view();toast('Scan deleted')}});
$('clearBtn').addEventListener('click',()=>{if(!Store.all().length){toast('History is already empty','info');return}cm.show()});
$('confirmYes').addEventListener('click',()=>{Store.clear();cm.hide();view();toast('History cleared')});
$('exportBtn').addEventListener('click',()=>{const h=Store.all();if(!h.length){toast('Nothing to export','info');return}
 const csv=['url,verdict,risk_score,scanned_at,source'].concat(h.map(x=>`"${x.url.replace(/"/g,'""')}",${x.verdict},${x.score},${new Date(x.time).toISOString()},${x.mode||'demo'}`)).join('\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='linkscan_history.csv';a.click();URL.revokeObjectURL(a.href);toast('CSV downloaded')});
view()})();
