/* LinkScan – shared helpers: storage, layout (navbar / sidebar / footer), gauge, toast, reveal */
const LS={get(k,d){try{const v=JSON.parse(localStorage.getItem(k));return v??d}catch(e){return d}},set(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}};
const VM={safe:{label:'Safe',icon:'bi-shield-check'},suspicious:{label:'Suspicious',icon:'bi-exclamation-triangle'},malicious:{label:'Malicious',icon:'bi-shield-x'}};
const Store={key:'linkscan_history',all(){return LS.get(this.key,[])},save(a){LS.set(this.key,a)},
 add(e){const a=this.all();a.unshift(e);this.save(a.slice(0,300))},remove(id){this.save(this.all().filter(x=>x.id!==id))},clear(){this.save([])},
 record(r,time){const e={id:Date.now().toString(36)+Math.random().toString(36).slice(2,6),url:r.url,verdict:r.verdict.toLowerCase(),score:r.risk_score,reasons:r.reasons,details:r.details,recommendations:r.recommendations,mode:r.mode||'demo',time:time||Date.now()};this.add(e);return e}};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const cap=s=>s[0].toUpperCase()+s.slice(1);
const fmtDate=t=>new Date(t).toLocaleString([], {dateStyle:'medium',timeStyle:'short'});
const pill=v=>`<span class="pill v-${v}"><i class="bi ${VM[v].icon}"></i>${VM[v].label}</span>`;
const titles=e=>(e.reasons||[]).map(x=>typeof x==='string'?x:x.title);
const detailsOf=e=>e.details||(e.reasons||[]).map(x=>typeof x==='string'?{sev:'med',title:x,detail:''}:{sev:x.sev||'med',title:x.title,detail:''});
function relTime(t){const s=Math.max(1,Math.round((Date.now()-t)/1000));if(s<60)return 'just now';if(s<3600)return Math.round(s/60)+' min ago';if(s<86400)return Math.round(s/3600)+' h ago';return Math.round(s/86400)+' d ago'}
function gauge(score,v,size=160){return `<div class="gauge" style="--size:${size}px" data-score="${score}" data-v="${v}"><svg viewBox="0 0 100 100"><circle class="g-bg" cx="50" cy="50" r="42"/><circle class="g-fg" cx="50" cy="50" r="42" stroke-dasharray="263.9" stroke-dashoffset="263.9"/></svg><div class="g-num"><b>0</b><small>of 100</small></div></div>`}
function countTo(el,to,ms=1100,suffix=''){const reduce=matchMedia('(prefers-reduced-motion:reduce)').matches;if(reduce||!ms){el.textContent=to+suffix;return}const t0=performance.now();(function f(t){const p=Math.min(1,(t-t0)/ms);el.textContent=Math.round(to*(1-Math.pow(1-p,3)))+suffix;if(p<1)requestAnimationFrame(f)})(t0)}
function animateGauges(root=document){root.querySelectorAll('.gauge').forEach(g=>{const s=+g.dataset.score,fg=g.querySelector('.g-fg');requestAnimationFrame(()=>requestAnimationFrame(()=>{fg.style.strokeDashoffset=263.9*(1-s/100)}));countTo(g.querySelector('b'),s,1300)})}
function toast(msg,type='success'){let c=document.getElementById('toasts');if(!c){c=document.createElement('div');c.id='toasts';c.className='toast-container position-fixed bottom-0 end-0 p-3';document.body.appendChild(c)}
 const col={success:'text-bg-success',danger:'text-bg-danger',info:'text-bg-primary'}[type]||'text-bg-success';const el=document.createElement('div');el.className='toast align-items-center border-0 '+col;el.setAttribute('role','alert');
 el.innerHTML=`<div class="d-flex"><div class="toast-body">${esc(msg)}</div><button class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button></div>`;c.appendChild(el);
 const t=new bootstrap.Toast(el,{delay:2800});t.show();el.addEventListener('hidden.bs.toast',()=>el.remove())}
(function layout(){const d=document.body.dataset,page=d.page;
 const site=[['index','Home','index.html'],['scanner','Scanner','scanner.html'],['dashboard','Dashboard','dashboard.html'],['history','History','history.html'],['how','How It Works','how-it-works.html'],['threats','Threats','threats.html'],['guide','Safety Guide','guide.html'],['about','About','about.html'],['contact','Contact','contact.html']];
 const nav=document.getElementById('site-nav');
 if(nav)nav.innerHTML=`<nav class="nav-x"><div class="container d-flex align-items-center py-2"><a class="brand" href="index.html"><img src="assets/img/logo.svg" alt="">LinkScan</a>
 <button class="navbar-toggler ms-auto d-xl-none" data-bs-toggle="collapse" data-bs-target="#nv" aria-label="Toggle menu"><span class="navbar-toggler-icon"></span></button>
 <div class="collapse d-xl-flex flex-grow-1 align-items-center" id="nv"><ul class="navbar-nav ms-xl-auto flex-xl-row gap-xl-1 py-3 py-xl-0">${site.map(l=>`<li class="nav-item"><a class="nav-link ${l[0]===page?'active':''}" href="${l[2]}">${l[1]}</a></li>`).join('')}</ul>
 <a class="btn btn-grad btn-sm ms-xl-3 mb-3 mb-xl-0" href="scanner.html"><i class="bi bi-lightning-charge-fill"></i> Scan Now</a></div></div></nav>`;
 const f=document.getElementById('site-footer');
 if(f)f.innerHTML=`<footer class="site"><div class="container"><div class="row g-4"><div class="col-lg-5"><a class="brand mb-2" href="index.html"><img src="assets/img/logo.svg" alt="">LinkScan</a><p class="text-muted small mb-0" style="max-width:26rem">AI-based malicious URL detection system. Information Security course project, Department of Computer Science, The University of Faisalabad.</p></div>
 <div class="col-6 col-lg-3"><div class="fw-semibold mb-2">Product</div><div class="small d-grid gap-1"><a href="scanner.html">URL Scanner</a><a href="dashboard.html">Dashboard</a><a href="history.html">Scan History</a></div></div>
 <div class="col-6 col-lg-4"><div class="fw-semibold mb-2">Project</div><div class="small d-grid gap-1"><a href="how-it-works.html">How it works</a><a href="threats.html">Threat library</a><a href="guide.html">Safety guide</a><a href="about.html">About the project</a><a href="contact.html">Contact</a></div></div></div>
 <hr style="border-color:var(--line)"><div class="small text-muted d-flex flex-wrap justify-content-between gap-2"><span>© 2026 LinkScan · BS Software Engineering, BSSE-7A</span><span>Information Security PBL project</span></div></div></footer>`;
 if(d.layout==='app'){const L=[['dashboard','Dashboard','dashboard.html','bi-grid-1x2'],['scanner','URL Scanner','scanner.html','bi-search'],['history','Scan History','history.html','bi-clock-history']],M=[['index','Back to website','index.html','bi-house'],['how','How it works','how-it-works.html','bi-diagram-3'],['threats','Threat library','threats.html','bi-bug'],['guide','Safety guide','guide.html','bi-life-preserver'],['about','About LinkScan','about.html','bi-info-circle'],['contact','Contact','contact.html','bi-envelope']];
  const sb=document.getElementById('app-sidebar'),ov=document.getElementById('appOverlay'),n=Store.all().length;
  const li=a=>`<a class="side-link ${a[0]===page?'active':''}" href="${a[2]}"><i class="bi ${a[3]}"></i>${a[1]}</a>`;
  sb.outerHTML=`<aside class="sidebar" id="sidebar"><a class="brand px-2" href="index.html"><img src="assets/img/logo.svg" alt="">LinkScan</a><div class="side-group">Workspace</div>${L.map(li).join('')}<div class="side-group">Project</div>${M.map(li).join('')}
  <div class="side-foot cx p-3"><span class="pill v-demo mb-2" data-mode-badge data-demo="Demo mode" data-api="API connected"><i class="bi bi-cone-striped"></i>Demo mode</span><div class="small text-muted"><span data-mode-text data-demo="Scans use the browser backup engine." data-api="Scans use the trained model on the server."></span> ${n} saved in this browser.</div></div></aside>`;
  document.getElementById('app-top').outerHTML=`<header class="topbar"><button class="menu-btn" id="menuBtn" aria-label="Open menu"><i class="bi bi-list fs-5"></i></button><h1>${esc(d.title||'')}</h1><span class="pill v-demo ms-2 d-none d-sm-inline-flex" data-mode-badge data-demo="DEMO MODE" data-api="LIVE API"><i class="bi bi-cone-striped"></i>DEMO MODE</span><a class="btn btn-grad btn-sm ms-auto" href="scanner.html"><i class="bi bi-plus-lg"></i> New scan</a></header>`;
  const sd=document.getElementById('sidebar'),close=()=>{sd.classList.remove('open');ov.classList.remove('open')};
  document.getElementById('menuBtn').addEventListener('click',()=>{sd.classList.add('open');ov.classList.add('open')});ov.addEventListener('click',close);sd.querySelectorAll('a').forEach(a=>a.addEventListener('click',close))}
 const io='IntersectionObserver'in window?new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target);e.target.querySelectorAll('[data-count]').forEach(c=>countTo(c,+c.dataset.count,1400,c.dataset.suffix||''))}}),{threshold:.15}):null;
 document.querySelectorAll('.reveal').forEach(el=>io?io.observe(el):el.classList.add('in'))})();

/* floating background icons on every page */
(function(){if(matchMedia('(prefers-reduced-motion:reduce)').matches)return;
 const ic=['bi-shield-lock','bi-link-45deg','bi-lock','bi-bug','bi-shield-check','bi-fingerprint','bi-key','bi-envelope-exclamation'],w=document.createElement('div');w.className='floaters';w.setAttribute('aria-hidden','true');
 for(let i=0;i<14;i++){const e=document.createElement('i');e.className='bi '+ic[i%ic.length];e.style.left=((5+i*7.3)%96)+'%';e.style.fontSize=(1.1+((i*7)%5)*.3)+'rem';e.style.animationDuration=(17+((i*5)%9)*2.3)+'s';e.style.animationDelay=(-i*2.9)+'s';if(i%3===0)e.style.color='var(--purple)';if(i%5===0)e.style.color='var(--blue)';w.appendChild(e)}
 document.body.prepend(w)})();
