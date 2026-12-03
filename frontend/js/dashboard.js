/* Dashboard – statistics and Chart.js charts computed from LocalStorage history */
(function(){const $=id=>document.getElementById(id),C={safe:'#22c55e',suspicious:'#f59e0b',malicious:'#ef4444'},charts={};
const hasChart=typeof Chart!=='undefined';
if(hasChart){Chart.defaults.color='#b3a0c4';Chart.defaults.font.family="'Inter',sans-serif";Chart.defaults.borderColor='rgba(236,170,255,.1)'}
function make(id,cfg){if(!hasChart){$(id).parentElement.innerHTML='<div class="text-muted small p-4">Charts need an internet connection to load Chart.js from the CDN.</div>';return}
 if(charts[id])charts[id].destroy();charts[id]=new Chart($(id),cfg)}
function draw(){const h=Store.all(),n=h.length,by=v=>h.filter(x=>x.verdict===v),s=by('safe').length,w=by('suspicious').length,m=by('malicious').length;
 $('dashEmpty').classList.toggle('d-none',n>0);
 [['sTotal',n],['sSafe',s],['sSusp',w],['sMal',m]].forEach(([id,v])=>countTo($(id),v,700));
 const avg=n?Math.round(h.reduce((a,x)=>a+x.score,0)/n):0;countTo($('sAvg'),avg,700);
 $('pSafe').textContent=n?Math.round(s/n*100)+'% of scans':'';$('pSusp').textContent=n?Math.round(w/n*100)+'% of scans':'';$('pMal').textContent=n?Math.round(m/n*100)+'% of scans':'';$('dCenter').textContent=n;
 const days=[...Array(7)].map((_,i)=>{const t=new Date();t.setHours(0,0,0,0);t.setDate(t.getDate()-(6-i));return t}),
 on=(t,v)=>h.filter(x=>x.verdict===v&&x.time>=t.getTime()&&x.time<t.getTime()+864e5).length;
 make('chActivity',{type:'bar',data:{labels:days.map(t=>t.toLocaleDateString([], {weekday:'short',day:'numeric'})),datasets:['safe','suspicious','malicious'].map(v=>({label:cap(v),data:days.map(t=>on(t,v)),backgroundColor:C[v],borderRadius:5,borderSkipped:false}))},
  options:{maintainAspectRatio:false,scales:{x:{stacked:true,grid:{display:false}},y:{stacked:true,beginAtZero:true,ticks:{precision:0}}},plugins:{legend:{position:'bottom',labels:{usePointStyle:true,boxWidth:8}}}}});
 make('chDonut',{type:'doughnut',data:{labels:['Safe','Suspicious','Malicious'],datasets:[{data:n?[s,w,m]:[1],backgroundColor:n?[C.safe,C.suspicious,C.malicious]:['#2c1845'],borderWidth:0,hoverOffset:6}]},options:{maintainAspectRatio:false,cutout:'74%',plugins:{legend:{position:'bottom',labels:{usePointStyle:true,boxWidth:8}},tooltip:{enabled:n>0}}}});
 const b=[0,0,0,0,0];h.forEach(x=>b[Math.min(4,Math.floor(x.score/20))]++);
 make('chRisk',{type:'bar',data:{labels:['0-19','20-39','40-59','60-79','80-100'],datasets:[{data:b,backgroundColor:['#22c55e','#84cc16','#f59e0b','#f97316','#ef4444'],borderRadius:6}]},options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{beginAtZero:true,ticks:{precision:0}}}}});
 const top=h.reduce((a,x)=>x.score>(a?a.score:-1)?x:a,null),today=new Date().setHours(0,0,0,0),hits=h.filter(x=>titles(x).some(t=>/blacklist/i.test(t))).length;
 $('riskStats').innerHTML=[['Highest risk score',top?top.score+' / 100':'–'],['Threat rate (suspicious + malicious)',n?Math.round((w+m)/n*100)+'%':'–'],['Blacklist hits',n?hits:'–'],['Scans today',h.filter(x=>x.time>=today).length],['Last scan',n?relTime(h[0].time):'–']].map(r=>`<div class="kv"><span>${r[0]}</span><b>${r[1]}</b></div>`).join('');
 const t={};h.forEach(x=>detailsOf(x).forEach(d=>{if(d.sev!=='ok'){const k=d.title.replace(/:.*|\(.*|".*"/,'').trim();t[k]=(t[k]||0)+1}}));
 const tp=Object.entries(t).sort((a,b)=>b[1]-a[1]).slice(0,5),mx=tp.length?tp[0][1]:1;
 $('topSigns').innerHTML=tp.length?tp.map(([k,v])=>`<div class="mb-3"><div class="d-flex justify-content-between small mb-1"><span>${esc(k)}</span><span class="text-muted">${v}</span></div><div class="progress"><div class="progress-bar pb-grad" style="width:${v/mx*100}%"></div></div></div>`).join(''):'<p class="text-muted small mb-0">Warning signs appear here after you scan some links.</p>';
 $('recent').innerHTML=n?h.slice(0,8).map(x=>`<div class="act">${pill(x.verdict)}<div class="u" title="${esc(x.url)}">${esc(x.url)}</div><b>${x.score}</b><div class="t d-none d-sm-block">${relTime(x.time)}</div></div>`).join(''):'<div class="text-muted small py-3">Nothing here yet.</div>'}
$('seedBtn').addEventListener('click',()=>{const all=Object.values(LinkScan.samples).flat();let c=0;
 for(let i=0;i<24;i++){const u=all[i%all.length],a=LinkScan.analyze(u);Store.record({url:a.url,verdict:cap(a.verdict),risk_score:Math.max(2,Math.min(100,a.score+Math.round((Math.random()-.5)*8))),reasons:a.reasons.map(x=>x.title),details:a.reasons,recommendations:a.recommendations,mode:'demo'},Date.now()-Math.floor(Math.random()*6.8*864e5));c++}
 Store.save(Store.all().sort((a,b)=>b.time-a.time));draw();toast('Added '+c+' demo scans')});
$('resetBtn').addEventListener('click',()=>{if(!Store.all().length){toast('No data to clear','info');return}if(confirm('Remove all saved scans from this browser?')){Store.clear();draw();toast('Data cleared')}});
window.addEventListener('storage',draw);draw();
LinkScanAPI.serverStats().then(s=>{if(!s)return;$('serverCard').classList.remove('d-none');
 $('serverStats').innerHTML=[['Scans in database',s.total],['Safe',s.safe],['Suspicious',s.suspicious],['Malicious',s.malicious],['Average risk',s.average_risk]].map(x=>`<div class="col"><div class="val h3 mb-0" style="font-family:var(--head)">${x[1]}</div><div class="small text-muted">${x[0]}</div></div>`).join('')})})();
