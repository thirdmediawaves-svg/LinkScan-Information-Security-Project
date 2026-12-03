/* Landing page: scan form redirect + live demo card */
(function(){const $=id=>document.getElementById(id);
const go=u=>{location.href='scanner.html?url='+encodeURIComponent(u)+'&auto=1'};
$('heroForm').addEventListener('submit',e=>{e.preventDefault();try{LinkScan.normalize($('heroUrl').value);$('heroErr').textContent='';go($('heroUrl').value)}catch(err){$('heroErr').textContent=err.message}});
document.querySelectorAll('.ex').forEach(b=>b.addEventListener('click',()=>go(b.dataset.u)));
const list=[LinkScan.samples.safe[1],LinkScan.samples.suspicious[1],LinkScan.samples.malicious[0],LinkScan.samples.malicious[1]],reduce=matchMedia('(prefers-reduced-motion:reduce)').matches;
const ico={high:'bi-x-octagon-fill sev-high',med:'bi-exclamation-triangle-fill',ok:'bi-check-circle-fill'},colr={high:'var(--red)',med:'var(--amber)',ok:'var(--green)'};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));let i=0;const vcol={safe:'var(--green)',suspicious:'var(--amber)',malicious:'var(--red)'};
$('dGauge').innerHTML=gauge(0,'info',120);animateGauges($('dGauge'));
async function loop(){while(document.body.contains($('dUrl'))){const u=list[i++%list.length],r=LinkScan.analyze(u);
 $('dSig').innerHTML='';$('dVerdict').textContent='Scanning…';$('dVerdict').style.color='var(--tx)';$('dGauge').innerHTML=gauge(0,'info',120);
 if(reduce)$('dUrl').textContent=u;else{$('dUrl').textContent='';for(const ch of u){$('dUrl').textContent+=ch;await sleep(22)}}
 await sleep(reduce?0:450);
 $('dGauge').innerHTML=gauge(r.score,r.verdict,120);animateGauges($('dGauge'));$('dVerdict').textContent=cap(r.verdict);$('dVerdict').style.color=vcol[r.verdict];
 $('dSig').innerHTML=r.reasons.slice(0,3).map(x=>`<li><i class="bi ${ico[x.sev]||ico.ok}" style="color:${colr[x.sev]}"></i> ${esc(x.title)}</li>`).join('');
 if(reduce)return;await sleep(3600)}}
loop()})();
