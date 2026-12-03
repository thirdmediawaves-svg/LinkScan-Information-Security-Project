/* Animated network background for the hero (disabled when the user prefers reduced motion). */
(function(){const c=document.getElementById('bgCanvas');if(!c||matchMedia('(prefers-reduced-motion:reduce)').matches)return;const x=c.getContext('2d');let W,H,P=[],run=true;
function size(){const r=c.parentElement.getBoundingClientRect();W=c.width=r.width;H=c.height=r.height;P=[...Array(Math.min(80,Math.floor(W/16)))].map(()=>({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.35,vy:(Math.random()-.5)*.35}))}
function tick(){if(!run)return;x.clearRect(0,0,W,H);for(const p of P){p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>W)p.vx*=-1;if(p.y<0||p.y>H)p.vy*=-1;x.fillStyle='rgba(228,85,255,.75)';x.beginPath();x.arc(p.x,p.y,1.6,0,6.3);x.fill()}
 for(let i=0;i<P.length;i++)for(let j=i+1;j<P.length;j++){const dx=P[i].x-P[j].x,dy=P[i].y-P[j].y,d=dx*dx+dy*dy;if(d<15000){x.strokeStyle=`rgba(236,170,255,${.24*(1-d/15000)})`;x.beginPath();x.moveTo(P[i].x,P[i].y);x.lineTo(P[j].x,P[j].y);x.stroke()}}requestAnimationFrame(tick)}
document.addEventListener('visibilitychange',()=>{run=!document.hidden;if(run)tick()});size();addEventListener('resize',size);tick()})();
