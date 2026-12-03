/* Contact form: validated here, validated again on the server, stored in the database through POST /api/contact */
(function(){const f=document.getElementById('cForm'),sent=document.getElementById('sent'),val=id=>document.getElementById(id).value.trim();
f.addEventListener('submit',async e=>{e.preventDefault();let ok=true;
 [['cn',v=>v.length>0&&v.length<=80],['ce',v=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)],['cm',v=>v.length>=10&&v.length<=2000]].forEach(([id,t])=>{const el=document.getElementById(id),bad=!t(el.value.trim());el.classList.toggle('is-invalid',bad);if(bad)ok=false});
 if(!ok){toast('Please fix the highlighted fields','danger');return}
 const msg={name:val('cn'),email:val('ce'),topic:document.getElementById('cs').value,message:val('cm')},btn=f.querySelector('button[type=submit]');btn.disabled=true;
 let saved='';
 try{await LinkScanAPI.init();
  if(LinkScanAPI.config.useBackend){const r=await fetch(LinkScanAPI.config.baseUrl+'/api/contact',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(msg)});
   if(r.ok)saved='Thank you. Your message was saved in the LinkScan database.';else{const d=await r.json().catch(()=>({}));toast(d.error||'The message could not be sent.','danger');btn.disabled=false;return}}
 }catch(err){}
 if(!saved){const m=LS.get('linkscan_messages',[]);m.push({...msg,time:Date.now()});LS.set('linkscan_messages',m);saved='The server could not be reached, so the message was kept in this browser only.'}
 btn.disabled=false;f.reset();sent.querySelector('div').textContent=saved;sent.classList.remove('d-none');toast('Message saved')})})();
