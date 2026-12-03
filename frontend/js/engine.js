/* LinkScan – DEMO detection engine (rule-based simulation, NOT the ML model).
   Used only by js/api.js while useBackend is false. */
const LinkScan=(()=>{
const BLACKLIST=['evil-phish.test','malware-download.test','secure-paypa1.com','free-gift-claim.top'];
const SHORT=['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','cutt.ly','rb.gy'];
const KW=['login','signin','verify','secure','update','account','bank','free','bonus','confirm','password','wallet','claim','suspend','billing'];
const BRANDS=['paypal','google','facebook','microsoft','apple','amazon','netflix','instagram','whatsapp','binance','jazzcash','easypaisa','hbl','meezan','ubl'];
const BADTLD=['xyz','tk','top','win','click','gq','ml','cf','ga','work','zip','icu'];
const SLD=['co','com','org','net','edu','gov','ac'];
function normalize(raw){let u=String(raw||'').trim();if(!u)throw new Error('Please enter a URL.');if(/\s/.test(u))throw new Error('A URL cannot contain spaces.');
 if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(u))u='http://'+u;let p;try{p=new URL(u)}catch(e){throw new Error('That does not look like a valid URL.')}
 if(!['http:','https:'].includes(p.protocol))throw new Error('Only http and https links can be scanned.');
 if(!p.hostname.includes('.')&&!/^\[/.test(p.hostname))throw new Error('The address needs a domain such as example.com.');
 return p}
const entropy=s=>{if(!s)return 0;const m={};for(const c of s)m[c]=(m[c]||0)+1;return -Object.values(m).reduce((a,n)=>a+(n/s.length)*Math.log2(n/s.length),0)};
function registered(h){const p=h.split('.');if(p.length>2&&SLD.includes(p[p.length-2])&&p[p.length-1].length===2)return p.slice(-3).join('.');return p.slice(-2).join('.')}
function features(p,raw){const host=p.hostname.toLowerCase(),full=p.href,reg=/^(\d{1,3}\.){3}\d{1,3}$/.test(host)?host:registered(host),tld=host.split('.').pop();
 const isIP=/^(\d{1,3}\.){3}\d{1,3}$/.test(host)||/^\[/.test(host),pathq=(p.pathname+p.search).toLowerCase();
 return{host,reg,tld,isIP,length:full.length,hostLen:host.length,dots:(host.match(/\./g)||[]).length,hyphens:(host.match(/-/g)||[]).length,
 subdomains:isIP?0:Math.max(0,host.split('.').length-reg.split('.').length),pathDepth:p.pathname.split('/').filter(Boolean).length,
 digits:(full.match(/\d/g)||[]).length,at:full.includes('@'),https:p.protocol==='https:',port:p.port,pct:(full.match(/%/g)||[]).length,
 entropy:+entropy(host.split('.').slice(0,-1).join('')).toFixed(2),keywords:KW.filter(k=>(host+pathq).includes(k)),
 brand:BRANDS.find(b=>(host+pathq).includes(b)&&!reg.split('.')[0].includes(b))||null,shortener:SHORT.includes(host),
 badTld:BADTLD.includes(tld),punycode:host.includes('xn--'),listed:BLACKLIST.some(b=>host===b||host.endsWith('.'+b))}}
function analyze(raw){const p=normalize(raw),f=features(p),R=[];let s=4;
 const add=(w,sev,title,detail)=>{s+=w;R.push({sev,title,detail})};
 if(f.listed){R.push({sev:'high',title:'Found in threat blacklist',detail:'This host appears in the local blacklist (PhishTank / URLhaus style feed). A blacklist hit overrides the model.'});s=100}
 else{
 if(f.isIP)add(32,'high','IP address used instead of a domain','Legitimate services rarely ask you to log in on a raw IP number.');
 if(f.at)add(22,'high','Contains an "@" symbol','Everything before "@" is ignored by the browser and can hide the real destination.');
 if(f.brand)add(28,'high',`Brand name "${f.brand}" outside its real domain`,`The real domain is ${f.reg}. Attackers place brand names in subdomains or paths to impersonate them.`);
 if(f.punycode)add(18,'high','Internationalised (punycode) domain','Look-alike characters can imitate a trusted site.');
 if(f.keywords.length)add(Math.min(26,f.keywords.length*9),f.keywords.length>1?'high':'med','Social-engineering keywords: '+f.keywords.join(', '),'Words that create urgency or ask for credentials are common in phishing links.');
 if(f.shortener)add(16,'med','URL shortener hides the destination',`${f.host} redirects to a page you cannot see before clicking.`);
 if(f.badTld)add(16,'med',`Frequently abused top-level domain (.${f.tld})`,'Cheap or free TLDs are heavily used for short-lived attack sites.');
 if(f.subdomains>2)add(12,'med',`Many subdomains (${f.subdomains})`,'Deeply nested subdomains are used to push the real domain out of view.');
 if(f.hyphens>=3)add(9,'med',`Many hyphens in host (${f.hyphens})`,'Long hyphenated names such as secure-login-update are typical of fake sites.');
 if(f.length>90)add(10,'med',`Very long URL (${f.length} characters)`,'Long links are often used to bury the true destination.');
 if(f.entropy>3.7&&f.hostLen>14)add(10,'med','Random-looking domain name','High character randomness suggests an auto-generated domain.');
 if(f.port&&!['80','443'].includes(f.port))add(8,'med','Non-standard port '+f.port,'Unusual ports are rarely used by trusted public sites.');
 if(f.pct>3)add(6,'med','Heavy percent-encoding','Encoded characters can disguise the real path.');
 if(!f.https)add(10,'med','Connection is not encrypted (HTTP)','Data you type on this page can be read in transit.');
 if(f.digits/f.length>.25)add(7,'med','High share of digits','Many digits can indicate generated addresses.');
 if(!R.length)R.push({sev:'ok',title:'No suspicious patterns found',detail:'The address looks structurally normal. No rule in the demo engine matched.'});
 if(f.https&&!f.isIP&&s<30)R.push({sev:'ok',title:'Uses HTTPS',detail:'The link uses an encrypted connection (this alone does not prove a site is safe).'})}
 s=Math.max(2,Math.min(100,Math.round(s)));const verdict=s<30?'safe':s<70?'suspicious':'malicious';
 return{url:p.href,input:String(raw).trim(),verdict,score:s,reasons:R,features:f,recommendations:recs(verdict,f),
 parts:{scheme:p.protocol+'//',host:p.host,path:p.pathname==='/'&&!p.search?'':p.pathname,query:p.search+p.hash}}}
function recs(v,f){if(v==='malicious')return['Do not open this link or enter any information on it.','If you already clicked, change passwords for any account you used and enable two-factor authentication.','Report the link to your IT team or to PhishTank / Google Safe Browsing.','Delete the message that contained the link.'];
 if(v==='suspicious')return['Avoid clicking until you confirm the sender through another channel.','Type the official website address into your browser instead of using this link.','Never enter passwords or payment details on a page reached through this link.',f.shortener?'Use a link-expander tool to preview where the short link leads.':'Check the spelling of the domain carefully.'];
 return['The link looks low risk, but stay alert for unexpected requests for passwords or payments.','Check that the address bar shows the domain you expect.','Keep your browser and security software up to date.']}
const samples={safe:['https://www.google.com/search?q=cybersecurity','https://github.com/features','https://www.uaf.edu.pk'],
suspicious:['http://bank-update.xyz/info','http://bit.ly/3xYzAbC','https://free-bonus-claim.win/claim?id=88213'],
malicious:['http://192.168.45.12/paypal/verify/login.php','http://paypal.com.secure-login.verify-account.tk/signin','http://evil-phish.test/account/verify']};
return{analyze,normalize,samples,BLACKLIST,recs}})();
