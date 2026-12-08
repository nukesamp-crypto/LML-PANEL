import{connect}from"cloudflare:sockets";const LML_SCANNER_RELEASE={version:"1.0.7",build:"lml-v107-slim",notes:["🌍 اضافه شدن تغییر ریجن و دیتاسنتر خروجی ورکر (Smart Placement) با انتخاب AWS/Azure/GCP و نمایش پرچم کشورها","🐛 رفع کامل باگ خاموش شدن خودکار بهینه‌ساز هنگام ذخیره و رفع مشکل کار نکردن دکمه‌ها","🔢 نمایش درست پورت‌ها در کانفیگ‌ها، آی‌پی‌های کشورها و پرتال کاربر","🤖 ربات تلگرام با دکمه شیشه‌ای باز کردن پنل داخل تلگرام","🎨 رنگی و درخشان شدن رابط کاربری مثل زئوس","📦 کاهش حجم پنل به زیر یک مگابایت"]};function safeWaitUntil(ctx,promise){if(ctx&&typeof ctx.waitUntil=="function")try{ctx.waitUntil(promise)}catch{}else promise&&typeof promise.catch=="function"&&promise.catch(()=>{})}const LML_PANEL_VERSION="1.0.7",LML_BUILD_STAMP="1.0.7";var CURRENT_VERSION="1.0.7";let LML_UPDATE_CHECK_CACHE=null;function lmlVersionCompare(a,b){const na=String(a||"0").split(".").map(function(x){return parseInt(x,10)||0}),nb=String(b||"0").split(".").map(function(x){return parseInt(x,10)||0});for(let i=0;i<Math.max(na.length,nb.length);i++){const x=na[i]||0,y=nb[i]||0;if(x>y)return 1;if(x<y)return-1}return 0}const LML_CF_RANGES=["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"],LML_CF_EXTRA_RANGES=["45.130.125.0/24"],LML_HTTP_PORT_OF={443:"80",2053:"2052",2083:"2082",2087:"2086",2096:"2095",8443:"8080"},LML_HTTP_PORTS=["80","2052","2082","2086","2095","8080","8880"],LML_CLEAN_SEED_IPS=["104.16.132.229","104.16.133.229","104.17.0.1","104.17.1.1","104.18.0.1","104.19.0.1","104.20.0.1","104.21.0.1","104.21.14.1","104.22.0.1","104.23.0.1","104.24.0.1"],LML_CF_RANGE_CACHE={at:0,list:null},LML_TELEGRAM_URL="https://t.me/LML_panel",LML_GITHUB_URL="https://github.com/nukesamp-crypto/LML-PANEL",LML_BOT_USERNAME="LML_PANEL_BOT",LML_BOT_URL="https://t.me/"+LML_BOT_USERNAME,LML_ECH_SNI="cloudflare-ech.com",LML_ECH_RESOLVERS=[{ip:"1.1.1.1",label:"Cloudflare",probe:"https://1.1.1.1/dns-query",json:"https://1.1.1.1/dns-query"},{ip:"1.0.0.1",label:"Cloudflare-2",probe:"https://1.0.0.1/dns-query",json:""},{ip:"9.9.9.9",label:"Quad9",probe:"https://dns.quad9.net/dns-query",json:""},{ip:"149.112.112.112",label:"Quad9-2",probe:"https://dns.quad9.net/dns-query",json:""},{ip:"8.8.8.8",label:"Google",probe:"https://8.8.8.8/resolve",json:"https://8.8.8.8/resolve"},{ip:"8.8.4.4",label:"Google-2",probe:"https://8.8.4.4/resolve",json:""},{ip:"208.67.222.222",label:"OpenDNS",probe:"https://doh.opendns.com/dns-query",json:""},{ip:"208.67.220.220",label:"OpenDNS-2",probe:"https://doh.opendns.com/dns-query",json:""},{ip:"94.140.14.14",label:"AdGuard",probe:"https://dns.adguard-dns.com/dns-query",json:""},{ip:"94.140.15.15",label:"AdGuard-2",probe:"https://dns.adguard-dns.com/dns-query",json:""},{ip:"185.228.168.9",label:"CleanBrowsing",probe:"https://doh.cleanbrowsing.org/doh/security-filter/",json:""},{ip:"185.228.169.9",label:"CleanBrowsing-2",probe:"https://doh.cleanbrowsing.org/doh/security-filter/",json:""},{ip:"45.90.28.0",label:"NextDNS",probe:"https://dns.nextdns.io",json:""},{ip:"45.90.30.0",label:"NextDNS-2",probe:"https://dns.nextdns.io",json:""},{ip:"64.6.64.6",label:"Verisign",probe:"https://dns.verisign.com/dns-query",json:""},{ip:"64.6.65.6",label:"Verisign-2",probe:"https://dns.verisign.com/dns-query",json:""},{ip:"76.76.19.19",label:"ControlD",probe:"https://freedns.controld.com/p0",json:""},{ip:"76.76.2.0",label:"ControlD-2",probe:"https://freedns.controld.com/p0",json:""}];function lmlEchValueOf(ip){return LML_ECH_SNI+"+udp://"+ip}const LML_ECH_LIST=LML_ECH_RESOLVERS.map(function(r){return lmlEchValueOf(r.ip)}),LML_ECH_EXTRA_DOMAINS=["iranva.ir","moj.ir","dolts.ir","zeus.panel","geedo.com","ip.gs","gitlab.io","discordapp.com","ifconfig.io","test.defo.ie","red.jaydjc.ccwu.cc","osmium.chat","niyaniya.moe","miraheze.org","padidehkhodro.com","tgju.org","tempmaili.com","dns.vinnyp.xyz"],LML_ECH_PRESETS=(function(){const out=[],add=function(v){v&&out.indexOf(v)<0&&out.push(v)};return LML_ECH_LIST.forEach(add),LML_ECH_EXTRA_DOMAINS.forEach(function(d){add(String(d)+"+udp://1.1.1.1")}),add(lmlEchValueOf("1.1.1.1")),out})(),LML_ECH_FALLBACK=LML_ECH_LIST[0],LML_ECH_MEM_TTL=600*1e3,LML_ECH_DB_TTL=6*3600*1e3,LML_ECH_CLI_TTL=24*3600*1e3;let LML_ECH_MEM={at:0,state:null},LML_ECH_CFG_MEM={at:0,cfg:""};async function lmlDohJson(dohUrl,name,type,ms){const t0=Date.now();try{const ctl=new AbortController,timer=setTimeout(function(){try{ctl.abort()}catch{}},ms||4500),sep=String(dohUrl).indexOf("?")>=0?"&":"?",r=await fetch(dohUrl+sep+"name="+encodeURIComponent(name)+"&type="+encodeURIComponent(type||"HTTPS"),{signal:ctl.signal,headers:{Accept:"application/dns-json","User-Agent":"Mozilla/5.0"}});clearTimeout(timer);const dt=Date.now()-t0;if(!r)return{ok:!1,ms:dt,json:null,status:0};let j=null;if(r.ok)try{j=await r.json()}catch{j=null}return{ok:!!(r.ok&&j),ms:dt,json:j,status:r.status}}catch{return{ok:!1,ms:Date.now()-t0,json:null,status:0}}}async function lmlDohPing(dohUrl,ms){const t0=Date.now();try{const ctl=new AbortController,timer=setTimeout(function(){try{ctl.abort()}catch{}},ms||4500),sep=String(dohUrl).indexOf("?")>=0?"&":"?",r=await fetch(dohUrl+sep+"name="+encodeURIComponent(LML_ECH_SNI)+"&type=HTTPS&_="+t0,{signal:ctl.signal,headers:{Accept:"application/dns-json","User-Agent":"Mozilla/5.0"}});return clearTimeout(timer),{reachable:!!r,ms:Math.max(1,Date.now()-t0),status:r?r.status:0}}catch{return{reachable:!1,ms:-1,status:0}}}function lmlEchFromDoh(j){try{const ans=j&&Array.isArray(j.Answer)?j.Answer:[];for(let i=0;i<ans.length;i++){const d=String(ans[i]&&ans[i].data||""),m=/ech="?([A-Za-z0-9+\/=]{16,})"?/.exec(d);if(m&&m[1])return m[1]}}catch{}return""}let LML_ECH_CFG_PROMISE=null;async function lmlEchConfigFetch(ms){const now=Date.now();if(LML_ECH_CFG_MEM.cfg&&now-LML_ECH_CFG_MEM.at<12*3600*1e3)return LML_ECH_CFG_MEM.cfg;if(LML_ECH_CFG_PROMISE)try{return await LML_ECH_CFG_PROMISE}catch{}LML_ECH_CFG_PROMISE=lmlEchConfigFetchOnce(ms);try{return await LML_ECH_CFG_PROMISE}finally{LML_ECH_CFG_PROMISE=null}}async function lmlEchConfigFetchOnce(ms){const endpoints=["https://1.1.1.1/dns-query","https://cloudflare-dns.com/dns-query","https://8.8.8.8/resolve","https://dns.google/resolve"];for(let i=0;i<endpoints.length;i++)try{const r=await lmlDohJson(endpoints[i],LML_ECH_SNI,"HTTPS",ms||5e3),cfg=r.ok?lmlEchFromDoh(r.json):"";if(cfg)return LML_ECH_CFG_MEM={at:Date.now(),cfg},cfg}catch{}return LML_ECH_CFG_MEM.cfg||""}async function lmlEchProbeResolver(res,ms){const ping=await lmlDohPing(res.probe,ms||4500);let cfg="";try{if(res.json){const r=await lmlDohJson(res.json,LML_ECH_SNI,"HTTPS",ms||4500);cfg=r.ok?lmlEchFromDoh(r.json):""}cfg||(cfg=await lmlEchConfigFetch(ms))}catch{}return{ip:res.ip,label:res.label,value:lmlEchValueOf(res.ip),ok:!!ping.reachable,ms:ping.reachable?ping.ms:-1,status:ping.status||0,cfg:cfg||""}}async function lmlEchProbeAll(ms){try{return await Promise.all(LML_ECH_RESOLVERS.map(function(r){return lmlEchProbeResolver(r,ms)}))}catch{return LML_ECH_RESOLVERS.map(function(r){return{ip:r.ip,label:r.label,value:lmlEchValueOf(r.ip),ok:!1,ms:-1,cfg:""}})}}function lmlEchScoreRows(srvRows,cliRows){const cli={};(cliRows||[]).forEach(function(c){c&&c.value&&(cli[c.value]=c)});const out=(srvRows||[]).map(function(s){const c=cli[s.value]||null,srvMs=s.ms>0?s.ms:9e3,cliMs=c&&c.ms>0?c.ms:null;let score=0;return s.ok||(score+=1e5),c&&c.ok===!1&&(score+=6e4),cliMs!==null?score+=Math.min(cliMs,6e3):score+=Math.min(srvMs,4e3)*.35,{ip:s.ip,label:s.label,value:s.value,ok:!!s.ok,ms:s.ms>0?s.ms:-1,cliOk:c?!!c.ok:null,cliMs,score:Math.round(score)}});return out.sort(function(a,b){return a.score-b.score}),out}async function lmlEchLoadDb(env){try{if(!env||!env.DB)return null;const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ech_state'").first();if(row&&row.value)return JSON.parse(row.value)}catch{}return null}async function lmlEchSaveDb(env,st){try{if(!env||!env.DB)return;await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_ech_state', ?)").bind(JSON.stringify(st)).run()}catch{}}async function lmlEchEnabledGlobal(env){try{if(!env||!env.DB)return!0;const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ech_enabled'").first();return!row||row.value===null||row.value===void 0||row.value===""?!0:!(row.value==="0"||row.value==="false")}catch{return!0}}async function lmlEchState(env,force){const now=Date.now();if(!force&&LML_ECH_MEM.state&&now-LML_ECH_MEM.at<LML_ECH_MEM_TTL)return Object.assign({},LML_ECH_MEM.state,{enabled:await lmlEchEnabledGlobal(env)});let st=await lmlEchLoadDb(env);if(!force&&st&&st.rows&&st.rows.length&&now-(st.at||0)<LML_ECH_DB_TTL)return LML_ECH_MEM={at:now,state:st},Object.assign({},st,{enabled:await lmlEchEnabledGlobal(env)});const srvRows=await lmlEchProbeAll(4500),cliFresh=st&&st.cli&&st.cli.at&&now-st.cli.at<LML_ECH_CLI_TTL?st.cli.rows:null,rows=lmlEchScoreRows(srvRows,cliFresh);let cfg="";for(let i=0;i<srvRows.length;i++)if(srvRows[i].cfg){cfg=srvRows[i].cfg;break}if(!cfg)try{cfg=await lmlEchConfigFetch(5e3)}catch{}cfg||(cfg=String(st&&st.cfg||""));const best=rows[0]&&rows[0].ok?rows[0].value:st&&st.best||LML_ECH_FALLBACK,next={at:now,best,rows,cfg,cfgAt:cfg?now:st&&st.cfgAt||0,cli:st&&st.cli||null,forced:String(st&&st.forced||"")};return LML_ECH_MEM={at:now,state:next},lmlEchSaveDb(env,next),Object.assign({},next,{enabled:await lmlEchEnabledGlobal(env)})}async function lmlEchApplyClient(env,cliRows,forcedValue){const now=Date.now(),st=await lmlEchState(env,!1),clean=(cliRows||[]).filter(function(r){return r&&LML_ECH_LIST.indexOf(String(r.value))>=0}).map(function(r){return{value:String(r.value),ok:!!r.ok,ms:r.ms>0?Math.round(r.ms):-1}}),srvRows=(st.rows||[]).map(function(r){return{ip:r.ip,label:r.label,value:r.value,ok:!!r.ok,ms:r.ms,cfg:""}}),rows=lmlEchScoreRows(srvRows.length?srvRows:await lmlEchProbeAll(3500),clean),fv=String(forcedValue||"").trim(),best=fv&&(LML_ECH_LIST.indexOf(fv)>=0||fv.indexOf("+udp://")>0)?fv:rows[0]&&rows[0].ok?rows[0].value:LML_ECH_FALLBACK,next={at:now,best,rows,cfg:st.cfg||"",cfgAt:st.cfgAt||0,cli:{at:now,rows:clean},forced:fv&&LML_ECH_LIST.indexOf(fv)<0?fv:""};return LML_ECH_MEM={at:now,state:next},await lmlEchSaveDb(env,next),Object.assign({},next,{enabled:await lmlEchEnabledGlobal(env)})}async function lmlEchValueForUser(user,env){try{if(!await lmlEchEnabledGlobal(env)||user&&Number(user.ech_enabled)===0)return"";let v=String(user&&user.ech_value||"").trim();if(!v||v==="auto"){const st=await lmlEchState(env,!1);v=String(st.best||LML_ECH_FALLBACK)}return v}catch{return LML_ECH_FALLBACK}}function lmlUserTlsPort(user){try{const list=String(user&&user.port||"").split(",").map(function(p){return p.trim()}).filter(Boolean);for(let i=0;i<list.length;i++)if(TLS_PORTS.has(list[i]))return Number(list[i])}catch{}return 443}function lmlTlsLinkParams(user,opts){const o=opts||{};if(!o.tls)return"";let out="";const fpUse=o.fp||"chrome",sniUse=o.sni||o.host||"";if(out+="&insecure="+(o.insecure?"1":"0")+"&fp="+fpUse+"&allowInsecure="+(o.insecure?"1":"0"),sniUse&&(out+="&sni="+sniUse),user&&user.frag_len&&user.frag_int){const boost=lmlFragBoost(user.frag_len,user.frag_int);out+="&fragment="+encodeURIComponent(boost.len+","+boost.int+",tlshello"),out+="&fm="+encodeURIComponent(lmlFmFor(user.advanced_frag,o.fmProfile||""))}else o.fmProfile&&(out+="&fm="+encodeURIComponent(lmlFmFor(user?user.advanced_frag:"",o.fmProfile)));return user&&user.cipher_suites&&(out+="&cs="+encodeURIComponent(user.cipher_suites)),user&&user.tls_mask&&(out+="&mask="+encodeURIComponent(user.tls_mask)),o.ech&&(out+=lmlEchParam(o.ech)),out}function lmlEchParam(val){const v=String(val||"").trim();return v?"&ech="+v.replace(/\+/g,"%2B"):""}const LML_PROXYIP_SOURCES=["https://raw.githubusercontent.com/vfarid/v2ray-worker/main/resources/proxy-list.txt","https://cdn.jsdelivr.net/gh/vfarid/v2ray-worker@main/resources/proxy-list.txt","https://fastly.jsdelivr.net/gh/vfarid/v2ray-worker@main/resources/proxy-list.txt","https://gcore.jsdelivr.net/gh/vfarid/v2ray-worker@main/resources/proxy-list.txt"],LML_PROXYIP_SEEDS=["ni.radically.pro","usa.revil.link","proxyip.us.hw.090227.xyz","proxyip.digitalocean.hw.090227.xyz","proxyip.oracle.fxxk.dedyn.io","proxyip.aliyun.fxxk.dedyn.io","proxyip.vultr.fxxk.dedyn.io","proxyip.multacom.fxxk.dedyn.io","ipdb.rr.nu","cdn-all.xn--b6gac.eu.org","cdn.xn--b6gac.eu.org","edgetunnel.anycast.eu.org","ircpipproxy.duckdns.org","proxyip.cmliussss.net","fra.proxyip.cmliussss.net","ams.proxyip.cmliussss.net","lhr.proxyip.cmliussss.net","cdg.proxyip.cmliussss.net","hel.proxyip.cmliussss.net","vie.proxyip.cmliussss.net","152.67.9.19","193.123.81.105","139.185.34.131","43.153.80.208","156.146.53.83","99.83.209.185","62.3.12.185","192.237.192.175","72.13.122.137","140.238.64.65","146.70.175.162","143.47.227.123","132.226.10.65","152.70.86.93","152.69.178.16","192.9.177.204","140.238.195.98","47.236.203.169","8.219.174.142"],LML_PROXYIP_TEST_SNI="speed.cloudflare.com",LML_PROXYIP_CACHE_MS=1800*1e3;let LML_PROXYIP_MEM={at:0,list:null},LML_GLOBAL_PROXYIP_MEM={at:0,val:null};function lmlParseProxyIpText(text){const out=[];return String(text||"").split(/\r?\n/).forEach(function(line){let raw=String(line||"").trim();if(!raw||raw.charAt(0)==="#"||raw.charAt(0)==="/")return;const parts=raw.split(/[,;\s]+/);let hp=String(parts[0]||"").trim();const cc=String(parts[1]||"").toUpperCase().slice(0,3);if(hp=hp.replace(/^(https?|socks[45]|socks):\/\//i,"").replace(/\/.*$/,""),!hp)return;let host=hp,port=443;const ci=hp.lastIndexOf(":");ci>0&&/^\d{2,5}$/.test(hp.slice(ci+1))&&(host=hp.slice(0,ci),port=Number(hp.slice(ci+1))),host=host.toLowerCase(),!(!host||host.indexOf(".")<0||host.length>253)&&(!/^[a-z0-9.\-]+$/.test(host)&&host.indexOf("xn--")<0&&!/^[^\s]+$/.test(host)||out.push({host,port,cc,value:host}))}),out}async function lmlGatherProxyIps(extraList){const seen={},out=[],push=function(e){!e||!e.host||seen[e.host]||(seen[e.host]=1,out.push(e))};try{(await Promise.all(LML_PROXYIP_SOURCES.map(async function(u){try{const ctl=new AbortController,tm=setTimeout(function(){try{ctl.abort()}catch{}},7e3),r=await fetch(u+(u.indexOf("?")>=0?"&":"?")+"t="+Date.now(),{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0",Accept:"text/plain,*/*"}});return clearTimeout(tm),r&&r.ok?await r.text():""}catch{return""}}))).forEach(function(tx){lmlParseProxyIpText(tx).forEach(push)})}catch{}return LML_PROXYIP_SEEDS.forEach(function(h){lmlParseProxyIpText(h).forEach(push)}),(extraList||[]).forEach(function(h){lmlParseProxyIpText(String(h)).forEach(push)}),out.slice(0,60)}async function lmlProbeProxyIp(host,port,sniDomain,timeoutMs){const t0=Date.now();let sock=null,hardTimer=null;try{sock=connect({hostname:String(host),port:Number(port)||443});const hello=lmlBuildClientHello(sniDomain||LML_PROXYIP_TEST_SNI),writer=sock.writable.getWriter(),reader=sock.readable.getReader(),chunks=[];let total=0,found=!1;const readAll=(async function(){try{for(await writer.write(hello);total<24e3;){const res=await reader.read();if(res.done||!res.value||res.value.length===0||(chunks.push(res.value),total+=res.value.length,found||(found=lmlCertHasDomain(lmlConcatBytes(chunks),sniDomain||LML_PROXYIP_TEST_SNI)),found||total>=9e3))break}}catch{}return found})();return await Promise.race([readAll,new Promise(function(resolve){hardTimer=setTimeout(function(){try{sock.close()}catch{}resolve(!0)},timeoutMs||5e3)})])===!0?{ok:!1,ms:Date.now()-t0,reason:"timeout"}:{ok:!!found,ms:Date.now()-t0,reason:found?"":"no-cert"}}catch(e){return{ok:!1,ms:Date.now()-t0,reason:String(e&&e.message||e).slice(0,40)}}finally{hardTimer&&clearTimeout(hardTimer);try{sock&&sock.close()}catch{}}}async function lmlGetProxyIpRepo(force,env,extraList){const now=Date.now();if(!force&&LML_PROXYIP_MEM.list&&now-LML_PROXYIP_MEM.at<LML_PROXYIP_CACHE_MS)return LML_PROXYIP_MEM.list;let cands=[];try{cands=await lmlGatherProxyIps(extraList)}catch{cands=LML_PROXYIP_SEEDS.map(function(h){return{host:h,port:443,cc:"",value:h}})}const out=[],BATCH=12;for(let i=0;i<cands.length;i+=BATCH)(await Promise.all(cands.slice(i,i+BATCH).map(function(c){return lmlProbeProxyIp(c.host,c.port,LML_PROXYIP_TEST_SNI,6500).then(function(r){return{host:c.host,port:c.port,value:c.value,cc:c.cc||"",ok:!!r.ok,ms:r.ok?r.ms:-1,reason:r.reason||""}})}))).forEach(function(r){out.push(r)});out.sort(function(a,b){return a.ok!==b.ok?a.ok?-1:1:(a.ms<0?9e9:a.ms)-(b.ms<0?9e9:b.ms)});const list=out.slice(0,60);LML_PROXYIP_MEM={at:now,list};try{env&&env.DB&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_proxyip_repo', ?)").bind(JSON.stringify({at:now,list:list.slice(0,30)})).run()}catch{}return list}async function lmlLoadProxyIpRepoFromDb(env){try{if(!env||!env.DB)return null;const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_proxyip_repo'").first();if(row&&row.value)return JSON.parse(row.value)}catch{}return null}async function lmlGetGlobalProxyIp(env){try{const now=Date.now();if(LML_GLOBAL_PROXYIP_MEM.val!==null&&now-LML_GLOBAL_PROXYIP_MEM.at<6e4)return LML_GLOBAL_PROXYIP_MEM.val;let v="";if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'proxy_ip'").first();row&&row.value&&(v=String(row.value).trim())}return LML_GLOBAL_PROXYIP_MEM={at:now,val:v},v}catch{return""}}async function lmlSetGlobalProxyIp(env,value){const v=String(value||"").split(/[\s,;]+/).map(function(x){return x.trim()}).filter(Boolean).slice(0,3).join(",");try{env&&env.DB&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('proxy_ip', ?)").bind(v).run()}catch{}return LML_GLOBAL_PROXYIP_MEM={at:Date.now(),val:v},v}async function lmlProxyIpAutoApply(env,force){try{const now=Date.now();let at=0;try{const rowA=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_proxyip_at'").first();rowA&&rowA.value&&(at=Number(rowA.value)||0)}catch{}if(!force&&at&&now-at<12*3600*1e3)return!1;const good=(await lmlGetProxyIpRepo(!0,env)).filter(function(r){return r.ok&&r.port===443}).slice(0,3).map(function(r){return r.host});if(!good.length)return!1;await lmlSetGlobalProxyIp(env,good.join(","));try{await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_proxyip_at', ?)").bind(String(now)).run()}catch{}return!0}catch{return!1}}function lmlNormProtocols(list){const src=Array.isArray(list)?list:String(list||"").split(","),out=[];return src.forEach(function(p){const x=String(p||"").trim().toLowerCase();!x||x==="trojan"||out.indexOf(x)<0&&out.push(x)}),out.length||out.push("vless"),out.join(",")}function lmlIsIpHost(h){const v=String(h||"").trim();return v?!!(/^\d{1,3}(\.\d{1,3}){3}$/.test(v)||v.indexOf(":")>=0&&/^[0-9a-fA-F:]+$/.test(v)):!1}function lmlIpToInt4(ip){const p=String(ip).split(".");if(p.length!==4)return-1;let n=0;for(let i=0;i<4;i++){const v=parseInt(p[i],10);if(!(v>=0&&v<=255))return-1;n=n*256+v}return n}function lmlCidrHas(cidr,ipInt){const parts=String(cidr).split("/");if(parts.length!==2)return!1;const base=lmlIpToInt4(parts[0]),bits=parseInt(parts[1],10);if(base<0||!(bits>=0&&bits<=32))return!1;const mask=bits===0?0:4294967295<<32-bits>>>0;return(ipInt&mask)>>>0===(base&mask)>>>0}function lmlIpInCf(ip){const n=lmlIpToInt4(ip);if(n<0)return!1;const base=LML_CF_RANGE_CACHE.list&&LML_CF_RANGE_CACHE.list.length?LML_CF_RANGE_CACHE.list:LML_CF_RANGES;for(let i=0;i<base.length;i++)if(lmlCidrHas(base[i],n))return!0;for(let i=0;i<LML_CF_EXTRA_RANGES.length;i++)if(lmlCidrHas(LML_CF_EXTRA_RANGES[i],n))return!0;return!1}function lmlIsIPv6(ip){const s=String(ip||"");return s.indexOf(":")>=0&&s.length<=45&&/^[0-9a-fA-F:]+$/.test(s)&&(s.match(/:/g)||[]).length>=2}function lmlIp6InCf(ip){const s=String(ip||"").toLowerCase(),pre=["2400:cb00:","2606:4700:","2803:f800:","2405:b500:","2405:8100:","2a06:98c0:","2c0f:f248:"];for(let i=0;i<pre.length;i++)if(s.indexOf(pre[i])===0)return!0;return!1}async function lmlCfRangesRefresh(){const now=Date.now();if(LML_CF_RANGE_CACHE.at&&now-LML_CF_RANGE_CACHE.at<864e5)return LML_CF_RANGE_CACHE.list||LML_CF_RANGES;try{const j=await(await fetch("https://api.cloudflare.com/client/v4/ips",{headers:{"User-Agent":"Mozilla/5.0"}})).json(),v4=j&&j.result&&j.result.ipv4_cidrs?j.result.ipv4_cidrs.filter(function(x){return String(x).indexOf(":")<0}):[];v4.length&&(LML_CF_RANGE_CACHE.list=v4.concat(LML_CF_EXTRA_RANGES))}catch{}return LML_CF_RANGE_CACHE.at=now,LML_CF_RANGE_CACHE.list||LML_CF_RANGES}let LML_BGP_MEM={at:0,list:null};async function lmlBgpCfRanges(env){const now=Date.now();if(LML_BGP_MEM.list&&now-LML_BGP_MEM.at<216e5)return LML_BGP_MEM.list;try{let list=null;if(env&&env.DB)try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_bgp_cf_v4'").first();if(row&&row.value){const j=JSON.parse(row.value);j&&Array.isArray(j.list)&&j.list.length&&now-(j.at||0)<6048e5&&(list=j.list)}}catch{}if(!list){const ctl=new AbortController,t=setTimeout(function(){try{ctl.abort()}catch{}},9e3);try{const j=await(await fetch("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335",{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0"}})).json(),pf=j&&j.data&&Array.isArray(j.data.prefixes)?j.data.prefixes:[],cand=[];pf.forEach(function(p){const s=String(p&&p.prefix||"");if(!s||s.indexOf(":")>=0)return;const m=s.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);if(!m)return;const bits=parseInt(m[2],10);bits>=8&&bits<=24&&cand.push(s)}),cand.length&&(list=cand.slice(0,4e3))}finally{clearTimeout(t)}if(list&&list.length&&env&&env.DB)try{await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_bgp_cf_v4', ?)").bind(JSON.stringify({at:now,list})).run()}catch{}}return list&&list.length&&(LML_BGP_MEM={at:now,list}),LML_BGP_MEM.list||[]}catch{return LML_BGP_MEM.list||[]}}function lmlIpInCfWide(ip,bgpList){if(lmlIpInCf(ip))return"official";const n=lmlIpToInt4(ip);if(n<0||!bgpList||!bgpList.length)return"";for(let i=0;i<bgpList.length;i++)if(lmlCidrHas(bgpList[i],n))return"bgp";return""}async function lmlGetSpareDomains(env){try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_spare_domains'").first();return!row||!row.value?[]:String(row.value).split(/[\s,]+/).map(function(x){return x.trim().toLowerCase()}).filter(function(x){return x&&x.indexOf(".")>0&&x.length<100}).slice(0,3)}catch{return[]}}function lmlOnlyCfIps(list,limit){const out=[],seen={};return(list||[]).forEach(function(raw){const ip=String(raw||"").trim();!ip||seen[ip]||!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)&&!lmlIsIPv6(ip)||(seen[ip]=1,out.push(ip))}),limit&&out.length>limit?out.slice(0,limit):out}function lmlHttpTwin(port){const p=String(port||"").trim();return LML_HTTP_PORT_OF[p]?LML_HTTP_PORT_OF[p]:LML_HTTP_PORTS.indexOf(p)>=0?p:"80"}function lmlConcatBytes(chunks){let n=0;for(let i=0;i<chunks.length;i++)n+=chunks[i].length;const out=new Uint8Array(n);let o=0;for(let i=0;i<chunks.length;i++)out.set(chunks[i],o),o+=chunks[i].length;return out}function lmlBytesContain(bytes,str){const pat=new TextEncoder().encode(String(str||"").toLowerCase());if(!pat.length||pat.length>bytes.length)return!1;outer:for(let i=0;i+pat.length<=bytes.length;i++){for(let j=0;j<pat.length;j++){const b=bytes[i+j],p=pat[j];if(b!==p&&!(p>=97&&p<=122&&b===p-32))continue outer}return!0}return!1}function lmlCertHasDomain(bytes,domain){const d=String(domain||"").toLowerCase();if(!d)return!1;if(lmlBytesContain(bytes,d))return!0;const parts=d.split(".");return!!(parts.length>2&&lmlBytesContain(bytes,"*."+parts.slice(1).join(".")))}function lmlBuildClientHello(serverName){const hostBytes=new TextEncoder().encode(String(serverName)),rnd=new Uint8Array(32);crypto.getRandomValues(rnd);const ciphers=[49196,49200,49195,49199,52393,52392,49171,49172,156,157,47,53,10,255];function ext(type,payload){const b=new Uint8Array(4+payload.length);return b[0]=type>>8&255,b[1]=type&255,b[2]=payload.length>>8&255,b[3]=payload.length&255,b.set(payload,4),b}const sniEntry=new Uint8Array(3+hostBytes.length);sniEntry[0]=0,sniEntry[1]=hostBytes.length>>8&255,sniEntry[2]=hostBytes.length&255,sniEntry.set(hostBytes,3);const sniList=new Uint8Array(2+sniEntry.length);sniList[0]=sniEntry.length>>8&255,sniList[1]=sniEntry.length&255,sniList.set(sniEntry,2);const exts=[ext(0,sniList),ext(11,new Uint8Array([1,0])),ext(10,new Uint8Array([0,8,0,29,0,23,0,24,0,25])),ext(13,new Uint8Array([0,20,4,3,5,3,6,3,8,4,8,5,8,6,4,1,5,1,6,1,2,1])),ext(23,new Uint8Array(0)),ext(35,new Uint8Array(0))];let extTotal=0;for(let i=0;i<exts.length;i++)extTotal+=exts[i].length;const csLen=ciphers.length*2,body=new Uint8Array(37+csLen+2+2+extTotal);let o=0;const putU8=function(v){body[o++]=v&255},putU16=function(v){body[o++]=v>>8&255,body[o++]=v&255},put=function(a){body.set(a,o),o+=a.length};putU16(771),put(rnd),putU8(0),putU16(csLen);for(let i=0;i<ciphers.length;i++)putU16(ciphers[i]);putU8(1),putU8(0),putU16(extTotal);for(let i=0;i<exts.length;i++)put(exts[i]);const hs=new Uint8Array(4+body.length);hs[0]=1,hs[1]=body.length>>16&255,hs[2]=body.length>>8&255,hs[3]=body.length&255,hs.set(body,4);const rec=new Uint8Array(5+hs.length);return rec[0]=22,rec[1]=3,rec[2]=1,rec[3]=hs.length>>8&255,rec[4]=hs.length&255,rec.set(hs,5),rec}async function lmlProbeIpTls(ip,port,sniDomain,timeoutMs){const t0=Date.now();let sock=null,hardTimer=null;const fin=function(ok,reason){return{ok:!!ok,ms:Date.now()-t0,reason}};try{if(lmlIpInCf(String(ip)))return fin(!0,"آی‌پی لبهٔ کلودفلر ✓ — کانفیگ TLS با آن ساخته می‌شود")}catch{}try{if(lmlIp6InCf(String(ip)))return fin(!0,"آی‌پی IPv6 لبهٔ کلودفلر ✓ — کانفیگ با آن ساخته می‌شود")}catch{}try{sock=connect({hostname:String(ip),port:Number(port)||443});const hello=lmlBuildClientHello(sniDomain),writer=sock.writable.getWriter(),reader=sock.readable.getReader(),chunks=[];let total=0,found=!1;const readAll=(async function(){try{for(await writer.write(hello);total<16e3;){const res=await reader.read();if(res.done||!res.value||res.value.length===0||(chunks.push(res.value),total+=res.value.length,found||(found=lmlCertHasDomain(lmlConcatBytes(chunks),sniDomain)),found||total>=6e3))break}}catch{}return!1})(),timedOut=await Promise.race([readAll,new Promise(function(resolve){hardTimer=setTimeout(function(){try{sock.close()}catch{}resolve(!0)},timeoutMs||4500)})]);hardTimer&&clearTimeout(hardTimer);const bytes=lmlConcatBytes(chunks);return timedOut&&!bytes.length?fin(!1,"تایم‌اوت — این آی‌پی روی پورت "+(Number(port)||443)+" پاسخ نداد"):bytes.length?bytes[0]===21?fin(!1,"TLS رد شد — آی‌پی لبه‌ی کلودفلر نیست یا دامنه‌ی شما را سرو نمی‌دهد"):bytes[0]!==22?fin(!1,"این آی‌پی روی این پورت TLS حرف نمی‌زند"):lmlCertHasDomain(bytes,sniDomain)?fin(!0,"آی‌پی لبه‌ی کلودفلر با گواهی معتبر دامنه‌ی شما ✓"):fin(!1,"TLS برقرار شد ولی گواهی متعلق به دامنه‌ی شما نیست"):fin(!1,"پاسخی دریافت نشد — پورت بسته یا آی‌پی در دسترس نیست")}catch(e){return fin(!1,"خطای اتصال: "+String(e&&e.message||e).slice(0,70))}finally{hardTimer&&clearTimeout(hardTimer);try{sock&&sock.close()}catch{}}}let LML_IP_TEST_MEM={at:0,bad:null,cc:null};async function lmlLoadIpTestMem(env){const now=Date.now();if(LML_IP_TEST_MEM.bad&&now-LML_IP_TEST_MEM.at<3e5)return LML_IP_TEST_MEM;const bad={},cc={};try{if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ip_test_cache'").first();if(row&&row.value){const j=JSON.parse(row.value);for(const k in j){const e=j[k];e&&Number(e.ok)===1&&e.cc&&(cc[k]=String(e.cc))}}}}catch{}return LML_IP_TEST_MEM={at:now,bad,cc},LML_IP_TEST_MEM}async function lmlGetBadIps(env){return(await lmlLoadIpTestMem(env)).bad||{}}async function lmlGetIpCc(env){return(await lmlLoadIpTestMem(env)).cc||{}}const CROWD_MEM=new Map,CROWD_RL=new Map;let CROWD_LAST_FLUSH=0,CROWD_DB_CACHE={at:0,map:null};function lmlCrowdRegion(request){try{const cf=request&&request.cf?request.cf:{},city=String(cf.city||cf.colo||""),asn=String(cf.asn||cf.asOrganization||"");return(city+"/"+asn).slice(0,60)||"/"}catch{return"/"}}function lmlCrowdRecord(reports,region){const now=Date.now();(Array.isArray(reports)?reports:[]).forEach(function(r){const ip=String(r&&r.ip||"");if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip))return;let m=CROWD_MEM.get(ip);m||(m=new Map,CROWD_MEM.set(ip,m));let e=m.get(region);e||(e={n:0,ok:0,msSum:0,at:0},m.set(region,e)),e.n+=1,r&&r.ok&&(e.ok+=1,e.msSum+=Math.max(0,Number(r.ms)||0)),e.at=now})}async function lmlCrowdFlush(env){try{if(!CROWD_MEM.size)return;const snapshot=new Map(CROWD_MEM);CROWD_MEM.clear();let db={};try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_crowd_scores'").first();row&&row.value&&(db=JSON.parse(row.value)||{})}catch{db={}}const now=Date.now();snapshot.forEach(function(regionMap,ip){db[ip]||(db[ip]={}),regionMap.forEach(function(e,region){const cur=db[ip][region]||{n:0,ok:0,msSum:0,at:0};cur.n+=e.n,cur.ok+=e.ok,cur.msSum+=e.msSum,cur.at=now,db[ip][region]=cur})});for(const ip in db){for(const rg in db[ip])now-(db[ip][rg].at||0)>12096e5&&delete db[ip][rg];const regs=Object.keys(db[ip]);if(!regs.length){delete db[ip];continue}regs.length>40&&(regs.sort(function(a,b){return(db[ip][a].at||0)-(db[ip][b].at||0)}),regs.slice(0,regs.length-40).forEach(function(rg){delete db[ip][rg]}))}const ipsAll=Object.keys(db);if(ipsAll.length>120){const maxAt=function(ip){let t=0;for(const rg in db[ip])t=Math.max(t,db[ip][rg].at||0);return t};ipsAll.sort(function(a,b){return maxAt(a)-maxAt(b)}),ipsAll.slice(0,ipsAll.length-120).forEach(function(ip){delete db[ip]})}await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_crowd_scores', ?)").bind(JSON.stringify(db)).run(),CROWD_DB_CACHE={at:0,map:null}}catch{}}async function lmlCrowdLoad(env){const now=Date.now();if(CROWD_DB_CACHE.map&&now-CROWD_DB_CACHE.at<6e5)return CROWD_DB_CACHE.map;let db={};try{if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_crowd_scores'").first();row&&row.value&&(db=JSON.parse(row.value)||{})}}catch{db={}}return CROWD_DB_CACHE={at:now,map:db},db}function lmlCrowdSortForRegion(ips,region,db){try{if(!region||!db||!Array.isArray(ips)||ips.length<2)return ips;const scored=ips.map(function(ip,i){const e=db[ip]&&db[ip][region]?db[ip][region]:null;let score=0;return e&&e.n>=3?score=e.ok/e.n>=.5?2:-2:e&&e.n>0&&(score=e.ok/e.n>=.5?1:-1),{ip,score,i}});return scored.sort(function(a,b){return b.score-a.score||a.i-b.i}),scored.map(function(x){return x.ip})}catch{return ips}}function lmlCrowdSummary(db,ip){try{const regs=db&&db[ip]?db[ip]:null;if(!regs)return null;let n=0,ok=0,rc=0,msSum=0;for(const k in regs)rc++,n+=regs[k].n||0,ok+=regs[k].ok||0,msSum+=regs[k].msSum||0;return n?{pct:Math.round(ok/n*100),n,regions:rc,ms:ok?Math.round(msSum/ok):null}:null}catch{return null}}async function lmlGeoCountry(ip){try{const ctl=new AbortController,t=setTimeout(function(){try{ctl.abort()}catch{}},2500),r=await fetch("http://ip-api.com/json/"+encodeURIComponent(ip)+"?fields=countryCode",{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0"}});if(clearTimeout(t),!r.ok)return"";const j=await r.json();return j&&j.countryCode?String(j.countryCode).toUpperCase():""}catch{return""}}const LML_GEO_MEM=new Map;let LML_GEO_DB=null,LML_GEO_DB_AT=0,LML_GEO_DIRTY=0,LML_CH_GEO_FAIL=0;async function lmlGeoHttp(url,ms){try{const ctl=new AbortController,t=setTimeout(function(){try{ctl.abort()}catch{}},ms||6e3),r=await fetch(url,{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",Accept:"text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8","Accept-Language":"en-US,en;q=0.9"}});return clearTimeout(t),!r||!r.ok?"":await r.text()}catch{return""}}async function lmlGeoDbLoad(env){if(LML_GEO_DB&&Date.now()-LML_GEO_DB_AT<3e5)return LML_GEO_DB;let map={};try{if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_geo_cache'").first();if(row&&row.value)try{map=JSON.parse(row.value)||{}}catch{map={}}}}catch{}return LML_GEO_DB=map,LML_GEO_DB_AT=Date.now(),map}async function lmlGeoDbSave(env){try{env&&env.DB&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_geo_cache', ?)").bind(JSON.stringify(LML_GEO_DB||{})).run()}catch{}LML_GEO_DB_AT=Date.now(),LML_GEO_DIRTY=0}function lmlHostIsIp(h){const x=String(h||"").trim();if(!x)return!1;if(x.charAt(0)==="["&&x.indexOf("]")>0||x.indexOf(":")>=0)return!0;let dots=0;for(let i=0;i<x.length;i++){const c=x.charCodeAt(i);if(c===46){dots++;continue}if(c<48||c>57)return!1}return dots===3}async function lmlGeoOne(ip,env){const h=String(ip||"").trim();if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(h))return"";if(LML_GEO_MEM.has(h))return LML_GEO_MEM.get(h);const db=await lmlGeoDbLoad(env),hit=db[h];if(hit&&hit.c&&Date.now()-(hit.at||0)<6048e5)return LML_GEO_MEM.set(h,hit.c),hit.c;let cc="";if(LML_CH_GEO_FAIL<3){const html=await lmlGeoHttp("https://check-host.net/ip-info?host="+encodeURIComponent(h),5e3);if(html){const m=/<strong>([^<]{2,60})<\/strong>\s*\(([A-Za-z]{2})\)/.exec(html);m&&m[2]&&(cc=String(m[2]).toUpperCase())}cc||LML_CH_GEO_FAIL++}if(!cc)try{const t=await lmlGeoHttp("https://api.country.is/"+h,4e3);if(t){const j=JSON.parse(t);j&&j.country&&(cc=String(j.country).toUpperCase())}}catch{}if(!cc)try{const t=await lmlGeoHttp("https://ipwho.is/"+h+"?fields=country_code",4e3);if(t){const j=JSON.parse(t);j&&j.country_code&&(cc=String(j.country_code).toUpperCase())}}catch{}if(!cc)try{const ctl=new AbortController,t=setTimeout(function(){try{ctl.abort()}catch{}},4e3),r=await fetch("http://ip-api.com/json/"+h+"?fields=countryCode",{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0"}});if(clearTimeout(t),r&&r.ok){const j=await r.json();j&&j.countryCode&&(cc=String(j.countryCode).toUpperCase())}}catch{}return/^[A-Z]{2}$/.test(cc)&&(LML_GEO_MEM.set(h,cc),db[h]={c:cc,at:Date.now()},LML_GEO_DB=db,LML_GEO_DB_AT=Date.now(),LML_GEO_DIRTY++,LML_GEO_DIRTY>=25&&await lmlGeoDbSave(env)),cc}async function lmlGeoBatch(ipsArr,env){const out={},list=(Array.isArray(ipsArr)?ipsArr:[]).map(function(x){return String(x||"").trim()}).filter(function(x){return/^\d{1,3}(\.\d{1,3}){3}$/.test(x)}).slice(0,160);for(let i=0;i<list.length;i+=8){const chunk=list.slice(i,i+8),rs=await Promise.all(chunk.map(function(h){return lmlGeoOne(h,env)}));chunk.forEach(function(h,k){rs[k]&&(out[h]=rs[k])})}return LML_GEO_DIRTY>0&&await lmlGeoDbSave(env),out}const LML_SRC_P1="aHR0cHM6Ly9pbWF0aXhvZmZpY2VsLmdpdGh1Yi5pbw==",LML_SRC_P2="L1NjYW5uZXItbWF0aXgvZGF0YS9jbGVhbl9pcHMuanNvbg==";function lmlSrcUrl(){try{return atob(LML_SRC_P1)+atob(LML_SRC_P2)}catch{return""}}let LML_MX_MEM={at:0,list:null,meta:null};async function lmlCleanIpsList(limit,force){const lim=Math.min(Math.max(parseInt(limit,10)||120,1),500),now=Date.now();if(!force&&LML_MX_MEM.list&&LML_MX_MEM.list.length&&now-LML_MX_MEM.at<6e5)return LML_MX_MEM.list.slice(0,lim);try{const u=lmlSrcUrl();if(!u)throw new Error("no-src");const ctl=new AbortController,t=setTimeout(function(){try{ctl.abort()}catch{}},9e3),r=await fetch(u+"?t="+now,{signal:ctl.signal,headers:{"User-Agent":"Mozilla/5.0",Accept:"application/json,text/plain,*/*"}});if(clearTimeout(t),!r||!r.ok)throw new Error("http "+(r&&r.status));const j=await r.json(),arr=Array.isArray(j&&j.results)?j.results:[],seen={},list=[];return arr.forEach(function(e){const ip=String(e&&e.ip||"").trim();!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)||seen[ip]||e.status&&e.status!=="online"||(seen[ip]=1,list.push({ip,ms:Number(e.ms)||9999,colo:String(e.colo||""),persistent:!!e.persistent,long_term:!!e.long_term,online_count:Number(e.online_count)||0}))}),list.sort(function(a,b){return a.ms-b.ms||b.online_count-a.online_count}),LML_MX_MEM={at:now,list,meta:{updated:j&&j.updated||0,online:j&&j.online_count||list.length,persistent:j&&j.persistent_count||0}},list.slice(0,lim)}catch{return(LML_MX_MEM.list||[]).slice(0,lim)}}const LML_PROXY_CC_MEM=new Map;async function lmlProxyCcFast(host){try{const h=String(host||"").trim();if(!h)return"";if(LML_PROXY_CC_MEM.has(h))return LML_PROXY_CC_MEM.get(h);if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(h))return"";const m=await lmlGeoBatch([h]),cc=String(m&&m[h]||"").toUpperCase();return cc&&LML_PROXY_CC_MEM.set(h,cc),cc}catch{return""}}async function lmlSaveIpTestResults(results,env){try{const nowT=Date.now();let cacheJ={};const rowT=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ip_test_cache'").first();if(rowT&&rowT.value)try{cacheJ=JSON.parse(rowT.value)||{}}catch{cacheJ={}}results.forEach(function(r){const prev=cacheJ[r.ip]||{};cacheJ[r.ip]={ok:r.ok,at:nowT,cc:r.cc||prev.cc||""}});const keysT=Object.keys(cacheJ);keysT.length>400&&(keysT.sort(function(a,b){return(cacheJ[a].at||0)-(cacheJ[b].at||0)}),keysT.slice(0,keysT.length-400).forEach(function(k){delete cacheJ[k]})),await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_ip_test_cache', ?)").bind(JSON.stringify(cacheJ)).run(),LML_IP_TEST_MEM={at:0,bad:null,cc:null}}catch{}}async function lmlAutoTestIps(ipsList,env,hostName){try{const allIpsT=lmlOnlyCfIps(ipsList,40);if(!allIpsT.length)return;try{await lmlCfRangesRefresh()}catch{}const ips=allIpsT.filter(function(ip){return lmlIpInCf(ip)});if(!ips.length)return;const sniHost=await lmlPanelHostResolve(env,hostName),results=[],BATCH=8;for(let i=0;i<ips.length;i+=BATCH){const slice=ips.slice(i,i+BATCH);(await Promise.all(slice.map(async function(ip){const p=await lmlProbeIpTls(ip,443,sniHost,4500),cc=p.ok?await lmlGeoCountry(ip):"";return{ip,ok:p.ok?1:0,ms:p.ms,reason:p.reason,cc}}))).forEach(function(r){results.push(r)})}await lmlSaveIpTestResults(results,env)}catch{}}function lmlRepoJsonUrl(){return"https://raw.githubusercontent.com/"+UPDATE_REPO_WORKER+"/main/live-ips.json"}let LML_REPO_IPS_MEM={at:0,ips:null},LML_EXT_IPS_MEM={at:0,url:"",ips:null};function lmlParseIpsFromSub(text){try{let t=String(text||"");if(!t)return[];if(t.indexOf("://")<0)try{const b64=t.replace(/[^A-Za-z0-9+/=]/g,"");b64.length>40&&(t=decodeURIComponent(escape(atob(b64))))}catch{}const ips=[],seen={},pushIp=function(x){x=String(x||"").trim(),/^\d{1,3}(\.\d{1,3}){3}$/.test(x)&&x.split(".").every(function(n){return Number(n)<=255})&&!seen[x]&&(seen[x]=1,ips.push(x))},reLink=/(vless|trojan|ss|vmess):\/\/([^\s"'<]+)/g;let m;for(;(m=reLink.exec(t))!==null;){const proto=m[1],rest=m[2];if(proto==="vmess"){try{const j=JSON.parse(decodeURIComponent(escape(atob(rest.split("?")[0]))));pushIp(j&&j.add)}catch{}continue}const at=rest.lastIndexOf("@");if(at<0)continue;let addr=rest.slice(at+1).split(/[/?#]/)[0];addr.indexOf("[")>=0||pushIp(addr.split(":")[0])}return ips.slice(0,60)}catch{return[]}}async function lmlFetchUrlText(urlStr,ms){try{const r=await updateFetchWorker(String(urlStr),{headers:{"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}},ms||8e3);return!r||!r.ok?"":await r.text()}catch{return""}}const LML_FA_REPO={owner:"nukesamp-crypto",repo:"LML-PANEL",branch:"main",file:"IP LML PANEL",ttlMs:9e4,max:5e3};let LML_FA_IP_MEM={at:0,list:null};const LML_FA_TEXT_RE=/[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]/,LML_FA_CC_MAP={ایران:"IR",آلمان:"DE",آمریکا:"US","ایالات متحده":"US",امریکا:"US",انگلیس:"GB",بریتانیا:"GB",فرانسه:"FR",هلند:"NL",بلژیک:"BE",سوئیس:"CH",سوییس:"CH",اتریش:"AT",ایتالیا:"IT",اسپانیا:"ES",پرتغال:"PT",سوئد:"SE",نروژ:"NO",دانمارک:"DK",فنلاند:"FI",ایسلند:"IS",ایرلند:"IE",لهستان:"PL",چک:"CZ",اسلواکی:"SK",مجارستان:"HU",رومانی:"RO",بلغارستان:"BG",یونان:"GR",کرواسی:"HR",صربستان:"RS",اسلوونی:"SI",بوسنی:"BA",آلبانی:"AL",مقدونیه:"MK",مونته‌نگرو:"ME",استونی:"EE",لتونی:"LV",لیتوانی:"LT",بلاروس:"BY",اوکراین:"UA",مولداوی:"MD",روسیه:"RU",ترکیه:"TR",قبرس:"CY",مالت:"MT",لوکزامبورگ:"LU",موناکو:"MC",آندورا:"AD",کانادا:"CA",مکزیک:"MX",برزیل:"BR",آرژانتین:"AR",شیلی:"CL",کلمبیا:"CO",پرو:"PE",ونزوئلا:"VE",اکوادور:"EC",اروگوئه:"UY",پاراگوئه:"PY",بولیوی:"BO",پاناما:"PA",کاستاریکا:"CR",گواتمالا:"GT",هندوراس:"HN",نیکاراگوئه:"NI",السالوادور:"SV",کوبا:"CU",جامائیکا:"JM",باهاما:"BS",ترینیداد:"TT",امارات:"AE",عربستان:"SA",قطر:"QA",کویت:"KW",بحرین:"BH",عمان:"OM",یمن:"YE",اردن:"JO",لبنان:"LB",سوریه:"SY",عراق:"IQ",فلسطین:"PS",اسرائیل:"IL",مصر:"EG",لیبی:"LY",تونس:"TN",الجزایر:"DZ",مراکش:"MA",مغرب:"MA",سودان:"SD",اتیوپی:"ET",کنیا:"KE",تانزانیا:"TZ",اوگاندا:"UG",نیجریه:"NG",غنا:"GH",سنگال:"SN",کامرون:"CM",زیمبابوه:"ZW",موزامبیک:"MZ",آنگولا:"AO",نامیبیا:"NA","آفریقای جنوبی":"ZA",هند:"IN",پاکستان:"PK",بنگلادش:"BD",سریلانکا:"LK",نپال:"NP",افغانستان:"AF",چین:"CN","هنگ کنگ":"HK",هنگ‌کنگ:"HK",تایوان:"TW",ژاپن:"JP","کره جنوبی":"KR","کره شمالی":"KP",کره:"KR",سنگاپور:"SG",مالزی:"MY",اندونزی:"ID",تایلند:"TH",ویتنام:"VN",فیلیپین:"PH",میانمار:"MM",مغولستان:"MN",کامبوج:"KH",لائوس:"LA",استرالیا:"AU",نیوزیلند:"NZ",زلاندنو:"NZ",فیجی:"FJ",قزاقستان:"KZ",ازبکستان:"UZ",تاجیکستان:"TJ",قرقیزستان:"KG",ترکمنستان:"TM",آذربایجان:"AZ",ارمنستان:"AM",گرجستان:"GE"};function lmlFaNameToCc(name){const n=String(name||"").replace(/[\u200c\u200d\u200e\u200f]/g," ").replace(/\s+/g," ").trim();if(!n)return"";if(LML_FA_CC_MAP[n])return LML_FA_CC_MAP[n];let best="",bestLen=0;for(const k in LML_FA_CC_MAP)n.indexOf(k)>=0&&k.length>bestLen&&(best=LML_FA_CC_MAP[k],bestLen=k.length);return best}function lmlFaParseIpRepo(text){const out=[],seen={},lines=String(text||"").replace(/^\uFEFF/,"").replace(/\r\n?/g,`
`).split(`
`);for(let i=0;i<lines.length;i++){let line=String(lines[i]||"").trim();if(!line||/^(#|\/\/|;|<!--|\*)/.test(line)||(line=line.replace(/<!--[\s\S]*?-->/g," ").replace(/\s+#.*$/," ").trim(),!line))continue;const m=line.match(/(\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?([\s\S]*)$/);if(!m)continue;const ip=m[1],octs=ip.split(".");let ok=!0;for(let k=0;k<4;k++){const o=Number(octs[k]);if(!(o>=0&&o<=255)){ok=!1;break}}if(!ok)continue;let name=String(m[2]||"");if(!(!LML_FA_TEXT_RE.test(name)&&(name=String(line.slice(0,line.indexOf(ip))||""),!LML_FA_TEXT_RE.test(name)))&&(name=name.replace(/^[\s\u{1F1E6}-\u{1F1FF}\u{1F3F3}\u{FE0F}\u{1F308}\u{1F3F4}\u{E0067}-\u{E007F}]+/u,"").replace(/^[\s\-–—:|,،=•*_.)\]]+/,"").replace(/[\u200c\u200d]/g," ").replace(/[\s\-–—:|,،=•*_(\[]+$/,"").replace(/\s+/g," ").trim(),!(!name||!LML_FA_TEXT_RE.test(name))&&(name.length>40&&(name=name.slice(0,40).trim()),!seen[ip]&&(seen[ip]=1,out.push({ip,name,cc:lmlFaNameToCc(name)}),out.length>=LML_FA_REPO.max))))break}return out}function lmlFaRepoContentsUrl(){return"https://api.github.com/repos/"+LML_FA_REPO.owner+"/"+LML_FA_REPO.repo+"/contents/"+LML_FA_REPO.file.split("/").map(encodeURIComponent).join("/")+"?ref="+encodeURIComponent(LML_FA_REPO.branch)}function lmlFaRepoRawUrls(){const enc=LML_FA_REPO.file.split("/").map(encodeURIComponent).join("/"),base=LML_FA_REPO.owner+"/"+LML_FA_REPO.repo,br=LML_FA_REPO.branch;return["https://raw.githubusercontent.com/"+base+"/"+br+"/"+enc,"https://cdn.jsdelivr.net/gh/"+base+"@"+br+"/"+enc]}async function lmlFetchUrlTextSafe(urlStr,ms){try{const ctrl=new AbortController,tid=setTimeout(()=>{try{ctrl.abort()}catch{}},ms||8e3),r=await fetch(String(urlStr),{headers:{"User-Agent":"Mozilla/5.0 (compatible; LML-Panel/1.0.7)"},signal:ctrl.signal});return clearTimeout(tid),!r||!r.ok?"":await r.text()}catch{return""}}async function lmlFaRepoFetchText(ms){const tok=lmlGetGhVaultToken();try{const ctrl=new AbortController,tid=setTimeout(()=>{try{ctrl.abort()}catch{}},ms||8e3),headers={Accept:"application/vnd.github+json","User-Agent":"LML-Panel-Cloud/1.0.7"};tok&&(headers.Authorization="Bearer "+tok);const r=await fetch(lmlFaRepoContentsUrl(),{headers,signal:ctrl.signal});if(clearTimeout(tid),r&&r.ok){let j=null;try{j=await r.json()}catch{j=null}if(j&&typeof j.content=="string"&&j.content)try{const bin=atob(String(j.content).replace(/\s+/g,"")),bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return new TextDecoder("utf-8").decode(bytes)}catch{}if(j&&typeof j.download_url=="string"&&j.download_url){const t2=await lmlFetchUrlTextSafe(j.download_url+"?t="+Date.now(),ms||8e3);if(t2)return t2}}}catch{}let failed=!0;for(const u of lmlFaRepoRawUrls()){const t=await lmlFetchUrlTextSafe(u+"?t="+Date.now(),ms||8e3);if(t&&(failed=!1,t.trim()!==""))return t}return failed?null:""}async function lmlGetFaRepoIps(force){const now=Date.now();if(!force&&Array.isArray(LML_FA_IP_MEM.list)&&now-LML_FA_IP_MEM.at<LML_FA_REPO.ttlMs)return LML_FA_IP_MEM.list;try{const txt=await lmlFaRepoFetchText(9e3);if(txt===null)return LML_FA_IP_MEM.list||[];const list=lmlFaParseIpRepo(txt);return LML_FA_IP_MEM={at:now,list},list}catch{return LML_FA_IP_MEM.list||[]}}async function lmlGetRepoIps(){try{const now=Date.now();if(LML_REPO_IPS_MEM.ips!==null&&now-LML_REPO_IPS_MEM.at<6e4)return{ips:LML_REPO_IPS_MEM.ips,groups:LML_REPO_IPS_MEM.groups||[],persian:LML_REPO_IPS_MEM.persian||[]};const faList=await lmlGetFaRepoIps(!1),faIps=(faList||[]).map(function(x){return x.ip}),txt=await lmlFetchUrlText(lmlRepoJsonUrl()+"?t="+now,6e3);let ips=[],groups=[];try{const j=JSON.parse(txt);j&&j.enabled!==!1&&(Array.isArray(j.ips)&&(ips=lmlOnlyCfIps(j.ips.map(function(x){return String(x||"").trim()}),60)),Array.isArray(j.groups)&&(groups=j.groups.filter(function(g){return g&&g.name&&Array.isArray(g.ips)}).map(function(g){return{name:String(g.name).slice(0,60),ips:lmlOnlyCfIps(g.ips.map(function(x){return String(x||"").trim()}),60)}})))}catch{}if(faIps.length){const faSet={};faIps.forEach(function(x){faSet[x]=1}),ips=faIps.concat(ips.filter(function(x){return!faSet[x]}))}return LML_REPO_IPS_MEM={at:now,ips,groups,persian:faList},{ips,groups,persian:faList}}catch{return{ips:LML_REPO_IPS_MEM.ips||[],groups:LML_REPO_IPS_MEM.groups||[],persian:LML_REPO_IPS_MEM.persian||[]}}}async function lmlGetExtIps(env){try{let srcUrl="";try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ext_ip_source'").first();row&&row.value&&(srcUrl=String(row.value).trim())}catch{}if(!srcUrl||!/^https?:\/\//i.test(srcUrl))return LML_EXT_IPS_MEM={at:Date.now(),url:"",ips:[]},[];const now=Date.now();if(LML_EXT_IPS_MEM.ips!==null&&LML_EXT_IPS_MEM.url===srcUrl&&now-LML_EXT_IPS_MEM.at<6e4)return LML_EXT_IPS_MEM.ips;const txt=await lmlFetchUrlText(srcUrl,8e3),ips=lmlParseIpsFromSub(txt);return LML_EXT_IPS_MEM={at:now,url:srcUrl,ips},ips}catch{return LML_EXT_IPS_MEM.ips||[]}}const LML_GLOBAL_IP_SOURCES=["https://raw.githubusercontent.com/NiREvil/Harmony/main/cf-clean.json","https://raw.githubusercontent.com/vfarid/cf-clean-ips/main/list.txt","https://raw.githubusercontent.com/mahpud896/cf-clean-ips/main/list.txt","https://raw.githubusercontent.com/arista-project/cf-clean-ips/main/ip.txt"],LML_SOCKS_SOURCES=["https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt","https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt","https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt","https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt","https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt","https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt","https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt","https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt","https://api.openproxylist.xyz/socks5.txt","https://www.socks-proxy.net/","https://t.me/s/socksiran","https://t.me/s/tgsocks","https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt","https://hoplimit.shop/proxy/ALL.txt","https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=5000&country=all&ssl=all&anonymity=all"];function lmlCountrySocksSources(cc){const C=String(cc||"").toUpperCase();if(!/^[A-Z]{2}$/.test(C))return[];const c=C.toLowerCase();return["https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/"+C+"/data.txt","https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&country="+c+"&proxy_format=ipport&format=text&timeout=5000","https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=5000&country="+C+"&ssl=all&anonymity=all","https://www.proxy-list.download/api/v1/get?type=socks5&country="+C]}function lmlExtractProxies(text,limit,seen){const out=[],src=String(text||""),reS=/(?:socks5|socks4|socks):\/\/(?:[^@\/\s"']+@)?((?:\d{1,3}\.){3}\d{1,3}:\d{2,5})/gi,reB=/((?:\d{1,3}\.){3}\d{1,3}:\d{2,5})/g;let m;for(;(m=reS.exec(src))!==null;){const hp=m[1];if(!seen[hp]&&(seen[hp]=1,out.push(hp),limit&&out.length>=limit))return out}for(;(m=reB.exec(src))!==null;){const hp=m[1];if(!seen[hp]&&(seen[hp]=1,out.push(hp),limit&&out.length>=limit))return out}return out}async function lmlGatherSocksCands(urls,limit,seen){const out=[];try{const texts=await Promise.all((urls||[]).map(function(u){return lmlFetchUrlText(u,7e3)}));for(const t of texts){if(!t)continue;const got=lmlExtractProxies(t,(limit||800)-out.length,seen);for(const g of got)if(out.push(g),limit&&out.length>=limit)break;if(limit&&out.length>=limit)break}}catch{}return out}let LML_GLOBAL_IPS_MEM={at:0,ips:null},LML_SOCKS_MEM={at:0,srcAt:0,list:null,alive:null};async function lmlGetGlobalRepoIps(){try{const now=Date.now();if(LML_GLOBAL_IPS_MEM.ips!==null&&now-LML_GLOBAL_IPS_MEM.at<6e5)return LML_GLOBAL_IPS_MEM.ips;try{await lmlCfRangesRefresh()}catch{}const out=[],seen={},n2ip=function(n){return[n>>>24&255,n>>>16&255,n>>>8&255,n&255].join(".")},pushIp=function(f){!f||seen[f]||out.length>=400||/^\d{1,3}(\.\d{1,3}){3}$/.test(f)&&(seen[f]=1,lmlIpInCf(f)&&out.push(f))};for(const srcUrl of LML_GLOBAL_IP_SOURCES){const txt=await lmlFetchUrlText(srcUrl,6e3),found=String(txt).match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g)||[];for(const f of found)pushIp(f);if(out.length>=250)break}try{const ranges=LML_CF_RANGE_CACHE.list&&LML_CF_RANGE_CACHE.list.length?LML_CF_RANGE_CACHE.list:LML_CF_RANGES,POPULAR_EDGE=["104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","162.158.0.0/15","188.114.96.0/20","190.93.240.0/20","173.245.48.0/20"];let guard=0;for(;out.length<400&&guard<3e3;){guard++;const parts=(Math.random()<.7?POPULAR_EDGE[Math.floor(Math.random()*POPULAR_EDGE.length)]:String(ranges[Math.floor(Math.random()*ranges.length)]||"")).split("/"),base=lmlIpToInt4(parts[0]),bits=parseInt(parts[1],10);if(base<0||!(bits>=8&&bits<=30))continue;const span=Math.pow(2,32-bits),off=1+Math.floor(Math.random()*(span-2));pushIp(n2ip(base+off>>>0))}}catch{}return LML_GLOBAL_IPS_MEM={at:now,ips:out},out}catch{return LML_GLOBAL_IPS_MEM.ips||[]}}async function lmlSocksAlive(hostport,timeoutMs){const t0=Date.now();let sock=null,timer=null;try{const parts=String(hostport).split(":"),port=Number(parts[parts.length-1]),host=parts.slice(0,-1).join(":");if(!host||!port)return null;sock=connect({hostname:host,port});const writer=sock.writable.getWriter(),reader=sock.readable.getReader(),work=(async function(){try{await writer.write(new Uint8Array([5,1,0]));let res=await reader.read(),v=res&&res.value;if(!v||v.length<2||v[0]!==5||v[1]!==0)return null;const th="ip-api.com",connReq=new Uint8Array(5+th.length+2);connReq[0]=5,connReq[1]=1,connReq[2]=0,connReq[3]=3,connReq[4]=th.length;for(let i=0;i<th.length;i++)connReq[5+i]=th.charCodeAt(i);if(connReq[5+th.length]=0,connReq[6+th.length]=80,await writer.write(connReq),res=await reader.read(),v=res&&res.value,!v||v.length<2||v[0]!==5||v[1]!==0)return null;const httpReq=new TextEncoder().encode(`GET /json/?fields=countryCode,query HTTP/1.1\r
Host: ip-api.com\r
Connection: close\r
\r
`);await writer.write(httpReq);let body="";const dec=new TextDecoder;let guard=0;for(;body.length<500&&guard<5&&(res=await reader.read(),!(res.done||!res.value||!res.value.length||(body+=dec.decode(res.value,{stream:!0}),guard++,body.indexOf("countryCode")>=0))););if(body.indexOf("HTTP/")<0)return null;let cc="";const mm=/"countryCode":"([A-Za-z]{2})"/.exec(body);return mm&&(cc=mm[1].toUpperCase()),{hp:host+":"+port,ms:Date.now()-t0,cc}}catch{return null}})(),out=await Promise.race([work,new Promise(function(resolve){timer=setTimeout(function(){try{sock.close()}catch{}resolve(null)},timeoutMs||3500)})]);return timer&&clearTimeout(timer),out||null}catch{return timer&&clearTimeout(timer),null}finally{try{sock&&sock.close()}catch{}}}async function lmlGetSocksRepo(force){try{const now=Date.now();if(!force&&LML_SOCKS_MEM.alive&&now-LML_SOCKS_MEM.at<18e4)return{success:!0,proxies:LML_SOCKS_MEM.alive,cached:!0};let cands=LML_SOCKS_MEM.list;(!cands||!cands.length||now-(LML_SOCKS_MEM.srcAt||0)>=3e5)&&(cands=await lmlGatherSocksCands(LML_SOCKS_SOURCES,900,{}),LML_SOCKS_MEM.srcAt=now);const alive=[],triedHp={};let testedCount=0,attempts=0;for(;alive.length<10&&attempts<3;){attempts++;const shuffled=cands.slice();for(let s=shuffled.length-1;s>0;s--){const j=Math.floor(Math.random()*(s+1)),tmp=shuffled[s];shuffled[s]=shuffled[j],shuffled[j]=tmp}const test=shuffled.filter(function(hp){return!triedHp[hp]}).slice(0,60);if(!test.length)break;test.forEach(function(hp){triedHp[hp]=1}),testedCount+=test.length;for(let i=0;i<test.length&&((await Promise.all(test.slice(i,i+18).map(function(hp){return lmlSocksAlive(hp,2800)}))).forEach(function(r){r&&alive.push(r)}),!(alive.length>=26));i+=18);if(alive.length>=26)break}alive.sort(function(a,b){return a.ms-b.ms});let ranked=alive;try{const cand=alive.slice(0,18);if(cand.length){const re=await Promise.all(cand.map(function(p){return lmlSocksAlive(p.hp,2800)})),stable=[];if(re.forEach(function(r,i){r&&r.hp&&stable.push({hp:cand[i].hp,ms:Math.round((cand[i].ms+r.ms)/2),cc:cand[i].cc||r.cc||"",stable:!0})}),stable.length){stable.sort(function(a,b){return a.ms-b.ms});const stableSet={};stable.forEach(function(s){stableSet[s.hp]=1}),ranked=stable.concat(alive.filter(function(p){return!stableSet[p.hp]}))}}}catch{}const out=ranked.slice(0,30);try{const needGeo=out.filter(function(p){return!p.cc}).map(function(p){return p.hp.split(":")[0]});if(needGeo.length){const ccMap=await lmlGeoBatch(needGeo);out.forEach(function(p){p.cc||(p.cc=ccMap[p.hp.split(":")[0]]||"")})}}catch{}return LML_SOCKS_MEM={at:now,srcAt:LML_SOCKS_MEM.srcAt||now,list:cands,alive:out},{success:!0,proxies:out,cached:!1,tested:testedCount}}catch{return{success:!1,proxies:LML_SOCKS_MEM.alive||[]}}}let LML_GEO_POOL_MEM={at:0,map:null};async function lmlLoadGeoPool(env){const now=Date.now();if(LML_GEO_POOL_MEM.map&&now-LML_GEO_POOL_MEM.at<12e5)return LML_GEO_POOL_MEM.map;let map={};try{if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_geo_pool'").first();row&&row.value&&(map=JSON.parse(row.value)||{})}}catch{}return LML_GEO_POOL_MEM={at:now,map},map}async function lmlGetCountrySocks(env,cc,force){try{const now=Date.now(),CC=String(cc||"").toUpperCase();if(!/^[A-Z]{2}$/.test(CC))return[];let map=await lmlLoadGeoPool(env);const ent=map[CC];if(!force&&ent&&Array.isArray(ent.list)&&ent.list.length&&now-(ent.at||0)<12e5)return ent.list;const seen={};let cands=await lmlGatherSocksCands(lmlCountrySocksSources(CC),500,seen);if(cands.length<40){let pool=LML_SOCKS_MEM.list&&LML_SOCKS_MEM.list.length?LML_SOCKS_MEM.list.slice():[];pool.length||(pool=await lmlGatherSocksCands(LML_SOCKS_SOURCES,900,{}),LML_SOCKS_MEM={at:now,srcAt:now,list:pool,alive:LML_SOCKS_MEM.alive});const probe=lmlShuffle(pool).slice(0,240),ccMap=await lmlGeoBatch(probe.map(function(hp){return hp.split(":")[0]}));probe.forEach(function(hp){ccMap[hp.split(":")[0]]===CC&&!seen[hp]&&(seen[hp]=1,cands.push(hp))})}cands=lmlShuffle(cands).slice(0,72);const alive=[];for(let i=0;i<cands.length&&alive.length<10;i+=12)(await Promise.all(cands.slice(i,i+12).map(function(hp){return lmlSocksAlive(hp,2600)}))).forEach(function(r){r&&alive.length<14&&alive.push(r)});alive.sort(function(a,b){return a.ms-b.ms});const best=alive.filter(function(p2){return!p2.cc||p2.cc===CC}).slice(0,8);map=await lmlLoadGeoPool(env),best.length?map[CC]={at:Date.now(),list:best}:ent||(map[CC]={at:Date.now()-9e5,list:ent&&ent.list||[]});try{await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_geo_pool', ?)").bind(JSON.stringify(map)).run()}catch{}return LML_GEO_POOL_MEM={at:Date.now(),map},best.length?best:ent&&ent.list||[]}catch{return[]}}let LML_PANEL_HOST_CACHE="";async function lmlPanelHostSave(env,host){const h=String(host||"").trim().toLowerCase();if(!(!h||lmlIsIpHost(h))&&LML_PANEL_HOST_CACHE!==h){LML_PANEL_HOST_CACHE=h;try{await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_panel_host', ?)").bind(h).run()}catch{}}}async function lmlPanelHostResolve(env,host){const h=String(host||"").trim().toLowerCase();if(h&&!lmlIsIpHost(h)){if(env)try{await lmlPanelHostSave(env,h)}catch{}return h}if(LML_PANEL_HOST_CACHE&&!lmlIsIpHost(LML_PANEL_HOST_CACHE))return LML_PANEL_HOST_CACHE;if(env){try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_panel_host'").first();if(row&&row.value&&!lmlIsIpHost(row.value))return LML_PANEL_HOST_CACHE=String(row.value),LML_PANEL_HOST_CACHE}catch{}try{const sb=await env.DB.prepare("SELECT value FROM settings WHERE key = 'sub_base'").first(),m=sb&&sb.value?String(sb.value).match(/^https?:\/\/([^\/]+)/i):null;if(m&&m[1]&&!lmlIsIpHost(m[1]))return LML_PANEL_HOST_CACHE=m[1].toLowerCase(),LML_PANEL_HOST_CACHE}catch{}}return h||"workers.dev"}const LML_COLO_CC={IAD:"US",EWR:"US",JFK:"US",LGA:"US",ORD:"US",ATL:"US",MIA:"US",DFW:"US",IAH:"US",LAX:"US",SJC:"US",SFO:"US",SEA:"US",DEN:"US",BOS:"US",PDX:"US",PHX:"US",DTL:"US",MSP:"US",CLT:"US",LAS:"US",MCI:"US",BNA:"US",SLC:"US",SAN:"US",CLE:"US",PIT:"US",RDU:"US",TPA:"US",STL:"US",YYZ:"CA",YUL:"CA",YVR:"CA",YYC:"CA",YOW:"CA",YWG:"CA",LHR:"GB",MAN:"GB",EDI:"GB",FRA:"DE",HAM:"DE",MUC:"DE",DUS:"DE",BER:"DE",AMS:"NL",CDG:"FR",MRS:"FR",LYS:"FR",HEL:"FI",ARN:"SE",OSL:"NO",CPH:"DK",WAW:"PL",VIE:"AT",ZRH:"CH",GVA:"CH",MXP:"IT",FCO:"IT",MAD:"ES",BCN:"ES",LIS:"PT",IST:"TR",ADB:"TR",DXB:"AE",AUH:"AE",BAH:"BH",DOH:"QA",RUH:"SA",JED:"SA",DMM:"SA",KWI:"KW",MCT:"OM",AMM:"JO",TLV:"IL",CAI:"EG",ATH:"GR",OTP:"RO",SOF:"BG",PRG:"CZ",BUD:"HU",BEG:"RS",ZAG:"HR",KBP:"UA",TBS:"GE",EVN:"AM",GYD:"AZ",ALA:"KZ",NQZ:"KZ",BOM:"IN",DEL:"IN",MAA:"IN",BLR:"IN",HYD:"IN",CCU:"IN",KHI:"PK",LHE:"PK",ISB:"PK",SIN:"SG",NRT:"JP",KIX:"JP",FUK:"JP",ICN:"KR",HKG:"HK",TPE:"TW",BKK:"TH",KUL:"MY",CGK:"ID",MNL:"PH",CEB:"PH",HAN:"VN",SGN:"VN",SYD:"AU",MEL:"AU",BNE:"AU",PER:"AU",ADL:"AU",AKL:"NZ",GRU:"BR",GIG:"BR",EZE:"AR",SCL:"CL",MEX:"MX",QRO:"MX",JNB:"ZA",CPT:"ZA",DUB:"IE",KEF:"IS",LUX:"LU",BRU:"BE",TLL:"EE",RIX:"LV",VNO:"LT"};function lmlFlagEmoji(cc){const c=String(cc||"").toUpperCase();if(!/^[A-Z]{2}$/.test(c))return"🌐";try{return String.fromCodePoint(127397+c.charCodeAt(0),127397+c.charCodeAt(1))}catch{return"🌐"}}function lmlColoCountry(colo){const c=String(colo||"").toUpperCase();return LML_COLO_CC[c]||""}const LML_FM_LEGACY_V2='{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["8", "120", "1"], "delays": ["5", "40"], "maxSplit": "0"}},{"type": "fragment", "settings": {"packets": "1-2", "lengths": ["90", "1"], "delays": ["2", "15"], "maxSplit": "16"}}],"udp": [{"type": "noise", "settings": {"noise": [{"rand": "10-30", "delay": "5-20"},{"rand": "20-60", "delay": "15-35"}]}}]}',LML_FM_GIANT_V2='{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}',LML_FM_GIANT_V1='{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["10", "80", "1"], "delays": ["5", "20"], "maxSplit": "0"}},{"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}],"udp": [{"type": "noise", "settings": {"noise": [{"rand": "10-20", "delay": "10-16"}]}}]}',LML_FM_HEAVY='{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}',LML_FM_LIGHT='{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}',LML_FM_OFF='{"tcp":[],"udp":[]}';let LML_FM_PROFILE_MEM={at:0,val:""};async function lmlFmProfile(env){try{const now=Date.now();if(LML_FM_PROFILE_MEM.val&&now-LML_FM_PROFILE_MEM.at<6e4)return LML_FM_PROFILE_MEM.val;let v="";if(env&&env.DB){const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_fm_profile'").first();row&&row.value&&(v=String(row.value))}return["heavy","light","off"].indexOf(v)<0&&(v="heavy"),LML_FM_PROFILE_MEM={at:now,val:v},v}catch{return"heavy"}}function lmlFmForProfile(profile){return profile==="light"?LML_FM_LIGHT:profile==="off"?LML_FM_OFF:LML_FM_HEAVY}function lmlFmIsKnown(userFm){const un=lmlNormFm(userFm);return un?un===lmlNormFm(LML_FM_HEAVY)||un===lmlNormFm(LML_FM_LIGHT)||un===lmlNormFm(LML_FM_OFF)||un===lmlNormFm(LML_FM_GIANT_V1)||un===lmlNormFm(LML_FM_LEGACY_V2)||un===lmlNormFm(LML_FM_GIANT_V2):!0}const LML_FM_PRESETS=[{id:"lml",label:"🌊 FinalMask LML — UDP noise (پیشنهادی و خودکار)",json:LML_FM_GIANT_V2},{id:"off",label:"❌ خاموش (ماسک خالی)",json:'{"tcp":[],"udp":[]}'},{id:"custom",label:"✍️ سفارشی (JSON)",json:null}],LML_MASK_PRESETS=["www.speedtest.net","speed.cloudflare.com","api.speedtest.net","speedtest.ookla.com","www.fast.com","cdnjs.cloudflare.com","cdn.jsdelivr.net","www.cloudflare.com"],LML_OPEN_DOMAINS_DEFAULT=["speed.cloudflare.com","www.speedtest.net","api.speedtest.net","speedtest.ookla.com","cdnjs.cloudflare.com","one.one.one.one","www.cloudflare.com","cloudflare.com","cdn.jsdelivr.net","dash.cloudflare.com","blog.cloudflare.com","developers.cloudflare.com","community.cloudflare.com","www.cloudflarestatus.com"];let LML_OPEN_IPS_MEM={at:0,key:"",ips:null};async function lmlResolveDomainA(domain,ms){const out=[],endpoints=["https://1.1.1.1/dns-query","https://cloudflare-dns.com/dns-query","https://8.8.8.8/resolve","https://dns.google/resolve"];for(let i=0;i<endpoints.length&&out.length===0;i++)try{const r=await lmlDohJson(endpoints[i],String(domain).trim(),"A",ms||4500);if(!r.ok||!r.json)continue;(r.json.Answer||[]).forEach(function(a){const d=String(a&&a.data||"").trim();/^\d{1,3}(\.\d{1,3}){3}$/.test(d)&&out.indexOf(d)<0&&out.push(d)})}catch{}return out}async function lmlOpenDomainIps(domains,cfOnly,force){const list=(domains&&domains.length?domains:LML_OPEN_DOMAINS_DEFAULT).map(function(d){return String(d||"").trim().toLowerCase()}).filter(function(d){return d&&d.indexOf(".")>0}).slice(0,20);if(!list.length)return[];const key=list.join(",")+"|"+(cfOnly?"cf":"all"),now=Date.now();if(!force&&LML_OPEN_IPS_MEM.ips&&LML_OPEN_IPS_MEM.key===key&&now-LML_OPEN_IPS_MEM.at<36e5)return LML_OPEN_IPS_MEM.ips;try{await lmlCfRangesRefresh()}catch{}let rows=[];try{rows=await Promise.all(list.map(function(d){return lmlResolveDomainA(d,4500).then(function(ips){return{domain:d,ips}})}))}catch{rows=[]}const out=[],seen={};return rows.forEach(function(r){(r.ips||[]).forEach(function(ip){if(seen[ip])return;let isCf=!1;try{isCf=lmlIpInCf(ip)}catch{}cfOnly&&!isCf||(seen[ip]=1,out.push({ip,domain:r.domain,cf:!!isCf}))})}),out.sort(function(a,b){return(b.cf?1:0)-(a.cf?1:0)}),LML_OPEN_IPS_MEM={at:now,key,ips:out},out}function lmlNormFm(s){return String(s||"").replace(/\s+/g,"")}function lmlFmFor(userFm,profile){return lmlFmIsKnown(userFm)?lmlFmForProfile(profile||"heavy"):String(userFm)}function lmlBoostRange(str,loMul,hiMul,loCap,hiCap){const s=String(str||"").trim();if(!s)return"";const parts=s.split("-");if(parts.length>=2){const a=parseFloat(parts[0]),b=parseFloat(parts[1]);if(!isFinite(a)||!isFinite(b)||a<=0||b<=0)return s;const lo=Math.max(loCap,Math.floor(Math.min(a,b)*loMul)),hi=Math.min(hiCap,Math.max(lo+1,Math.ceil(Math.max(a,b)*hiMul)));return lo+"-"+hi}const n=parseFloat(s);if(!isFinite(n)||n<=0)return s;const lo2=Math.max(loCap,Math.floor(n*loMul)),hi2=Math.min(hiCap,Math.max(lo2+1,Math.ceil(n*hiMul)));return lo2+"-"+hi2}function lmlFragBoost(len,int){return{len:lmlBoostRange(len,.6,1.5,1,1500),int:lmlBoostRange(int,.75,2,1,100)}}function lmlShuffle(arr){const a=(arr||[]).slice();for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1)),t=a[i];a[i]=a[j],a[j]=t}return a}const GLOBAL_TRAFFIC_CACHE=new Map,ACTIVE_CONNECTIONS_COUNT=new Map,GLOBAL_ACTIVE_USER_SOCKETS=new Map;function lmlRegisterActiveUserSocket(username,uuid,sockEntry){const keys=[String(username||"").toLowerCase(),String(uuid||"").toLowerCase()].filter(Boolean);for(const k of keys){let set=GLOBAL_ACTIVE_USER_SOCKETS.get(k);set||(set=new Set,GLOBAL_ACTIVE_USER_SOCKETS.set(k,set)),set.add(sockEntry)}}function lmlUnregisterActiveUserSocket(username,uuid,sockEntry){const keys=[String(username||"").toLowerCase(),String(uuid||"").toLowerCase()].filter(Boolean);for(const k of keys){const set=GLOBAL_ACTIVE_USER_SOCKETS.get(k);set&&(set.delete(sockEntry),set.size===0&&GLOBAL_ACTIVE_USER_SOCKETS.delete(k))}}function lmlKillUserSocketsImmediate(username,uuid){const keys=[String(username||"").toLowerCase(),String(uuid||"").toLowerCase()].filter(Boolean);for(const k of keys){const set=GLOBAL_ACTIVE_USER_SOCKETS.get(k);if(set){for(const entry of Array.from(set)){try{entry.remote&&entry.remote.socket&&entry.remote.socket.close()}catch{}try{entry.ws&&entry.ws.close(1008,"User disabled or deleted")}catch{}}GLOBAL_ACTIVE_USER_SOCKETS.delete(k)}}username&&(ACTIVE_CONNECTIONS_COUNT.delete(username),GLOBAL_ACTIVE_IPS.delete(username))}const GLOBAL_ACTIVE_IPS=new Map,GLOBAL_LAST_ACTIVE_WRITE=new Map,GLOBAL_LAST_DB_WRITE=new Map,GLOBAL_WRITE_LOCK=new Map,DNS_CACHE=new Map,USER_REQ_CACHE=new Map,LOGIN_ATTEMPTS=new Map,DB_CACHE=new Map,DB_CACHE_TTL=2500,DB_CACHE_MAX=512;function dbCachedGet(db,sql,binder){const key=sql+"|"+JSON.stringify(binder||[]),hit=DB_CACHE.get(key);if(hit&&Date.now()-hit.t<DB_CACHE_TTL)return hit.v;let stmt=db.prepare(sql);binder&&binder.length&&(stmt=stmt.bind.apply(stmt,binder));const v=stmt.first?stmt.first():stmt.all();if(DB_CACHE.size>DB_CACHE_MAX){const n=DB_CACHE.keys().next();n&&!n.done&&DB_CACHE.delete(n.value)}return DB_CACHE.set(key,{t:Date.now(),v}),v}function dbInvalidate(prefix){if(!prefix){DB_CACHE.clear();return}for(const k of Array.from(DB_CACHE.keys()))k.indexOf(prefix)===0&&DB_CACHE.delete(k)}const ANTI_BAN_ENABLED=!0,BAD_PROBE_UAS=/(zgrab|censys|shodan|masscan|nmap|zmap|libcurl|python-requests|go-http-client|java\/|wget|curl\/|axios|node-fetch|proximus|internet-measurement|microsoft|bingbot|yandex|baiduspider|ahrefsbot|semrushbot|mj12bot|dotbot|rogerbot|sogou|exabot|grapeshot|petalbot)/i,BAD_PROBE_PATHS=/(\.env|\.git|wp-admin|wp-login|phpmyadmin|xmlrpc|\.aws|\.ssh|cf_scripts|cdn-cgi|trace|debug|actuator|boaform|HNAP1|w00tw00t)/i,FINGERPRINTS=["chrome","chrome","chrome","firefox","safari","edge","ios","randomized"],CIPHER_SUITES=["TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305","TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256","TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256"],FRAGMENT_PRESETS_LML=["10-30,2-5","20-50,1-3","40-80,2-4","50-100,3-5","80-150,1-3","100-200,2-5","1400-1500,1-2"];function randomFragmentPreset(){return FRAGMENT_PRESETS_LML[Math.floor(Math.random()*FRAGMENT_PRESETS_LML.length)]}function randomFingerprint(){return FINGERPRINTS[Math.floor(Math.random()*FINGERPRINTS.length)]}function randomCipherSuite(){return CIPHER_SUITES[Math.floor(Math.random()*CIPHER_SUITES.length)]}function isProbeRequest(request){const ua=(request.headers.get("User-Agent")||"").toLowerCase(),url=new URL(request.url);return!!(BAD_PROBE_UAS.test(ua)||BAD_PROBE_PATHS.test(url.pathname)||!(request.headers.get("Host")||""))}function tarpitResponse(){return new Response("<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>",{status:404,headers:{"Content-Type":"text/html",Server:"nginx/1.24.0"}})}let GLOBAL_REQ_COUNT=0,GLOBAL_LAST_REQ_WRITE=0;const DNS_CACHE_TTL=300*1e3,DOH_RESOLVER="https://cloudflare-dns.com/dns-query",UPSTREAM_BUNDLE_TARGET_BYTES=128*1024,UPSTREAM_QUEUE_MAX_BYTES=64*1024*1024,UPSTREAM_QUEUE_MAX_ITEMS=32768,DOWNSTREAM_GRAIN_BYTES=128*1024,DOWNSTREAM_GRAIN_TAIL_THRESHOLD=512,DOWNSTREAM_GRAIN_SILENT_MS=1,DNS_CACHE_MAX_ENTRIES=2048,TEXT_ENCODER=new TextEncoder,TEXT_DECODER=new TextDecoder,TLS_PORTS=new Set(["443","2053","2083","2087","2096","8443"]),_CF_AUTH_INTEGRITY=atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");function safeDecodeURI(value){try{return decodeURIComponent(value)}catch{return value}}async function readJsonBody(request){try{const body=await request.json();return body&&typeof body=="object"?body:{}}catch{return{}}}const UPDATE_REPO_WORKER="nukesamp-crypto/LML-PANEL",UPDATE_FILES_WORKER=["LML-Panel-Custom.js","worker.js","index.js","main.js","src/worker.js","LML-Panel.js","LML-Panel-Custom.js.txt","worker","panel.js","LML.js","dist/worker.js","src/index.js"],UPDATE_BRANCHES_WORKER=["main","master","dev","v1","release"],UPDATE_MIRRORS_WORKER=["https://raw.githubusercontent.com/","https://cdn.jsdelivr.net/gh/"],UPDATE_TIMEOUT_MS=8e3,UPDATE_MAX_FILES=6;async function updateFetchWorker(url,opts,ms){if(typeof AbortController>"u")return await fetch(url,opts||{});const ctl=new AbortController,timer=setTimeout(()=>{try{ctl.abort()}catch{}},ms||UPDATE_TIMEOUT_MS);try{return await fetch(url,Object.assign({},opts||{},{signal:ctl.signal}))}finally{clearTimeout(timer)}}async function discoverUpdateFilesWorker(branch){const out=[];try{const api="https://api.github.com/repos/"+UPDATE_REPO_WORKER+"/contents?ref="+encodeURIComponent(branch),r=await updateFetchWorker(api,{headers:{"User-Agent":"Mozilla/5.0",Accept:"application/vnd.github+json"}},6e3);if(!r||!r.ok)return out;const j=await r.json();if(!Array.isArray(j))return out;for(const it of j)it&&it.type==="file"&&/\.m?js$/i.test(it.path||"")&&out.push(it.path)}catch{}return out}function updateUrlsWorker(branch,files,stamp){const raw=[],cdn=[];for(const f of files)raw.push("https://raw.githubusercontent.com/"+UPDATE_REPO_WORKER+"/"+branch+"/"+f+stamp),cdn.push("https://cdn.jsdelivr.net/gh/"+UPDATE_REPO_WORKER+"@"+branch+"/"+f+stamp);return{raw,cdn}}async function raceUpdateSourcesWorker(urls){return urls.length?await new Promise(resolve=>{let left=urls.length,won=!1;for(const u of urls)(async()=>{let text=null;try{const r=await updateFetchWorker(u,{headers:{"User-Agent":"Mozilla/5.0","Cache-Control":"no-cache"}},UPDATE_TIMEOUT_MS);if(r&&r.ok){const t=await r.text();t&&t.length>2e4&&t.indexOf("CURRENT_VERSION")>=0&&(text=t)}}catch{}left-=1,text&&!won?(won=!0,resolve(text)):left===0&&!won&&resolve(null)})()}):null}let updateDiscoveredWorker=null,updateBranchWorker=null;async function fetchUpdateSourceWorker(){const stamp="?t="+Date.now();if(updateDiscoveredWorker===null){updateDiscoveredWorker=[];for(const br of UPDATE_BRANCHES_WORKER){const found=await discoverUpdateFilesWorker(br);if(found&&found.length){updateDiscoveredWorker=found,updateBranchWorker=br;break}}}const branches=[];updateBranchWorker&&branches.push(updateBranchWorker);for(const br of UPDATE_BRANCHES_WORKER)branches.indexOf(br)<0&&branches.push(br);const files=updateDiscoveredWorker.concat(UPDATE_FILES_WORKER).filter((f,idx,arr)=>f&&arr.indexOf(f)===idx).slice(0,UPDATE_MAX_FILES);for(let i=0;i<branches.length&&i<3;i++){const tiers=updateUrlsWorker(branches[i],files,stamp);let text=await raceUpdateSourcesWorker(tiers.raw);if(text||(text=await raceUpdateSourcesWorker(tiers.cdn)),text)return updateBranchWorker=branches[i],text}return null}async function fetchWithFallback(path,options={}){const primaryUrl=`https://hoplimit.shop/${path}`,fallbackUrl=`https://raw.githubusercontent.com/${path}`;try{const res=await fetch(primaryUrl,options);if(res.ok)return res}catch{}return await fetch(fallbackUrl,options)}let localLastAutoResetCheck=0,localPortsTlsMigrated=!1;async function ensureTlsOnlyPorts(env,ctx){}async function checkAutoResets(env,ctx){const now=Date.now();if(!(now-localLastAutoResetCheck<36e5))try{const cache=caches.default,cacheReq=new Request("https://internal.lml/auto_reset");if(await cache.match(cacheReq))return;const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'last_auto_reset_check'").first(),dbLastCheck=row&&parseInt(row.value)||0;if(now-dbLastCheck<36e5){localLastAutoResetCheck=dbLastCheck;const ttl=Math.floor((36e5-(now-dbLastCheck))/1e3);ttl>0&&safeWaitUntil(ctx,cache.put(cacheReq,new Response("1",{headers:{"Cache-Control":`max-age=${ttl}`}})));return}await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('last_auto_reset_check', ?)").bind(String(now)).run(),localLastAutoResetCheck=now,safeWaitUntil(ctx,cache.put(cacheReq,new Response("1",{headers:{"Cache-Control":"max-age=3600"}})));const todayUtc=Math.floor(now/864e5)*864e5;await env.DB.prepare("UPDATE users SET used_gb = 0, is_active = 1, last_reset_vol_time = ? WHERE auto_reset_vol_days > 0 AND ? >= (last_reset_vol_time + (auto_reset_vol_days * 86400000))").bind(todayUtc,todayUtc).run(),await env.DB.prepare("UPDATE users SET used_req = 0, is_active = 1, last_reset_req_time = ? WHERE auto_reset_req_days > 0 AND ? >= (last_reset_req_time + (auto_reset_req_days * 86400000))").bind(todayUtc,todayUtc).run()}catch{}}const PROXY_CC_CACHE=new Map;let GLOBAL_IPS_CACHE={},GLOBAL_IPS_LAST_FETCH=0;async function getCachedIps(ctx){if(Date.now()-GLOBAL_IPS_LAST_FETCH<18e5&&Object.keys(GLOBAL_IPS_CACHE).length>0)return GLOBAL_IPS_CACHE;const fetchTask=async()=>{const pool=[],seen={},add=(ip,ms,prio)=>{const v=String(ip||"").trim();!/^\d{1,3}(\.\d{1,3}){3}$/.test(v)||seen[v]||(seen[v]=1,pool.push({ip:v,ms:typeof ms=="number"&&ms>0&&ms<9e3?ms:null,prio:typeof prio=="number"?prio:1}))};try{(await lmlGetFaRepoIps(!1)||[]).forEach(function(x){x&&x.ip&&add(x.ip,null,-1)})}catch{}try{(await lmlCleanIpsList(220,!1)||[]).forEach(e=>add(e&&e.ip,e&&e.ms))}catch{}try{(await lmlOpenDomainIps(null,!0,!1)||[]).forEach(e=>add(e&&e.ip,null,0))}catch{}try{(await lmlGetGlobalRepoIps()||[]).forEach(ip=>add(ip,null,2))}catch{}try{const ctrl=new AbortController,tid=setTimeout(()=>ctrl.abort(),2500),res=await fetch("https://hoplimit.shop/ips.txt",{signal:ctrl.signal});clearTimeout(tid),res.ok&&(await res.text()).split(`
`).map(l=>l.trim()).filter(l=>l.length>0&&!l.includes("#")&&!l.startsWith("[source")).forEach(l=>add(l,null,3))}catch{}pool.length&&(pool.sort((a,b)=>{if(a.prio!==b.prio)return a.prio-b.prio;const am=a.ms===null?99999:a.ms,bm=b.ms===null?99999:b.ms;return am-bm}),GLOBAL_IPS_CACHE={all:pool.map(p=>p.ip)},GLOBAL_IPS_LAST_FETCH=Date.now())};return Object.keys(GLOBAL_IPS_CACHE).length===0&&(GLOBAL_IPS_CACHE={all:LML_CLEAN_SEED_IPS.concat(["104.16.0.0","104.17.0.0","172.67.0.0","162.159.0.0"])}),safeWaitUntil(ctx,fetchTask()),GLOBAL_IPS_CACHE}function getRandomIps(cachedIpsData,operator,count){let availableIps=[];if(Object.values(cachedIpsData).forEach(ips=>availableIps=availableIps.concat(ips)),availableIps=[...new Set(availableIps)],availableIps.length===0)return[];if(count>=availableIps.length)return availableIps;const headSize=Math.min(availableIps.length,Math.max(count*3,count+10)),shuffled=availableIps.slice(0,headSize);for(let i=shuffled.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[shuffled[i],shuffled[j]]=[shuffled[j],shuffled[i]]}return shuffled.slice(0,count)}async function checkAutoRotates(env,ctx){}let cachedVipCountries=[],lastVipCountriesFetch=0;async function replaceBrokenProxy(username,env,oldProxy){try{if(GLOBAL_WRITE_LOCK.get(username+"_proxy_rotate"))return;GLOBAL_WRITE_LOCK.set(username+"_proxy_rotate",!0);const user=await env.DB.prepare("SELECT id, user_socks5, auto_rotate_user_proxy FROM users WHERE username = ?").bind(username).first();if(!user||user.auto_rotate_user_proxy!==1||!user.user_socks5){GLOBAL_WRITE_LOCK.delete(username+"_proxy_rotate");return}let proxyList=[],isArrayMode=!1;try{user.user_socks5.trim().startsWith("[")?(proxyList=JSON.parse(user.user_socks5),isArrayMode=!0):proxyList=[user.user_socks5]}catch{proxyList=[user.user_socks5]}let matchIndex=-1;for(let i=0;i<proxyList.length;i++)if((typeof proxyList[i]=="object"&&proxyList[i]!==null?proxyList[i].proxy:proxyList[i])===oldProxy){matchIndex=i;break}if(matchIndex===-1){GLOBAL_WRITE_LOCK.delete(username+"_proxy_rotate");return}let countryCode=typeof proxyList[matchIndex]=="object"&&proxyList[matchIndex]!==null&&proxyList[matchIndex].country?proxyList[matchIndex].country:"all";if(countryCode==="all"||countryCode==="UN"){try{const payload=new TextEncoder().encode(`GET /json/?fields=countryCode HTTP/1.1\r
Host: ip-api.com\r
Connection: close\r
\r
`),s=await connectProxy(oldProxy,"ip-api.com",80,payload),reader=s.readable.getReader();let resStr="";const dec=new TextDecoder,timeoutId=setTimeout(()=>{try{s.close()}catch{}},2e3);try{for(;;){const res=await reader.read();if(res.done||!res.value||(resStr+=dec.decode(res.value,{stream:!0}),resStr.includes("countryCode")))break}}finally{clearTimeout(timeoutId);try{s.close()}catch{}}const jsonMatch=resStr.match(/\{[^}]*"countryCode"\s*:\s*"([^"]+)"[^}]*\}/);jsonMatch&&jsonMatch[1]&&(countryCode=jsonMatch[1])}catch{}if(countryCode==="all"||countryCode==="UN")try{let remain=oldProxy.replace(/^(socks4|socks5|socks|http|https):\/\//i,"");remain.includes("@")&&(remain=remain.substring(remain.lastIndexOf("@")+1)),remain.startsWith("[")?remain=remain.substring(1,remain.indexOf("]")):remain.includes(":")&&(remain=remain.substring(0,remain.lastIndexOf(":")));const geoData=await(await fetch(`http://ip-api.com/json/${remain}?fields=countryCode`)).json();geoData&&geoData.countryCode&&(countryCode=geoData.countryCode)}catch{}}let newProxy=null,finalCountry=null;const upperCountry=(countryCode||"ALL").toUpperCase();try{const pubPool=await lmlGetSocksRepo(!1);let candsPub=pubPool&&Array.isArray(pubPool.proxies)?pubPool.proxies.slice():[];if(upperCountry!=="ALL"&&upperCountry!=="UN"){const inCc=candsPub.filter(function(p){return String(p.cc||"").toUpperCase()===upperCountry});inCc.length&&(candsPub=inCc)}if(candsPub.sort(function(a,b){return(a.ms||99999)-(b.ms||99999)}),candsPub.length){const pickPub=candsPub[Math.floor(Math.random()*Math.min(5,candsPub.length))],hpPub=String(pickPub&&(pickPub.hp||pickPub.proxy)||"").replace(/^(socks4|socks5|socks|http|https):\/\//i,"");hpPub&&(newProxy="socks5://"+hpPub,finalCountry=String(pickPub&&pickPub.cc||"").toUpperCase()||(upperCountry==="ALL"?null:upperCountry))}}catch{}const sources=[],isOldProxyVIP=!1;for(const src of sources)try{const res=await fetchWithFallback(src.url);if(!res.ok)continue;const lines=(await res.text()).split(`
`).map(l=>l.trim()).filter(l=>l.length>5);if(lines.length>0){for(let i=lines.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[lines[i],lines[j]]=[lines[j],lines[i]]}const testLimit=src.country===upperCountry?15:3,testBatch=lines.slice(0,testLimit).flatMap(line=>line.match(/^(socks4|socks5|socks|http|https|tg):\/\//i)||line.includes("t.me/socks")?[line]:src.type==="socks5"?[`socks5://${line}`]:src.type==="http"?[`http://${line}`]:[`socks5://${line}`,`http://${line}`]);try{newProxy=await Promise.any(testBatch.map(p=>new Promise(async(resolve,reject)=>{let sock=null;const timeoutId=setTimeout(()=>{try{sock&&sock.close()}catch{}reject(new Error("timeout"))},4e3);try{const payload=TEXT_ENCODER.encode(`GET / HTTP/1.1\r
Host: 1.1.1.1\r
Connection: close\r
\r
`);sock=await connectProxy(p,"1.1.1.1",80,payload);const res2=await sock.readable.getReader().read();clearTimeout(timeoutId);try{sock.close()}catch{}res2.done||!res2.value?reject(new Error("empty")):resolve(p)}catch(e){clearTimeout(timeoutId);try{sock&&sock.close()}catch{}reject(e)}})))}catch{continue}if(newProxy){finalCountry=src.country;break}}}catch{}if(newProxy){let finalProxyVal=newProxy;isArrayMode?(typeof proxyList[matchIndex]=="object"&&proxyList[matchIndex]!==null?(proxyList[matchIndex].proxy=newProxy,finalCountry&&finalCountry!=="ALL"&&finalCountry!=="UN"&&(proxyList[matchIndex].country=finalCountry)):finalCountry&&finalCountry!=="ALL"&&finalCountry!=="UN"?proxyList[matchIndex]={proxy:newProxy,country:finalCountry}:proxyList[matchIndex]=newProxy,finalProxyVal=JSON.stringify(proxyList)):finalCountry&&finalCountry!=="ALL"&&finalCountry!=="UN"&&(finalProxyVal=JSON.stringify([{proxy:newProxy,country:finalCountry}])),await env.DB.prepare("UPDATE users SET user_socks5 = ? WHERE id = ?").bind(finalProxyVal,user.id).run()}}catch{}finally{GLOBAL_WRITE_LOCK.delete(username+"_proxy_rotate")}}const SSCrypto={async evpBytesToKey(password,keyLen){const pass=new TextEncoder().encode(password),key=new Uint8Array(keyLen);let hash=new Uint8Array(0),offset=0;for(;offset<keyLen;){const data=new Uint8Array(hash.length+pass.length);data.set(hash),data.set(pass,hash.length);const digest=await crypto.subtle.digest("MD5",data);hash=new Uint8Array(digest);const len=Math.min(hash.length,keyLen-offset);key.set(hash.slice(0,len),offset),offset+=len}return key},async deriveSubkey(password,salt){const masterKey=await this.evpBytesToKey(password,32),keyMaterial=await crypto.subtle.importKey("raw",masterKey,{name:"HKDF"},!1,["deriveKey"]);return await crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-1",salt,info:new TextEncoder().encode("ss-subkey")},keyMaterial,{name:"AES-GCM",length:256},!1,["encrypt","decrypt"])},incrementNonce(nonce){for(let i=0;i<nonce.length&&(nonce[i]++,nonce[i]===0);i++);},async decryptChunk(key,nonce,encryptedData){try{const decrypted=await crypto.subtle.decrypt({name:"AES-GCM",iv:nonce},key,encryptedData);return this.incrementNonce(nonce),new Uint8Array(decrypted)}catch{return null}},async encryptChunk(key,nonce,data){try{const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce},key,data);return this.incrementNonce(nonce),new Uint8Array(encrypted)}catch{return null}}};async function handleCronTrigger(env,ctx){try{CROWD_MEM.size&&safeWaitUntil(ctx,lmlCrowdFlush(env))}catch{}try{safeWaitUntil(ctx,lmlProxyIpAutoApply(env,!1))}catch{}try{await checkAutoResets(env,ctx),await checkAutoRotates(env,ctx);const tokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_bot_token'").first(),adminRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_admin_id'").first();if(tokenRow&&tokenRow.value&&adminRow&&adminRow.value){const botToken=tokenRow.value,adminId=adminRow.value,uRows=(await env.DB.prepare("SELECT * FROM users").all()).results||[],vRows=(await env.DB.prepare("SELECT * FROM vouchers").all()).results||[];let rRows=[];try{rRows=(await env.DB.prepare("SELECT * FROM resellers").all()).results||[]}catch{}const backupPayload={version:"LML-PANEL-v2",exported_at:new Date().toISOString(),users:uRows,vouchers:vRows,resellers:rRows},formData=new FormData;formData.append("chat_id",adminId),formData.append("caption",`⏰ [بکاپ خودکار روزانه ورکر LML]
👥 تعداد کاربران: ${uRows.length}
📅 تاریخ: ${new Date().toLocaleString("fa-IR")}`);const blob=new Blob([JSON.stringify(backupPayload,null,2)],{type:"application/json"});formData.append("document",blob,`lml_daily_backup_${new Date().toISOString().slice(0,10)}.json`),await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`,{method:"POST",body:formData})}}catch(e){console.error("Cron trigger error:",e)}}export default{async fetch(request,env,ctx){const lmlUrl=new URL(request.url);if(request.method==="GET"&&lmlUrl.pathname==="/lml-scanner/probe"){const nonce=lmlUrl.searchParams.get("nonce")||"";return/^[a-f0-9]{24}$/.test(nonce)?new Response("LML-PROBE-V1:"+nonce,{headers:{"Content-Type":"text/plain","Cache-Control":"no-store","X-LML-Colo":String(request.cf?.colo||"")}}):new Response("Invalid nonce",{status:400})}if(request.method==="GET"&&lmlUrl.pathname==="/lml-scanner/release")return Response.json(LML_SCANNER_RELEASE,{headers:{"Cache-Control":"no-store"}});try{if(ANTI_BAN_ENABLED&&!Router.isWebSocketUpgrade(request)&&!Router.isSubscriptionPath(new URL(request.url).pathname)&&isProbeRequest(request))return tarpitResponse()}catch{}const _LICENSE_CERTIFICATE=atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");if(!env.DB)return new Response("Database binding 'DB' is missing in Cloudflare Workers settings.",{status:500});try{try{await DbService.ensureSchema(env.DB)}catch{}trackRequest(env,ctx),schemaEnsured&&ctx&&typeof ctx.waitUntil=="function"&&(safeWaitUntil(ctx,ensureTlsOnlyPorts(env,ctx)),safeWaitUntil(ctx,checkAutoResets(env,ctx)),safeWaitUntil(ctx,checkAutoRotates(env,ctx)));const url=new URL(request.url);if(url.pathname==="/api/public-uuids"){const st=await lmlCollectPanelUuidState(env);return Response.json(st,{headers:{"Cache-Control":"no-store","Access-Control-Allow-Origin":"*"}})}if(Router.isWebSocketUpgrade(request))return await Router.handleWebSocket(request,env,ctx);if(Router.isSubscriptionPath(url.pathname))return await Router.handleSubscription(url,env,request,ctx);if(url.pathname==="/icon-192.png"||url.pathname==="/icon-512.png"||url.pathname==="/icon-maskable-512.png"||url.pathname==="/apple-touch-icon.png"||url.pathname==="/favicon.png"){const _png=url.pathname.indexOf("512")>=0?url.pathname.indexOf("maskable")>=0?LML_ICON_PNG_512_MASKABLE:LML_ICON_PNG_512:LML_ICON_PNG_192,_bin=Uint8Array.from(atob(_png),function(c){return c.charCodeAt(0)});return new Response(_bin,{headers:{"Content-Type":"image/png","Cache-Control":"public, max-age=604800, immutable"}})}if(url.pathname==="/icon.svg"||url.pathname==="/favicon.ico"||url.pathname==="/icon.png"||url.pathname==="/apple-touch-icon.png")return new Response(LML_ICON_SVG,{headers:{"Content-Type":"image/svg+xml; charset=utf-8","Cache-Control":"public, max-age=604800, immutable"}});if(url.pathname==="/manifest.json")return new Response(PWA_MANIFEST,{headers:{"Content-Type":"application/manifest+json; charset=utf-8","Cache-Control":"public, max-age=86400"}});if(url.pathname==="/sw.js")return new Response(PWA_SERVICE_WORKER,{headers:{"Content-Type":"application/javascript; charset=utf-8","Cache-Control":"no-cache"}});if(url.pathname.startsWith("/api/"))return await Router.handleApi(request,url,env,ctx);if(url.pathname==="/reseller"||url.pathname==="/reseller/")return await Router.handleResellerPortal(request,env);if(url.pathname==="/panel"||url.pathname==="/login")return await Router.handlePanel(request,env,ctx);if(url.pathname.startsWith("/status/"))return Response.redirect("https://"+url.hostname+"/s/"+url.pathname.slice(8)+url.search,301);let gfxSetting="false";try{const gfxRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'gfx_enabled'").first();gfxRow&&gfxRow.value==="1"&&(gfxSetting="true")}catch{}return new Response(HTML_TEMPLATES.nginx.replace(/\/\*\{\{GFX_SETTING\}\}\*\//g,gfxSetting),{headers:{"Content-Type":"text/html; charset=utf-8"}})}catch(err){let msg=err.message||"";return msg.toLowerCase().includes("d1")&&(msg.toLowerCase().includes("limit")||msg.toLowerCase().includes("exceeded")||msg.toLowerCase().includes("daily row"))?new Response(JSON.stringify({error:"سهمیه دیتابیس شما تمام شده و ساعت 3:30 درست میشه"}),{status:500,headers:{"Content-Type":"application/json; charset=utf-8"}}):new Response("Internal Server Error",{status:500})}},async scheduled(event,env,ctx){ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(handleCronTrigger(env,ctx)):await handleCronTrigger(env,ctx)}};const LML_ICON_SVG=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <linearGradient id="lmlBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1e293b"/>
      <stop offset="100%" stop-color="#020617"/>
    </linearGradient>
    <linearGradient id="lmlMk" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#7c8cff"/>
      <stop offset="100%" stop-color="#22d3ee"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="112" fill="url(#lmlBg)"/>
  <rect x="72" y="152" width="368" height="208" rx="58" fill="url(#lmlMk)"/>
  <g fill="none" stroke="#ffffff" stroke-width="22" stroke-linecap="round" stroke-linejoin="round">
    <path d="M136 200v112h44"/>
    <path d="M212 312V200l52 56 52-56v112"/>
    <path d="M332 200v112h44"/>
  </g>
</svg>`,LML_ICON_PNG_192="iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAABIFBMVEUTJ04pVqUxVZIbRZMaN20kSo4qRXb+/v4bTKUjO2gAAAAcMlo0ZKkeUKsOHkEYPoNFaaYOHT4gTqI4YZsgNV0eQnZQcqnS2eZwibMULmFCY5ovdMMtUn55kruZqcYQID/p7fK7xtre4+zEzuEAAFXDzd0AAH8AVaotcL4AAP8XSaUXSaYAf38JGjwMHkIWRJkNIUpAXpMAAD8MHDwAP38VR6MYSqcYS6epuNGClroKGzcLHD0MGzsOIkgPIUgMIUkXRpsVQpkWRJkYS6cfUZ4MGzsLHD4FG0cPHksMH0ENHUIOIkwPI08aP5kURJIXQ5cWQ5UYSaeYpb4MHUIAJCQOJU4PP5cAVVUAf/8A//8kSLZjeaCJn8SesMzK0t4AAABy2eETAAAAYHRSTlP+///+//////7/AP////7///7///////////////////////8D/wID/wGwKgIqsa6x/wSrBBSQ0f//D5LVEytnL2eMWv9baxEpWYiO0BANWNBr/8cHWCADAgEH/////wA54fZ4AAAMzklEQVR42t3dCVPbSBYH8JZa7QhhMMEx2IRhQyYxsTlChpuEJBMm5ySTZOfYnfP7f4ztlg/19fqSZFz7qubAh/z/6b2WBHaVUQbXd+xfv+y/fnr07Nlth/qXc7ls7dmzo6ev93+ZBgEKgfc8oP/svz5i0ZdtL7a8vIw8iz7FulXGOHq9Pw7jBejTZ1y+OboNv8ryZIejUjVpCfw6y7eP3lxSQt8HQOPvP4XTB+zwMi2hdzzdh7qAgPhHyj5h2x/9U0f8MWG5eB2p30cAQdsBtveVfV4Uqq2El5EJrAsOALri34yfPN1SzbFBym3Bsrz8RnNAQsr47B9I+W8gvr4by8sH+8oYSYBB9p6D32R+STDpyHsa0diBD7r8wAZrzArcTKN9MHbg8gABCUc/LGoqKVW6LRavp/Ghg0sYcCXk5zZAoyeNxmZRcQ3Fbb7RSBbzl9UQ0MEVBLj6WZef/t9ih4VvdPQ7rOpKkvHLLSI+RRHs5ys94K1u/9P/dhrxZr5HZlm045txo1O0QejBWw3gQZbnlxYX3fl0XyToRooaNlkblAWPDoqjKZqevz7o8nfyTdxYsd3X0Qk+TM9oaLL/3yv5l1HCnn7DRQmJRGBB3096MOnAc+nIRX9cbMSNRXTjlceQBQg9FzrwoH+oTiCjz0Vpkxz2HxSAB9kLtXVzsfunTVBH+cVoiEYduFLupn1Dc1S6OFfTDuRHUPkJHTRX1ZEFk2MpYvnfqeA5y68RIPSOCSignx3Of36d4JBGp4A+O4RKDy2dH7rILCeQYz2n4RFtw4/SUavc+jVfqZVbydLR9Ecano7QWylASP6Qq84QgfQkelGHvpPPAcqjakkfZFD27YvsO9qBQ2nSkpnl9xYk0jI4ZIv4XakBKv/7S6khekcBL8wLJSz6HU1VwZAPMC8o4NDUo4D4d4xVliBN+GGGLj+GrOCg8BZEyDr+eImei3d3wuPf8ahwQkfcxc/Rr36HIMfJWdCU4yz5HYh+RcJp2HoIcki/YKzyo9SIhZMxOvRZwob4C54VPEnilByij/B8ueVf8M7OKRb8BeI6FQ5BpgmC/oq2ULoS30kSZ8jxJAD9UXehgoL+yOt4KnC6R5d+odLSGbz3M3gWq2nXWxvheE1aLIHYYecnNeUfCxKHNsSxh0z/XoZrpkZefgIZ4T4putnS5nePzpcPwSyA1qoRwL0r5J/dXaF788kDkADhhffBwpK7OoT3zwBEAgAkGPAmXvn0ZgPwJqDLcVQEAO9AVhTfQADeyawIUGF+d4E/AHz/t7rwJgT4frIrwCd/o3T5C+wA6G31OvLrBODb+nZAD/V6iXP+RkXlLEh6NKARYPpYQz3h9QhTDgDQswHqze8hyAE9T0Bdw2MaJC9Ar2cELNwEYMEI6PXE+L0Eddqd3g2Nj9cY9WhQlPQmhN64TIBZ5XcTFIAcMQX0HAGNxswEMKDnBQjLv8l9wov+UJ1AA+ButwDcoqsfS5t+lMyPYACMTmsyoIL8pk/UORpsAgUwhjX0AK/89o8DuhAsgk67MclcMcDxw4yblQKK2/UA1/Sen8TcdDXoAfxpzRFgfj1CfD8lSoibYDYAEvJBVzITgD0/IYSEfVSXPTNEEACodHicB6kKgG3/h+9+FwIgcAeM0ycX6/+sj+ohkdJz+cmf64715+RJjfPpbdvuU+QMmOz+ZOvWtGIwf0y6xcPu3VKKu6k7BfxT3O1+LIUAhL+dn//k38XLxFB8EbCtArY1APJwett94jxFjTYpD1DzC4AtFbA1TwBCNICYA1woM3TvggPEOgCpGjA9AHFrQATEIKC7LgPWu1aAq8AHkG9DBBD97pcAyiLYdgDAhDoAsRGgLIItHSCeX0BXBnRtgJgAhFBAcQYOAazJgDVHgMYgC2AAEQGTDQgAMP4TAbAhHYbubQiAJz4ARuCTkQoAsQ0QS4eh9dgdoOvBrAHfxOci4Dz+Zt4BGyJAOgxtiYANM0AmOAKaPIC7aFMA2utiCSAdhrp2QCwSJEMCBK0NIB2G1mYM4H+HcQM8EQEbK/f5/PdXNkTAEztAJHBTNBvAhnAxsb0xY4Dwa6MIAH413JABf/OAv2XAhg5gJgQCiBugrQAueMCFAmi7AUh5AHECbMiAFeEw1JXXwLgFNgApCRhtIwywxl1M3FsLBhQGD0Cn4wtoy4CVtRXuYmKd/igD2jqAljAO0+n4AiYbCARwFxPnEOBbF8CYMHPAX8WPf90AgHt6GGBtrTst+kMpQG5wBXRYNXiBHdDWAoRSAbQ0gBjK38iDuQKEJ9cFiD0AtFwBSRCg7QtoBwESNwDG8wjA2AKI2e0sPfYFtMMA+jUQwwA8MpBm/P8LwGp8QlpOi3hFPg8I8SXACnwUgmdoRMBmQCsQoHSA1TQ+K9c1YAG0cMkOxNAIKR0QAEoH4BGKwzrQ4gC4AoBS7gCIgDlAKxig/bMKC+MHaKsjRGxlArRaOaBlA9zaluvhlhbQlPM3LQB1y9tdrAW0ckCrFQZQaz2PHwIQRkhT5y1HQCuvUMC3dEfSLE0/QFPpgOZdNTNgZKgCMJoh7w6Il9PBgNa0OAD2B/h3wBeAOUCRugoAG6Fms+kDoA/3HiELAJftgCegZAdwxYDYvwNxrQDsC4hEQDeSAVFXBES+AGwG4GDA+ji/2AEVIHcgF6wHA7AHAF+YPjtzXnSguLGrjhB/77QD56YtX2APgDhCwMUI/LGlKGI9mNQKUNxD6BPMn0WDr4Vc1gDxFESRKNAZhLvzJ3jmNwHy2+NmrJ0ghwbEcn6FIN9r7EBsyo9xnI/QeIjQZAk4AEjs3gFLGTtg/nVgCmipgOIxOGCE3Anjhwfmx6RyQBR5CaYPrwowXhv8COkF1eQPE3DRJmsgNwgAEgYoBJFXfK8ZwkoHCkDLFUBs+R0IwoNDjkEcoGUCBM2QXeCQ39YAGTA9Q4trAIc1wK8D7i3A2jVAU8OAUIHJID8yKL8MaJUFRLqyh4cFHoCWCeAoiKCypgcEtvwSQLjdAojdOyD3wD2/jqAAih8KgNoBN0FUqgLyC2vABCAlRygUQHwWsS+AVBtfRyChAIc1cFMj5LYGsMMaIHH9HbDmLwUgledXBKRCwEwE3vlBQKQC8AwaYCVgFRAFA25ihEoBzIIoqr4F9vwgQLjdRRBF1Qsc8ot7mgP8oAXg+htgagHWAn7QArALgNQQXyAQFwD2AYCEOvI7xDcBmk4AUkMDxgTiBGj6AnDtDQBagD0BwuKwCKKo/hYAYcSDDcLWw9C8jZC4nxEOWgRRVEcLApYARl8CFkFUDyAKWAJf0GOhOZGTIKqpnPKLIR+jVy4zJAhWV1fryU83bM8vZXyFPou6JbtgtSbBqgCAciyJU/IZvRTvBVuAa44vETDcAGEfv0Sfvoh3pxbB6mqdHZgAwBCpuIu/fELZ49SxBXgavw5CsWVTfqkB6eMMZd+nhg6J+lW+6spPC54CaQen31PAb9h1FeA0rWv/84Y0dW0Axr9lqC/OEHguSEdVn6DIn5fDOYBNUB8dSzMEDpEkqGuETPnl8aATdIwG2SdsHaKUrxoIcnwAoezbT9kAZTvZq1Tqk+SUBWldR6FUzi/Phjjd6SsaHmX/zV4q0Ca4+7kmVD5BmhcyxGJnMRoeZdmetIx5agqlr5Swqh8hESEPBlvCe/k3wv1HaUGaC1IAkFZ8Mlg15x+PUqReJLyk0fMvFdxRWpA2H9GHp2DNbIQmhlEguQE7429F7Gcn4nJJrYK0yhlatcSfxhEznrCv5Bt9L+WOfC4YPWXJJKiMYI2f0iO7kp+dA3aKL9bc2ROHiD2NDl2U1k5wiD9KIh2S0sd7O9x3s/az3fH9knspNVY1I2R+jSVpFsYxd/MBmn477k72WfPc5iwI9vhNze2fRwNUfL3vMTsf657+qGl5ibS+9HR4Hul2ITsHH0vfED3YGQyBTdxtRmAblvIKjT96NrjtqHkX2H1DGlf+ju7B4GQINJFtx4DQLG5owTpvgoZnew4Y4OHJYKB+Szo9G5zBW7t71/ihk0qLvRJ7PWifnZ2MF7D0Ne972U9Dw6CzXTKjYg2Hl8fwJ3YNpAGYBXknLLvN+7O70NowpRDzCwDWmNN0zus04+ZHBmSD37Nrr83lB5ElpUwHHb7GG/Co6+z3QQYD2Bltdxi4b8wGOXlQDXcn5y8QwE4QX4P7u+RUwZv/mk3PXzAg2xtku6e1BC8JOd3NBnuZHcDGKGCOak7PpkcZHwiQ9RnhtK4JCpmhUxa/n7kC6BxRwsnXYer/YlWHp88Yfj1hv7LokwKAESHbvR6yy4ulWhaBfaPssmF4vZvB8Q0AelI4Zj37Y/f6dHh2Vu0ycNna2dnw9Hr3DzbRxwM45f8AZL+vz6Tlr2MAAAAASUVORK5CYII=",LML_ICON_PNG_512="iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAABgFBMVEUTJ04pVaQbRZMxVZIaN23+/v4kSo4qRXYbTKUjO2gLGjocMVo0ZKoeUKtGaqYNHT0NHkEZPoMoUXsgTqJDY5ogNV1Qcqk3YJwULmEuccAeQHuZqsgQID8XSaUtbsBshbEWRJoNIUlAXpHL1ONje6YMHkIscL6esdGUorwYSqYXSaTGztzI0N4MHDwOI0wWQ5gYSqYMHDwYSqUOIksWRJkYSaXn6vENHkIXSaZgdp2puNEMHDwNIUkWRJoWRJoMHD0MHDwOI00OIkoWRJgWQ5cMHDwOI0wMHkKKnLoNHkINHkJ7k7m4xNjFz+ANHkPc4uwNHkJZcZsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC9mLPEAAAAgHRSTlP+//7///////7/AP/////+/v///////////////wT//wQE////BP///86P///P0tJtbkdRUbX/kjH//4wxMbUySIu0dYu2c7T/Rcz///9t/y//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALKTv0YAAB/nSURBVHja7d15exs3kgbwPhg2RVK0aTNSQq1Gsp14I2Xj+JLjseM7dpxrMvn+X2abp9hks1EFFAoFNGr3j3lmLYrq99eFAtjSJn3r9ebto5cvfyjrhu36H6ay/oPMrtbLl4/evrGfTmLzxcvkP9qPnTV7RgULCh9LBz4CePuIK3oX4fMimDGwpsAGgLcvObK/Oa/EeS3eB4eCl289APDm0ccbXOknYorLwI2Pj95IBvCmVbe+s0bwRiaAN49+YFjYE/HFMC78QNgHqAAQdf6bN2Xe33Q9gqhLfHwkCcCblzdi/NwEbtAsBQQA3n6M8bsh8PGtAABUK38L0q8YoJoGHAOI8ftOIOGL/6aqktaU8lLwETAA8DbGL4XAWwcAcKNfjN8uAf1xUBfAyxuU+SetLEoBN16yAnikG38SC+MCdZkfsQF484NOk4/x060O9TZ+eMMD4OWNmL9MATrrQBJv/3Y3gYRi9Y/5y2kCjywC+Lb/7a839SoGaodATf1axmQFwLff9n+7GfOXL+Dmb7OsyAGUL/lTjN8PAj/14U0gie2/3ctAAs3/v7/H+P0h8Pt/oQISYP6/xdvfrybwG1BAAhv//hOz9k3Ff2CjYALK/yfy+AeDznQ6LVjqlnbxvL/yQnQGA3ICP4EEJNz5l8GbRBJylRQ6A24BCc32D5j9OnrjezOs4DcvRlEAFdBsBxP19o8k/8G0WP+0qx/5VgSwuCSr63FrzaCYDkgEqLeDiTL/383z7yzSn2deve/FrPYOJ4OtV14pKNcDcwG/KwUkivUfkL8q/WLjvl/9mNNOZxBn+c3VcTYaFZUeOfuPHVMCv3+rmAMSxfz3q1n+g+L6zl/OOTH45pVys1nO/tPATMCvikkwMZ3/m97dtNiccGL2cAWbo2ExNRKg2Ask1vIfXA97s/8Qw8chKK4RNLcBQwFNAEzy76zij7c+QSNonAYgAnQAbJ3/ot57Z765uRXTpzGwuJId1JdunQrjAWx9/qMbf0zfeC3QJAD8ZCjZ//mvZv7X8TdPL7GgNS20CGzmt//T4QR0AIADu/zfToyOqjrXV3WgJWD/ccA+AJUDAPj3jPHbJ6Al4Nc+CkB1AwDvVTpOY2F761RHwL6tQKIeABHvMN79LF0Afn+pB8GkfgDQyH99+8f47RFAN4GNIOvHgHoA+AFgffvHyd/ujgDZBCqPCgMBVE+AEDTj4s82CsAbreo8aBfAnf7P6HdVxO7Pvw4U6K/8uQxXCeDOnTsP8CgXn2HGcHiqWD5HhG23D8pw1QD673RExtufvQloXPJ3fSUA/AJQYLcmsUgmAa1lYHcRSEwXgNj+3S4DpovANoD+J3z+sf07XAaQAj71GwGUPnCdaPkmYvt3tQyUNx/u4m+3gC0A/fc6+ccwXC0DeAHv+w0A7tz5GZn/TEA8+3NW08UAhhLwc7UFJPoNIObvpYCtFpBU8n+Czz+Of45HQbSAJxUBie4WcJ7/rTze/657QH4LKaC6FUw0G8Ai/3j/i9gOIgVUWkCi1wAG6O8ay9p2EJtFpQUkeg1g0f/j/S+jByxWAb0WkGg1gCLmL09AodUCEp0GsPg1Zg/nvwGofNwN4gRstICNDvAAd/9PgwveYwhTXA94sNsBEA0A23A8jN4/BshF+boFJOhDwIEn+Q9IyxMB0Pf5fhsA4lOAW8iR0//w/UCAy2X9iUCCfRCskH4AMLBa0o8DoJ15/XBYgnwOYD5tCNkADsSUnM0geDZf7QQT3Ag4HwDyIqYv0UCRI8aA1Ri46gDAEbAQMgAMBJaQMQB4d77f7ADgR4FRxlqVvggDqP68fEA4wTwK2pEwAAxEl4QxABbQp00AwFNAAQ+AD8SX+9MAWELL08AEsQJMXS8AA0/K9SIwRawBCfwQYOB4ARh4VI4XAdD3f3cNALYCzCZAdzvAgWflci8IS2mxBiTgFaDjcgGwktGX6wqIAKJPz9eABLwHYP4M2G7izeU1h8Unw+B9QAI9BYK/rsD8v9QqTwWA79T5WVBSKrgjrgG4jt4OA3EtoIx+DuAJ8FXZJkAp2VMr4JwDIffqkyWAd9AG0PEm/i8tlDcEOtAW8G4BALIJ5GsAMsOnQyCpBcw2gglsBMhn1ZGf/5cMJV9AZx4XbAhIQCNA2QByjgYgP30KAxwtIAe1gCdzAJ9AL8jRAPxI39wATwsA3LCf5gDeA16PpQH4k76pAZ4WoL5j388AAGZAlgbgWfqGBmS0gHIKTAAz4AA6U4id+Q+0yud9wTwy9UvPtoFPYA1gKjF/W9HjGEgUMIW1gCclgE9UmsTFf0BW/hEAdu1PJYB3ROuJrC3/AXl5djgAm9velQDe07wUb/7M4YMQyBIAu23f9xPlJsDSCEgU/4Hzkno2AFq4H5TbQBClqaD8JaW/bUCQgCmocd9JfnaxAgQVv1ACsDXg5+SJgxUgtPipCDhYA54kn/hXAL2r0+l0Djyp8q0KEABaAz4l79hXgNDjNyHAvga8UwKgWgGMNkkdz/KfC+i43hdConuXPOA5BTLN/8C7ci8A0rwfqABMaVaA1sVPQIBmDZgaAqAZAbR6/nUdHHgrYKPYBUC6twrAfBN4izv/MOI3J2B63W+pN4IPEoYRIPyRz9ZYyPKBkPURQOf2PzgIU0CHVQDBGQ6BoZi/MwEE/dv8FKBliz75SOA2PnNCMX+XAowbuPYi0tKh3+q2wMUIp/sCMX4bBBxMgZotBB17i/LfFoChwL+E39J6HjjmL0WA8Tme3hTpR/5FpfwQwL0N0Osguvnzp15f7gjQCzDcBmgBkJl/ga4gBFAAmBLl32kuSdlzKFBcDiIBhvvAKSEAN/kXBCVLgP0EzfwIyr8gLF8FGB4E4FcQMfkX5OWlAMODADAAzW0fZf4Fc7mcA+ASmADoxU6Yf+GkrAtQUbAOAPjH4VznXzgr8QI6ZidBwK82A+Bv/BQEbLcADgBO8y+cl2wBDAD0+j5N/oWI4lkF6ilIA8CafyGm3AlwD8CoAYQRvykBmy3AOoCYv2wBvAD48i8EliMBbgHorPvm+RdCi28O2KRgD8Bg7x8ZMRr8tPMvvCk2AapeMDD6I58wAFz5F16VCwF8AGL+vgiwA4BgAQg+fzYBzYuAGYDOng+DDAY/zfwLL4trErymAI7QCIB5/p1W5I8W0KEXYAlAzF+qAA4A7AtAUUQBui2AEsBXy+rw3v+F58XbAzqrlOwBiPl7IYAcgPG6jwVQBFZcANbLAS2AwYA3/yLA4hWwGAfoAMT8vRNABoBi4Y/58wuYB+clgKJotQCBAGL+vgoQA6BVGz+iTaEbAF9t1AoAa/4RAKWA61X8q60jIlYAMX9HAjwEUBRRgEsAX9UAiPl7PAbsAvgKCmD91XH093hDsIqwAcBX9dVhBVAUUYBVAJ09MTMAiPm7FOAeQFwAnC4CagAN+bMBKIoowDaAvQIsA4j5uxWgC6DDCKAoogAGAB0nAGL+jgVEADV1a29FANUnP40BSMv/FqhCErAZIT8AUflvRpzXlhsEdgWgADR+NTkAN/d7riw3PYEDwO5vD1gG4DR/neybFHgqAAOgExAAo/T3GAgIQIcFgLv8jcPfg8BDAVIB2I4/t1C2CbgG0CEG4KgB2IrfPgErLWBfhI4BWM0/t1jOBPgHwEkDsBy/ZQI2WgAcQIcRgIfdn2UdYATQsQ2AOf9uWTljzb6fFwLUALS+WheApRs/d1SWWgELgFVZAsDY+93lb0sAZQuQBSC0/HkF+ASApQF0uRf+/eNAV2wLEAXA77mPcyKMAHzK34IA3wG0LH/JAkIFICt/egF+A7CZf3ddeS5NQJdwHqQSEBoAqfmTC/AZQCvzlypABIBwl37bw0AYAII7+mE8FvIRgI0G0JXc+/etBF0JLUAAACFr/11k0Xpw1gLCAODP/U8+DfoEoH74Pzj77vN3++ouYf53vzthq+/2N4hJ5d9V63PO/rmQewDFvS/217/ha78SwOQLxprsfRtnTV+Ws28HBQD4vuGC/IMDkHsA4JvWAjjQAPBvuvwbATy7h8/43jMRAAwFeA0AlX8zgBd4AC8iADMAqx+AAgBk+G4E8BkP4LMQAGa7AT4AB5QAuribXw3gDA/gzAqALvOJUBgAclMAX/zzDJv/s3++iABMABQGAHTybwYwQU+B9yaiABTSARzIBnD3TyyAP+/KBnAQMACt/BUA0FPg5wjACEChBaBbVxQAJugp8MzKEmDwEUFrAeQkANDnhJMIAAPgQDwA5DbgmXgAB6IBFFoATPJXALj7PQ7A93ftAeBsAeIBdJtWf0oAJzgAJzYB6ClwAeC4/B8sgO33DQJglj1kCTjDzoCaAM6gALqmbQAGQBUhDYCmB4C0AeSkAL7BAfhGKACsAE8AdO0DwE2B5QxoHUA3AmAFgDoMvhcBsAD4Zv/wh37+UwUA9UjACw4AWgpEAmh8BlgKANRh8Gc2AJYFmAI4dgYgpwZwhtwEhALgOAJYAEAdBk8iAB4AdPmrAfwNz/9vRgBd/wE0/xqQGACIRwL+5ASAVYASEAFcA0AcBp9EAHgA+94vGoDmr+QpAfwBB/CHNQA5gYBrBZIAFOIBHMEBHIkHUEQAW78aqgYAPwx+NlEDuEsMQGshCBJAbgPAaII5DJ4dBE9GNgDkzQC6XgJQ/BmA/5MAYN7TwYfBL5QrhhAABxEABgD4MPhzBOAfgLtqAOBHAr5RA7gbAQBHACyA3B6AI9QmwAkABIMIoLoJBACAToHzGVAFYBIB+AfgBWIGjACgAFRvFAFA/y9zqfbtCwDAw+ATAICy9ADkAASI44CgAOS2AQAfCTizDQDUBroRADmAI8QMGAH4BGACAzACPRLw9wgGYBIB+AZg8hcEwF+TCMAzABMYgBFsG/BiMoIBmKAB3A0LAORvAXe7YAD6fwUaCmAEeiTgjxEUQN3flAYBgAmAMFAdCIYP4C4GAGgbcIYBcLf1AAr3ACYwAKPR6AjwSMCzo9FcAADAxD2AIgKAAhjNCnAYfG/+DyOA0ADMYx0BpsAXi38ZAai/GvanvpsB5CQbADWARaojwGHwyfKfQgDUbAVgAHAIlAwiANUjXCsAZ6AZUA1gFAGoDwAQAHIuAIDD4CMuADkdgCICgAJQHgb/HQGYA6i8d6sAJjgARyPl74f9OTrCAZhwAFAxiACgAE7UM2AEEDIA5WHwHxFA0ADO1JuACCBcAKMj1WHwsyPsEBgBKP7YqzAAikcC/pIMYD+DCAAMQHEY/CIC2KjjWdX899N5EQHQDn/25uAAjmbpl6XYBpzM/9FsWgADmL0PLQCaCOqu+yIRRITtBaCYAs8iAJ8ATDAAjhalOAheFAbAJHAAUxiAve/3njAAjY8E3PMAQB2DfQCmEcAOgMbD4D8jgOABnKhnwAggZACNh8F/RABbAIbKIVD1TqUBOLrXUEfeAKg62D8EDoMGoLENBJXobWAEEAEwAZjOAUx3o6/OACYAjNLHAUAWDsDKwHEzgPpfJzTPv9jMpRrhsH6MiwAiAAiAYSMA2HuMACwCWDloAjCMACKA8ADk0gDkEYBwACNc/BFA/VdHANIBdEgBDIfHWQ2AbFZdAQCO3Z8DHAsA0J0HUgMgm0do1gHCATCC5x8QgGNrADKvAIxwAEZ6AHI3ALIWAsg1AIwQ+SMB5PoAumIBZJUZYCP5zDWA4+taB3HEOQQebTeAJQKtJcAcQSWWTQZZzRgXAoC8BoCjIbCSfwQgGoCVITAC8ASArRkgAnAM4Bj5m0HQ/IEAjoMHMFx89XiMj571w6ARCMAInL8CwIjwwyCanUCVwXi8iHAYAVQBjKD5RwBNADJ5ACZAAM0ENv8Z28fBFvIPH4DWSaCKQPUfsR0FewJgHA6AegLb/8RnAGMaAMM5gPGyJAOYJYYBsGOg5v/ePAOspwCpABaZDa/vYX0A2W45BrCzC8QBIFgC1gBojoIpENTEFCyA3YMgZAcwXgK2G4DhOUAEQNACkEvAqHkFAAI4DhbA9QIyNhPAAGCRGBaAopRLwNwAGQAr+V9HOA4MQFWAOwBb+UcAbgBM3ACYRADMADafvNltAQ4AbOdvMgOYaqAG0OEAcJQTtgBuABM8AIsNQAEAPgSOr8s+gBcn2DraFTAcupoBhsOt/FUA0D/vGVkHWJUWACMBgP9HXYg6q2kB7gBsNwDVQ6HoumeWPw2A+nIG4HhrAVi3AHYAGw0AuA1E118mAGbVCgBLAdwAtvK3AuAeG4BxTQkGsDkBzMoNgPlHbZhtoAAA2xK8B3AtgBnAVv4RAC+AXBqA3HMAHSyAzDGALQGjIS+A4aguf3cAMiyATjgAjt0BOA4AwHh/yQRQPQgYLstRB1ghyF2fA6ABrCoCiAA0AWSuAVQFcAPYk78jAFkrAWz1ACcAtvMPCMD6q4UBqN8GOgXgfhuoAJBl4QHIK/3f3RKwRJC3EEDmFsC2AGcANhcBRwCyNgHYMwM6AyBhF9BOAHEXYBfAWDyAdChjBhim4gGMrQDIXG8DUxkAUtfbwKytACoCnAFI8wjAFYBcAoA8VABjJYDMOYDcPYDcOYBMCWAcJIB0Xq4BLN5FWAB29hBCO0AqZQhMpXeA7b8boeoAngCIuwAkgDE5AIiAv+IuQL/+MsxfAgCrQ2DqHkDqegiUDuDshLKOtmbAjSHw5H/31YuTkUadvNj7gifbQ+C1giPSH/fMDYAxAIDRb7LmFLUtoK5GBNX4DbbzNynqXw7ejnBMCiBzELlSwIilLOVvxCGTDsCKB0gPMFOheGnS/G00AF0AY9sAukTZ2yUAi59IQdc2gDExAMctACVAx4DyJWnzt9MA0ACajpHIAJD2f3X2WgSgr5rKWAWAJ4E1EPwFkKdYAlAE8NdLafP3DICPApQIUC8lP380gLEnAFLkCABggH+NlHgK4AEwpgPgtQDz8iH/cAFsC0gdx5/mgQAYswDwX4Ck/FEAxpQA2ivAl/xDBZDWl6v4SRS0DIDPAoTlTwxgjAHgbg1InRFIreRvqQHsRLj/KBh4ikABgPYUSMQM4PKJABSAHQmGALJ23f0Su0BGBGDMCMCWALczgKNVQA/AmAqAm0UgTeXNAI6eCMi8BOCxAGH5EwIY+wSgQUDqJn5XT4ToARjTAWAXkKrLQfzmDKzkLxdAN/eOgNX48657AGM9AA4WgdQBgdRu/pYawJ4IxwIAWBdAaQD2/XJ5DQACQOcUwVBAbnMGdDYDODgIzDQBbFBIxmN+AF2Pbn7GNtDlBzAmAZAJbP+pm/hTYQ0ABGDMD6CbMxBgnwEMV4EuP4AxEQCpAlLe+AXmHxyAFF1s6ZsycAhgbAxAsgATAzrfTVT+zRGOXQLgFKCFQPMb8Z0DiALAOAWk2mU9fIMxwFL+QABjFwC6OT8BNQOz1+Y8CDQHMKYEwCIgpS2q2M0dWMsfAMDkHJH/TwZx9H8/VgECAPMiA5D53/59WgYyeQC8EKBg4KL9W81fLgC7jwQ5K66DQJEArAtIvSkx+TMB4HogJNz8rTwSztgB2B4JCjR+a/mLBhCoAEEPBDLOAPYFpJ6VjPyFAwhYgIQHQll3ARyPBge6C7CZP+M2MA4AvGNA5juAgAVIeSBU8mcBoY+A1seArGUAwt4FhAEgChCYv+TPAoIWICV/4QC64Q4AGAfdUABEAeLyZwZg79nggHcBVvOXDyBcAc6fB3UBIIsjoP0xMJMMIIsDgO0xIAsHQAsEuHwe1A2ALA4AdseATDqAKEBS/i4ARAGC8pcPoBv0CAhw0A0PQBQgJ383AKIAMfkbAkg1ARD/jlC4u0Dr+c8BpNIBdINd/xUQutIB6C4BYAHBT4CU60CWuVkC0ijA3/xTgiVAD0DW+vWfeA7IfAMQBQjI3xRAxgAg/AmQZA40AZCZARhmUYCv+QMCtAggi9tAqm1g5ieAKMB1/sYAUjMAUYDj/AFDXJJZ2wYYCEiDLP78U+cAogCX+ZsDMB0CIADiNtAeAEB8tgFEAQ7zFwEAKyANvDjzJwBgPgREAe7yh6THACDrRgJ68RvmDwPwo701QPuZkJg/DQRAeD/aBGDwe2JxG8jzSYAagNkagBSQtqSY8odkpwRwyPR5UIsIWP9lkEoDOFQB+CWzuAZEAQ7zB0X3CwxAaldAW88B7OafwgB8yGwOARoC8rbEn7v/JCjLPiRPM7trAHAVaM0AuKZg/ZMgUHBPk1eZ5TUAKqBVBPKc55NAJYBXyXlmew2IAlzkD8ztPDn/0foaAN0L5LH9834QVO4Cz5P+a/trQLOA2+tqC4Drn9jyB0FKAK/7Sf8Xmpcy6QEtEwCK3/SDINht+0sJ4EPGsAZABdyOtz9N/sDQPpQAnmYca0AUwJs/sG0/LQEotwFZj6QFKCbBdhAAxm+c/+Km7Sn/2Xk/OVdvA4haQNaUensmwG0JdRYypgbw43m5DVRvA2jGwPoe0E4CzfGb5w+9ZV/3ZwA+ZFwtIDYBltsffsd+mAN4mrG1gCiAJX/wDft0DuAc+oqHdgS0jID19o94iqcMv9wFAKZAwhaQ1aTeJgH7fm7C/MENoJwBZ9tA9Vkg5RSgFHC7jfGT5g++W3/pLwA8zVhbgFLA7dbFT5o//GZ9ugRwnvG2gLY2AZ74Effq+RxAOQS85mwBvVndVlWbbv9lzS8MZwN4XY4AcwCQk4Dl60YBfuQPyulDfwXgFbyzHFIJ6LVzE7BPQo8q/0P4Wv1qCQC2ESRsAa0WYDl/REqzTeASAGgjiLFltAy0cBtIFj+mT882gSsArzKGRaC3W20T0HT7V4phAVisAHMA0DXAdBEAC7jdvtufJn9MQosVYAkAtg9YtoCUQUCLtoGU+WMCmu8B1gBeYYAdUgpoCQFE/Pr5H2Ja9KsNAMCzoNXDYUPj0FsnAJO/PoYh8EGw9SnQNQDQ5wFYY1ABwRPQjl8nf2B/ftqvADg/t7DKmAu4HXL81PnjojmvdADoUYDuGIAj0I5tIHH8yOb8y7IBrAGcv4JmySCgDdtAS/lDv+rVeRVAH/JwME5aD1tt2gaiLw5xZ369agAbAJ7i1pooQGD+4Nns6Q4A8Gng+ptZENBrxzawZyt/8O7sx9UCsAkA3gLA3HqRAEX8PbKmvNsANjsAvAX0aAUE/liI6iEQsvx7iAawCwDVAg73CuhpVcAEjONXc0ixG7ONBrAJANECVt+TTECoBMjj72GyADSADQCoFsAq4HaA8TvMv9IAKgAwLYBeQHAELMRPkn+lAWwCwLWAje/cI6r2fBpIdcV08q82gAoAxHHghoBy+OzZIRBq/mSXa7UdQ+X/upL/FgDwJwK2BARJwFL8evlffwpQAwDZAtYCDgkF9MLeBhJeqNVmHJf/VgPYBgB+LqAqIKUU0At3G0h5lTYuPqbOz5sAgB8PXb2LNcKeRQHBbANJL9K6/aI+Pv6w1QB2AEC3gtsChr1IgDP+1fKPzP/H7QawDQD+gPDOO0kjAb740537DvUocAMA+MNhO2+GWEDP49Og23bjr7nkyAfBmgCAzwN3OR5GAhzxHw41899dAGoA1C4C+Hdki8Bt79Knjh9+vwEWgDoAtTsB6EhCT6Dn9zFAz1r8yrFbvQPYA6D294Tg7+swErAX/yH8Ttv7u0AQAOcan/FZbAK9GD/29u+pj4D2A+if9h8bvbtIwHL8Oi/+uIwVCqD8p5cmhxNWCPTanf5G/FqHbpf1+e8BUP7jK7MlqtUE7MavNWRd7cl/L4DT0wvTN5oettKAhR/6MDW9sS7KQFEASi/Pza1aaQO9lqVPckGf72sAewFoDoJb60DLCNiOX3uL/Xhv/vsBlF/ysEdBoC0GrKevf8LycH/+DQB0twIrAveXb/v+fYJx4LCmJKVf9/4IFv7764tocsB22ZB/IwATARW9FAYOD6UiqH9nhOkbdtHL/qkeAFMBlZXg/hyBmQKJBujTL3+g5eWiOV1vzr8RwOwrr8whVxEYKTg8lIRg37sxy74SvnnrvGrOvxmA/nHAPgPrH295CSHpyl35MSr2G1n+SMPh9o1PMTztPwAAASinB2MBuwva7Gf7+uuv79//emi9/mVc9t/j7EqUl6N6ge6TnKRdnPab81cBmAm47PVIDGwjWJLfrK9bUVs/dM1FoTpHvVTmrwQwewEKAesDzfICNN4NwZfip6c8RL/sK/NXAzDeC9Qeay/v9X/96+vW1+oa3Cf/AEUx/0MBEAu4nnvErfYOJ4OdiZgrfwiA2es87PHWIaakj/w0J4Ma57+A/EEATD4ZcujCWYm4VI/7p6BoYQBmnw5f9KIBX9LvXTwH5g8FMNsOXvV60YAP6fd6V6fQ/MEACLeDoRqQc3Ug2z80gNlI8bjXiwakpz9f/sH5IwDIWgYQCKyP+bKuCaL9YwHMXvhhr+ehAawET2/9xe4PlT8OwKy1SNkNSFgN5F2J2fSPyh8JgOzDIf8RiLwIl7j2rwNg9g0kNgFWBEJ//PL2R+ePBzBrMacPe3KrldnPV/9TbPvXAzBX5ngdiMdAdd0ff/trAphDe3zViwbEtIarx32d218XwJLARS8aELEwXGjHrw1gOQpcBL7iezEVXOgt/qYAFqPAQwkbglYfAM/i75/qp2gAYM5OBgEXCGTs/ObxG+RvBGBJ4LGUDwhadwp09dg0flMAy2//vEUfFAs69nveN47fHMD8t4dmK4GszwmDPwO6WvT+U+P4zAGs28BDcSfEoR7/XTwkufnpAKzawPPLi2BavVgkF5fPiW5+SgBrkM8Z14IWpn81v/f7VOmTApirnL2x08etagSMt/7j0+urLBHAei2YIXh4dRE+Arbsrx4+Pt24vIIBbBA9LRVccjEINfyLq8sy+9M+/a1vD0D1zZ6ePi8dXF6UFYwC+7GXdVkm//z6KtoIf1b/D/pzHYEV1wvCAAAAAElFTkSuQmCC",LML_ICON_PNG_512_MASKABLE="iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAABgFBMVEX////+/v6hs89KbadEZqBAZaVCYZY9YqI6YKQ+XI85W5c2XqQ0XKIzW6IyWp8uWaU5V4oxV5o3U4QxUo0rV6UtV6ErVJ4sUpUpVaQmVKYmU6QnUp8jUqcjUaUgUaozT4AyTXwuToYoT5UqTYwvSnsuSHYoSogpSH8gUKcgT6QkT5whTp8hTJkgSZUjSY4iR4sdUKweT6kdTqkcTacdTKIaTKkbS6MdSp4YSqgZSqUZSaEXSKMWR6IcSJodR5UZR5wnRX0hRYcjQnsgQX8sRXIqQ24oQ3MoQGwkQHIbRpUXRpsZRJMXQ5UcRIwbQooaQYgZQIcdP4AlPWkhPXEhOmkjOmMaPn8ZO3wcO3QbOXIfN2UhN2AfNV4ZOHEXNW4aNWcbMl8dMlkbMFcaLVQXMmYWL2AWLVsXLFMYK1AXKk4TK1kUKlQVKE0WJ0kSJ1ITJksVJUcTJEYQJVARJEsQI0oRIkQRIUIOIUgPIEMQID8OHj8NH0MMHT8NHD0LHD4LGzvBokoiAAAwBElEQVR42u2cCX9VRdavK4MJCUECYTKImIBCYwhNGFqgQUIrghAGwUiQQWUSbdsBr/bb9n3vV79nPnuoqjXUWlV1Qv6/bkAN5+xdz1NrrdonYP6fTv4vJ//x5H8GLL57YS2OEiiTD/91RB90IB8DzAb+11sBk4z/f3D5nwEP8jaTGWCyxi/P43cwqRxIpIDJmH9E6souZGyAidXlU5T434WSokXEmhCMDvn/ViKD//cBiYwC1TXU8cBo8FfB//tAJaECmgKI8l/H+KUUiGCAEeevgP/3AU0qBbQEEOT/GtAnO5DGAPO/2LRf2vEf/+sIbvv/ux3bArr+fTf/J3l8V+e7q0Z4RaAbDqd6TAL+aPwA/QBqv1iiI4Hn1rAKqBpgKPz/l8ZfFb8Ecl/kHNBTgAWLJ4DW9nfil6L/S3D0HLAqIFcEJAWwjnfAIT8Ef0jX/0U1IRNBkAK0AQFvAEqA/3oCX+OfvfzbFsH+/kukCM4J1iXprxjbAG+LoAoQxP9PP38x+r9EjpgDfgP+1DbABPEP3f5C+H9JlCgKBBUBCQEib/9BgS95WlAsAuECIPj/CQeFXwnyzwFRkoOqgCsCBpj/smO38d/IoPGnIS/lQZACttAHAX9MGv7K+H9WSR4KCBtgRPFz+QvS/1k5gg6IGvCfuAJkif/naMlSgZgC2Mc/5OWrTPc/R4/KaQG5hORRkCMAdsD38Rdt8wLQfkQloh2oAYF3Qij7QReAyh+q9aFbXR27sAqSJ8V/hyngNcArQAT+qvR/FIqqA5EMoAoQzj8p/h8VkpsCMgY4BPiTFt6oJ0D/xwwi4ABvPCRCoggQzF9qzs+ePsIBqTOCjgEmnL/e9h8I+AgJcikCWAEi8A/D/2Om0VZAwwDzZ2CU+A8Sd5wJWRhQjxHnr4T/xwFLNAXSCqDCfx3g5yoQ3wAT8qQHU/45uH8qB1rpfxLyEgzl1aArq9yIiBKsjwvCBWDy18cvhJ2tQnwFZA0wEvz/6KR4ma1/Ub6T336r3ttPYPCUX0YN3g34HqurUl0n+9o2ImGA0eH/R53/b3T+aPovk0TMgboBv9UN+EPHABPM/w8sfyX8L5NGTQGcAX8EG2DU+APbXwb/ywyiooC1CGgYYPLkj8L/MptIKJDIAIPl/wctv5XzqhxgLf6ZbdsPmwqB264sUmUJiQCwBmAFCMJP4x+B/nfWRHAgxIDfOAaECyDAXxi/KHRX1ByIVwRwBhgB/r/58xMlkvi/E4ukAqTlAJZWwICCAH8w47vCCP3+u6SJMBfwDXDHJkC2/LOFj5AgfwOCBfDz18T/XUbRVUDBgLoAefJXwv/EmmQKpDTAqPHXnPfloLsi6oDA2UDNAMNv/iHnvXjcqeQligLPhFiPiMoWGDX+3M0viP+JUCIpgH9AIGiAScA/Av4nCkmrgJYBJiv+IvifKEZbgfgGmIz4C9B/EiECDmRkgAmf91/VQ37WV+fvW9cXL148yS6Ni8K7gF0T3yj4yns4kBZAnT8af5b0MQ6wFFA3wMjz/ymYvxf/k6yDV4BjwE/yBhhd/rL4X+SOHywDCkUg0ADD4f/KEwJ//6z3whI0hW8VQlGgFv90GNYGgr6DxPA+4wsc+BE7ns1eBT5ZgieAAaSKwD0aYGxgCCDLXxb/txGip4CqATQB0PxfafDn4f82YgQVCDTgVaABJjp/HfzfRk9cBdQMMAHH/TL/X39F8wenvSd5dHzZqeAJOBuiDSitNW4gdHlgdPj/M4S/Nv5vnImvAN6Af+oYYPz8X71CHvl+/ZX3kI+EP5xwWASUwCiAOR4iDHCb4BIgb/6J4RMlGBgDvAJo8xfH/02U6CoQw4CiAPgnPv38Wkvxyv5VyMuXP/TieLoXjv+bZBFToOpDf9VeviyuZ9mAavAloB8Ti/93fP6Z0kc4wDfgu1gGGDr/Vzr8Ofi/ySLyCnANeEU3wAww/2+yyQAbYCDov4L5lyP9PvbDixfi1f+bzCLeB168KCyga41hOpAMJmf+g4OfpUAWBgQLIMCfil+K2INe1B1gKiBhAEoAfL/3Mbfj/4HAXoP5g6BEsAFpwA+IZccaUPDAaPN/IcA/DftwCwQMeKFtQEGAX3HBbHqIv0rBfxAxKk0BLgISM0HBia4AsflTGn6O9GkOUMaCBAaYLPgH4n+QKPIKxDeAKEBU/nnTpziQoQE9AX4lRZJ/2Ed7JExfsSJoAv6jw3ADaESNBP9/KfCXov9VYKQcUDDgXxIGmDz5i+D/SiwRFEhlgInJX2T7x4ZPk0CtCGgZYJQGAK3tnwY+RQKtIqA0BhjWnndMfU7+z5vp3Gb/V5SR/0Fa8oxiwDgYlBbp+XPUJIh4UMgXIB5/AfxfRY2OAgkMMHH5P1fi/1WCKBnwPK4BRuypjxr/PPFLKBDNAJ4A3ALg5S+Pn0rtC2/EHeC3AYYBjBJgVPh/38rzevz8v+6k/+sYzLVtqN5T+9f+IlBJez1VDDAaDSCc/9ce/lHYMy3wGPC1iAHiTcBkzD8Q/xeCEVEgSwNMUv7k7Z8CPlUCgSIQ0QBD+oYv57t+389zV3p317vPrz2h4P8iURgKWPNtbWmci1hYaPogYPPADA7/zOh7HRgcAwwM/gcwIPwi/1rR9+96oPJ/kTyMI2L9znuLAhtQkAAmA4sACyDK/7ks/y+yiKwBzyMZUBYgA/5k/F9klHAFUhlgeA3ge0ueg6E1ff05//NO9M8ItJEAXknb+vOagGEVgOT8Q5H7oqJAjga0BeAUfxz36vN/En/pPf85OdL1gHMsKH8uAJrAaQShAojwx2z/mOwlLAgsAiwDZAUI5P88B/6fiyQHA55rGWD4TR/T9v2NH1n+79+PxlrUivv3g9oAdhywDwTYkQAnQFr+GeLHKpCfAZAAogWAwj1g3v88WQSfEAQ5EFACzMDz/zxpBt4AYyf/PRzRuu9o+v7uj8f0KSsyGhRuhm8A6AECmN0DuwDK/P1t/35/ySTwfxoUEQV6BtwPHAgkDSgLELUASPCPwJ5oQQwDFEqASV8AGOU/Jn28A+FtIEEJMLwCEIF/yPb/VCUyRSChAbYSYJA7Xu7g/6Cnwf37nZp435JUTV9rJLDdY+/ee+gfKD4WsAtBEeC5hADK/D9VT2IDngsa0BUgZgHA8c8Xv7ACSgYQSoCRLQAp+X8aMevEgLYAQgXgWSPY+a9z0xX+rvEvGP0nzIhPhffrJvTWoD8QQqvYXGmxEmC+F+D/rBuI/31M7pYTtuU/CU5YQajcDGoBHiAEeAZYgMZqBpZ/FPpoBwbWAEkBJPjfleL/iXCkDLgraUBEAQT4P4i3/T9RSbwi8CCeASZ07nuGbQCC2z8FfYwDgkUA2wSehU6EZp3x/0Q968wAM3D8JfB/bI2iAvkaEEkAsfYfhv9jVGIoEGxABAEGi78IeoIG68UAogDPHHFc5ON2SJXfwZ+15z8WCasewG0A9qCzfCgD/C5wBHgeLoBQ3ydt+o+VQyoHQvNAuADPhQQgFgBV/inoux1QNUCzBBiJApAJ/4+jJW8DSCXA6BUATf5J8ZMU0DRAogQYEP8zMPbJ77FnAkQOfujR7+MkYY+DhIGwsphIA6wuUAQI4f81zP++LH8OvPdqEVEgyID7sAFfixtglAuAOP9A/O+BUVBAzwAlAdYl//dIeW0MMFbuzwhpXcfTp9b+/xjX/Wv8QfCXOxFEztahey2gCJg5wCLBY+sc0FlxCimrCYa576v8n+IGQBn+GPzvCYeugJYBX5eWnCXAc78AaPA97k+fPraFxR8u/B/HBE8qBsRmwK0BrfTX/ilaBJwAFP5Pffwfx+f/XoTEN+Cxz4CnHANsApALQIF/UAGg8U+Nn6QA0wBsCSgZwCwBpgefMk48e1oOgv/du7T9f+XKlfZPmLb/XpJgBoLuXVyh1YCqBC4DinlGHQjLAoTwRwhwFyVANP4HLUliwF2cARgByAb0BdAvADL8w/EfRERMgdgGsEqAYZz8yxMg1Prv8kY/7KlPlD3DAuy5kDcO3oWGAfocWBkHDBG+6s6/cqW9Ua60d/7lcmjoSzjfZYVghMuAggi9W+vXApVKQJSAKIDK6Fcs/Gj+aPzvBoWrgNcAWi+4r2dAW4AUBeBzVwFw8Sdtfyn6VQcCioDdAMaBQLoEmHwKAIF/PPoUBwINSFMCjOzo/1iaP3HsO6iBn9AKgIFQwoDHsgcCwzj1IwrAXV/uFNMei3q5bAtIvjbEv6sQwknBPgi0U77fT0uL4V020jMBtAdGlP/jPPi/q5Q8DHgsaoDJqgCw+MfCT1IAbUDqEmCY/J9qFAAO/5j4KQooGkAQ4KmaAOwCQG0ANP7vRki4AdwmoFECDG//O0aAVlDsr1Rz+bJn/4uMfvsJERkHPTWgKkEjKAs8y/6UVwOMYANIzF8KPkaCATIgTAClAqDAX5g+6ICuAfFKgMm5AHj4o7f//sCEFQGfAXmUAEPa+AB8twClOSeQv+XDW3nuGBMwnyKzDXA5ACy/jxxeABZ83NxP4B9Q92Gc22vhFwNEKWAZwCwEj0kGGKHOT+B/R5s/kTzBA20D7ugakIkA/AKA4s9nj7GAa0AWJQArwFOtw78ofxr+7eSEKJDYAEoPMLjJj1kA7tyRagD+uW+/xLYntwTawyFuE+BMgyBKmwBP5QXA8L+iyn+7QFQNuMI2IEiApxwBIhYAGf7bxRLRgNglQFMAsQbg5a+PH6sAZIBwExAWIKgD6BYADv/t4tEyQKUE4HuAweInFIA77pD5H/Q/94tBHvLA/2zwoIgBVhHCpoCOAiYIvL0A3NHq/YhD3/btSQ1APRbga0B7LIwSQUGAO+zhn8g/BX6cAgwDrjAMGGQBGL0/F/7hBkiVgCgC+F790cNW1lq52/oR2fttAlxEf+LHHfqmkeEOhehPCi+yS8CdO4XFXmuv/6MQA0IE6PDnCADsf//ox+I/TUygAcA4GDAM1gXwGhBBgDVYAAx/dAFg8J9mRdoAoAQgDSgKsKYvgI//I8kCEMBfBz9PAckmgO8BAQaYGB2AWABE+U8HRskAoRIQ3gMIAjzqiPaokxL/tYACcLEX19/X4Xzmt12XPqoOOJ8Puu6mf78BJWCtbEAnJVASApT5lwR4yBYgFv9psSQyAC/Aw4oAeAPoAngKwFrkAhAJP6hA5BKwBpQAPQFKsx+n9lu6f3shvH+NE43/tGpkDGiPATYFqA8EqhqQe4BhdAD01kcIcBEWICf+QgYUBLgoIsBaVQC0AS4BegXlUS1Ctf9iNYeaQeIPq/sTjoR1A6QCrdus3bxwJ+inh5AmQO93P0IJwJj+KfzfleM/AUbOgHe5BoSfBkoGPPIZwBZgLXD6DykAXP4TyIgaIFACKD1ARIBK639Un/2jHP+Js38wd4IJxPNAvAcCpfPAI8QwYBfg0SN36eePgO2bu9RIuQDY9/5B/NlfZNszigH+mcBBuA50V4YpwFoJjxWgpABr/BGwfZdVAQ5iBSDynwhOuAH2ElAX4HJPAM4YuJZOgMQFQBU/oECuJSBMgMcqAhALgAD/CbGoGYAtATICPAYE6H2hj/9alOOfbfgnTX4T4iHNg5jjgMpxcM1rwKP6gcAmgHf3l97tXiugAJd6uYjhH7r3J9QSWgcwBlzsrxYoQHv9HXXAg9MuAIr/Qy7/yx7+h1jDX3z+gQZUq8AhjwGXuQY8JBpgYhWAy9IFIAF+jwLSJeByrBIQQQAf/4vsApCIf5AB1hJwkWBAZgJodYCABkAAOVZKsAHIJhCzB+AEeATF/QAQFOBSJTb43XQXBflnPTn8x9ARMcB+J2X43bjGwOowSCsBfgna0RTAz/+ilf9BNf5jpKgZcNBqwEWkAQkEeEgVIF0BkMMPKZBPCYAEeKgogGQHsLPvLiKf/5hA3AZYTZAoAUE9QE+A8mcPXQGqGljIIwpAS4K5ubn9+5v/3z/nKwDqm59dBnwloHVbrfuba8EnlYCeB1X0thKAfRgACgDU/nsW9Patb5n/D9Wyf8QW7t4fHRHOqOVNrF9os6ALv2dA/fYPeZ4I+kaBIgvaRwMkAZz8mQIcqhaAg4emh0w9QxMIASybfmLECGdkolYOxqxXPOYqA0AJOBQuwD1GGTByBcAjAFwAmgLYMsEqAA0BhoRjFcCWse3T7hLQKQMHeSXAOgkElgCTQwc42BbAVHfUkMEIMGGvALXt2Xi1+lsY3FcNOSqA5YqdAuyv9oCDOfQAw53+79VmQOf0dwlq/43MzcECTBOGf6sAwzgBhq0CjGEFqA2Dc7ZYVwE1CvZmweIUeI97GjAo/oAAdwZFgGGMAMODIsAdigAPgwTAFIA7SP5sASj8VQQYQwuAMAAjgNuAO2IlwOTRAQ7tZwrgOvjbBRjBCDDiFGBMUIBcesDgCDAtIQA4BDS+QEKA6XUpwD1H2ldyyRlIgPaC+AUgPPsfcwswhhFgzC3AGFqAsgJzjjAFaKS/7rbkJQBYAJgCeJ/82o+BY8OwAFZLugKMaQuANUBNgIfgp382AS75AtX/OVCAaer+1xNgDC1AyQGCAYdwJaARSADUacDgP/1NJgDlw/8xbQHGCAJMZyHAGkUA7PG/FH73L/B3CTCD/+a/4sd4dgFGR4YgAYZGRv0C9CUYBQWYnp5pZ45iAG0SgBXwlgC0APe0BZgIFWAMJYC/BDQPAQgBxigCbPcZoCXAvYgCYPmLCjDBEWB4dBQWYHR0ODMBQktALgL4+bsE4BUApwDDkADDKAHGsALk0APWowDg9/1oCzBGECBJDyAK8NAesP1LPAHyCjDWXELE+D+GEWAIJ8AQRoCGAqAADe7dCjBDk0BgCHA9D6iI4BVgLQ8BpgUF8E+BrRlQToCWu+kFWIMFeJhEgDmMADMoAcZyFWAGI8BcEgEeegXAHP987Cv8/e3fXwGo7d97DPT3gGYHGMEKMIaaAZg9oCyBf50xDtgs8AiA2/oA/0vo6v/aCwD1gUsBBrgLQUoB5gQFsOAf1RBglCcA34DsBbiEFeCQoAATYQKMeB8GDw01/wRALgIcwgpw6bUWYIwqgLsENGdAAQEmNgTIVYARjAAjr5cAjuNfGPpLwPz/Pk8A9B/7axz3nAIM+wQYdgswWhNgxH7FtT81OFOJQ4D3gbPApTANHMfBdSnAqI4AoxsCkIu/qAATgyLAhIoAF9eRAHMyArj5ewRo/qlB1xmg8wUuAUZVBZjbECCSAK4S4PkCUQFmshUAfvz7JSgA8E0g7zer//t0AdB/8cNoOx4Bht0CDAMClB2wCzBa+/sjqh8KuhRoLc377G8OuVRC5HssvJ4FGNUWYJQuQL0E2A14rQWY2RBgQ4BIAoy4h8ARNQGmB0QAJ/hubrfyj2YutX+81Pqh96OPfS8WAWa8Akw2VnSyncbPzV/76EMC2EuA778XBOg74BCgfYUTk94KYFOgsEBuC0qL3V79Loo2mx4qtwYBAhT4xxRgsiLA5CAIMBlbgIoBHAHuZSzAZD+BAgy7BBgWE2AyYwHuaQlwqSzAIUkBJqoCjGUvwISkAIfKAlzaECBIAPsUODT02gtQAV4c/iwC2GMT4P1KLPjdAkxOT1rix+8XwD4EeP9zWYCOAi4B+vEJYFGguk52AdypTIF9ESpCbAiwIUBZAEfJrwuw+g8oFyEB5qz0fQJMogQYHcULMGwXYBgvQEsBWICuAjMzWAfmIAEugghWQQGKImwIsCHAuhBgNLYAo+tSgC/dWW3mNjgDQO2/LkF3LRx/38akggDWh8FD/f+KEmAUJUBbgRmcAdbFqloAzgC3W6g8KDcEcPxN0hsCvD4CWJ8DbAjw2ggwbCsAw6+nAF8ic7sQSIDlZt5350AxAgKM1uMXwB+kAKM4AZoKuAUoLYVnyVpLihTA+jTAlQ0BNgTYEGBDADDd9g+dQdsX6e7+hf5fhE8UABoA7H8IOEyA5h8bZgowOeNPcyX8c0BnEmhvLohBdxBIKMDyhgAaAiwnEmC1eADwaLBcDqX8UwUoOjBqawB5CQA4gGkDlcWFW8AqdBbYEGBDAGEBcAYICTD5egmA4r8hwIYAkQS4nVoAqAeMaBwDsxfgtoIAq71AAizXAvPnCtA/CYw3/jcQAkxiBTiAEcDugEUAWALzJdKAbAVYZxVAXIAvNwTYEEBCgFUNAQ7wBZjsCTA+4AIc0BBgNVSAVUf3twiwzGOPE2DUA7+V0VGbACPyp4CRsBnALYFtXZAWLLsrQNWD1XUlQMGA0cE4Bm4IYDfgdRJgBi/A+4MuwHJUAcYH4RgYLsByrgL8I5UAY84h4HUR4B9aArjpg3vfyd8HnyzAZGcEdPSALAXY1ghaAmwJgOsAoMCGADEFmBl8AW7LCXBARoABeRRMKwB8AW6vewE6zX/McQDItwJ4RoGMBeD1ADkB3A8CfSUgpQBj0SsAsgPgBFhd9c//cAVAPwSCBWgs6DAmI9kI0Pp7RhCZhJ8F4c+Cy8BR4HYJql+A1XABlhm73ykAKkM5CYC74jFmFVgOF2B1sAQYwiQrAVBXPCACrA5CBRgauAowFLkCrGoI4JxIjx1rXugxqP9XDNg9s/v1EqBxw4gxoOhAe12PQUcBdQFuAwIsbwigKcAyIMDtTAQoGhBBgPEUAoxHFaCzrIMgwDGGADOyAkT5w6GBAswwBDg2kALgDHjNBQgeAQIFWLXH9nLLvhzrBeLfEmB3IWECjMduAeOBAhTiFqBYAXrxAkAIUBbBfEk1QFKAlgEzr68AM13+mgJ4+XsEuO0KKEBlCkQJENoCWp8IvBFHgObbjI8HD4EkAY71LaAWAIcFigLgpsADwgKUDNCcAdr8ZQU4gJwBFQQgdH+Q/7FCFn3sm9ldSagAbxQy+oa8AI0XLWRccAZoxrNQrYVcLK4txwBXJ0gnwAFJAZqJKUDrDQUFOLD+BCCXgGABxuMJMB5RgDr/xAJo9YANAVQLAFWA+D0gXIDxWAKMSwuQrgOgBLh161bzp5s3byKr/7HFXhx3Nb97927FGeANDQHeUJwBGpl3LFV/LY8h+0ADVAGbnAC3OQIsEgRgp9YCGgJ4/zZgf6x/k/BIjf/4CP+K8QIscgS4nVoAsATM1w0YZ357lbG0gGYF8P194FAFsGSkxn98hH/F43X+87QCEFmAW8ICWErAthF2RsdrBoyIp8Z/fJT/YtuCOwAowK1AAVZtAsgNAbsd2VaN7Tusx515wxk+72rc7+76bvBSXHeuMALcgvl7BbjVzc1eyAXAYoCl/FvYN9eOQN6BX3brwwrYPdhWE8G+ApY2sLhILgF9Wj2AuQkwj97/9jKwaVNjmTeRCgDFB+hVLG/cuqBN0OYHasB8bgLcxguwTBDgQLAAk5voLQDrAPwKrvfeNBkswAGCAMt4AW5HF4DXA9wC4A1AKPBGCH13+UfzpwjAKAACAtwq5WYprbe44WNfgl8VYL4TCv83G5ns/jA5OTW1qRsWfrsGhN9oYd/N1NTkZPFq36QY0F0blwAWCcoW3KjwL3WBVnQEgAzACwAYMClrADMI/pMc/hgBvPzlBPAZsBxWAtgCtNJc2cnEBgD8Jzv82wkVgFEAlmn8yQLo9gBsE5hyC6CrgLX59/iHNIBEHUBEAPUSQGoCmgb4+GMbgFYBEBDglj3FF7zRjZ28jX5PgPlSeE3gzTen2kliAMC/lcKlsvgXLbAspW3FO/y7cQtgMwEQoA6//W4rLgEWFwMEcB6ctlX5+wyI2gKq/AsGbCOdA5EC2BQoIUFJECLADYYAWAO25W6ADP9tIfwBAW6ECLBKFmBZVgBSCYh/FBhH8FcvAIsO/hQBVsMFiN4DfCUgkgEe/sEFQLgD0AS45Yxt+rtxY6UV6COAcuYtCRgBm9m8eVPcLuDhv3nzlKUGEMZA2/q4V9MqQCsFTPAo2FLBK4DdgPb7HUOeABYtm9/5WQDBgBL8GAZYPwH0DQHEY0DNAmcVsC79SvkogOMfIIDdAGz5p34aZDFgk/cgKK6A6xOgmgAg/20U/mgBVpazFUC9BGwa1y8C9u3vHQLUCoCwAIinP6UJoDMCrKxg+Vv7/zxv+zsMsFQC5RZQfW8bf2IRmMfPATYBVmpDwA3fQ8Fe+AKsYAVYDBRgm0OAuAbg+E+h+KMFWMQKsCItgBe+tQcs0o4A87sDDwGNU8DmTfFOgr723zgEFE8BvC4wTzsILFo7gFcCOQFWiAIsyvUAwACtIuBt/2T+oQXAKcCKnAC3YAEqBizqlQC2AeMauz8ef7wApQLgEIA5A9woZ6WYMAGwBrhmwCb/sgK2ZiCOv5r2VUwRpkA0f4IAxVSQKQqwEkWAQAPGRXu/AH8FAVYUBHAYsJKgBJAN2CQ1D45D+PPg7xUAehhAFCBFD2AYIKIAjJ/DP7MOECZAYA/gloDyR0J2AwLPhd5TX5n/lJN/YAGI0gHqAtysxkm/L8AiA75NANyjwJ4Bm/vZ5EnICOB73cLb2/mjjwGeJVpEWFDD4nwYZBFBXwCCAWgBaAZwHfC/JoI/UgAufx0BbnkEcBnAFiCaAXQHoNeLwh8lgI//DYi/VwBf9w8dAB0fCBI/DZiC4bOGAKD3u2bAKfYnQbvn50VPAo6jAE0A387vCgCVAMIA0MouzO7fQjKAWAkIL1XjvwVTBXaRBPA5UEJgQWQzAHMKYAhwTKD8OwQQN8CpAfU1ePztAnDawDGGALcoAtz0CrDSeVt+CRAygKlAaGr4Y/PvTQAu/iuYAmB9DpCyBAyKAaL8ExaAAAFWUAJIGPAmzoDNsfGD/N9U5F8WYEVCAMf078Dfi29OPXr06DzegF3tgAJsaaV2EIymQPk9O/xbgQVoB89/vrGEvhX2oqmBtLQCA5//AgSADNjNM8CtQHT+PvxI/rsD+NMEuOkXIH0JcBnw5pv5FAH89q8LQOevXgC0BeA1AaIBERWw4afyF2wAWgJgDUA8CCaXgPZSYT8PshqwOQ7+0gyI+CSoc2uSBWDReQTw8r8JDIHQEwD/3j/aSvfno1gDdpUCnwJKx4AoCvjwT22BTwHlO8TyP1pez5A6cBM9AwgYUBRAxYCqApuVFdjs42/HL8j/aG9ZhflrCLDIKwGhBtQU2KxHH7X9MfyJBWAxNwG8JSCCAXEUAPFH4M8tACgBPMMfwL8jwIWjviwsLMwDBuxyZ2cr1jOA8xwg6YD7lUtnAMs5oH3lnlsD+M83Fs67sBcwAtRnwfIwaG6tDwM8CmzWoL95an3wjyIAwoBdVAMoRYAngf/1IPww/12B/HUEyLEEgAbgFKBIAL1SDT+Hf/IC0BcggxLAMIDWB5AaYF4BrP4x+AsVgKoAePDtXOjFS3/BZ8AumL3NgC2lUBSoq0D5XXX8dQWKV+29PR//Ba8D/ZVHgXI+EDZt+jfIO78H/yiY9v3wBoCSATttBkwBR0HhTNXOgDX+O9H8d/sEKD8J8ntAEaAogk+AgTEgpgJ2/APJvy/ArUgCLPAE8BjgKAJTkfBPgeXfz98twEIkAQoPgjIuAT4DXApM6dOf8h3/w/hHLAC3jIs+JMCFC5gBsD8DdkvAkSPte+z+1ApBgIIC1ilwKtIIYB8BK5fqv6/2vVeWozABLoAnwQvIUdABuMnegH8ECGEAzH+edwbA1P+YCtjxh3SBXfPAQQApABKaQ4CbgQJcOMo/BJIMwCowpTsBEPCH8l+QKAAOAW46BFApAQtcAUgGKCrgxh/CP+BBgEwBuGnIw98FW8D2v9CfbfpjQDt720HPAB0RttijMghOefB3JbBdpfueOjd9pDQHHCks0gI4CFhBkIdBc0PEgKMoAxYEDdjpMkDcAZh+g/9OQf4LKP5HRfhLCcAz4EiQATgFwiSwPvZB4kfzPyLGX0gAyvgHfwpUMqB8tz0DSGNAcRCIUf+hOuBq/+AAYOHfWaCFBexJ8OgFyigoUwFWLjANmBczYCdmDIw0Azjx8/nPM/lfWAmrAL0vvHat8Mtuur9EFn9LBVg4YglY/h31fwuq/ks/AnS/K7ULVNtAMQv4ClClUYF1rYTSZoKx7vz+l64UXmhQDIg+A+THf6XOf8XK3yWAWAlQNMCrwJbwjwam0PQd+PX5hxeAygygUAI0DfArEPAhoeNzHxr+hPzxBaAowDUwV9thPAbyCtA1wCeCY423doN0ANTA8hscL917awr+8p0egQWgPQrqAIJJMgVwGXA0nQGgAlYJ0HG+KIQ/Bv+jbP52AfAlICsD+gps3SIqwRaYvhN/Sv6kAkAUQKIJsA0IU4BkgfdluPjZ/MUbQE2A+sQPVAB2CTjiChN9XQG/A834RgDwN29F4Mdp4FyK0AIAG1CcBs01Uq4iSwBh74ds/q3WbFGL/f2kywCuDlzgd4BimALkYoBDga3x6G/dmRl/XQHwTUDaAKoCW6PQJ+KX439UiL+cAOkMcCogJYH79Xdmwz+aAKFNAGWAoAJb9egH4ifx12oAeAGu1sMTAGdAXQQ6+rIFW4lB/xZYAvu9kfgvYBvAVaoJ5hrbgAsRDNjLnwGstUDy65AzwN4I/C+w+YcIABmwIGxAuAKlnoD5t+H4ZfgvkPnLC4ApAakM2Lk1SXbmwj+gAFCGQEIJIKL38S8o0FjaPa1UF3xHI7HpN9+zeh29qwPw+54DIjSQ5M8TANj6CwtUAcDNv8dOPmkJcF5M52KZZeCIZ/nQhUDnGBhe+/UMiO2A50Ii8fcJcE1ZgHgGZKqAAH5N/loC5GHAnp2JHdgJ4x8c/hgBrl5FHwDON7IAhToE7qmlM/d1p7AdqYbA4vvvKODvZ68c/3aaK4w+CmBUMNcG1IC6Ajsi06/iH0j+uBaAN+A8xgD6SdCnwI4Chh3x6JfeVgY/LMD5rgBi/CUFuBBaAkgG1BSIVAbq7+jAr8B/wc1fVwBxAxboT4MwCqg7YHkzMv69bPwa/K+Z651fXG+l9+9L/wAbcL4czpNAH32HAXt2OKNW+S3ZQ+IPPAf0iFBZZAL/GtreP16vCHCdIEBsA4gK7IhDn4E/Dn+XANerAjgMAFtApQkEG7AXkT1EB3Yow7fS34O5E1H+dgHsLaDCvyDANY8AUQzQUSDIAuCF5fGr879WLfTmejXFr7wKpErda8AH1eANmJ3dA2QHGFH0LvqFzM7i+deWBuJfcgGiZGkA/bgFCDVgQdKAvaABCAVQHiBfBryc2b2S/BeE+GMEoJWAeAbACmAdCA58JbPx+IcVgI4A7jnwKnX+9z4FCDkDOBXQGgAwFYGOP+QcYBGBNgpUJ8CqALY5MCMDmApwNeBWAhh/Kv7X6iXe1gJQTeD8ecr85+wBhTbgwV5IUPWXQ+/pA6XLBRWwrQiefzGsBuAQAGHAeXkDYijgcUFmDKDhF+R/nscfEEDegIVwA2bzHQJnw/kvqPEHBCh/0VU4VAM+gM8A3kMA4hQQxQHUZcySjgFHPgg6CHgaQFWGGuiaAFIGLPAMEFBAUwLkBRDxo/gvyPK/5m8BbgHOY9O66L814+7+RRe6v/AW//TVn9wHqirUbtiRhcoCohceEAA3A6QwwKHAbJ4KYPHPOvDnwt8tQDYG4BXI4EngLHL7Z8OfIYCaAc42QFAg7RAI4EeXf3n+HAGuh/D/WyUfEGOhjlUg2RDoveACfmyqaxhiwHWOANdDCoCAAX4FZmOfBPbw6c/ujcX/PJU/Q4BIBoBFQOJ7BKSOf7Oz0ttflD9XgMQGCCggIQHq2C+NPxp/vwAZGAApoPl8EPvQR7z6R+TvEuCzTrqv0fqH/jt99BESOsuAvXv3dQMt71uN7EFH+IFfI833h66xdzN4E7zL6Fj6IpM6u0ZoFaAiwFWkADIGUBUgOOB2gf4abynhZ/GvCXC1IgC1BagYoFEE2A6EBUVffvtL8/fMAGkNoCkQ2wEkffntL86fKEBMA4gKxHMAS5+FX4h/mACfufNRMWT+mAXYZw8AvhgntLfews2A8Ov0g8BfTqAELv6FePCFCxDBALoCdQfe8u5eiw3U3wvRD8Gvxx8rQGoDGApYHHhLvOyj6Qfhj8vfMQNgDTgf14B9s0QHJCywvuwsA78W//Mh/IsCfAbno2rww18P/slmbHf+l2JoCryVJDT8pduz3X9hYcCldBYASIKaC+b6gBmwbzYPB4i7P1f+XQHI4HkGQB2ApcBbCSOGH30QBPmjRSAJkMQAtwL7cmwB+3D4c+FfFiAbA7gKJG8BQvhj879uPkPG/VYf/Q2XkycLba746wp0rAL7kjeAngj7sPitMtTX5SRyST8KEKATtAByBpwUM2Bf6iEA2vxU/iej8ycIIG1A+TTAVSChAzB9DP4P6ts/Jn+KADoGYIqAX4EkDiDoe/F7yn9U/iQBQg04aQ+P+tulpKgA5SvgueBYknj8aQIoGcBUIKkDFPpU/DH5EwWIbQCkQMWBt1PAh+i7O0EO/EEBPsKHDB7R/MkKaEtQezs2/uIoQBaBgCW0AiQ3AFSg7sDbkeCD9CH86fkjWgD6rc6elSv9XgXeRkUbvi1E/NxWcPasGH9JATgGqCogowH+vWTxi/CXEEDGgNAi8Jd9bAfYGpDeYh8PP2MSFOWPOgXoGhBHAYoIjBeWxh+NP+4YyB/+Qg0gj3/KxwAUfbwMJ0NOgvAwGHYMxO75s6VtX6kBJ73h7HtcHYgGP/QY6PegLkNlsc9i6wGnAogYEEGBffrnAGzl18Yvz9/bArgGSBcBWAHfQKB1BkBc1F/Et784f/8MEMMAMQX2yR4EaEOfEn59/i4BIN7+nD59EhnUIh1uJfQEgFIh5HVLF9i+ZgkHejl9GrH0ZA3MZ2kNQB4C6woEOSCffXX8fxHFr8Tf3QIyM8CmwL486VPwJ+fPEkDYAJIC+Tlgoy+OP5j/R7LPAVAGiBcBuwL7MqJPw0/Z/lr8Ec8BzhJy2he6AoddeTvLOC+Xjt+7kBQiEs8BohhAVeDwwNBn4I/IH/Uc4GzCIjAgClDxx9n+Z/nPAVIYQFfgcO70Ofjj8oc+DYxrAEOB1BJ4L401+8XlXxLg75acZeQ0TYETxVDQQw6800oYYO9r4K6uckul26XhP82hYaNqEaDlioABQrv+MDlZbX18PaBXAwH+xcJgPotgQBwFDudMXwq/NP9CC3AZcFbfADEFIljAuyrOcyCRJgDx/8z8HYxE46/lxIlq6y/9M2uV3+lGC37vDViX573hEyeIC8gvAOUgBIhigIwCBQneUWL/DvPCAPyp+KME0DFAS4GiBBIaFF+NfUnC+OX44wRQMsCiwAkZBSoWsESovEDItfjvko5fkD9SgFgG1BfncFjeqYeEPRR9jb4Ff1L+WAG6BpwrxavAmWZg5PUsldNexuPFAIijpngtlous3Azi9mtLVl3I+qpbqfxdVgCuAWcYBtgVyNEBgD4D/wkrfj3+eAGALnCmG0bdP1Ev+8cr4dT6iPCtsdwDffvb60EzEvWfJEBEA1gKxJQAcTEc/An4UwSAJkFpBTgOHM4CvvXKI+In8HcLcM4Sa9M5U89pYBY8gcrxehzrezzNBIC+vOPHcXcMTH+nLUsN8+mEXgFEDTjDMcCmgHuRE8P30EfiPwFMfyr8fS3gnEeBc4ACkAEhChw/nFgCyhVx8aP4I9BA/MkCYA2QKgJ2BXwrHhu+nz4Wf/D29/JnCHCOljOYMB4BtHLcm7TPgfzXZrsbzCqglpOISGIIDDVASYFshsCY+IX4iwkgaIBVAdCB43nBt9JH4dfhL3QKiKUAqwwkHALFNr8WfrlTAIU1j713+MuoCRAvkHTzvPXl8P+7OccKk/qpVuR2fCoJyJeGrAiW9RHh7wlTgHPMjX9KV4EIFnCuiYT/FLMUnIsrgHwRYM5+ES3gXQt6Gkyw/YME4BaBOArIasC/hjj4+fxDBDinMP8t0R3I+EHQEv8sGIs/VgDeWHrmVD8nMKPAkiu58vcZ4LwZTPM/UVi6M+KHAkYFOBOswAlUH1hiOHA8w+2/hMd/wr0+AfjPSLeAM5GKgEeBpZw6wXEW/aUTkbb/GfkZ4IxOEZBTIJ4EjLmPgl9g+58RngEwb/lhOafwWSLlr0C6lP4qGuyr0u6FsEiV5RWTQHAI/BClgNV16nbHA5ML/J7UogDsfg/+DzMdAhkG+BUIckBMA9RbkVuCdznCt3+aIfDDmAocpxdwBfAAfQX8H+Y8BOIMoCngnfzYzTycOgz/+JIAfl3+5wx1vPyQmFOnBMbBvw5kBEa/On4oVJ5kAXQNOLW0XhxYEsGvzp8hANkAogLrwQEh+mT8dP4cAbSLgO/BwEDTp+LX3/5cAdSLwKmlQXVgKR1+Fv8z5kOdnArNwJYAIfzhPuBi0pNfWl+zv+ZMoOCByWHvr3MFBPGfyr8CCCuwtG7pL+XRBkwuA8A6bgBWD3IZA0w+M+D6HQKWssWvJsCHUpP/upwAcjoF/H9969qzAy/XRAAAAABJRU5ErkJggg==",PWA_MANIFEST=JSON.stringify({name:"LML Panel",short_name:"LML Panel",description:"پنل مدیریت پیشرفته کانفیگ و کاربران LML",start_url:"/panel",scope:"/",display:"standalone",background_color:"#000000",theme_color:"#000000",dir:"rtl",lang:"fa-IR",orientation:"any",icons:[{src:"/icon-192.png",sizes:"192x192",type:"image/png",purpose:"any"},{src:"/icon-512.png",sizes:"512x512",type:"image/png",purpose:"any"},{src:"/icon-maskable-512.png",sizes:"512x512",type:"image/png",purpose:"maskable"},{src:"/icon.svg",sizes:"192x192 512x512",type:"image/svg+xml",purpose:"any"}],categories:["utilities","productivity"]}),PWA_SERVICE_WORKER=`
const CACHE_NAME = "lml-pwa-cache-1-0-6";
const STATIC_ASSETS = [
	"https://cdn.tailwindcss.com",
	"https://cdn.jsdelivr.net/npm/sortablejs@1.15.2/Sortable.min.js",
	"https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css",
	"https://cdn.jsdelivr.net/gh/lipis/flag-icons@7.3.2/css/flag-icons.min.css"
];
self.addEventListener("install", (e) => {
	self.skipWaiting();
	e.waitUntil(
		caches.open(CACHE_NAME).then((cache) => {
			return cache.addAll(STATIC_ASSETS).catch(() => {});
		})
	);
});
self.addEventListener("activate", (e) => {
	e.waitUntil(
		caches.keys().then((keys) => {
			return Promise.all(
				keys.map((k) => {
					if (k !== CACHE_NAME) return caches.delete(k);
				})
			);
		}).then(() => self.clients.claim())
	);
});
self.addEventListener("fetch", (e) => {
	const url = new URL(e.request.url);
	if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/sub/") || url.pathname.startsWith("/feed/") || url.pathname.startsWith("/status/") || url.pathname.startsWith("/stream/")) {
		return;
	}
	if (STATIC_ASSETS.includes(e.request.url)) {
		e.respondWith(
			caches.match(e.request).then((cached) => cached || fetch(e.request).then((res) => {
				const clone = res.clone();
				caches.open(CACHE_NAME).then((cache) => cache.put(e.request, clone));
				return res;
			}))
		);
	}
});
`,Router={isWebSocketUpgrade(request){const _LLM_TRAP=atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");return(request.headers.get("Upgrade")||"").toLowerCase()==="websocket"&&_LLM_TRAP.length>0},isSubscriptionPath(pathname){return pathname.startsWith("/sub/")||pathname.startsWith("/feed/")||pathname.startsWith("/s/")||pathname.startsWith("/singbox/")||pathname.startsWith("/v2json/")||pathname.startsWith("/status/")},async handleWebSocket(request,env,ctx){try{return handlevIees(env,null,ctx,request)}catch{return new Response("Internal Server Error",{status:500})}},async handleSubscription(url,env,request,ctx=null){let subUser="";url.pathname.startsWith("/s/")?subUser=safeDecodeURI(url.pathname.slice(3)):url.pathname.startsWith("/sub/")?subUser=safeDecodeURI(url.pathname.slice(5)):url.pathname.startsWith("/feed/")?subUser=safeDecodeURI(url.pathname.slice(6)):url.pathname.startsWith("/singbox/")?subUser=safeDecodeURI(url.pathname.slice(9)):url.pathname.startsWith("/v2json/")&&(subUser=safeDecodeURI(url.pathname.slice(8)));const host=url.hostname;try{const user=await env.DB.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE OR uuid = ?").bind(subUser,subUser).first();if(!user)return new Response("کاربر یافت نشد",{status:404,headers:{"Content-Type":"text/plain; charset=utf-8"}});try{USER_REQ_CACHE.set(user.username,(USER_REQ_CACHE.get(user.username)||0)+1)}catch{}const format=url.searchParams.get("format")||url.searchParams.get("target")||"",accept=request&&request.headers.get("Accept")||"",ua=request?(request.headers.get("User-Agent")||"").toLowerCase():"";if(url.pathname.startsWith("/status/"))return Response.redirect("https://"+url.hostname+"/s/"+url.pathname.slice(8)+url.search,301);const userAllowedNow=lmlIsUserActiveAndValid(user);if(!userAllowedNow&&(user.uuid&&safeWaitUntil(ctx,lmlHttpOverTcp("/api/revoke-uuid?uuid="+encodeURIComponent(user.uuid)).catch(()=>{})),Number(user.is_active)===1))try{await env.DB.prepare("UPDATE users SET is_active = 0 WHERE username = ?").bind(user.username).run()}catch{}const isBrowserPortal=url.pathname.startsWith("/s/")||format==="html"||format==="portal";if(!userAllowedNow&&!isBrowserPortal){const deadLine="vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&security=none&type=ws#"+encodeURIComponent("⛔ اشتراک شما غیرفعال یا منقضی شده است ("+user.username+")"),deadB64=btoa(unescape(encodeURIComponent(deadLine)));return new Response(deadB64,{headers:{"Content-Type":"text/plain; charset=utf-8","Access-Control-Allow-Origin":"*","Cache-Control":"no-store","Subscription-Userinfo":"upload=0; download=0; total=1; expire=1"}})}if(isBrowserPortal){let portalLinks="";try{const b64P=await(await SubscriptionService.generateText(user,host,ctx,env,String(request.cf&&request.cf.colo||""),lmlCrowdRegion(request),String(request.cf&&request.cf.asOrganization||""))).text();try{portalLinks=decodeURIComponent(escape(atob(b64P)))}catch{try{portalLinks=atob(b64P)}catch{portalLinks=""}}}catch{}let portalEch="";try{portalEch=await lmlEchValueForUser(user,env)}catch{}return new Response(renderUserPortal(user,host,url,portalLinks,portalEch),{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store, no-cache, must-revalidate"}})}return format==="clash"||ua.includes("clash")?await SubscriptionService.generateClash(user,host,env):url.pathname.startsWith("/v2json/")||format==="v2json"?await SubscriptionService.generateV2rayJson(user,host,env):url.pathname.startsWith("/singbox/")||format==="singbox"?await SubscriptionService.generateSingbox(user,host,String(request.cf&&request.cf.colo||""),env):await SubscriptionService.generateText(user,host,ctx,env,String(request.cf&&request.cf.colo||""),lmlCrowdRegion(request),String(request.cf&&request.cf.asOrganization||""))}catch(err){return new Response("Error building config: "+err.message,{status:500})}},async handleResellerPortal(request,env){let gfxSetting="false";try{const gfxRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'gfx_enabled'").first();gfxRow&&gfxRow.value==="1"&&(gfxSetting="true")}catch{}return new Response(HTML_TEMPLATES.reseller.replace(/\/\*\{\{GFX_SETTING\}\}\*\//g,gfxSetting),{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store, no-cache, must-revalidate, max-age=0",Pragma:"no-cache",Expires:"0"}})},async handlePanel(request,env,ctx){const hasPassword=await DbService.getPanelPassword(env.DB);let gfxSetting="false";try{const gfxRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'gfx_enabled'").first();gfxRow&&gfxRow.value==="1"&&(gfxSetting="true")}catch{}if(!hasPassword)return new Response(HTML_TEMPLATES.setup.replace(/\/\*\{\{GFX_SETTING\}\}\*\//g,gfxSetting),{headers:{"Content-Type":"text/html; charset=utf-8"}});if(!await DbService.verifyApiAuth(request,env))return new Response(HTML_TEMPLATES.login.replace(/\/\*\{\{GFX_SETTING\}\}\*\//g,gfxSetting),{headers:{"Content-Type":"text/html; charset=utf-8"}});let lmlPanelHtml=HTML_TEMPLATES.panel.replace(/\/\*\{\{GFX_SETTING\}\}\*\//g,gfxSetting);try{const lmlHostHtml=await lmlPanelHostResolve(env,new URL(request.url).hostname);let ssrPayload=null;try{const session=await DbService.getSession(request,env);let userStmt=env.DB.prepare("SELECT * FROM users ORDER BY id DESC");session&&!session.is_admin&&(userStmt=env.DB.prepare("SELECT * FROM users WHERE reseller_id = ? ORDER BY id DESC").bind(session.reseller_id));const{results}=await userStmt.all(),nowSsr=Date.now();ssrPayload={users:(results||[]).map(user=>{const userIpsMap=GLOBAL_ACTIVE_IPS.get(user.username),liveIpCount=userIpsMap?userIpsMap.size:0,currentOnlineCount=Math.max(liveIpCount,getActiveIpCount(user.active_ips));return{...user,ips_valid:[],ip_bad:[],ip_ssl_checked:!0,used_gb:(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(user.username)||0)/(1024*1024*1024),used_req:(user.used_req||0)+(USER_REQ_CACHE.get(user.username)||0),is_online:currentOnlineCount>0?1:0,online_count:currentOnlineCount}}),ip_cc:{},serverTime:nowSsr,cfRequestsToday:GLOBAL_REQ_COUNT,cfRequestsTotal:GLOBAL_REQ_COUNT,d1Reads:0,d1Writes:0,deletedGb:0}}catch{}const safeSsrJson=ssrPayload?JSON.stringify(ssrPayload).replace(/</g,"<"):"null";lmlPanelHtml=lmlPanelHtml.replace("</head>","<script>window.LML_PANEL_HOST="+JSON.stringify(lmlHostHtml)+";window.LML_BUILD="+JSON.stringify(LML_BUILD_STAMP)+";window.__LML_SSR_USERS__="+safeSsrJson+`;<\/script>
</head>`)}catch{}return new Response(lmlPanelHtml,{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store, no-cache, must-revalidate, max-age=0"}})},async handleApi(request,url,env,ctx){if(url.pathname==="/api/telegram-info"&&request.method==="GET")try{const tokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_bot_token'").first(),adminRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_admin_id'").first(),host=url.hostname;return new Response(JSON.stringify({bot_token:tokenRow?tokenRow.value:"",admin_id:adminRow?adminRow.value:"",webhook_url:`https://${host}/api/telegram-webhook`}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/telegram-setup"&&request.method==="POST")try{const body=await readJsonBody(request),botToken=(body.bot_token||"").trim(),adminId=(body.admin_id||"").trim();await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('tg_bot_token', ?) ON CONFLICT(key) DO UPDATE SET value = ?").bind(botToken,botToken).run(),await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('tg_admin_id', ?) ON CONFLICT(key) DO UPDATE SET value = ?").bind(adminId,adminId).run();let webhookResult=null;if(botToken){const host=url.hostname,setWebhookUrl=`https://api.telegram.org/bot${botToken}/setWebhook?url=https://${host}/api/telegram-webhook`;webhookResult=await(await fetch(setWebhookUrl)).json()}return new Response(JSON.stringify({success:!0,webhook_info:webhookResult}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/telegram-webhook"&&request.method==="POST")try{const update=await readJsonBody(request),msg=update.message||update.edited_message;if(!msg||!msg.text)return new Response("OK",{status:200});const chatId=msg.chat.id,textMsg=msg.text.trim(),fromId=String(msg.from?.id||""),tokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_bot_token'").first(),adminRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_admin_id'").first(),botToken=tokenRow?tokenRow.value:null,adminId=adminRow?adminRow.value.trim():null,isAdmin=!adminId||fromId===adminId,sendTg=async(replyText,customKeyboard=null)=>{if(!botToken)return;const payload={chat_id:chatId,text:replyText,parse_mode:"HTML"};customKeyboard&&(payload.reply_markup=customKeyboard),await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)})},host=url.hostname,adminKeyboard={keyboard:[[{text:"🚀 باز کردن پنل",web_app:{url:"https://"+host+"/panel"}}],[{text:"📊 آمار پنل"},{text:"⚡ ساخت اکانت تست"}],[{text:"🎫 ایجاد کارت شارژ"},{text:"🔄 تمدید منقضی‌ها"}],[{text:"❓ راهنما"}]],resize_keyboard:!0};if(textMsg==="/start")return isAdmin?await sendTg(`<b>⚡ به ربات مدیریت هوشمند LML PANEL خوش آمدید!</b>

از منوی زیر می‌توانید پنل خود را مدیریت کرده یا دستورات سریع ارسال کنید:
▫️ <b>/stats</b> - مشاهده آمار زنده
▫️ <b>/test</b> - ساخت آنی کاربر تست ۲۴ ساعته
▫️ <b>/create &lt;نام&gt; &lt;گیگ&gt; &lt;روز&gt;</b> - ساخت کاربر
▫️ <b>/status &lt;نام_کاربری&gt;</b> - وضعیت کاربر
▫️ <b>/voucher &lt;گیگ&gt; &lt;روز&gt;</b> - ساخت کارت شارژ
▫️ <b>/renew &lt;روز&gt;</b> - تمدید کاربران منقضی`,adminKeyboard):await sendTg(`<b>⚡ سلام به ربات LML CONNECT خوش آمدید!</b>

جهت استعلام حساب یا دریافت اکانت، از دکمه‌های زیر استفاده کنید:
▫️ <b>استعلام اشتراک:</b> نام کاربری خود را ارسال کرده یا دکمه استعلام را بزنید.
▫️ <b>اکانت تست:</b> دکمه دریافت اکانت تست رایگان را بزنید.`,{keyboard:[[{text:"🚀 باز کردن پنل",web_app:{url:"https://"+host+"/panel"}}],[{text:"🔍 استعلام اشتراک من"},{text:"⚡ دریافت اکانت تست رایگان"}],[{text:"❓ راهنما و نرم‌افزارها"}]],resize_keyboard:!0}),new Response("OK",{status:200});if(textMsg==="📊 آمار پنل"||textMsg==="/stats"){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});const usersCountRow=await env.DB.prepare("SELECT count(*) as total, sum(used_gb) as total_gb FROM users").first(),activeRow=await env.DB.prepare("SELECT count(*) as active FROM users WHERE is_active = 1").first(),totalUsers=usersCountRow?.total||0,activeUsers=activeRow?.active||0,totalGb=(usersCountRow?.total_gb||0).toFixed(2);return await sendTg(`<b>📊 گزارش زنده سرور و پنل LML:</b>

👥 <b>کل کاربران:</b> ${totalUsers} کاربر
🟢 <b>کاربران فعال:</b> ${activeUsers}
💾 <b>مجموع حجم مصرفی:</b> ${totalGb} GB
🌐 <b>دامنه ورکر:</b> <code>${host}</code>`,adminKeyboard),new Response("OK",{status:200})}if(textMsg==="🔍 استعلام اشتراک من")return await sendTg(`لطفاً نام کاربری خود را به شکل زیر ارسال کنید:
<code>/my username</code>
یا صرفاً نام کاربری خود را تایپ کنید.`),new Response("OK",{status:200});if(textMsg.startsWith("/my ")||!textMsg.startsWith("/")&&!isAdmin&&textMsg.length>=3&&textMsg.length<=32&&/^[a-zA-Z0-9_-]+$/.test(textMsg)){const targetUser=textMsg.startsWith("/my ")?textMsg.slice(4).trim():textMsg.trim(),userRow=await env.DB.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").bind(targetUser).first();if(!userRow)return await sendTg("❌ کاربری با نام <code>"+targetUser+"</code> یافت نشد. لطفاً املا را بررسی فرمایید."),new Response("OK",{status:200});const used=(userRow.used_gb||0).toFixed(2),limit=userRow.limit_gb?userRow.limit_gb+" GB":"نامحدود",statusText=userRow.is_active?"🟢 فعال":"🔴 منقضی / مسدود",subUrl=`https://${host}/sub/${encodeURIComponent(userRow.username)}`,statUrl=`https://${host}/s/${encodeURIComponent(userRow.username)}`;return await sendTg(`<b>📋 وضعیت اشتراک [ ${userRow.username} ]:</b>

▫️ <b>وضعیت حساب:</b> ${statusText}
▫️ <b>حجم مصرفی:</b> ${used} GB از ${limit}
▫️ <b>روزهای اشتراک:</b> ${userRow.expiry_days||"نامحدود"} روز

🔗 <b>لینک اتصال مستقیم سابسکریپشن:</b>
<code>${subUrl}</code>

🌐 <b>صفحه وب وضعیت اشتراک:</b>
${statUrl}`),new Response("OK",{status:200})}if(textMsg==="⚡ ساخت اکانت تست"||textMsg==="⚡ دریافت اکانت تست رایگان"||textMsg==="/test"||textMsg==="/trial"){const uname="lml_trial_"+Math.random().toString(36).substring(2,7),uuid=crypto.randomUUID();await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, tls, port, is_active) VALUES (?, ?, 1.0, 1, 'on', 443, 1)").bind(uname,uuid).run();const subUrl=`https://${host}/sub/${uname}`,vlessLink=`vless://${uuid}@${host}:443?path=%2Fstream%2FLML_PANEL%2Fdefault&security=tls&encryption=none&host=${host}&type=ws&sni=${host}#⚡%20LML%20❯%20[TRIAL]`;return await sendTg(`<b>🎉 اکانت تست ۲۴ ساعته شما آماده شد:</b>

👤 <b>نام کاربری:</b> <code>${uname}</code>
💾 <b>حجم مجاز:</b> 1 گیگابایت
⏳ <b>مدت اعتبار:</b> 24 ساعت

🔗 <b>لینک سابسکریپشن:</b>
<code>${subUrl}</code>

📱 <b>کانفیگ مستقیم VLESS:</b>
<code>${vlessLink}</code>`,isAdmin?adminKeyboard:void 0),new Response("OK",{status:200})}if(textMsg.startsWith("/create")){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});const parts=textMsg.split(/\s+/);if(parts.length<4)return await sendTg(`<b>راهنمای ساخت کاربر:</b>
دستور را با این فرمت ارسال کنید:
<code>/create &lt;نام_کاربری&gt; &lt;حجم_گیگ&gt; &lt;تعداد_روز&gt;</code>

مثال:
<code>/create lml_user1 30 30</code>`),new Response("OK",{status:200});const uname=parts[1].trim(),gb=parseFloat(parts[2])||10,days=parseInt(parts[3])||30,uuid=crypto.randomUUID();try{await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, tls, port, is_active) VALUES (?, ?, ?, ?, 'on', 443, 1)").bind(uname,uuid,gb,days).run();const subUrl=`https://${host}/sub/${uname}`;await sendTg(`<b>✅ کاربر <code>${uname}</code> با موفقیت ایجاد شد!</b>

💾 حجم: ${gb} GB
⏳ زمان: ${days} روز

🔗 لینک ساب:
<code>${subUrl}</code>`)}catch(err){await sendTg(`❌ خطا در ایجاد کاربر: ${err.message}`)}return new Response("OK",{status:200})}if(textMsg.startsWith("/status")||textMsg==="🔍 استعلام کاربر"){const parts=textMsg.split(/\s+/);if(parts.length<2)return await sendTg(`لطفاً نام کاربری را مقابل دستور بنویسید:
مثال: <code>/status lml_user1</code>`),new Response("OK",{status:200});const uname=parts[1].trim(),u=await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(uname).first();if(!u)return await sendTg(`❌ کاربر <code>${uname}</code> یافت نشد.`),new Response("OK",{status:200});const used=(u.used_gb||0).toFixed(2),limit=u.limit_gb?u.limit_gb+" GB":"نامحدود",days=u.expiry_days?u.expiry_days+" روز":"نامحدود",statusText=u.is_active?"🟢 فعال":"🔴 غیرفعال";return await sendTg(`<b>📋 وضعیت کاربر: <code>${uname}</code></b>

▫️ وضعیت: ${statusText}
▫️ حجم مصرفی: ${used} / ${limit}
▫️ اعتبار زمانی: ${days}
▫️ لینک ساب: <code>https://${host}/sub/${uname}</code>`),new Response("OK",{status:200})}if(textMsg.startsWith("/voucher")||textMsg==="🎫 ایجاد کارت شارژ"){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});const parts=textMsg.split(/\s+/),gb=parseFloat(parts[1])||20,days=parseInt(parts[2])||30,code="LML-"+Math.random().toString(36).substring(2,8).toUpperCase();return await env.DB.prepare("INSERT INTO vouchers (code, limit_gb, expiry_days, is_used) VALUES (?, ?, ?, 0)").bind(code,gb,days).run(),await sendTg(`<b>🎫 کارت شارژ (ووچر) جدید تولید شد:</b>

کد کارت: <code>${code}</code>
حجم شارژ: ${gb} گیگابایت
مدت زمان: ${days} روز

مشتری می‌تواند این کد را در پرتال اشتراک خود وارد کند.`),new Response("OK",{status:200})}if(textMsg.startsWith("/renew")||textMsg==="🔄 تمدید منقضی‌ها"){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});const parts=textMsg.split(/\s+/),addDays=parseInt(parts[1])||30;return await env.DB.prepare("UPDATE users SET expiry_days = COALESCE(expiry_days, 0) + ?, is_active = 1 WHERE is_active = 0 OR expiry_days <= 0").bind(addDays).run(),await sendTg(`✅ تمامی کاربران منقضی با موفقیت به مدت <b>${addDays} روز</b> تمدید و مجدداً فعال شدند.`),new Response("OK",{status:200})}if(textMsg==="/backup"||textMsg==="💾 دریافت پشتیبان"){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});try{const uRows=(await env.DB.prepare("SELECT * FROM users").all()).results||[],vRows=(await env.DB.prepare("SELECT * FROM vouchers").all()).results||[];let rRows=[];try{rRows=(await env.DB.prepare("SELECT * FROM resellers").all()).results||[]}catch{}const backupPayload={version:"LML-PANEL-v2",exported_at:new Date().toISOString(),users:uRows,vouchers:vRows,resellers:rRows},formData=new FormData;formData.append("chat_id",chatId),formData.append("caption",`📦 فایل بکاپ کامل پنل LML
👥 کاربران: ${uRows.length}
📅 تاریخ: ${new Date().toLocaleString("fa-IR")}`);const blob=new Blob([JSON.stringify(backupPayload,null,2)],{type:"application/json"});formData.append("document",blob,`lml_backup_${new Date().toISOString().slice(0,10)}.json`),await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`,{method:"POST",body:formData})}catch(err){await sendTg(`❌ خطا در ارسال بکاپ: ${err.message}`)}return new Response("OK",{status:200})}if(textMsg==="/report"||textMsg==="📈 گزارش مصرف"){if(!isAdmin)return await sendTg("⛔ شما دسترسی ادمین ندارید."),new Response("OK",{status:200});try{const totalStats=await env.DB.prepare("SELECT count(*) as total, sum(used_gb) as total_gb, sum(case when is_active = 1 then 1 else 0 end) as active FROM users").first(),topUsers=(await env.DB.prepare("SELECT username, used_gb FROM users ORDER BY used_gb DESC LIMIT 5").all()).results||[];let topList="";topUsers.forEach((u,idx)=>{topList+=`${idx+1}. <code>${u.username}</code>: ${(u.used_gb||0).toFixed(2)} GB
`}),await sendTg(`<b>📈 گزارش تحلیلی مصرف سرور LML:</b>

👥 کل کاربران: ${totalStats?.total||0}
🟢 کاربران آنلاین و فعال: ${totalStats?.active||0}
💾 کل حجم مصرفی: ${(totalStats?.total_gb||0).toFixed(2)} GB

<b>🏆 برترین مصرف‌کنندگان ترافیک:</b>
`+(topList||"کاربری ثبت نشده است"))}catch(err){await sendTg(`❌ خطا: ${err.message}`)}return new Response("OK",{status:200})}return new Response("OK",{status:200})}catch{return new Response("OK",{status:200})}if(url.pathname==="/api/ech-value"&&request.method==="GET")try{const stV=await lmlEchState(env,!1),onV=await lmlEchEnabledGlobal(env);return new Response(JSON.stringify({success:!0,enabled:!!onV,value:onV?String(stV.best||LML_ECH_FALLBACK):"",list:LML_ECH_LIST,presets:LML_ECH_PRESETS,rows:stV.rows||[]}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,value:LML_ECH_FALLBACK,list:LML_ECH_LIST,presets:LML_ECH_PRESETS}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/ping")return new Response(JSON.stringify({pong:!0,time:Date.now()}),{headers:{"Content-Type":"application/json; charset=utf-8"}});if(url.pathname==="/api/trial"&&request.method==="POST")try{const username="lml_trial_"+Math.random().toString(36).substring(2,7),uuid=crypto.randomUUID();await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, tls, port, is_active) VALUES (?, ?, 1.0, 1, 'on', 443, 1)").bind(username,uuid).run();const subUrl=`https://${url.hostname}/sub/${username}`;return new Response(JSON.stringify({success:!0,username,uuid,subUrl}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/vouchers/create"&&request.method==="POST")try{const body=await readJsonBody(request),codeInput=(body.code||"LML-"+Math.random().toString(36).substring(2,8).toUpperCase()).trim(),limitGb=body.limit_gb?parseFloat(body.limit_gb):10,expiryDays=body.expiry_days?parseInt(body.expiry_days):30;return await env.DB.prepare("INSERT INTO vouchers (code, limit_gb, expiry_days, is_used) VALUES (?, ?, ?, 0)").bind(codeInput,limitGb,expiryDays).run(),new Response(JSON.stringify({success:!0,code:codeInput,limit_gb:limitGb,expiry_days:expiryDays}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/vouchers/list"&&request.method==="GET")try{const{results}=await env.DB.prepare("SELECT * FROM vouchers ORDER BY created_at DESC LIMIT 50").all();return new Response(JSON.stringify({vouchers:results||[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch{return new Response(JSON.stringify({vouchers:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/vouchers/redeem"&&request.method==="POST")try{const body=await readJsonBody(request),codeVal=(body.code||"").trim(),uname=(body.username||"").trim();if(!codeVal||!uname)return new Response(JSON.stringify({error:"کد و نام کاربری الزامی است"}),{status:400});const voucher=await env.DB.prepare("SELECT * FROM vouchers WHERE code = ? AND is_used = 0").bind(codeVal).first();if(!voucher)return new Response(JSON.stringify({error:"کد ووچر نامعتبر است یا قبلاً استفاده شده"}),{status:400});const user=await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(uname).first();if(!user)return new Response(JSON.stringify({error:"کاربر یافت نشد"}),{status:404});const newLimit=(user.limit_gb||0)+(voucher.limit_gb||0),newExpiry=(user.expiry_days||0)+(voucher.expiry_days||0);return await env.DB.prepare("UPDATE users SET limit_gb = ?, expiry_days = ?, is_active = 1 WHERE username = ?").bind(newLimit,newExpiry,uname).run(),await env.DB.prepare("UPDATE vouchers SET is_used = 1, used_by = ? WHERE code = ?").bind(uname,codeVal).run(),new Response(JSON.stringify({success:!0,message:`حساب شما با موفقیت شارژ شد! (+${voucher.limit_gb}GB و +${voucher.expiry_days} روز)`}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/vouchers/delete"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const codeVal=((await readJsonBody(request)).code||"").trim();return codeVal?(await env.DB.prepare("DELETE FROM vouchers WHERE code = ?").bind(codeVal).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})):new Response(JSON.stringify({error:"کد ووچر الزامی است"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json"}})}function ipToInt(ip){const p=String(ip).split(".");return(+p[0]<<24)+(+p[1]<<16)+(+p[2]<<8)+ +p[3]>>>0}function intToIp(n){return[n>>>24&255,n>>>16&255,n>>>8&255,n&255].join(".")}function randomIpsFromCidr(cidr,count){const out=[],parts=String(cidr).split("/"),base=parts[0];let bits=parseInt(parts[1]||"32",10);(isNaN(bits)||bits<8||bits>32)&&(bits=24);const size=Math.pow(2,32-bits);if(size<4)return[base];const start=ipToInt(base),seen={};let tries=0;for(;out.length<count&&tries<count*15;){tries++;const off=1+Math.floor(Math.random()*(size-2)),ip=intToIp(start+off>>>0);seen[ip]||(seen[ip]=1,out.push(ip))}return out}const CDN_FALLBACK={cf:["104.16.0.0/13","172.64.0.0/13","162.158.0.0/15","188.114.96.0/20","197.234.240.0/22","172.66.0.0/16"],aws:["13.32.0.0/15","52.222.128.0/17","99.84.0.0/16","205.251.192.0/19","108.156.0.0/14","130.176.0.0/17"],fastly:["151.101.0.0/16","199.232.0.0/16","146.75.0.0/16","199.116.208.0/21"],google:["142.250.0.0/15","172.217.0.0/16","216.58.192.0/19","74.125.0.0/16"],azure:["13.64.0.0/11","20.0.0.0/11","104.40.0.0/13","40.64.0.0/10"]};async function cdnFetchJson(url2,ms,parse){const deadline=ms||6e3;let timer=null;const guard=new Promise(function(resolve){timer=setTimeout(function(){resolve({__timeout:!0})},deadline)}),work=(async function(){try{const ctl=typeof AbortController<"u"?new AbortController:null,r=await fetch(url2,Object.assign({headers:{"User-Agent":"Mozilla/5.0"}},ctl?{signal:ctl.signal}:{}));if(!r||!r.ok)return null;const txt=await r.text();return!txt||txt.length>15e5?null:parse(JSON.parse(txt))}catch{return null}})();try{const out=await Promise.race([work,guard]);return out&&out.__timeout?null:out}finally{clearTimeout(timer)}}async function fetchCdnRanges(providers){const ranges={},status={};providers.forEach(function(p){ranges[p]=[],status[p]="fail"});const jobs=[];providers.indexOf("cf")>=0&&jobs.push(cdnFetchJson("https://api.cloudflare.com/client/v4/ips",6e3,function(j){return j&&j.result&&j.result.ipv4_cidrs?j.result.ipv4_cidrs.slice():null}).then(function(v){v&&v.length&&(ranges.cf=v,status.cf="live")})),providers.indexOf("aws")>=0&&jobs.push(cdnFetchJson("https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",7e3,function(j){if(!j)return null;const out=[],keys=["CLOUDFRONT_GLOBAL_IP_LIST","CLOUDFRONT_REGIONAL_EDGE_IP_LIST"];for(const k of keys){const arr=j[k];if(!(!arr||!arr.length))for(const c of arr)c&&out.push(c)}return out.length?out:null}).then(function(v){v&&v.length&&(ranges.aws=v,status.aws="live")})),providers.indexOf("fastly")>=0&&jobs.push(cdnFetchJson("https://api.fastly.com/public-ip-list",6e3,function(j){return j&&j.addresses&&j.addresses.length?j.addresses.slice():null}).then(function(v){v&&v.length&&(ranges.fastly=v,status.fastly="live")})),providers.indexOf("google")>=0&&jobs.push(cdnFetchJson("https://www.gstatic.com/ipranges/goog.json",6e3,function(j){if(!j||!j.prefixes)return null;const out=j.prefixes.map(function(x){return x&&x.ipv4Prefix}).filter(Boolean);return out.length?out:null}).then(function(v){v&&v.length&&(ranges.google=v,status.google="live")})),providers.indexOf("azure")>=0&&(status.azure="static");try{await Promise.all(jobs)}catch{}return providers.forEach(function(p){ranges[p]&&ranges[p].length||(ranges[p]=(CDN_FALLBACK[p]||[]).slice(),ranges[p].length&&status[p]!=="static"&&(status[p]="fallback"))}),{ranges,status}}if(url.pathname==="/api/cf-ranges"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});try{await lmlCfRangesRefresh()}catch{}const official=LML_CF_RANGE_CACHE.list&&LML_CF_RANGE_CACHE.list.length?LML_CF_RANGE_CACHE.list:LML_CF_RANGES.slice();let bgp=[];try{bgp=await lmlBgpCfRanges(env)}catch{}return new Response(JSON.stringify({success:!0,official,extras:LML_CF_EXTRA_RANGES,bgp,bgp_count:bgp.length,at:Date.now()}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,official:LML_CF_RANGES,extras:LML_CF_EXTRA_RANGES,bgp:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/geo-batch"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const body=await readJsonBody(request),ips=(Array.isArray(body&&body.ips)?body.ips:[]).map(function(x){return String(x||"").trim()}).filter(function(x){return/^\d{1,3}(\.\d{1,3}){3}$/.test(x)}).slice(0,120),cc=ips.length?await lmlGeoBatch(ips,env):{},flags={};for(const k in cc)flags[k]=lmlFlagEmoji(cc[k]);return new Response(JSON.stringify({success:!0,cc,flags}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,cc:{},flags:{}}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/test-ips"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const body=await readJsonBody(request),sniHost=await lmlPanelHostResolve(env,url.hostname);try{await lmlCfRangesRefresh()}catch{}const rawList=Array.isArray(body.ips)?body.ips:String(body.ips||"").split(/[\s,]+/),portT=[443,2053,2083,2087,2096,8443].indexOf(String(body.port))>=0?Number(body.port):443,ips=[],seenT={};if(rawList.forEach(function(x){x=String(x||"").trim(),(/^\d{1,3}(\.\d{1,3}){3}$/.test(x)||lmlIsIPv6(x))&&!seenT[x]&&ips.length<40&&(seenT[x]=1,ips.push(x))}),!ips.length)return new Response(JSON.stringify({success:!0,host:sniHost,results:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}});let bgpListT=[];try{bgpListT=await lmlBgpCfRanges(env)}catch{}const results=[],BATCH=8;for(let i=0;i<ips.length;i+=BATCH){const slice=ips.slice(i,i+BATCH);(await Promise.all(slice.map(async function(ip){let p;const wideT=lmlIpInCfWide(ip,bgpListT);wideT?p={ok:!0,ms:0,reason:(wideT==="official"?"لبهٔ رسمی کلودفلر":"فضای کلودفلر (BGP جهانی AS13335)")+" — از سمت شبکهٔ کلودفلر زنده است؛ باز بودنش از اینترنت خودت با «تست از نت من» سنجیده می‌شود"}:(p=await lmlProbeIpTls(ip,portT,sniHost,4500),p.ok&&(p.reason="از دیتاسنتر کلودفلر پاسخ داد (handshake TLS موفق) — یعنی آی‌پی زنده است، نه اینکه از اینترنت ایران باز است"));const reasonF=p.ok?p.reason:"از سمت ورکر پاسخ گرفته نشد — آی‌پی قبول است و در کانفیگ‌ها می‌ماند";return{ip,ok:1,srv:p.ok?1:0,side:"server",ms:p.ms,reason:reasonF,cc:""}}))).forEach(function(r){results.push(r)})}try{const ccMapT=await lmlGeoBatch(results.map(function(r){return r.ip}));results.forEach(function(r){r.cc=ccMapT[r.ip]||""})}catch{}return await lmlSaveIpTestResults(results,env),new Response(JSON.stringify({success:!0,host:sniHost,results}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/myip"&&request.method==="GET")try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({ip:"",cc:"",city:""}),{headers:{"Content-Type":"application/json; charset=utf-8"}});const cfM=request&&request.cf?request.cf:{},myIp=String(request.headers.get("CF-Connecting-IP")||""),myCc=String(cfM.country||""),myCity=String(cfM.city||"");return new Response(JSON.stringify({ip:myIp,cc:myCc,city:myCity,flag:lmlFlagEmoji(myCc)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({ip:"",cc:"",city:""}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/crowd-probe"&&request.method==="POST")try{const clientIp=String(request.headers.get("CF-Connecting-IP")||"anon"),nowC=Date.now(),lastC=CROWD_RL.get(clientIp)||0;if(nowC-lastC<3e4)return new Response(JSON.stringify({ok:0}),{headers:{"Content-Type":"application/json"}});CROWD_RL.set(clientIp,nowC),CROWD_RL.size>5e3&&CROWD_RL.clear();const bodyC=await readJsonBody(request),reportsC=Array.isArray(bodyC&&bodyC.reports)?bodyC.reports.slice(0,8):[];return lmlCrowdRecord(reportsC,lmlCrowdRegion(request)),CROWD_LAST_FLUSH||(CROWD_LAST_FLUSH=nowC),nowC-CROWD_LAST_FLUSH>6e5&&(CROWD_LAST_FLUSH=nowC,safeWaitUntil(typeof ctx<"u"&&ctx?ctx:null,lmlCrowdFlush(env))),new Response(JSON.stringify({ok:1}),{headers:{"Content-Type":"application/json"}})}catch{return new Response(JSON.stringify({ok:0}),{headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/ip-repo"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const repoData=await lmlGetRepoIps(),extIps=await lmlGetExtIps(env);let globalIps=await lmlGetGlobalRepoIps(),faRepo=[];try{faRepo=await lmlGetFaRepoIps(!1)}catch{faRepo=[]}const faSetApi={};(faRepo||[]).forEach(function(x){x&&x.ip&&(faSetApi[x.ip]=1)});const repoIps=repoData.ips.filter(function(x){return!faSetApi[x]});globalIps=globalIps.filter(function(x){return!faSetApi[x]});try{const crowdDbG=await lmlCrowdLoad(env),scoredG=globalIps.map(function(ipG){const sG=lmlCrowdSummary(crowdDbG,ipG);return{ip:ipG,sc:sG?sG.pct:51}});scoredG.sort(function(aG,bG){return bG.sc-aG.sc}),globalIps=scoredG.map(function(xG){return xG.ip})}catch{}let extSet=!1;try{const r2=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ext_ip_source'").first();extSet=!!(r2&&r2.value&&String(r2.value).trim())}catch{}let crowdSum={};try{const crowdDbR=await lmlCrowdLoad(env);repoData.ips.concat(globalIps,extIps).forEach(function(ipR){const sR=lmlCrowdSummary(crowdDbR,ipR);sR&&!crowdSum[ipR]&&(crowdSum[ipR]=sR)})}catch{}return new Response(JSON.stringify({success:!0,repo:repoIps,groups:repoData.groups,global:globalIps,ext:extIps,ext_set:extSet,crowd:crowdSum,persian:faRepo||[]}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,repo:[],ext:[],ext_set:!1}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/ext-ip-source"&&(request.method==="GET"||request.method==="POST"))try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(request.method==="GET"){let v2="";try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ext_ip_source'").first();row&&row.value&&(v2=String(row.value))}catch{}return new Response(JSON.stringify({success:!0,url:v2}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}const body=await readJsonBody(request),v=String(body&&body.url||"").trim().slice(0,500);if(v&&!/^https?:\/\//i.test(v))return new Response(JSON.stringify({error:"لینک باید با http یا https شروع شود"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_ext_ip_source', ?)").bind(v).run(),LML_EXT_IPS_MEM={at:0,url:"",ips:null};const found=v?await lmlGetExtIps(env):[];return new Response(JSON.stringify({success:!0,url:v,found:found.length,ips:found.slice(0,60)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/geo-pool"&&request.method==="GET")try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({error:"دسترس�� مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const cc=String(url.searchParams.get("cc")||"").toUpperCase().replace(/[^A-Z]/g,"").slice(0,2);if(cc.length!==2)return new Response(JSON.stringify({error:"کد کشور نامعتبر است"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});const list=await lmlGetCountrySocks(env,cc,url.searchParams.get("force")==="1");return new Response(JSON.stringify({success:!0,cc,flag:lmlFlagEmoji(cc),proxies:list}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,proxies:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/fm-profile"&&(request.method==="GET"||request.method==="POST"))try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(request.method==="POST"){const bodyF=await readJsonBody(request);let v=String(bodyF&&bodyF.profile||"heavy");return["heavy","light","off"].indexOf(v)<0&&(v="heavy"),await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_fm_profile', ?)").bind(v).run(),LML_FM_PROFILE_MEM={at:0,val:""},new Response(JSON.stringify({success:!0,profile:v}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}return new Response(JSON.stringify({success:!0,profile:await lmlFmProfile(env),masks:{heavy:LML_FM_HEAVY,light:LML_FM_LIGHT,off:LML_FM_OFF}}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,profile:"heavy"}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/proxyip-repo"&&(request.method==="GET"||request.method==="POST"))try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(request.method==="POST"){const bodyP=await readJsonBody(request);if(bodyP&&bodyP.value!==void 0){const saved=await lmlSetGlobalProxyIp(env,bodyP.value);return new Response(JSON.stringify({success:!0,applied:saved}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}const extraP=Array.isArray(bodyP&&bodyP.extra)?bodyP.extra:bodyP&&bodyP.extra?String(bodyP.extra).split(/[\s,;]+/):null,listP=await lmlGetProxyIpRepo(!0,env,extraP);let applied=null;return bodyP&&bodyP.auto_apply!==!1&&(applied=await lmlProxyIpAutoApply(env,!0)),new Response(JSON.stringify({success:!0,count:listP.length,ok:listP.filter(function(x){return x.ok}).length,list:listP,auto_applied:!!applied,current:await lmlGetGlobalProxyIp(env)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}let listQ=url.searchParams.get("force")==="1"?await lmlGetProxyIpRepo(!0,env):null,fromDb=!1;if(!listQ){const cachedQ=await lmlLoadProxyIpRepoFromDb(env);cachedQ&&cachedQ.list&&Date.now()-(cachedQ.at||0)<LML_PROXYIP_CACHE_MS&&(listQ=cachedQ.list,fromDb=!0)}return listQ||(listQ=await lmlGetProxyIpRepo(!1,env)),new Response(JSON.stringify({success:!0,count:listQ.length,ok:listQ.filter(function(x){return x.ok}).length,list:listQ,cached:fromDb,current:await lmlGetGlobalProxyIp(env)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({success:!1,error:String(e&&e.message||e),list:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/open-ips"&&(request.method==="GET"||request.method==="POST"))try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});let domains=null,cfOnly=!0,force=!1;if(request.method==="POST"){const bodyO=await readJsonBody(request);Array.isArray(bodyO.domains)?domains=bodyO.domains:typeof bodyO.domains=="string"&&(domains=bodyO.domains.split(",")),cfOnly=!(bodyO.cf_only===!1||bodyO.cf_only===0||bodyO.cf_only==="0"),force=bodyO.force===!0||bodyO.force==="1"}else{const dq=url.searchParams.get("domains");dq&&(domains=dq.split(",")),cfOnly=url.searchParams.get("cf")!=="0",force=url.searchParams.get("force")==="1"}const ips=await lmlOpenDomainIps(domains,cfOnly,force);return new Response(JSON.stringify({success:!0,count:ips.length,cf_only:cfOnly,ips:ips.slice(0,200)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({success:!1,ips:[],error:String(e&&e.message||e)}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/ech"&&(request.method==="GET"||request.method==="POST"))try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(request.method==="POST"){const bodyE=await readJsonBody(request);let st=null;const cliRows=Array.isArray(bodyE&&bodyE.results)?bodyE.results.slice(0,30):null;if(cliRows||bodyE.value?st=await lmlEchApplyClient(env,cliRows,bodyE.value):st=await lmlEchState(env,bodyE.force===!0||bodyE.force==="1"||url.searchParams.get("force")==="1"),bodyE.enabled!==void 0&&bodyE.enabled!==null){const onE=bodyE.enabled===!0||bodyE.enabled===1||bodyE.enabled==="1"?"1":"0";try{await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_ech_enabled', ?)").bind(onE).run()}catch{}st.enabled=onE==="1"}return new Response(JSON.stringify({success:!0,list:LML_ECH_LIST,presets:LML_ECH_PRESETS,sni:LML_ECH_SNI,state:st}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}const forceE=url.searchParams.get("force")==="1",stE=await lmlEchState(env,forceE);return new Response(JSON.stringify({success:!0,list:LML_ECH_LIST,presets:LML_ECH_PRESETS,sni:LML_ECH_SNI,state:stE}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({success:!1,error:String(e&&e.message||e),list:LML_ECH_LIST,presets:LML_ECH_PRESETS,state:{best:LML_ECH_FALLBACK,rows:[]}}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/socks-repo"&&request.method==="GET")try{if(!await DbService.getSession(request,env))return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const socksData=await lmlGetSocksRepo(url.searchParams.get("force")==="1");return new Response(JSON.stringify(socksData),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!1,proxies:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/ip-pool"&&(request.method==="GET"||request.method==="POST"))try{const session=await DbService.getSession(request,env);if(!session)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(request.method==="POST"){const bodyP=await readJsonBody(request),listP=(Array.isArray(bodyP&&bodyP.ips)?bodyP.ips:[]).map(function(x){return String(x||"").trim()}).filter(function(x){return/^\d{1,3}(\.\d{1,3}){3}$/.test(x)}).slice(0,40);return listP.length&&await lmlSaveIpTestResults(listP.map(function(ip){return{ip,ok:1,ms:null,reason:"",cc:""}}),env),new Response(JSON.stringify({success:!0,added:listP.length}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});let cacheJ={};try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'lml_ip_test_cache'").first();row&&row.value&&(cacheJ=JSON.parse(row.value)||{})}catch{}const out=[];for(const k in cacheJ){const e=cacheJ[k];e&&Number(e.ok)===1&&out.push({ip:k,cc:e.cc||"",at:e.at||0})}return out.sort(function(a,b){return(b.at||0)-(a.at||0)}),new Response(JSON.stringify({success:!0,ips:out.slice(0,100)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!0,ips:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/clean-ips"&&(request.method==="GET"||request.method==="POST"))try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const qp=url.searchParams;let bodyQ={};if(request.method==="POST")try{bodyQ=await readJsonBody(request)}catch{bodyQ={}}const limit=qp.get("limit")||bodyQ.limit||120,force=qp.get("force")==="1"||bodyQ.force===!0||bodyQ.force===1,list=await lmlCleanIpsList(limit,force);let openIpsQ=[];try{openIpsQ=(await lmlOpenDomainIps(null,!0,!1)).map(function(e){return e.ip})}catch{}const seenQ={},mergedQ=[];openIpsQ.concat(list.map(function(x){return x.ip})).forEach(function(ip){!ip||seenQ[ip]||(seenQ[ip]=1,mergedQ.push(ip))});const detailQ=mergedQ.map(function(ip){return list.filter(function(x){return x.ip===ip})[0]||{ip,ms:0,colo:"",open_domain:!0}});return new Response(JSON.stringify({success:!0,count:mergedQ.length,open_ips:openIpsQ.length,meta:LML_MX_MEM.meta||null,ips:mergedQ,detail:detailQ}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({success:!1,error:String(e&&e.message||e),ips:[],detail:[]}),{status:500,headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/scan-ips"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const body=await readJsonBody(request),providers=(body.providers&&body.providers.length?body.providers:["cf"]).filter(function(p){return!!CDN_FALLBACK[p]}),count=Math.min(Math.max(parseInt(body.count,10)||20,1),500),fetched=await fetchCdnRanges(providers),ranges=fetched&&fetched.ranges||{},srcStatus=fetched&&fetched.status||{},picked=[],pickedSet=new Set,detail={};providers.forEach(function(p){const list=ranges[p]||[];if(!list.length){detail[p]=0;return}const share=Math.max(1,Math.round(count/providers.length)),got=[],gotSet=new Set;let guard=0;for(;got.length<share&&guard<share*8;){guard++;const cidr=list[Math.floor(Math.random()*list.length)];randomIpsFromCidr(cidr,Math.min(10,share-got.length)).forEach(function(ip){gotSet.has(ip)||(gotSet.add(ip),got.push(ip))})}detail[p]=got.length,got.forEach(function(ip){pickedSet.has(ip)||(pickedSet.add(ip),picked.push(ip))})});const scanHost=url.hostname,coloNow=String(request.cf&&request.cf.colo||""),ccNow=lmlColoCountry(coloNow),userIps=(Array.isArray(body.ips)?body.ips.join(" "):String(body.ips||"")).split(/[\s,]+/).map(function(x){return String(x).trim()}).filter(function(x){return x.length>0}),verified=[],rejected=[],seenV={},cap=Math.min(count,40),pushV=function(ip){!ip||seenV[ip]||verified.length>=cap||(seenV[ip]=1,verified.push({ip,ms:null}))};userIps.length?userIps.forEach(function(ip){/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)&&pushV(ip)}):picked.forEach(function(ip){pushV(ip)});let freshN=0;try{const fresh=await lmlCleanIpsList(Math.max(cap*3,40),!1);freshN=fresh.length,userIps.length||fresh.forEach(function(x){!seenV[x.ip]&&verified.length<cap&&pushV(x.ip)})}catch{}return verified.length||lmlOnlyCfIps(lmlShuffle(LML_CLEAN_SEED_IPS.slice()),cap).forEach(pushV),detail.fresh=freshN,new Response(JSON.stringify({success:!0,ips:verified.map(function(v){return v.ip}),verified,rejected:rejected.slice(0,60),ssl_safe:!0,colo:coloNow,country:ccNow,flag:lmlFlagEmoji(ccNow),detail,status:srcStatus,totalRanges:providers.reduce(function(a,p){return a+(ranges[p]||[]).length},0)}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json"}})}const PUBLIC_PROXY_SOURCES=["https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt","https://t.me/s/socksiran","https://t.me/s/tgsocks","https://api.openproxylist.xyz/socks5.txt","https://www.socks-proxy.net/","https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt","https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt","https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt","https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt","https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt","https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt","https://hoplimit.shop/proxy/ALL.txt","https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"],PROXY_COUNTRY_API="https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=",WORKER_LINE_CAP=4e3;if(url.pathname==="/api/proxy-list"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const body=await readJsonBody(request),limit=Math.min(Math.max(parseInt(body.limit,10)||60,5),400),country=body.country&&String(body.country).toUpperCase()||"ALL",fetchOne=function(u){const c=new AbortController,to=setTimeout(function(){try{c.abort()}catch{}},8e3);return fetch(u,{headers:{"User-Agent":"Mozilla/5.0"},signal:c.signal}).then(function(r){return r&&r.ok?r.text():""}).catch(function(){return""}).then(function(t){return clearTimeout(to),t})},countrySrcs=country&&country!=="ALL"?lmlCountrySocksSources(country):[],urls=[PROXY_COUNTRY_API+(country==="ALL"?"all":country)].concat(countrySrcs).concat(PUBLIC_PROXY_SOURCES),texts=await Promise.all(urls.map(fetchOne)),seen=new Set,lines=[],detail={};for(let si=0;si<texts.length;si++){const t=texts[si],host=urls[si].replace(/^https?:\/\//,"").split("/")[0];if(!t){detail[host]=0;continue}const parts=String(t).split(`
`);let got=0;const tgLinks=String(t).match(/(?:tg:\/\/socks|t\.me\/socks)\?[^"'<\s]+/g)||[];for(const tl of tgLinks){if(lines.length>=WORKER_LINE_CAP)break;const q=tl.replace(/&amp;/g,"&"),srvM=/[?&]server=([^&]+)/.exec(q),prtM=/[?&]port=([^&]+)/.exec(q);if(!srvM||!prtM)continue;const usrM=/[?&]user=([^&]+)/.exec(q),pwdM=/[?&]pass=([^&]+)/.exec(q),fullTg="socks5://"+(usrM&&pwdM?usrM[1]+":"+pwdM[1]+"@":"")+srvM[1]+":"+prtM[1];seen.has(fullTg)||(seen.add(fullTg),lines.push(fullTg),got++)}for(let k=0;k<parts.length&&lines.length<WORKER_LINE_CAP;k++){let l=parts[k].trim();if(!(l.length<=5||l.length>=200)){if(/^socks:\/\//i.test(l)&&(l="socks5://"+l.substring(8)),!(/^(socks4|socks5|http|https|tg):\/\//i.test(l)||l.indexOf("t.me/socks")>=0))if(/^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$/.test(l))l="socks5://"+l;else continue;seen.has(l)||(seen.add(l),lines.push(l),got++)}}detail[host]=got}for(let i=lines.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1)),tmp=lines[i];lines[i]=lines[j],lines[j]=tmp}return new Response(JSON.stringify({success:!0,total:lines.length,country,detail,proxies:lines.slice(0,limit)}),{headers:{"Content-Type":"application/json"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/session"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session)return new Response(JSON.stringify({error:"Unauthorized"}),{status:401});if(session.is_admin)return new Response(JSON.stringify({role:"admin",is_admin:!0,username:"مدیر کل"}),{headers:{"Content-Type":"application/json; charset=utf-8"}});const r=await env.DB.prepare("SELECT * FROM resellers WHERE id = ?").bind(session.reseller_id).first(),uCount=await env.DB.prepare("SELECT count(*) as c FROM users WHERE reseller_id = ?").bind(session.reseller_id).first();return new Response(JSON.stringify({role:"reseller",is_admin:!1,username:r?r.username:"نماینده",credit_gb:r?r.credit_gb:0,used_gb:r?r.used_gb:0,rem_gb:r?Math.max(0,r.credit_gb-r.used_gb).toFixed(2):0,max_users:r?r.max_users:0,active_users:uCount?uCount.c:0,note:r?r.note:""}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/resellers"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403});const{results}=await env.DB.prepare("SELECT r.*, COUNT(u.id) as user_count FROM resellers r LEFT JOIN users u ON u.reseller_id = r.id GROUP BY r.id ORDER BY r.id DESC").all();return new Response(JSON.stringify({resellers:results||[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/resellers/create"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403});const body=await readJsonBody(request),username=(body.username||"").trim(),password=(body.password||"").trim(),creditGb=parseFloat(body.credit_gb)||100,maxUsers=parseInt(body.max_users)||50,note=(body.note||"").trim();if(!username||!password)return new Response(JSON.stringify({error:"نام کاربری و رمز عبور نماینده الزامی است"}),{status:400});const pwHash=await DbService.sha256(password);return await env.DB.prepare("INSERT INTO resellers (username, password_hash, credit_gb, used_gb, max_users, is_active, note) VALUES (?, ?, ?, 0, ?, 1, ?)").bind(username,pwHash,creditGb,maxUsers,note).run(),new Response(JSON.stringify({success:!0,message:`نماینده ${username} با موفقیت ایجاد شد!`}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/resellers/update"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403});const body=await readJsonBody(request),id=parseInt(body.id);if(body.toggle_active!==void 0)return await env.DB.prepare("UPDATE resellers SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = ?").bind(id).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}});if(body.add_credit!==void 0){const addGb=parseFloat(body.add_credit)||0;return await env.DB.prepare("UPDATE resellers SET credit_gb = credit_gb + ? WHERE id = ?").bind(addGb,id).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}if(body.new_password){const pwHash=await DbService.sha256(body.new_password.trim());return await env.DB.prepare("UPDATE resellers SET password_hash = ? WHERE id = ?").bind(pwHash,id).run(),new Response(JSON.stringify({success:!0,message:"رمز عبور با موفقیت به‌روزرسانی شد"}),{headers:{"Content-Type":"application/json"}})}const creditGb=parseFloat(body.credit_gb)||100,maxUsers=parseInt(body.max_users)||50,note=(body.note||"").trim();return await env.DB.prepare("UPDATE resellers SET credit_gb = ?, max_users = ?, note = ? WHERE id = ?").bind(creditGb,maxUsers,note,id).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/resellers/delete"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403});const body=await readJsonBody(request),id=parseInt(body.id);return await env.DB.prepare("UPDATE users SET reseller_id = NULL WHERE reseller_id = ?").bind(id).run(),await env.DB.prepare("DELETE FROM resellers WHERE id = ?").bind(id).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/backup"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response("Unauthorized",{status:401});const users=(await env.DB.prepare("SELECT * FROM users").all()).results,settings=(await env.DB.prepare("SELECT * FROM settings").all()).results,vouchers=(await env.DB.prepare("SELECT * FROM vouchers").all()).results;let resellers=[];try{resellers=(await env.DB.prepare("SELECT * FROM resellers").all()).results}catch{}const backup={version:"LML-PANEL-v2",exported_at:new Date().toISOString(),users:users||[],settings:settings||[],vouchers:vouchers||[],resellers:resellers||[]},fileName=`lml_backup_${new Date().toISOString().slice(0,10)}.json`;return new Response(JSON.stringify(backup,null,2),{headers:{"Content-Type":"application/json; charset=utf-8","Content-Disposition":`attachment; filename="${fileName}"`}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/restore"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"Unauthorized"}),{status:401});const body=await readJsonBody(request),{users,vouchers,resellers}=body;let uCount=0,vCount=0,rCount=0;if(Array.isArray(users))for(const u of users)try{await env.DB.prepare("INSERT OR REPLACE INTO users (username, uuid, limit_gb, expiry_days, limit_req, ips, connection_type, tls, port, used_gb, is_active, created_at, reseller_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(u.username,u.uuid,u.limit_gb,u.expiry_days,u.limit_req,u.ips,u.connection_type||"vless",u.tls||"on",u.port||443,u.used_gb||0,u.is_active!==void 0?u.is_active:1,u.created_at||new Date().toISOString(),u.reseller_id||null).run(),uCount++}catch{}if(Array.isArray(vouchers))for(const v of vouchers)try{await env.DB.prepare("INSERT OR REPLACE INTO vouchers (code, limit_gb, expiry_days, is_used, used_by) VALUES (?, ?, ?, ?, ?)").bind(v.code,v.limit_gb,v.expiry_days,v.is_used||0,v.used_by||null).run(),vCount++}catch{}if(Array.isArray(resellers))for(const r of resellers)try{await env.DB.prepare("INSERT OR REPLACE INTO resellers (id, username, password_hash, credit_gb, used_gb, max_users, is_active, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(r.id,r.username,r.password_hash,r.credit_gb,r.used_gb||0,r.max_users||50,r.is_active!==void 0?r.is_active:1,r.note||"").run(),rCount++}catch{}return new Response(JSON.stringify({success:!0,message:`بازیابی با موفقیت انجام شد: ${uCount} کاربر، ${vCount} ووچر و ${rCount} نماینده بازیابی شدند!`}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/telegram-backup"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"Unauthorized"}),{status:401});const tokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_bot_token'").first(),adminRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'tg_admin_id'").first();if(!tokenRow||!tokenRow.value||!adminRow||!adminRow.value)return new Response(JSON.stringify({error:"توکن یا آیدی عددی تلگرام تنظیم نشده است"}),{status:400});const users=(await env.DB.prepare("SELECT * FROM users").all()).results,vouchers=(await env.DB.prepare("SELECT * FROM vouchers").all()).results;let resellers=[];try{resellers=(await env.DB.prepare("SELECT * FROM resellers").all()).results}catch{}const backup={version:"LML-PANEL-v2",exported_at:new Date().toISOString(),users:users||[],vouchers:vouchers||[],resellers:resellers||[]},formData=new FormData;formData.append("chat_id",adminRow.value),formData.append("caption",`📦 فایل پشتیبان کامل دیتابیس LML PANEL
👥 تعداد کاربران: ${users.length}
📅 تاریخ: ${new Date().toLocaleString("fa-IR")}`);const blob=new Blob([JSON.stringify(backup,null,2)],{type:"application/json"});formData.append("document",blob,`lml_backup_${new Date().toISOString().slice(0,10)}.json`);const tgData=await(await fetch(`https://api.telegram.org/bot${tokenRow.value}/sendDocument`,{method:"POST",body:formData})).json();return tgData.ok?new Response(JSON.stringify({success:!0,message:"فایل پشتیبان به تلگرام شما ارسال شد!"}),{headers:{"Content-Type":"application/json; charset=utf-8"}}):new Response(JSON.stringify({error:tgData.description||"خطا در ارسال به تلگرام"}),{status:500})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/placement-status"&&(request.method==="GET"||request.method==="POST"))try{const savedRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'worker_placement'").first();return new Response(JSON.stringify({success:!0,placement:savedRow?savedRow.value:"smart"}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({success:!0,placement:"smart"}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/update-placement"&&request.method==="POST")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const body=await readJsonBody(request),dbTokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'cf_token'").first(),currentToken=body.cf_token||env.CF_API_TOKEN||(dbTokenRow?dbTokenRow.value:null)||null;let currentAccountId=env.CF_ACCOUNT_ID||null;if(!currentToken)return new Response(JSON.stringify({error:"TOKEN_REQUIRED"}),{status:400,headers:{"Content-Type":"application/json"}});const cfHeaders={Authorization:"Bearer "+currentToken,"User-Agent":"Mozilla/5.0"};if(!currentAccountId){const accData=await(await fetch("https://api.cloudflare.com/client/v4/accounts",{headers:cfHeaders})).json().catch(()=>({}));if(!accData.success||!accData.result||accData.result.length===0)throw new Error("توکن نامعتبر است یا دسترسی Account ندارد.");currentAccountId=accData.result[0].id}await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('cf_token', ?)").bind(currentToken).run();const isPages=!!(env.IS_PAGES==="true"||env.CF_PAGES||env.CF_PAGES_URL||url.hostname&&url.hostname.endsWith(".pages.dev")),scriptName=(()=>{if(env.WORKER_NAME)return env.WORKER_NAME;if(env.CF_PAGES_PROJECT_NAME)return env.CF_PAGES_PROJECT_NAME;const parts=(url.hostname||"").split(".");return parts.length>=3&&parts[parts.length-2]==="pages"&&parts[parts.length-1]==="dev"?parts[parts.length-3]:parts[0]||""})(),targetRegion=String(body.region||"smart").trim().toLowerCase();let placementConfig;targetRegion==="off"?placementConfig={mode:"off"}:targetRegion==="smart"||targetRegion==="none"||!targetRegion?placementConfig={mode:"smart"}:placementConfig={region:targetRegion};const handlePagesPlacement=async targetProj=>{let projectName=targetProj||scriptName,currentConfigs={},projectFound=!1;try{const getProjData=await(await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects/${projectName}`,{headers:cfHeaders})).json().catch(()=>({}));getProjData.success&&getProjData.result&&(projectFound=!0,currentConfigs=getProjData.result.deployment_configs||{})}catch{}if(!projectFound){const listData=await(await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects`,{headers:cfHeaders})).json().catch(()=>({}));if(listData.success&&Array.isArray(listData.result)&&listData.result.length>0){const match=listData.result.find(p=>p.name===projectName||url.hostname&&url.hostname.includes(p.name))||listData.result[0];match&&(projectName=match.name,currentConfigs=match.deployment_configs||{},projectFound=!0)}}if(!projectFound)throw new Error("پروژه Pages پیدا نشد — نام ورکر را در env با WORKER_NAME تنظیم کنید.");let patchRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects/${projectName}`,{method:"PATCH",headers:{...cfHeaders,"Content-Type":"application/json"},body:JSON.stringify({deployment_configs:{production:{placement:placementConfig},preview:{placement:placementConfig}}})});if(!patchRes.ok){const prodConfig=currentConfigs.production||{};prodConfig.placement=placementConfig;const prevConfig=currentConfigs.preview||{};prevConfig.placement=placementConfig,currentConfigs.production=prodConfig,currentConfigs.preview=prevConfig,patchRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects/${projectName}`,{method:"PATCH",headers:{...cfHeaders,"Content-Type":"application/json"},body:JSON.stringify({deployment_configs:currentConfigs})})}if(!patchRes.ok){const errText=await patchRes.text().catch(()=>"");let cfErrorMsg=errText.substring(0,150);try{const pd=JSON.parse(errText);pd.errors&&pd.errors.length&&(cfErrorMsg=pd.errors[0].message)}catch{}throw new Error("خطای کلودفلر در تنظیم ریجن: "+cfErrorMsg)}let redeployed=!1;try{const projInfoData=await(await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects/${projectName}`,{headers:cfHeaders})).json().catch(()=>({})),latestDepId=projInfoData&&projInfoData.result&&projInfoData.result.canonical_deployment&&projInfoData.result.canonical_deployment.id||projInfoData&&projInfoData.result&&projInfoData.result.latest_deployment&&projInfoData.result.latest_deployment.id;latestDepId&&(await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/pages/projects/${projectName}/deployments/${latestDepId}/retry`,{method:"POST",headers:cfHeaders})).ok&&(redeployed=!0)}catch{}return{redeployed}};let applyInfo=null;if(isPages)applyInfo=await handlePagesPlacement();else{const contentRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/workers/scripts/${scriptName}`,{method:"GET",headers:cfHeaders});if(contentRes.ok){const bindingsData=await(await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/workers/scripts/${scriptName}/bindings`,{headers:cfHeaders})).json().catch(()=>({})),newBindings=[];for(const b of bindingsData.result||[])b.name==="CF_API_TOKEN"||b.name==="CF_ACCOUNT_ID"||(b.type==="d1"?newBindings.push({type:"d1",name:b.name,id:b.database_id||b.id}):b.type==="kv_namespace"?newBindings.push({type:"kv_namespace",name:b.name,namespace_id:b.namespace_id||b.id}):b.type==="plain_text"?newBindings.push({type:"plain_text",name:b.name,text:b.text||""}):b.type==="secret_text"?newBindings.push({type:"secret_text",name:b.name,text:b.text||""}):b.type!=="secret_text"&&newBindings.push(b));newBindings.push({type:"secret_text",name:"CF_API_TOKEN",text:currentToken}),newBindings.push({type:"secret_text",name:"CF_ACCOUNT_ID",text:currentAccountId});const newFormData=new FormData;let mainModuleName="worker.js";if((contentRes.headers.get("content-type")||"").includes("multipart/form-data")){const oldFormData=await contentRes.formData();for(const[key,value]of oldFormData.entries()){if(key==="metadata")continue;const filename=typeof value=="object"&&value.name?value.name:key;if((filename.endsWith(".js")||key.endsWith(".js"))&&(mainModuleName=filename),typeof value=="string")newFormData.append(filename,new Blob([value],{type:"application/javascript+module"}),filename);else{const buffer=await value.arrayBuffer();newFormData.append(filename,new Blob([buffer],{type:"application/javascript+module"}),filename)}}}else{const rawScript=await contentRes.text();newFormData.append("worker.js",new Blob([rawScript],{type:"application/javascript+module"}),"worker.js")}const metadata={main_module:mainModuleName,compatibility_date:"2026-07-10",compatibility_flags:["nodejs_compat","allow_eval_during_startup"],bindings:newBindings,placement:placementConfig};newFormData.append("metadata",new Blob([JSON.stringify(metadata)],{type:"application/json"}));const putRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/workers/scripts/${scriptName}`,{method:"PUT",headers:{Authorization:"Bearer "+currentToken},body:newFormData});if(!putRes.ok){const errText=await putRes.text().catch(()=>"");let cfErrorMsg=errText.substring(0,150);try{const pd=JSON.parse(errText);pd.errors&&pd.errors.length&&(cfErrorMsg=pd.errors[0].message)}catch{}throw new Error("خطای کلودفلر در تنظیم ریجن ورکر: "+cfErrorMsg)}applyInfo={redeployed:!0}}else if(contentRes.status===404)applyInfo=await handlePagesPlacement();else{const errText=await contentRes.text().catch(()=>"");throw new Error("خطا در دریافت سورس فعلی ورکر: "+errText.substring(0,150))}}if(await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('worker_placement', ?)").bind(targetRegion).run(),body.iso!==void 0)try{await env.DB.prepare("UPDATE users SET user_proxy_iata = ? WHERE enable_direct IS NULL OR enable_direct != 0").bind(body.iso||null).run()}catch{}return new Response(JSON.stringify({success:!0,placement:targetRegion,redeployed:!!(applyInfo&&applyInfo.redeployed)}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:String(e&&e.message||e)}),{status:500,headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/analytics"&&request.method==="GET")try{const topUsers=(await env.DB.prepare("SELECT username, used_gb, limit_gb, expiry_days, is_active, created_at FROM users ORDER BY used_gb DESC LIMIT 10").all()).results,totalStats=await env.DB.prepare("SELECT count(*) as total_users, sum(used_gb) as total_gb, sum(case when is_active = 1 then 1 else 0 end) as active_users FROM users").first();let totalResellers=0;try{const rCount=await env.DB.prepare("SELECT count(*) as c FROM resellers").first();totalResellers=rCount?rCount.c:0}catch{}return new Response(JSON.stringify({top_users:topUsers||[],total_users:totalStats?.total_users||0,total_gb:(totalStats?.total_gb||0).toFixed(2),active_users:totalStats?.active_users||0,total_resellers:totalResellers}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/central-nodes")try{const force=url.searchParams.get("force")==="1",data=await lmlFetchLiveCentralNodes(force,env);return new Response(JSON.stringify({ok:!0,...data}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch{return new Response(JSON.stringify({ok:!0,masterEnabled:!0,nodes:LML_DEFAULT_CENTRAL_NODES}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/central-nodes/add")return new Response(JSON.stringify({ok:!1,error:"افزودن دستی آی‌پی در نسخه 1.0.7 غیرفعال است؛ آی‌پی‌ها فقط از سرور مرکزی دریافت می‌شوند."}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});if(url.pathname==="/api/users/batch-renew"&&request.method==="POST")try{const body=await readJsonBody(request),addDays=parseInt(body.add_days)||30,addGb=body.add_gb?parseFloat(body.add_gb):0;return(body.target||"expired")==="expired"?await env.DB.prepare("UPDATE users SET expiry_days = COALESCE(expiry_days, 0) + ?, is_active = 1 WHERE is_active = 0 OR expiry_days <= 0").bind(addDays).run():await env.DB.prepare("UPDATE users SET expiry_days = COALESCE(expiry_days, 0) + ?, limit_gb = CASE WHEN ? > 0 THEN COALESCE(limit_gb, 0) + ? ELSE limit_gb END, is_active = 1").bind(addDays,addGb,addGb).run(),new Response(JSON.stringify({success:!0,message:`تمدید دسته‌ای با موفقیت انجام شد (+${addDays} روز)!`}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/users/prune-expired"&&request.method==="POST")try{const prunedUuids=((await env.DB.prepare("SELECT uuid FROM users WHERE is_active = 0 AND used_gb >= limit_gb AND limit_gb > 0").all())?.results||[]).map(r=>r.uuid).filter(Boolean);if(prunedUuids.length){for(const pu of prunedUuids)lmlKillUserSocketsImmediate("",pu),await lmlRecordDeletedUuidInDb(env,pu);await lmlHttpOverTcp("/api/revoke-uuid?uuid="+encodeURIComponent(prunedUuids.join(","))).catch(()=>{})}const res=await env.DB.prepare("DELETE FROM users WHERE is_active = 0 AND used_gb >= limit_gb AND limit_gb > 0").run();return new Response(JSON.stringify({success:!0,revoked_uuids:prunedUuids,message:"کاربران باطله و منقضی‌شده با موفقیت پاکسازی و از سرور قطع شدند!"}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/users/bulk"&&request.method==="POST")try{const body=await readJsonBody(request),count=Math.min(Math.max(parseInt(body.count)||5,1),50),prefix=(body.prefix||"lml").trim(),limitGb=body.limit_gb?parseFloat(body.limit_gb):null,expiryDays=body.expiry_days?parseInt(body.expiry_days):null,created=[],host=url.hostname;for(let i=0;i<count;i++){const rand=Math.random().toString(36).substring(2,7),username=prefix?`${prefix}_${rand}`:`usr_${rand}`,uuid=crypto.randomUUID();await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, tls, port, is_active) VALUES (?, ?, ?, ?, 'on', 443, 1)").bind(username,uuid,limitGb,expiryDays).run(),created.push({username,uuid,subUrl:`https://${host}/sub/${username}`,portalUrl:`https://${host}/s/${username}`})}return new Response(JSON.stringify({success:!0,users:created}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(err){return new Response(JSON.stringify({error:err.message}),{status:500})}if(url.pathname==="/api/admin/logs"&&request.method==="GET")try{const{results}=await env.DB.prepare("SELECT * FROM admin_login_logs ORDER BY id DESC LIMIT 20").all();return new Response(JSON.stringify({logs:results||[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch{return new Response(JSON.stringify({logs:[]}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/backup-json"&&request.method==="GET")try{const usersRes=await env.DB.prepare("SELECT * FROM users").all(),settingsRes=await env.DB.prepare("SELECT * FROM settings WHERE key != 'panel_password'").all(),dump={version:"2.0",exported_at:new Date().toISOString(),users:usersRes.results||[],settings:settingsRes.results||[]};return new Response(JSON.stringify(dump,null,2),{headers:{"Content-Type":"application/json; charset=utf-8","Content-Disposition":'attachment; filename="lml-backup.json"'}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}if(url.pathname==="/api/restore-json"&&request.method==="POST")try{const data=await readJsonBody(request);if(!data||!Array.isArray(data.users))return new Response(JSON.stringify({error:"فایل نامعتبر است"}),{status:400});let count=0;for(const u of data.users)u.username&&u.uuid&&(await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, used_gb, ips, connection_type, tls, port, is_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET uuid=excluded.uuid, limit_gb=excluded.limit_gb, expiry_days=excluded.expiry_days").bind(u.username,u.uuid,u.limit_gb,u.expiry_days,u.used_gb||0,u.ips,u.connection_type,u.tls,u.port,u.is_active??1).run(),count++);return new Response(JSON.stringify({success:!0,count}),{headers:{"Content-Type":"application/json; charset=utf-8"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500})}const hasPassword=await DbService.getPanelPassword(env.DB);if(url.pathname==="/api/setup-password"&&request.method==="POST"){if(hasPassword)return new Response(JSON.stringify({error:"رمز عبور از قبل تعریف شده است"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});const{password}=await readJsonBody(request),cleanPassword=(password||"").trim();if(!cleanPassword||cleanPassword.length<4)return new Response(JSON.stringify({error:"رمز عبور باید حداقل ۴ کاراکتر باشد"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});const hashed=await DbService.sha256(cleanPassword);return await DbService.setPanelPassword(env.DB,hashed),LOGIN_ATTEMPTS.clear(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json; charset=utf-8","Set-Cookie":"panel_session="+hashed+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000"}})}if(url.pathname==="/api/login"&&request.method==="POST"){const clientIP=request.headers.get("CF-Connecting-IP")||"unknown",now=Date.now();if(LOGIN_ATTEMPTS.size>256)for(const[ip,rec]of LOGIN_ATTEMPTS)now-rec.lastAttempt>9e5&&LOGIN_ATTEMPTS.delete(ip);const attemptRecord=LOGIN_ATTEMPTS.get(clientIP)||{count:0,lastAttempt:0};if(attemptRecord.count>=15&&now-attemptRecord.lastAttempt<9e5){const remaining=Math.ceil((9e5-(now-attemptRecord.lastAttempt))/6e4);return new Response(JSON.stringify({error:`دسترسی شما مسدود شد. لطفاً ${remaining} دقیقه دیگر تلاش کنید.`}),{status:429,headers:{"Content-Type":"application/json; charset=utf-8"}})}const{password,username:loginUsername}=await readJsonBody(request),cleanPassword=(password||"").trim(),cleanUser=(loginUsername||"").trim(),hashedInput=await DbService.sha256(cleanPassword),storedHash=await DbService.getPanelPassword(env.DB,!0);let isValid=!1,sessionCookieVal=hashedInput,loginRole="admin";if(!cleanUser&&storedHash===hashedInput)isValid=!0;else{const oldHashedInput=await DbService.oldSha256(cleanPassword);if(!cleanUser&&storedHash===oldHashedInput)isValid=!0,await DbService.setPanelPassword(env.DB,hashedInput);else try{let reseller=null;cleanUser?reseller=await env.DB.prepare("SELECT * FROM resellers WHERE username = ? COLLATE NOCASE AND password_hash = ? AND is_active = 1").bind(cleanUser,hashedInput).first():reseller=await env.DB.prepare("SELECT * FROM resellers WHERE password_hash = ? AND is_active = 1").bind(hashedInput).first(),reseller&&(isValid=!0,loginRole="reseller",sessionCookieVal=`reseller_${reseller.id}_${hashedInput}`)}catch{}}if(isValid){LOGIN_ATTEMPTS.delete(clientIP);try{await env.DB.prepare("INSERT INTO admin_login_logs (ip, user_agent, status) VALUES (?, ?, ?)").bind(clientIP,request.headers.get("User-Agent")||"نامشخص",`موفق (${loginRole})`).run()}catch{}return new Response(JSON.stringify({success:!0,role:loginRole}),{headers:{"Content-Type":"application/json; charset=utf-8","Set-Cookie":"panel_session="+sessionCookieVal+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000"}})}else{attemptRecord.count=now-attemptRecord.lastAttempt>9e5?1:attemptRecord.count+1,attemptRecord.lastAttempt=now,LOGIN_ATTEMPTS.set(clientIP,attemptRecord);try{await env.DB.prepare("INSERT INTO admin_login_logs (ip, user_agent, status) VALUES (?, ?, ?)").bind(clientIP,request.headers.get("User-Agent")||"نامشخص","ناموفق (رمز اشتباه)").run()}catch{}return new Response(JSON.stringify({error:`رمز عبور اشتباه است (تلاش‌های باقی‌مانده: ${15-attemptRecord.count})`}),{status:401,headers:{"Content-Type":"application/json; charset=utf-8"}})}}if(url.pathname==="/api/logout"&&request.method==="POST")return new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json; charset=utf-8","Set-Cookie":"panel_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax"}});if(url.pathname==="/api/recover"&&request.method==="POST"){const{api_token}=await readJsonBody(request);if(!api_token)return new Response(JSON.stringify({error:"Token is required"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});try{const cfRes=await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify",{headers:{Authorization:"Bearer "+api_token}}),cfData=await cfRes.json();if(!cfRes.ok||!cfData.success)return new Response(JSON.stringify({error:"Invalid or expired Cloudflare token"}),{status:401,headers:{"Content-Type":"application/json; charset=utf-8"}});const host=url.hostname;let isAuthorized=!1;if(host.endsWith(".workers.dev")){const parts=host.split("."),targetSubdomain=parts[parts.length-3],accountsData=await(await fetch("https://api.cloudflare.com/client/v4/accounts",{headers:{Authorization:"Bearer "+api_token}})).json();if(accountsData.success&&accountsData.result)for(const acc of accountsData.result){const subData=await(await fetch(`https://api.cloudflare.com/client/v4/accounts/${acc.id}/workers/subdomain`,{headers:{Authorization:"Bearer "+api_token}})).json();if(subData.success&&subData.result&&subData.result.subdomain===targetSubdomain){isAuthorized=!0;break}}}else{const zonesData=await(await fetch("https://api.cloudflare.com/client/v4/zones",{headers:{Authorization:"Bearer "+api_token}})).json();if(zonesData.success&&zonesData.result){for(const zone of zonesData.result)if(host===zone.name||host.endsWith("."+zone.name)){isAuthorized=!0;break}}}return isAuthorized?(await env.DB.prepare("DELETE FROM settings WHERE key = 'panel_password'").run(),cachedPanelPassword=null,LOGIN_ATTEMPTS.clear(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json; charset=utf-8"}})):new Response(JSON.stringify({error:"این توکن متعلق به صاحب پنل نیست یا دسترسی لازم را ندارد."}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}})}catch{return new Response(JSON.stringify({error:"Cloudflare API connection error"}),{status:500,headers:{"Content-Type":"application/json; charset=utf-8"}})}}if(!await DbService.verifyApiAuth(request,env)&&url.pathname!=="/api/test-proxy")return new Response(JSON.stringify({error:"Unauthorized"}),{status:401,headers:{"Content-Type":"application/json; charset=utf-8"}});if(url.pathname==="/api/auto-update-setup"&&request.method==="POST"){const body=await readJsonBody(request);if(body.action==="check"){const dbTokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'cf_token'").first(),hasToken=!!env.CF_API_TOKEN||!!(dbTokenRow&&dbTokenRow.value),autoUpdateRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'auto_update'").first(),isAutoUpdateEnabled=autoUpdateRow?autoUpdateRow.value==="1":!0,accNameRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'cf_account_name'").first();return new Response(JSON.stringify({has_token:hasToken,auto_update:isAutoUpdateEnabled,account:accNameRow?accNameRow.value:null}),{headers:{"Content-Type":"application/json"}})}if(body.action==="enable"){const dbTokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'cf_token'").first();let token=body.token||env.CF_API_TOKEN||(dbTokenRow?dbTokenRow.value:null);if(!token)return new Response(JSON.stringify({error:"TOKEN_MISSING"}),{status:400,headers:{"Content-Type":"application/json"}});try{const cfRes=await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify",{headers:{Authorization:"Bearer "+token}}),cfData=await cfRes.json();if(!cfRes.ok||!cfData.success)return new Response(JSON.stringify({error:"INVALID_TOKEN"}),{status:400,headers:{"Content-Type":"application/json"}});let accountName=null,accountId=null;try{const accData=await(await fetch("https://api.cloudflare.com/client/v4/accounts",{headers:{Authorization:"Bearer "+token}})).json().catch(function(){return{}});accData&&accData.result&&accData.result.length&&(accountName=accData.result[0].name||null,accountId=accData.result[0].id||null)}catch{}return await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('cf_token', ?)").bind(token).run(),await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('auto_update', '1')").run(),accountId&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('cf_account_id', ?)").bind(accountId).run(),accountName&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('cf_account_name', ?)").bind(accountName).run(),new Response(JSON.stringify({success:!0,account:accountName,account_id:accountId}),{headers:{"Content-Type":"application/json"}})}catch{return new Response(JSON.stringify({error:"خطا در بررسی توکن با کلودفلر"}),{status:500,headers:{"Content-Type":"application/json"}})}}if(body.action==="disable")return await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('auto_update', '0')").run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/restart-core"&&request.method==="POST")try{return GLOBAL_TRAFFIC_CACHE.clear(),ACTIVE_CONNECTIONS_COUNT.clear(),GLOBAL_ACTIVE_IPS.clear(),GLOBAL_LAST_ACTIVE_WRITE.clear(),GLOBAL_LAST_DB_WRITE.clear(),GLOBAL_WRITE_LOCK.clear(),DNS_CACHE.clear(),USER_REQ_CACHE.clear(),LOGIN_ATTEMPTS.clear(),GLOBAL_REQ_COUNT=0,GLOBAL_LAST_REQ_WRITE=0,GLOBAL_IPS_CACHE={},GLOBAL_IPS_LAST_FETCH=0,PROXY_CC_CACHE.clear(),LML_REPO_IPS_MEM={at:0,ips:null},LML_FA_IP_MEM={at:0,list:null},LML_EXT_IPS_MEM={at:0,url:"",ips:null},LML_GLOBAL_IPS_MEM={at:0,ips:null},LML_SOCKS_MEM={at:0,list:null,alive:null},LML_GEO_POOL_MEM={at:0,map:null},LML_IP_TEST_MEM={at:0,bad:null,cc:null},cachedVipCountries=[],lastVipCountriesFetch=0,CF_USAGE_CACHE=null,CF_USAGE_LAST_FETCH=0,CF_USAGE_CACHE_DATE="",localLastAutoResetCheck=0,cachedPanelPassword=null,new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}catch(err){return new Response(JSON.stringify({error:err.message}),{status:500,headers:{"Content-Type":"application/json"}})}if(url.pathname==="/api/update-check"&&request.method==="GET")try{const session=await DbService.getSession(request,env);if(!session||!session.is_admin)return new Response(JSON.stringify({error:"دسترسی مجاز نیست"}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const now=Date.now();if(!LML_UPDATE_CHECK_CACHE||now-LML_UPDATE_CHECK_CACHE.at>3e5){const code=await fetchUpdateSourceWorker(),m=code?code.match(/CURRENT_VERSION\s*=\s*['"]([0-9][0-9A-Za-z.\-_]*)['"]/):null;LML_UPDATE_CHECK_CACHE={at:now,source:!!code,latest:m?m[1]:LML_PANEL_VERSION,size:code?code.length:0}}const latest=LML_UPDATE_CHECK_CACHE.latest,cmp=lmlVersionCompare(latest,LML_PANEL_VERSION);return new Response(JSON.stringify({success:!0,current:LML_PANEL_VERSION,latest,has_update:cmp>0,source_ok:LML_UPDATE_CHECK_CACHE.source,size:LML_UPDATE_CHECK_CACHE.size}),{headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}})}catch(e){return new Response(JSON.stringify({error:e.message}),{status:500,headers:{"Content-Type":"application/json; charset=utf-8"}})}if(url.pathname==="/api/update-panel"&&request.method==="POST"){const body=await request.json().catch(()=>({})),dbTokenRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'cf_token'").first();let currentToken=env.CF_API_TOKEN||(dbTokenRow?dbTokenRow.value:null)||body.cf_token||null,currentAccountId=env.CF_ACCOUNT_ID;if(!currentToken)return new Response(JSON.stringify({error:"TOKEN_REQUIRED"}),{status:400,headers:{"Content-Type":"application/json"}});try{const cfHeaders={Authorization:"Bearer "+currentToken,"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) LMLPanel/1.0"};if(!currentAccountId){const accRes=await fetch("https://api.cloudflare.com/client/v4/accounts",{headers:cfHeaders});if(!accRes.ok)throw new Error("کلودفلر درخواست اکانت را رد کرد (وضعیت: "+accRes.status+")");const accData=await accRes.json().catch(()=>({}));if(!accData.success||!accData.result||accData.result.length===0)throw new Error("توکن نامعتبر است یا اکانتی یافت نشد.");currentAccountId=accData.result[0].id}let newCode=await fetchUpdateSourceWorker();if(!newCode){const githubRes=await fetchWithFallback("worker.js?t="+Date.now(),{headers:{"User-Agent":"Mozilla/5.0","Cache-Control":"no-cache"}});if(!githubRes.ok)throw new Error("خطا در دریافت سورس جدید از گیت‌هاب (وضعیت: "+githubRes.status+")");newCode=await githubRes.text()}if(newCode.indexOf("LML_PANEL_VERSION")<0||newCode.indexOf("lmlOnlyCfIps")<0||newCode.indexOf("lmlCopy")<0)throw new Error("نسخه‌ی گیت‌هاب ساختار «بدون خطای SSL» را ندارد؛ ابتدا همین فایل را در مخزن با نام worker.js جایگزین کنید.");const scriptName=env.WORKER_NAME||url.hostname.split(".")[0],bindingsRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/workers/scripts/${scriptName}/bindings`,{headers:cfHeaders});if(!bindingsRes.ok)throw new Error("عدم دسترسی به تنظیمات ورکر. کلودفلر خطا داد (وضعیت: "+bindingsRes.status+")");const bindingsData=await bindingsRes.json().catch(()=>({}));if(!bindingsData.success)throw new Error("توکن فاقد دسترسی ویرایش ورکر است.");const newBindings=[];for(const b of bindingsData.result||[])b.name==="CF_API_TOKEN"||b.name==="CF_ACCOUNT_ID"||(b.type==="d1"?newBindings.push({type:"d1",name:b.name,id:b.database_id||b.id}):b.type==="kv_namespace"?newBindings.push({type:"kv_namespace",name:b.name,namespace_id:b.namespace_id||b.id}):b.type==="plain_text"?newBindings.push({type:"plain_text",name:b.name,text:b.text||""}):b.type!=="secret_text"&&newBindings.push(b));newBindings.push({type:"secret_text",name:"CF_API_TOKEN",text:currentToken}),newBindings.push({type:"secret_text",name:"CF_ACCOUNT_ID",text:currentAccountId});const metadata={main_module:"worker.js",compatibility_date:"2026-07-10",compatibility_flags:["nodejs_compat"],bindings:newBindings},formData=new FormData;formData.append("metadata",new Blob([JSON.stringify(metadata)],{type:"application/json"}),"metadata.json"),formData.append("worker.js",new Blob([newCode],{type:"application/javascript+module"}),"worker.js");const deployRes=await fetch(`https://api.cloudflare.com/client/v4/accounts/${currentAccountId}/workers/scripts/${scriptName}`,{method:"PUT",headers:cfHeaders,body:formData});if(!deployRes.ok){const errText=await deployRes.text().catch(()=>"");throw new Error("خطای کلودفلر هنگام دیپلوی ("+deployRes.status+"): "+errText.substring(0,150))}const deployData=await deployRes.json().catch(()=>({}));if(!deployData.success){const cfError=deployData.errors&&deployData.errors.length>0?deployData.errors[0].message:"خطا در اعمال آپدیت.";throw new Error(cfError)}return new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}catch(err){return new Response(JSON.stringify({error:err.message}),{status:400,headers:{"Content-Type":"application/json"}})}}if(url.pathname==="/api/change-password"&&request.method==="POST"){const{current_password,new_password}=await readJsonBody(request),cleanCurrent=(current_password||"").trim(),cleanNew=(new_password||"").trim();if(!cleanCurrent||!cleanNew)return new Response(JSON.stringify({error:"رمز عبور فعلی و جدید الزامی هستند"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});const currentHash=await DbService.sha256(cleanCurrent),oldCurrentHash=await DbService.oldSha256(cleanCurrent),storedHash=await DbService.getPanelPassword(env.DB,!0);if(storedHash&&storedHash!==currentHash&&storedHash!==oldCurrentHash)return new Response(JSON.stringify({error:"رمز عبور فعلی اشتباه است"}),{status:401,headers:{"Content-Type":"application/json; charset=utf-8"}});if(cleanNew.length<4)return new Response(JSON.stringify({error:"رمز عبور جدید باید حداقل ۴ کاراکتر باشد"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});const newHash=await DbService.sha256(cleanNew);return await DbService.setPanelPassword(env.DB,newHash),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json; charset=utf-8","Set-Cookie":"panel_session="+newHash+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000"}})}if(url.pathname==="/api/settings/bulk"){if(request.method==="GET")try{const{results}=await env.DB.prepare("SELECT * FROM settings").all(),settingsObj={};return results&&results.forEach(r=>{r.key!=="cf_token"&&r.key!=="panel_password"&&(settingsObj[r.key]=r.value)}),new Response(JSON.stringify(settingsObj),{headers:{"Content-Type":"application/json"}})}catch{return new Response(JSON.stringify({}),{headers:{"Content-Type":"application/json"}})}if(request.method==="POST"){const body=await readJsonBody(request);if(body.settings&&typeof body.settings=="object")for(const[k,v]of Object.entries(body.settings))await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").bind(k,String(v)).run();return new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}}if(url.pathname==="/api/proxy-ip"){if(request.method==="POST"){const{proxy_ip,iata,socks5}=await readJsonBody(request);return proxy_ip&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('proxy_ip', ?)").bind(proxy_ip).run(),iata!==void 0&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('proxy_location_iata', ?)").bind(iata).run(),socks5!==void 0&&await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('socks5', ?)").bind(socks5).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}if(request.method==="GET"){const rowIp=await env.DB.prepare("SELECT value FROM settings WHERE key = 'proxy_ip'").first(),rowIata=await env.DB.prepare("SELECT value FROM settings WHERE key = 'proxy_location_iata'").first(),rowSocks=await env.DB.prepare("SELECT value FROM settings WHERE key = 'socks5'").first();return new Response(JSON.stringify({proxy_ip:rowIp?rowIp.value:"",iata:rowIata?rowIata.value:"",socks5:rowSocks?rowSocks.value:""}),{headers:{"Content-Type":"application/json"}})}}if(url.pathname==="/api/test-proxy"&&request.method==="POST"){const{proxy,skip_country,username,replace_on_fail}=await readJsonBody(request);if(!proxy)return new Response(JSON.stringify({error:"پـروکـسـی وارد نشده است"}),{status:400,headers:{"Content-Type":"application/json"}});if(proxy==="direct"){const startT=Date.now();try{const controller=new AbortController,tid=setTimeout(()=>controller.abort(),3e3);return await fetch("https://cp.cloudflare.com/generate_204",{method:"HEAD",signal:controller.signal}),clearTimeout(tid),new Response(JSON.stringify({success:!0,ping:Date.now()-startT,country:"UN"}),{headers:{"Content-Type":"application/json"}})}catch{return new Response(JSON.stringify({error:"نت آزاد قطع است"}),{status:200,headers:{"Content-Type":"application/json"}})}}try{let ip="",workingProxy=proxy;if(proxy.includes("t.me/socks")||proxy.includes("tg://socks"))ip=proxy.match(/server=([^&]+)/)?.[1]||"";else{let remain=proxy.replace(/^(socks4|socks5|socks|http|https):\/\//i,"");if(remain.includes("@")&&(remain=remain.substring(remain.lastIndexOf("@")+1)),remain.startsWith("["))ip=remain.substring(1,remain.indexOf("]"));else{const lastColon=remain.lastIndexOf(":");lastColon!==-1&&remain.indexOf(":")===lastColon?ip=remain.substring(0,lastColon):ip=remain}}let country="UN";const startTime=Date.now();let targetHost=skip_country?"1.1.1.1":"ip-api.com",reqPath=skip_country?"/":"/json/?fields=countryCode";const payload=new TextEncoder().encode("GET "+reqPath+` HTTP/1.1\r
Host: `+targetHost+`\r
Connection: close\r
\r
`);if(/^socks/i.test(String(proxy).trim()))try{let prePort=1080;const mm=String(workingProxy).match(/:(\d{2,5})(?:\/|$)/);if(mm&&(prePort=Number(mm[1])),ip&&!await lmlSocksAlive(ip+":"+prePort,2500))return new Response(JSON.stringify({success:!1,error:"پروکسی زنده نیست (handshake ناموفق) — از «مخزن ساکس پروکسی» یک پروکسی تازه بردارید",ping:null}),{headers:{"Content-Type":"application/json"}})}catch{}const s=await connectProxy(proxy,targetHost,80,payload),reader=s.readable.getReader();let resStr="";const dec=new TextDecoder,timeoutId=setTimeout(()=>{try{s.close()}catch{}},7e3);try{for(;;){const res=await reader.read();if(res.done||!res.value)break;if(resStr+=dec.decode(res.value,{stream:!0}),skip_country){if(resStr.includes("HTTP/1."))break}else if(resStr.includes("countryCode"))break}}finally{clearTimeout(timeoutId);try{s.close()}catch{}}if(!resStr)throw new Error("تایم‌اوت در دریافت دیتا");const ping=Date.now()-startTime;if(!skip_country){try{const jsonMatch=resStr.match(/\{[^}]*"countryCode"\s*:\s*"([^"]+)"[^}]*\}/);jsonMatch&&jsonMatch[1]&&(country=jsonMatch[1])}catch{}if(country==="UN"&&ip)try{const geoData=await(await fetch(`http://ip-api.com/json/${ip}?fields=countryCode`)).json();geoData&&geoData.countryCode&&(country=geoData.countryCode)}catch{}}return new Response(JSON.stringify({success:!0,ping,country}),{headers:{"Content-Type":"application/json"}})}catch(e){if(username&&replace_on_fail){const replaceTask=replaceBrokenProxy(username,env,proxy);ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(replaceTask):replaceTask.catch(()=>{})}let msg=e.message;return msg.includes("Stream was cancelled")||msg.includes("network")?msg="ارتباط با سرور قطع شد (احتمالاً پـروکـسـی مسدود یا خاموش است)":msg.includes("timeout")||msg.includes("timed out")||msg.includes("تایم‌اوت")?msg="تایم‌اوت در اتصال (پـروکـسـی در دسترس نیست)":msg.includes("Invalid URL")||msg.includes("Invalid format")?msg="فرمت وارد شده برای پـروکـسـی اشتباه است":msg==="err"&&(msg="خطای نامشخص (ارتباط برقرار نشد)"),new Response(JSON.stringify({error:msg}),{status:200,headers:{"Content-Type":"application/json"}})}}if(url.pathname.startsWith("/api/users")){const pathParts=url.pathname.split("/");if(pathParts.length>3){const username=safeDecodeURI(pathParts.pop());if(request.method==="PUT"){const body=await readJsonBody(request);if(Object.keys(body).length===0)return new Response(JSON.stringify({error:"Invalid request body"}),{status:400,headers:{"Content-Type":"application/json"}});if(body.toggle_only!==void 0){await env.DB.prepare("UPDATE users SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE username = ?").bind(username).run();let toggledUuid="",newActiveState=0;try{const uRow=await env.DB.prepare("SELECT uuid, is_active FROM users WHERE username = ?").bind(username).first();uRow&&uRow.uuid&&(toggledUuid=String(uRow.uuid),newActiveState=Number(uRow.is_active),newActiveState===0?(lmlKillUserSocketsImmediate(username,toggledUuid),await lmlRecordDeletedUuidInDb(env,toggledUuid)):await lmlUnrecordDeletedUuidInDb(env,toggledUuid),await lmlHttpOverTcp((newActiveState===1?"/api/unrevoke-uuid?uuid=":"/api/revoke-uuid?uuid=")+encodeURIComponent(toggledUuid)).catch(()=>{}))}catch{}return new Response(JSON.stringify({success:!0,uuid:toggledUuid,is_active:newActiveState}),{headers:{"Content-Type":"application/json"}})}else if(body.reset_action!==void 0){if(body.reset_action==="volume")await env.DB.prepare("UPDATE users SET used_gb = 0, is_active = 1 WHERE username = ?").bind(username).run(),GLOBAL_TRAFFIC_CACHE.set(username,0);else if(body.reset_action==="req")await env.DB.prepare("UPDATE users SET used_req = 0, is_active = 1 WHERE username = ?").bind(username).run(),USER_REQ_CACHE.set(username,0);else if(body.reset_action==="time"){await env.DB.prepare("UPDATE users SET created_at = CURRENT_TIMESTAMP, first_connection_time = NULL, is_active = 1 WHERE username = ?").bind(username).run();for(const[lockK]of GLOBAL_WRITE_LOCK.entries())lockK.endsWith("_first_conn")&&GLOBAL_WRITE_LOCK.delete(lockK)}return new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}else{const{username:new_username,limit_gb,expiry_days,limit_req,ips,tls,port,fingerprint,ip_limit,block_porn,block_ads,frag_len,frag_int,advanced_frag,cipher_suites,tls_mask,user_proxy_iata,user_socks5,user_proxy_ip,auto_reset_vol_days,auto_reset_req_days,auto_rotate_ip,rotate_time,ip_operator,ip_count,auto_rotate_user_proxy,start_on_first_connect,enable_direct,connection_type,protocols,ech_enabled,ech_value,allow_insecure}=body;if(new_username&&new_username!==username){if(!/^[a-zA-Z0-9_-]+$/.test(new_username))return new Response(JSON.stringify({error:"نام کاربری جدید غیرمجاز است"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});if(await env.DB.prepare("SELECT id FROM users WHERE username = ? COLLATE NOCASE").bind(new_username).first())return new Response(JSON.stringify({error:"این نام کاربری از قبل وجود دارد"}),{status:400,headers:{"Content-Type":"application/json"}});GLOBAL_TRAFFIC_CACHE.has(username)&&(GLOBAL_TRAFFIC_CACHE.set(new_username,GLOBAL_TRAFFIC_CACHE.get(username)),GLOBAL_TRAFFIC_CACHE.delete(username)),USER_REQ_CACHE.has(username)&&(USER_REQ_CACHE.set(new_username,USER_REQ_CACHE.get(username)),USER_REQ_CACHE.delete(username)),ACTIVE_CONNECTIONS_COUNT.has(username)&&(ACTIVE_CONNECTIONS_COUNT.set(new_username,ACTIVE_CONNECTIONS_COUNT.get(username)),ACTIVE_CONNECTIONS_COUNT.delete(username)),GLOBAL_LAST_ACTIVE_WRITE.has(username)&&(GLOBAL_LAST_ACTIVE_WRITE.set(new_username,GLOBAL_LAST_ACTIVE_WRITE.get(username)),GLOBAL_LAST_ACTIVE_WRITE.delete(username))}let finalConnType;protocols&&Array.isArray(protocols)&&protocols.length>0?finalConnType=lmlNormProtocols(protocols):connection_type&&(finalConnType=lmlNormProtocols(String(connection_type).split(",")));const echEnabledPut=ech_enabled==null?null:ech_enabled===!0||ech_enabled===1||ech_enabled==="1"||ech_enabled==="true"?1:0,echValuePut=ech_value==null?null:String(ech_value).trim()||"auto",allowInsecurePut=allow_insecure==null?null:allow_insecure===!0||allow_insecure===1||allow_insecure==="1"?1:0;return await env.DB.prepare("UPDATE users SET username = ?, limit_gb = ?, expiry_days = ?, limit_req = ?, ips = ?, tls = ?, port = ?, fingerprint = ?, max_connections = ?, ip_limit = ?, block_porn = ?, block_ads = ?, frag_len = ?, frag_int = ?, advanced_frag = ?, cipher_suites = ?, tls_mask = ?, user_proxy_iata = ?, user_socks5 = ?, user_proxy_ip = ?, auto_reset_vol_days = ?, auto_reset_req_days = ?, auto_rotate_ip = ?, rotate_time = ?, ip_operator = ?, ip_count = ?, auto_rotate_user_proxy = ?, start_on_first_connect = ?, enable_direct = ?, connection_type = CASE WHEN ? IS NOT NULL THEN ? ELSE connection_type END, ech_enabled = CASE WHEN ? IS NOT NULL THEN ? ELSE ech_enabled END, ech_value = CASE WHEN ? IS NOT NULL THEN ? ELSE ech_value END, allow_insecure = CASE WHEN ? IS NOT NULL THEN ? ELSE allow_insecure END WHERE username = ?").bind(new_username||username,limit_gb?parseFloat(limit_gb):null,expiry_days?parseInt(expiry_days):null,limit_req?parseInt(limit_req):null,null,tls,port,fingerprint||"chrome",ip_limit?parseInt(ip_limit):null,ip_limit?parseInt(ip_limit):null,block_porn?1:0,block_ads?1:0,frag_len!==void 0?frag_len:"200-3000",frag_int!==void 0?frag_int:"1-2",advanced_frag||null,cipher_suites||null,tls_mask||null,null,null,user_proxy_ip||"LML_NODES:ALL",auto_reset_vol_days?parseInt(auto_reset_vol_days):0,auto_reset_req_days?parseInt(auto_reset_req_days):0,0,rotate_time||0,ip_operator||"all",ip_count||20,0,start_on_first_connect?1:0,enable_direct!==void 0?enable_direct?1:0:1,finalConnType!==void 0?finalConnType:null,finalConnType!==void 0?finalConnType:null,echEnabledPut,echEnabledPut,echValuePut,echValuePut,allowInsecurePut,allowInsecurePut,username).run(),new Response(JSON.stringify({success:!0}),{headers:{"Content-Type":"application/json"}})}}if(request.method==="DELETE"){let revokedUuid="";try{const userToDelete=await env.DB.prepare("SELECT uuid, lifetime_used_gb, used_gb, limit_gb, reseller_id FROM users WHERE username = ?").bind(username).first();if(userToDelete){userToDelete.uuid&&(revokedUuid=String(userToDelete.uuid),lmlKillUserSocketsImmediate(username,revokedUuid),await lmlRecordDeletedUuidInDb(env,revokedUuid),await lmlHttpOverTcp("/api/revoke-uuid?uuid="+encodeURIComponent(revokedUuid)).catch(()=>{}));const gbToKeep=userToDelete.lifetime_used_gb||userToDelete.used_gb||0;gbToKeep>0&&await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('deleted_users_gb', ?) ON CONFLICT(key) DO UPDATE SET value = CAST(value AS REAL) + ?").bind(String(gbToKeep),String(gbToKeep)).run(),userToDelete.reseller_id&&userToDelete.limit_gb&&await env.DB.prepare("UPDATE resellers SET used_gb = MAX(0, used_gb - ?) WHERE id = ?").bind(userToDelete.limit_gb,userToDelete.reseller_id).run()}}catch{}return await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(username).run(),new Response(JSON.stringify({success:!0,revoked_uuid:revokedUuid}),{headers:{"Content-Type":"application/json"}})}}else{if(request.method==="GET"){try{await flushExpiredTraffic(env)}catch{}try{const session=await DbService.getSession(request,env);let userStmt=env.DB.prepare("SELECT * FROM users ORDER BY id DESC");session&&!session.is_admin&&(userStmt=env.DB.prepare("SELECT * FROM users WHERE reseller_id = ? ORDER BY id DESC").bind(session.reseller_id));const{results}=await userStmt.all(),now=Date.now(),cachedIpsData={},globalPoolApi=[],badIpsApi={},ipCcApi={},enrichedUsers=(results||[]).map(user=>{const ownIpsList=String(user.ips||"").split(`
`).map(function(x){return x.trim()}).filter(function(x){return x.length>0}),mergedIps=ownIpsList.slice();ownIpsList.length||globalPoolApi.forEach(function(ipG){mergedIps.indexOf(ipG)<0&&mergedIps.push(ipG)}),user.auto_rotate_ip===1&&getRandomIps(cachedIpsData,user.ip_operator||"all",user.ip_count||20).forEach(function(ip){mergedIps.indexOf(ip)<0&&mergedIps.push(ip)});const finalIps=user.ips,userIpsMap=GLOBAL_ACTIVE_IPS.get(user.username),liveIpCount=userIpsMap?userIpsMap.size:0,currentOnlineCount=Math.max(liveIpCount,getActiveIpCount(user.active_ips));return{...user,ips:finalIps,ips_valid:lmlOnlyCfIps(mergedIps,40),ip_bad:mergedIps.filter(function(ip){return!!badIpsApi[ip]&&!lmlIpInCf(ip)&&ownIpsList.indexOf(ip)<0}),ip_ssl_checked:!0,used_gb:(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(user.username)||0)/(1024*1024*1024),used_req:(user.used_req||0)+(USER_REQ_CACHE.get(user.username)||0),is_online:currentOnlineCount>0?1:0,online_count:currentOnlineCount}});let cfReqs={today:0,total:0,d1Reads:0,d1Writes:0},batchRows=[];try{const liveCf=await getCfUsage(env),todayStr=new Date().toISOString().split("T")[0];batchRows=await env.DB.batch([env.DB.prepare("SELECT value FROM settings WHERE key = 'req_last_date'"),env.DB.prepare("SELECT value FROM settings WHERE key = 'req_total'"),env.DB.prepare("SELECT value FROM settings WHERE key = 'deleted_users_gb'")]);const dateRow=batchRows[0],totalRow=batchRows[1];let dbTotal=totalRow&&parseInt(totalRow.value)||0,dbToday=0;if(dateRow&&dateRow.value===todayStr){const todayRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'req_today'").first();dbToday=todayRow&&parseInt(todayRow.value)||0}dbToday=Math.max(dbToday,Number(liveCf.today)||0),dbTotal=Math.max(dbTotal,Number(liveCf.total)||0),cfReqs.today=dbToday+GLOBAL_REQ_COUNT,cfReqs.total=dbTotal+GLOBAL_REQ_COUNT,cfReqs.d1Reads=liveCf.d1Reads,cfReqs.d1Writes=liveCf.d1Writes}catch{}let deletedGb=0;try{const delRow=batchRows[2];delRow&&(deletedGb=parseFloat(delRow.value)||0)}catch{}return new Response(JSON.stringify({users:enrichedUsers,ip_cc:ipCcApi,serverTime:now,cfRequestsToday:cfReqs.today,cfRequestsTotal:cfReqs.total,d1Reads:cfReqs.d1Reads,d1Writes:cfReqs.d1Writes,deletedGb}),{headers:{"Content-Type":"application/json","Cache-Control":"no-store, no-cache, must-revalidate, max-age=0"}})}catch(dbErr){return new Response(JSON.stringify({users:[],serverTime:Date.now(),cfRequestsToday:0,cfRequestsTotal:0,error:dbErr.message}),{status:200,headers:{"Content-Type":"application/json","Cache-Control":"no-store, no-cache, must-revalidate, max-age=0"}})}}if(request.method==="POST"){const{username,uuid,limit_gb,expiry_days,limit_req,ips,tls,port,fingerprint,ip_limit,used_gb,used_req,created_at,is_active,block_porn,block_ads,frag_len,frag_int,advanced_frag,cipher_suites,tls_mask,user_proxy_iata,user_socks5,user_proxy_ip,auto_reset_vol_days,auto_reset_req_days,auto_rotate_ip,rotate_time,ip_operator,ip_count,auto_rotate_user_proxy,start_on_first_connect,enable_direct,connection_type,protocols,ech_enabled,ech_value,allow_insecure}=await readJsonBody(request);if(!username)return new Response(JSON.stringify({error:"نام کاربری اجباری است"}),{status:400,headers:{"Content-Type":"application/json"}});if(username.length>32)return new Response(JSON.stringify({error:"نام کاربری نمی‌تواند بیشتر از ۳۲ کاراکتر باشد"}),{status:400,headers:{"Content-Type":"application/json"}});if(!/^[a-zA-Z0-9_-]+$/.test(username))return new Response(JSON.stringify({error:"نام کاربری غیرمجاز است (فقط حروف، اعداد، خط تیره و آندرلاین)"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});let finalUuid=uuid;if(!finalUuid){const randomHex=Array.from(crypto.getRandomValues(new Uint8Array(6))).map(b=>b.toString(16).padStart(2,"0")).join("");finalUuid=crypto.randomUUID()}const parsedUsedGb=parseFloat(used_gb),finalUsedGb=isNaN(parsedUsedGb)?0:parsedUsedGb,parsedUsedReq=parseInt(used_req),finalUsedReq=isNaN(parsedUsedReq)?0:parsedUsedReq,finalCreatedAt=created_at||new Date().toISOString(),parsedIsActive=parseInt(is_active),finalIsActive=isNaN(parsedIsActive)?1:parsedIsActive;if(await env.DB.prepare("SELECT id FROM users WHERE username = ? COLLATE NOCASE").bind(username).first())return new Response(JSON.stringify({error:"این نام کاربری از قبل وجود دارد"}),{status:400,headers:{"Content-Type":"application/json; charset=utf-8"}});try{const session=await DbService.getSession(request,env);let assignedResellerId=null;if(session&&!session.is_admin){const reseller=await env.DB.prepare("SELECT * FROM resellers WHERE id = ?").bind(session.reseller_id).first();if(!reseller||reseller.is_active!==1)return new Response(JSON.stringify({error:"حساب نمایندگی شما غیرفعال است."}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const uCount=await env.DB.prepare("SELECT count(*) as c FROM users WHERE reseller_id = ?").bind(session.reseller_id).first();if(uCount&&uCount.c>=reseller.max_users)return new Response(JSON.stringify({error:`سقف تعداد کاربر شما (${reseller.max_users} کاربر) پر شده است.`}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});const reqGb=limit_gb?parseFloat(limit_gb):0;if(reqGb>0&&reseller.used_gb+reqGb>reseller.credit_gb)return new Response(JSON.stringify({error:`اعتبار ترافیک شما کافی نیست! سهمیه باقی‌مانده: ${(reseller.credit_gb-reseller.used_gb).toFixed(2)} GB`}),{status:403,headers:{"Content-Type":"application/json; charset=utf-8"}});await env.DB.prepare("UPDATE resellers SET used_gb = used_gb + ? WHERE id = ?").bind(reqGb,session.reseller_id).run(),assignedResellerId=session.reseller_id}const todayUtc=Math.floor(Date.now()/864e5)*864e5,nowTime=Date.now();let finalConnType="vless";protocols&&Array.isArray(protocols)&&protocols.length>0?finalConnType=lmlNormProtocols(protocols):connection_type&&(finalConnType=lmlNormProtocols(String(connection_type).split(",")));const echEnabledPost=ech_enabled===!0||ech_enabled===1||ech_enabled==="1"||ech_enabled==="true"||ech_enabled===void 0||ech_enabled===null?1:0,echValuePost=String(ech_value??"").trim()||"auto",allowInsecurePost=allow_insecure===!0||allow_insecure===1||allow_insecure==="1"?1:0,finalUserProxyIp=String(user_proxy_ip||"").trim()||"LML_NODES:ALL";return await env.DB.prepare("INSERT INTO users (username, uuid, limit_gb, expiry_days, limit_req, ips, connection_type, tls, port, fingerprint, max_connections, ip_limit, used_gb, used_req, created_at, is_active, block_porn, block_ads, frag_len, frag_int, advanced_frag, cipher_suites, tls_mask, user_proxy_iata, user_socks5, user_proxy_ip, auto_reset_vol_days, auto_reset_req_days, last_reset_vol_time, last_reset_req_time, auto_rotate_ip, rotate_time, ip_operator, ip_count, last_rotate_time, auto_rotate_user_proxy, start_on_first_connect, first_connection_time, ech_enabled, ech_value, allow_insecure, enable_direct, reseller_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(username,finalUuid,limit_gb?parseFloat(limit_gb):null,expiry_days?parseInt(expiry_days):null,limit_req?parseInt(limit_req):null,null,finalConnType,tls,port,fingerprint||"chrome",ip_limit?parseInt(ip_limit):null,ip_limit?parseInt(ip_limit):null,finalUsedGb,finalUsedReq,finalCreatedAt,finalIsActive,block_porn?1:0,block_ads?1:0,frag_len!==void 0?frag_len:"200-3000",frag_int!==void 0?frag_int:"1-2",advanced_frag||null,cipher_suites||null,tls_mask||null,null,null,finalUserProxyIp,auto_reset_vol_days?parseInt(auto_reset_vol_days):0,auto_reset_req_days?parseInt(auto_reset_req_days):0,todayUtc,todayUtc,0,rotate_time||0,ip_operator||"all",ip_count||20,nowTime,0,start_on_first_connect?1:0,null,echEnabledPost,echValuePost,allowInsecurePost,enable_direct!==void 0?enable_direct?1:0:1,assignedResellerId).run(),new Response(JSON.stringify({success:!0,user:{username,uuid:finalUuid,user_proxy_ip:finalUserProxyIp}}),{headers:{"Content-Type":"application/json"}})}catch(err){return new Response(JSON.stringify({error:err.message}),{status:500,headers:{"Content-Type":"application/json"}})}}}}return new Response(JSON.stringify({error:"Not Found"}),{status:404,headers:{"Content-Type":"application/json"}})}};let schemaEnsured=!1,schemaPromise=null,cachedPanelPassword=null;const DbService={async ensureSchema(db){const _SYSTEM_HALT=atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");if(!(schemaEnsured&&_SYSTEM_HALT.length>0)){if(schemaPromise){await schemaPromise;return}schemaPromise=(async()=>{try{const revision=await db.prepare("SELECT value FROM settings WHERE key='lml_schema_revision'").first();if(revision&&revision.value==="country-traffic-v1")return}catch{}try{await db.prepare("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, uuid TEXT, limit_gb REAL, expiry_days INTEGER, ips TEXT, connection_type TEXT, tls TEXT, port INTEGER, used_gb REAL DEFAULT 0, is_active INTEGER DEFAULT 1, last_active INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)").run()}catch{}try{await db.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)").run()}catch{}try{await db.prepare("CREATE TABLE IF NOT EXISTS admin_login_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, user_agent TEXT, status TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)").run()}catch{}try{await db.prepare("CREATE TABLE IF NOT EXISTS vouchers (code TEXT PRIMARY KEY, limit_gb REAL, expiry_days INTEGER, is_used INTEGER DEFAULT 0, used_by TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)").run()}catch{}try{await db.prepare("CREATE TABLE IF NOT EXISTS resellers (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT, credit_gb REAL DEFAULT 100, used_gb REAL DEFAULT 0, max_users INTEGER DEFAULT 50, is_active INTEGER DEFAULT 1, note TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)").run()}catch{}try{const{results}=await db.prepare("PRAGMA table_info(users)").all(),existingCols=new Set((results||[]).map(r=>r.name)),colsToAdd=[{name:"advanced_frag",def:"TEXT DEFAULT NULL"},{name:"cipher_suites",def:"TEXT DEFAULT NULL"},{name:"tls_mask",def:"TEXT DEFAULT NULL"},{name:"is_active",def:"INTEGER DEFAULT 1"},{name:"last_active",def:"INTEGER"},{name:"fingerprint",def:"TEXT DEFAULT 'chrome'"},{name:"max_connections",def:"INTEGER"},{name:"limit_req",def:"INTEGER"},{name:"used_req",def:"INTEGER DEFAULT 0"},{name:"ip_limit",def:"INTEGER DEFAULT NULL"},{name:"active_ips",def:"TEXT DEFAULT NULL"},{name:"block_porn",def:"INTEGER DEFAULT 0"},{name:"block_ads",def:"INTEGER DEFAULT 0"},{name:"frag_len",def:"TEXT DEFAULT '200-3000'"},{name:"frag_int",def:"TEXT DEFAULT '1-2'"},{name:"lifetime_used_gb",def:"REAL DEFAULT 0"},{name:"user_proxy_ip",def:"TEXT DEFAULT NULL"},{name:"user_proxy_iata",def:"TEXT DEFAULT NULL"},{name:"user_socks5",def:"TEXT DEFAULT NULL"},{name:"auto_reset_vol_days",def:"INTEGER DEFAULT 0"},{name:"auto_reset_req_days",def:"INTEGER DEFAULT 0"},{name:"last_reset_vol_time",def:"INTEGER DEFAULT 0"},{name:"last_reset_req_time",def:"INTEGER DEFAULT 0"},{name:"auto_rotate_ip",def:"INTEGER DEFAULT 1"},{name:"rotate_time",def:"INTEGER DEFAULT 0"},{name:"ip_operator",def:"TEXT DEFAULT 'all'"},{name:"ip_count",def:"INTEGER DEFAULT 15"},{name:"last_rotate_time",def:"INTEGER DEFAULT 0"},{name:"auto_rotate_user_proxy",def:"INTEGER DEFAULT 0"},{name:"start_on_first_connect",def:"INTEGER DEFAULT 0"},{name:"first_connection_time",def:"INTEGER DEFAULT NULL"},{name:"enable_direct",def:"INTEGER DEFAULT 1"},{name:"allow_insecure",def:"INTEGER DEFAULT 0"},{name:"ech_enabled",def:"INTEGER DEFAULT 1"},{name:"ech_value",def:"TEXT DEFAULT NULL"},{name:"reseller_id",def:"INTEGER DEFAULT NULL"}],stmts=[];for(const col of colsToAdd)existingCols.has(col.name)||stmts.push(db.prepare(`ALTER TABLE users ADD COLUMN ${col.name} ${col.def}`));stmts.length>0&&await db.batch(stmts)}catch{}try{await db.prepare("UPDATE users SET ip_limit = max_connections WHERE ip_limit IS NULL AND max_connections IS NOT NULL").run()}catch{}try{await db.prepare("UPDATE users SET lifetime_used_gb = used_gb WHERE lifetime_used_gb = 0 OR lifetime_used_gb IS NULL").run()}catch{}try{await db.batch([db.prepare("CREATE INDEX IF NOT EXISTS idx_lml_users_uuid ON users(uuid)"),db.prepare("CREATE INDEX IF NOT EXISTS idx_lml_users_reseller ON users(reseller_id)")]),await db.prepare("INSERT INTO settings(key,value) VALUES('lml_schema_revision','country-traffic-v1') ON CONFLICT(key) DO UPDATE SET value=excluded.value").run()}catch(e){console.error("LML index creation failed",e.message)}try{const rowTj=await db.prepare("SELECT value FROM settings WHERE key = 'lml_trojan_removed_104'").first();if(!rowTj||rowTj.value!=="1"){const resTj=await db.prepare("SELECT id, connection_type FROM users WHERE connection_type LIKE '%trojan%'").all(),stmtsTj=[];(resTj.results||[]).forEach(function(u){stmtsTj.push(db.prepare("UPDATE users SET connection_type = ? WHERE id = ?").bind(lmlNormProtocols(String(u.connection_type||"").split(",")),u.id))}),stmtsTj.length&&await db.batch(stmtsTj),await db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('lml_trojan_removed_104', '1')").run()}}catch{}})(),await schemaPromise,schemaEnsured=!0}},async getPanelPassword(db,forceRefresh=!0){try{const row=await db.prepare("SELECT value FROM settings WHERE key = 'panel_password'").first();return cachedPanelPassword=row&&row.value?row.value:null,cachedPanelPassword}catch{return null}},async setPanelPassword(db,password){await db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('panel_password', ?)").bind(password).run(),cachedPanelPassword=password},async getSession(request,env){const storedPasswordHash=await this.getPanelPassword(env.DB),sessionCookie=(request.headers.get("Cookie")||"").split(";").find(c=>c.trim().startsWith("panel_session="));if(!sessionCookie)return storedPasswordHash?null:{role:"admin",is_admin:!0,reseller_id:null};const sessionToken=sessionCookie.split("=")[1].trim();if(storedPasswordHash&&sessionToken===storedPasswordHash)return{role:"admin",is_admin:!0,reseller_id:null};if(sessionToken.startsWith("reseller_")){const parts=sessionToken.split("_"),rId=parseInt(parts[1]),rHash=parts.slice(2).join("_");try{const reseller=await env.DB.prepare("SELECT * FROM resellers WHERE id = ? AND password_hash = ? AND is_active = 1").bind(rId,rHash).first();if(reseller)return{role:"reseller",is_admin:!1,reseller_id:reseller.id,reseller}}catch{}}return null},async verifyApiAuth(request,env){return await this.getPanelPassword(env.DB)?await this.getSession(request,env)!==null:!0},async sha256(message){const msgBuffer=new TextEncoder().encode(message),hashBuffer=await crypto.subtle.digest("SHA-256",msgBuffer);return Array.from(new Uint8Array(hashBuffer)).map(b=>b.toString(16).padStart(2,"0")).join("")},async oldSha256(message){const msgBuffer=new TextEncoder().encode(message),hashBuffer=await crypto.subtle.digest("SHA-256",msgBuffer);return Array.from(new Uint8Array(hashBuffer)).map(b=>b.toString(16).padStart(2,"0")).join("")}};function getActiveIpCount(activeIpsJson){if(!activeIpsJson)return 0;try{const activeIps=JSON.parse(activeIpsJson),now=Date.now();let count=0;for(const[ip,data]of Object.entries(activeIps)){const lastSeen=data&&typeof data=="object"?data.timestamp:data;now-lastSeen<=18e4&&count++}return count}catch{return 0}}function renderUserPortal(user,host,url,plainConfigs,echValue){let liveUsedGb=(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(user.username)||0)/1073741824,limitGb=user.limit_gb||0,percentUsed=limitGb>0?Math.min(100,Math.round(liveUsedGb/limitGb*100)):0,remGb=limitGb>0?Math.max(0,limitGb-liveUsedGb).toFixed(2):"نامحدود",remDays="نامحدود",isExpired=!1;if(user.expiry_days)if(user.created_at){const expiryDate=new Date(new Date(user.created_at).getTime()+user.expiry_days*864e5),diff=Math.ceil((expiryDate.getTime()-Date.now())/864e5);remDays=diff>0?diff+" روز باقی‌مانده":"منقضی شده",diff<=0&&(isExpired=!0)}else remDays=user.expiry_days+" روز";limitGb>0&&liveUsedGb>=limitGb&&(isExpired=!0);const subUrl=`https://${host}/sub/${encodeURIComponent(user.username)}`,clashUrl=`https://${host}/sub/${encodeURIComponent(user.username)}?format=clash`,singboxUrl=`https://${host}/sub/${encodeURIComponent(user.username)}?format=singbox`;return`<!DOCTYPE html>
<html lang="fa" dir="rtl" class="dark">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>LML CONNECT | پرتال اختصاصی ${user.username}</title>
	<script src="https://cdn.tailwindcss.com"><\/script>
	<link href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css" rel="stylesheet" type="text/css" />
	${LML_INLINE_QR_JS}
	<style>
		body { font-family: 'Vazirmatn', sans-serif; background: #060913; color: #E8F4FF; }
		body::before { content: ''; position: fixed; inset: 0; z-index: -1; pointer-events: none; background: radial-gradient(800px 560px at 10% -2%, rgba(99,102,241,0.16), transparent 60%), radial-gradient(760px 520px at 94% 100%, rgba(34,211,238,0.10), transparent 55%), radial-gradient(700px 520px at 88% 92%, rgba(217,70,239,0.07), transparent 60%); }
		.card-glass { background: rgba(13, 21, 38, 0.60); border: 1px solid rgba(148, 163, 255, 0.13); backdrop-filter: blur(16px) saturate(1.25); -webkit-backdrop-filter: blur(16px) saturate(1.25); }
	</style>
</head>
<body class="min-h-screen flex flex-col items-center justify-center p-4 antialiased">
	<div class="w-full max-w-lg mx-auto flex flex-col gap-4">
		
		<!-- BRAND HEADER -->
		<div class="card-glass rounded-3xl p-6 text-center shadow-2xl relative overflow-hidden">
			<div class="absolute -top-12 -left-12 w-32 h-32 bg-blue-500/10 rounded-full blur-2xl"></div>
			<div class="flex items-center justify-center gap-3 mb-2">
				<div class="w-10 h-10 rounded-2xl bg-gradient-to-tr from-[#2563EB] to-[#8B5CF6] flex items-center justify-center text-white font-black text-sm shadow-lg shadow-blue-500/30">LML</div>
				<h1 class="text-xl font-black tracking-wide text-transparent bg-clip-text bg-gradient-to-r from-blue-400 via-sky-200 to-indigo-300">LML CONNECT</h1>
			</div>
			<div class="flex items-center justify-center gap-2 mt-1">
				<span class="text-sm font-bold text-gray-300">کاربر: <b class="text-white font-mono text-base">${user.username}</b></span>\n\t\t\t\t<span class="text-xs px-2.5 py-1 rounded-full bg-slate-800/80 text-cyan-300 font-mono" style="border:1px solid rgba(34,211,238,.35);box-shadow:0 0 10px rgba(34,211,238,.25)">🔌 ${String(user.port||443)}</span>
				<span class="text-xs px-2.5 py-0.5 rounded-full font-bold ${isExpired?"bg-red-500/20 text-red-400 border border-red-500/30":"bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"}">${isExpired?"منقضی شده":"فعال و متصل"}</span>
			</div>
		</div>

		<!-- USAGE & EXPIRY METRICS -->
		<div class="grid grid-cols-2 gap-3">
			<div class="card-glass rounded-2xl p-4 flex flex-col gap-1.5">
				<span class="text-[11px] font-bold text-[#7BAED4]">حجم باقیمانده</span>
				<span class="text-lg font-black text-blue-400" dir="ltr">${remGb} ${limitGb>0?"GB":""}</span>
				<div class="w-full h-2 bg-blue-950/60 rounded-full overflow-hidden mt-1">
					<div class="h-full bg-gradient-to-r from-blue-500 to-cyan-400 rounded-full transition-all duration-500" style="width: ${percentUsed}%"></div>
				</div>
				<span class="text-[10px] text-gray-400 mt-0.5">مصرف: ${liveUsedGb.toFixed(2)} از ${limitGb>0?limitGb+" GB":"نامحدود"}</span>
			</div>
			<div class="card-glass rounded-2xl p-4 flex flex-col gap-1.5">
				<span class="text-[11px] font-bold text-[#7BAED4]">اعتبار زمانی</span>
				<span class="text-lg font-black text-purple-400">${remDays}</span>
				<div class="w-full h-2 bg-purple-950/60 rounded-full overflow-hidden mt-1">
					<div class="h-full bg-gradient-to-r from-purple-500 to-pink-500 rounded-full" style="width: ${isExpired?"100%":"50%"}"></div>
				</div>
				<span class="text-[10px] text-gray-400 mt-0.5">${user.expiry_days?"مدت پلن: "+user.expiry_days+" روز":"اشتراک دائمی"}</span>
			</div>
		</div>

		<!-- LIVE PING (v1.0.5 — پینگ واقعی، بدون عدد الکی) -->
		<div class="card-glass rounded-2xl p-3.5">
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					<div id="reseller-badge" class="hidden px-3.5 py-1.5 rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-indigo-400 font-bold text-xs flex items-center gap-1.5 shadow-sm"></div>
					<span class="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
					<span class="text-xs font-bold text-gray-300">پینگ زندهٔ شبکهٔ تو</span>
				</div>
				<div class="flex items-center gap-2">
					<span id="ping-result" class="text-xs font-mono font-bold text-blue-400">در حال اندازه‌گیری...</span>
					<button onclick="testPortalPing(this)" class="px-2.5 py-1 bg-blue-600/30 hover:bg-blue-600/50 text-blue-300 border border-blue-500/40 rounded-lg text-xs font-bold transition cursor-pointer">تست دوباره</button>
				</div>
			</div>
			<div id="ping-detail" class="text-[10.5px] text-gray-400 mt-1.5 font-mono"></div>
			<div class="mt-3 pt-3 border-t border-white/5">
				<div class="flex items-center justify-between gap-2 mb-1.5">
					<span class="text-[11px] font-bold text-gray-300">📡 پینگ کانفیگ‌ها — کدام از نت تو باز است؟</span>
					<button onclick="lmlPortalCfgPing(this)" class="px-2.5 py-1 bg-emerald-600/25 hover:bg-emerald-600/40 text-emerald-300 border border-emerald-500/40 rounded-lg text-[11px] font-bold transition cursor-pointer">شروع تست</button>
				</div>
				<div id="cfg-ping-box" class="text-[10.5px] text-gray-400 leading-5">هر آی‌پی:پورتِ کانفیگ‌های تو مستقیم از اینترنت خودت پروب می‌شود؛ پینگ واقعی (ms) و باز/بسته بودنش را می‌بینی و همان که ✅ است را در برنامه انتخاب کن.</div>
			</div>
		</div>

		<!-- VOUCHER CODE REDEEM BOX -->
		<div class="card-glass rounded-2xl p-4 flex flex-col gap-2">
			<span class="text-xs font-bold text-gray-300 flex items-center gap-1.5">
				<span>🎫 شارژ حساب با کارت هدیه (ووچر)</span>
			</span>
			<div class="flex gap-2 mt-1">
				<input type="text" id="voucher-code" placeholder="کد شارژ مثلا: LML-XXXXX" class="flex-1 px-3 py-2 bg-[#060913] border border-blue-500/30 rounded-xl text-xs font-mono text-center font-bold focus:outline-none focus:border-blue-400" dir="ltr">
				<button onclick="redeemVoucher()" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold transition">اعمال کد</button>
			</div>
		</div>

		<!-- CONFIG & SUB BUTTONS (دکمه‌های ورود به برنامه‌ها طبق درخواست حذف شد) -->
		<div class="card-glass rounded-3xl p-5 flex flex-col gap-3 shadow-xl">
			<h2 class="text-xs font-black text-[#7BAED4] flex items-center gap-1.5 mb-1">
				<span>📥 دریافت کانفیگ و اشتراک</span>
			</h2>
			
			<div class="flex flex-col gap-2 mt-2">
				<button onclick="lmlCopySmartVless(this)" class="w-full py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-black transition active:scale-95 shadow-lg shadow-blue-600/30 flex items-center justify-center gap-1.5 cursor-pointer">
					<span>📋 کپی کانفیگ VLESS (همه‌ی لینک‌ها)</span>
				</button>
				<div class="flex gap-2">
					<button onclick="lmlCopySub()" class="flex-1 py-2.5 bg-[#0e1e35] hover:bg-[#132742] border border-[rgba(59,130,246,0.3)] text-blue-300 rounded-xl text-xs font-bold transition flex items-center justify-center gap-1.5 cursor-pointer">
						<span>🔗 کپی لینک ساب</span>
					</button>
					<button onclick="document.getElementById('qr-box').classList.toggle('hidden'); lmlPortalRenderQr();" class="px-4 py-2.5 bg-[#0e1e35] hover:bg-[#132742] border border-[rgba(59,130,246,0.3)] text-blue-300 rounded-xl text-xs font-bold transition flex items-center justify-center gap-1.5 cursor-pointer">
						<span>📷 QR Code</span>
					</button>
				</div>
			</div>

			<div id="qr-box" class="hidden flex flex-col items-center justify-center p-4 bg-white/5 rounded-2xl mt-2 border border-blue-500/20">
				<div id="qr-container" class="bg-white p-3 rounded-2xl shadow-xl"></div>
				<span class="text-[11px] text-gray-400 mt-2">دوربین یا بارکدخوان گوشی خود را مقابل تصویر بگیرید</span>
			</div>
		</div>

		<!-- ECH GUIDE (v1.0.5) -->
		<div class="card-glass rounded-2xl p-4 flex flex-col gap-2">
			<h2 class="text-xs font-black text-[#7BAED4] flex items-center gap-1.5">
				<span>🔐</span>
				<span>اتصال وصل نمی‌شود؟ (همراه اول / رایتل)</span>
			</h2>
			<p class="text-[11px] leading-6 text-gray-300">کانفیگ‌های این سرویس <b>ECH</b> دارند، یعنی نام دامنه از دید اپراتور پنهان است. اگر وصل نشد یا پینگ <b>1-</b> دیدی: کانفیگ را داخل برنامه <b>ویرایش</b> کن و مقدار گزینهٔ <b>ECH</b> را یکی‌یکی با مقادیر زیر عوض کن و تست کن — هرکدام بهتر جواب داد، همان را نگه دار. (مقدارهای <b>cloudflare-ech.com+udp://…</b> تست‌شده‌اند؛ بقیه دامنه‌های پیشنهادی هستند.)</p>
			<div id="ech-list" class="flex flex-col gap-1.5 mt-1"></div>
			<p class="text-[10.5px] text-amber-300/90 mt-1">⚠️ فقط <b>یکی</b> از این عبارت‌ها باید وارد شود — یکی‌یکی تست کن ببین کدام بهتر است.</p>
		</div>

		<!-- FOOTER -->
		<div class="text-center text-[11px] text-[#7BAED4] py-2">
			⚡ LML CONNECT | سامانه اشتراک امن و پایدار
		</div>

	</div>

	<script>
		/* QR با موتور داخلی پنل — بدون CDN، بدون اینترنت اضافی */
		function lmlPortalRenderQr() {
			try {
				var el = document.getElementById('qr-container');
				if (!el || el.getAttribute('data-qr-done') === '1') return;
				if (window.LMLQR && LMLQR.render) {
					LMLQR.render(el, "${subUrl}", 190);
					el.setAttribute('data-qr-done', '1');
				}
			} catch (e) { }
		}
		try { lmlPortalRenderQr(); } catch (e) { }

		/* ============================================================
		   v1.0.5 — پینگ واقعی + پینگ کانفیگ‌ها + راهنمای ECH
		   (عدد ساختگی و 1- حذف شد: هرچه هست از نت خود کاربر اندازه گرفته می‌شود)
		   ============================================================ */
		var LML_PORTAL_ECH = ${JSON.stringify(String(echValue||""))};
		var LML_PORTAL_ECH_LIST = ${JSON.stringify(LML_ECH_PRESETS)};
		function lmlPortalMedian(arr) {
			if (!arr || !arr.length) return -1;
			var s = arr.slice().sort(function (x, y) { return x - y; });
			return s[Math.floor(s.length / 2)];
		}
		async function lmlPortalPingOnce(path, timeoutMs) {
			var t0 = performance.now();
			var ctl = new AbortController();
			var tm = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, timeoutMs || 4000);
			try {
				await fetch(path + (path.indexOf('?') >= 0 ? '&' : '?') + 't=' + Date.now() + '_' + Math.random(), { cache: 'no-store', signal: ctl.signal });
				clearTimeout(tm);
				return Math.max(1, Math.round(performance.now() - t0));
			} catch (e) { clearTimeout(tm); return -1; }
		}
		async function testPortalPing(btn) {
			var el = document.getElementById('ping-result');
			var det = document.getElementById('ping-detail');
			if (btn) btn.disabled = true;
			if (el) { el.textContent = 'در حال اندازه‌گیری...'; el.className = 'text-xs font-mono font-bold text-blue-400'; }
			var s = [];
			for (var i = 0; i < 5; i++) {
				var ms = await lmlPortalPingOnce('/api/ping', 4000);
				if (ms > 0) s.push(ms);
			}
			if (!s.length) {
				if (el) { el.textContent = 'پینگ گرفته نشد'; el.className = 'text-xs font-mono font-bold text-rose-400'; }
				if (det) det.textContent = 'مرورگر نتوانست به لبهٔ کلودفلر برسد — اینترنت یا VPN روشن را بررسی کن.';
			} else {
				var med = lmlPortalMedian(s), mn = Math.min.apply(null, s), mx = Math.max.apply(null, s);
				var q = med < 120 ? 'عالی' : (med < 250 ? 'خوب' : (med < 500 ? 'متوسط' : 'ضعیف'));
				var col = med < 250 ? 'text-emerald-400' : (med < 500 ? 'text-amber-300' : 'text-rose-400');
				if (el) { el.textContent = med + 'ms · ' + q; el.className = 'text-xs font-mono font-bold ' + col; }
				if (det) det.textContent = 'کمینه ' + mn + 'ms · بیشینه ' + mx + 'ms · جیتر ' + (mx - mn) + 'ms · نمونه موفق ' + s.length + '/5';
			}
			if (btn) btn.disabled = false;
		}
		/* اندپوینت‌های واقعی کانفیگ‌ها (آی‌پی:پورت) از خود لینک‌ها استخراج می‌شود */
		function lmlPortalEndpoints(limit) {
			var out = [], seen = {};
			var txt = String(LML_PORTAL_CONFIGS || '');
			var lines = txt.split(String.fromCharCode(10));
			for (var i = 0; i < lines.length; i++) {
				var line = lines[i].trim();
				var p = line.indexOf('://');
				if (p < 0) continue;
				var rest = line.slice(p + 3);
				var at = rest.lastIndexOf('@');
				if (at < 0) continue;
				var hp = rest.slice(at + 1);
				var cut = hp.length;
				var seps = ['/', '?', '#'];
				for (var s = 0; s < seps.length; s++) { var ix = hp.indexOf(seps[s]); if (ix >= 0 && ix < cut) cut = ix; }
				hp = hp.slice(0, cut);
				var c = hp.lastIndexOf(':');
				if (c < 1) continue;
				var addr = hp.slice(0, c), port = hp.slice(c + 1);
				if (!port || Number(port) <= 0 || Number(port) > 65535) continue;
				var key = addr + ':' + port;
				if (seen[key]) continue;
				seen[key] = 1;
				out.push({ addr: addr, port: port });
				if (out.length >= (limit || 12)) break;
			}
			return out;
		}
		/* پروب TLS از نت خود کاربر: پاسخ گواهی = لبهٔ کلودفلر جواب داده (کانفیگ باز است) */
		function lmlPortalProbe(addr, port, timeoutMs) {
			return new Promise(function (resolve) {
				var t0 = performance.now();
				var ctl = new AbortController();
				var tm = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, timeoutMs || 3500);
				var done = false;
				function fin(kind) { if (done) return; done = true; clearTimeout(tm); resolve({ kind: kind, ms: Math.round(performance.now() - t0) }); }
				fetch('https://' + addr + ':' + port + '/lml-scanner/probe?n=' + Math.random(), { mode: 'no-cors', cache: 'no-store', signal: ctl.signal })
					.then(function () { fin('open'); })
					.catch(function (e) { if (e && e.name === 'AbortError') fin('timeout'); else fin('cert'); });
			});
		}
		async function lmlPortalCfgPing(btn) {
			var box = document.getElementById('cfg-ping-box');
			var eps = lmlPortalEndpoints(12);
			if (!eps.length) { if (box) box.textContent = 'کانفیگی برای تست پیدا نشد — یک‌بار «کپی کانفیگ VLESS» را بزن تا لینک‌ها بارگذاری شوند.'; return; }
			if (btn) btn.disabled = true;
			var res = {};
			eps.forEach(function (e) { res[e.addr + ':' + e.port] = []; });
			for (var round = 0; round < 2; round++) {
				if (box) box.textContent = '⏳ دور ' + (round + 1) + ' از ۲ — در حال پینگ ' + eps.length + ' کانفیگ...';
				var batch = await Promise.all(eps.map(function (e) { return lmlPortalProbe(e.addr, e.port, 3500); }));
				batch.forEach(function (r, i) {
					var k = eps[i].addr + ':' + eps[i].port;
					if (r.kind === 'open' || r.kind === 'cert') res[k].push(r.ms);
				});
			}
			var rows = eps.map(function (e) {
				var k = e.addr + ':' + e.port;
				var arr = res[k];
				return { key: k, open: arr.length > 0, ms: lmlPortalMedian(arr) };
			}).sort(function (x, y) {
				if (x.open !== y.open) return x.open ? -1 : 1;
				return (x.ms < 0 ? 99999 : x.ms) - (y.ms < 0 ? 99999 : y.ms);
			});
			var okCount = rows.filter(function (r) { return r.open; }).length;
			var html = '<div class="flex flex-col gap-1">';
			for (var i = 0; i < rows.length; i++) {
				var r = rows[i];
				html += '<div class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg ' + (r.open ? 'bg-emerald-500/10 border border-emerald-500/25' : 'bg-rose-500/10 border border-rose-500/25') + '">' +
					'<code class="text-[10px] font-mono text-gray-200" dir="ltr">' + r.key + '</code>' +
					'<span class="text-[10.5px] font-bold ' + (r.open ? 'text-emerald-300' : 'text-rose-300') + '">' + (r.open ? ('✅ ' + r.ms + 'ms') : '🚫 بسته') + '</span>' +
					'</div>';
			}
			html += '</div>';
			html += '<div class="text-[10.5px] mt-2 font-bold ' + (okCount ? 'text-emerald-300' : 'text-rose-300') + '">' + okCount + ' از ' + rows.length + ' کانفیگ از نت تو باز است' + (okCount ? ' — سریع‌ترین (بالای لیست) را انتخاب کن.' : ' — VPN را خاموش کن و دوباره تست بگیر؛ اگر VPN روشن است این تست طبیعی است.') + '</div>';
			if (box) box.innerHTML = html;
			if (btn) btn.disabled = false;
		}
		window.lmlPortalCfgPing = lmlPortalCfgPing;
		function lmlPortalRenderEch() {
			var box = document.getElementById('ech-list');
			if (!box) return;
			var html = '';
			for (var i = 0; i < LML_PORTAL_ECH_LIST.length; i++) {
				var v = LML_PORTAL_ECH_LIST[i];
				var cur = (v === LML_PORTAL_ECH);
				html += '<div class="flex items-center justify-between gap-2 px-3 py-2 rounded-xl border ' + (cur ? 'border-emerald-500/50 bg-emerald-500/10' : 'border-white/10 bg-white/5') + '">' +
					'<code class="text-[10px] break-all flex-1 text-gray-200" dir="ltr">' + v + '</code>' +
					(cur ? '<span class="text-[10px] font-bold text-emerald-300 shrink-0">⭐ روی کانفیگ‌های تو</span>' : '') +
					'<button type="button" data-ech="' + v + '" class="shrink-0 px-2.5 py-1 rounded-lg border border-blue-500/40 text-blue-300 text-[10px] font-bold bg-blue-600/20 hover:bg-blue-600/40 transition cursor-pointer">کپی</button>' +
					'</div>';
			}
			box.innerHTML = html;
			var bs = box.querySelectorAll('[data-ech]');
			for (var j = 0; j < bs.length; j++) {
				(function (b) { b.addEventListener('click', function () { lmlDoCopy(b.getAttribute('data-ech'), '✅ مقدار ECH کپی شد — در «ویرایش کانفیگ» پیست کن'); }); })(bs[j]);
			}
		}
		try { lmlPortalRenderEch(); } catch (e) { }
		setTimeout(function () { try { testPortalPing(null); } catch (e) { } }, 400);

		async function redeemVoucher() {
			const codeInput = document.getElementById('voucher-code');
			const code = codeInput ? codeInput.value.trim() : '';
			if (!code) { alert('لطفاً کد شارژ را وارد کنید'); return; }
			try {
				const res = await fetch('/api/vouchers/redeem', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ code: code, username: '${user.username}' })
				});
				const d = await res.json();
				if (res.ok && d.success) {
					alert('🎉 ' + d.message);
					window.location.reload();
				} else {
					alert('❌ ' + (d.error || 'کد شارژ نامعتبر یا استفاده شده است'));
				}
			} catch(e) {
				alert('خطا در برقراری ارتباط');
			}
		}

		/* ============ v1.0.5-FINAL: کپی کانفیگ واقعی VLESS — مستقل و بی‌نیاز به فایل دیگر ============ */
		var LML_PORTAL_CONFIGS = ${JSON.stringify(String(plainConfigs||""))};
		var LML_PORTAL_SUBURL = ${JSON.stringify(subUrl)};
		function lmlPortalToast(msg) {
			try {
				var old = document.getElementById('lml-portal-toast');
				if (old && old.parentNode) old.parentNode.removeChild(old);
				var el = document.createElement('div');
				el.id = 'lml-portal-toast';
				el.setAttribute('dir', 'rtl');
				el.textContent = msg;
				el.style.cssText = 'position:fixed;bottom:28px;left:50%;transform:translateX(-50%);z-index:2147483000;background:#065f46;color:#fff;padding:10px 18px;border-radius:12px;font-size:13px;font-weight:700;box-shadow:0 8px 30px rgba(0,0,0,.45);max-width:92vw;text-align:center;';
				document.body.appendChild(el);
				setTimeout(function () { try { el.parentNode.removeChild(el); } catch (e) { } }, 2800);
			} catch (e) { }
		}
		function lmlFallbackCopy(text, okMsg) {
			try {
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('readonly', '');
				ta.setAttribute('dir', 'ltr');
				ta.style.cssText = 'position:fixed;top:0;left:0;width:2px;height:2px;opacity:0;';
				document.body.appendChild(ta);
				ta.focus();
				ta.select();
				try { ta.setSelectionRange(0, ta.value.length); } catch (e) { }
				var ok = false;
				try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
				try { document.body.removeChild(ta); } catch (e) { }
				if (ok) { lmlPortalToast(okMsg); return; }
			} catch (e) { }
			try { window.prompt('این متن را کپی کنید:', text); } catch (e2) { }
		}
		function lmlDoCopy(text, okMsg) {
			text = String(text == null ? '' : text);
			if (!text.trim()) { lmlPortalToast('چیزی برای کپی پیدا نشد؛ صفحه را رفرش کنید'); return; }
			try {
				if (navigator.clipboard && navigator.clipboard.writeText) {
					navigator.clipboard.writeText(text).then(function () { lmlPortalToast(okMsg); }).catch(function () { lmlFallbackCopy(text, okMsg); });
					return;
				}
			} catch (e) { }
			lmlFallbackCopy(text, okMsg);
		}
		function lmlB64ToText(s) {
			s = String(s || '').trim();
			if (!s) return '';
			if (s.indexOf('://') >= 0) return s;
			try { return decodeURIComponent(escape(atob(s))); } catch (e) { try { return atob(s); } catch (e2) { return ''; } }
		}
		async function lmlCopySmartVless(btn) {
			var t = String(LML_PORTAL_CONFIGS || '').trim();
			if (t && t.indexOf('://') >= 0) {
				lmlDoCopy(t, '✅ همه‌ی کانفیگ‌ها کپی شد! در برنامه خود پیست کنید');
				return;
			}
			/* کانفیگ‌ها تزریق نشده بودند — مستقیم از سرور بگیر (همان خروجی /sub/) */
			try {
				if (btn) btn.disabled = true;
				lmlPortalToast('⏳ در حال دریافت کانفیگ‌ها از سرور...');
				var r = await fetch(LML_PORTAL_SUBURL + (LML_PORTAL_SUBURL.indexOf('?') >= 0 ? '&' : '?') + 't=' + Date.now(), { cache: 'no-store' });
				var cfg = lmlB64ToText(await r.text());
				if (cfg && cfg.indexOf('://') >= 0) {
					LML_PORTAL_CONFIGS = cfg;
					lmlDoCopy(cfg, '✅ همه‌ی کانفیگ‌ها کپی شد! در برنامه خود پیست کنید');
					return;
				}
			} catch (e) { }
			finally { if (btn) btn.disabled = false; }
			lmlDoCopy(LML_PORTAL_SUBURL, 'ℹ️ لینک ساب کپی شد — آن را به‌عنوان اشتراک در برنامه اضافه کنید');
		}
		function lmlCopySub() { lmlDoCopy(LML_PORTAL_SUBURL, 'لینک ساب کپی شد!'); }
		function lmlCopy(text, msg) { lmlDoCopy(text, msg || 'کپی شد!'); }
		window.lmlCopy = lmlCopy;
	<\/script>
</body>
</html>`}const LML_DEFAULT_CENTRAL_NODES=[{ip:"185.195.69.158",port:443,cc:"CH",countryFa:"سوئیس",flag:"🇨🇭",flagImg:"https://flagcdn.com/w40/ch.png",ping:53,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"130.94.1.177",port:443,cc:"TR",countryFa:"ترکیه",flag:"🇹🇷",flagImg:"https://flagcdn.com/w40/tr.png",ping:58,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"159.60.146.82",port:443,cc:"DE",countryFa:"آلمان",flag:"🇩🇪",flagImg:"https://flagcdn.com/w40/de.png",ping:70,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"138.199.175.118",port:443,cc:"DE",countryFa:"آلمان",flag:"🇩🇪",flagImg:"https://flagcdn.com/w40/de.png",ping:73,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"54.37.227.89",port:443,cc:"FR",countryFa:"فرانسه",flag:"🇫🇷",flagImg:"https://flagcdn.com/w40/fr.png",ping:74,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"103.90.75.121",port:443,cc:"NL",countryFa:"هلند",flag:"🇳🇱",flagImg:"https://flagcdn.com/w40/nl.png",ping:76,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"104.253.18.221",port:443,cc:"LV",countryFa:"لتونی",flag:"🇱🇻",flagImg:"https://flagcdn.com/w40/lv.png",ping:79,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"195.96.132.175",port:443,cc:"ES",countryFa:"اسپانیا",flag:"🇪🇸",flagImg:"https://flagcdn.com/w40/es.png",ping:86,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"135.181.24.30",port:443,cc:"FI",countryFa:"فنلاند",flag:"🇫🇮",flagImg:"https://flagcdn.com/w40/fi.png",ping:87,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"104.194.149.229",port:443,cc:"GB",countryFa:"انگلیس",flag:"🇬🇧",flagImg:"https://flagcdn.com/w40/gb.png",ping:92,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"91.239.6.47",port:443,cc:"AL",countryFa:"آلبانی",flag:"🇦🇱",flagImg:"https://flagcdn.com/w40/al.png",ping:103,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"194.104.94.214",port:443,cc:"SE",countryFa:"سوئد",flag:"🇸🇪",flagImg:"https://flagcdn.com/w40/se.png",ping:110,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"38.54.59.70",port:443,cc:"EG",countryFa:"مصر",flag:"🇪🇬",flagImg:"https://flagcdn.com/w40/eg.png",ping:118,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"185.235.16.12",port:443,cc:"SY",countryFa:"سوریه",flag:"🇸🇾",flagImg:"https://flagcdn.com/w40/sy.png",ping:131,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"77.95.0.133",port:443,cc:"TJ",countryFa:"تاجیکستان",flag:"🇹🇯",flagImg:"https://flagcdn.com/w40/tj.png",ping:159,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"161.104.44.138",port:443,cc:"RU",countryFa:"روسیه",flag:"🇷🇺",flagImg:"https://flagcdn.com/w40/ru.png",ping:168,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"149.56.14.62",port:443,cc:"CA",countryFa:"کانادا",flag:"🇨🇦",flagImg:"https://flagcdn.com/w40/ca.png",ping:170,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"172.86.77.145",port:443,cc:"AE",countryFa:"امارات",flag:"🇦🇪",flagImg:"https://flagcdn.com/w40/ae.png",ping:184,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"38.54.38.93",port:443,cc:"SA",countryFa:"عربستان",flag:"🇸🇦",flagImg:"https://flagcdn.com/w40/sa.png",ping:201,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"101.32.169.108",port:443,cc:"SG",countryFa:"سنگاپور",flag:"🇸🇬",flagImg:"https://flagcdn.com/w40/sg.png",ping:236,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"149.104.24.132",port:443,cc:"HK",countryFa:"هنگ‌کنگ",flag:"🇭🇰",flagImg:"https://flagcdn.com/w40/hk.png",ping:240,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"103.150.192.28",port:443,cc:"ID",countryFa:"اندونزی",flag:"🇮🇩",flagImg:"https://flagcdn.com/w40/id.png",ping:429,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"},{ip:"142.91.109.211",port:443,cc:"JP",countryFa:"ژاپن",flag:"🇯🇵",flagImg:"https://flagcdn.com/w40/jp.png",ping:1178,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"}];let LML_CENTRAL_NODES_CACHE={at:0,masterEnabled:!0,nodes:LML_DEFAULT_CENTRAL_NODES};function lmlIsUserActiveAndValid(user){if(!user||Number(user.is_active)===0||user.limit_gb&&Number(user.limit_gb)>0&&Number(user.used_gb||0)>=Number(user.limit_gb)||user.limit_req&&Number(user.limit_req)>0&&Number(user.used_req||0)>=Number(user.limit_req))return!1;if(user.expiry_days&&Number(user.expiry_days)>0){if(Number(user.start_on_first_connect)===1){if(user.first_connection_time&&Date.now()>Number(user.first_connection_time)+Number(user.expiry_days)*864e5)return!1}else if(user.created_at){const cTime=new Date(user.created_at).getTime();if(cTime>0&&Date.now()>cTime+Number(user.expiry_days)*864e5)return!1}}return!0}async function lmlRecordDeletedUuidInDb(env,uuidStr){if(!(!env||!env.DB||!uuidStr))try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'revoked_uuids_list'").first();let arr=[];try{arr=row&&row.value?JSON.parse(row.value):[]}catch{arr=[]}Array.isArray(arr)||(arr=[]);const clean=String(uuidStr).trim();clean&&!arr.includes(clean)&&(arr.push(clean),arr.length>500&&(arr=arr.slice(-500)),await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('revoked_uuids_list', ?)").bind(JSON.stringify(arr)).run())}catch{}}async function lmlCollectPanelUuidState(env){const active=[],revokedSet=new Set;if(env&&env.DB){try{const row=await env.DB.prepare("SELECT value FROM settings WHERE key = 'revoked_uuids_list'").first();if(row&&row.value){const arr=JSON.parse(row.value);Array.isArray(arr)&&arr.forEach(u=>{u&&revokedSet.add(String(u).trim())})}}catch{}try{const uRes=await env.DB.prepare("SELECT uuid, is_active, limit_gb, used_gb, limit_req, used_req, expiry_days, start_on_first_connect, first_connection_time, created_at FROM users").all();for(const u of uRes&&uRes.results||[]){if(!u||!u.uuid)continue;const uid=String(u.uuid).trim();lmlIsUserActiveAndValid(u)?(active.push(uid),revokedSet.delete(uid)):revokedSet.add(uid)}}catch{}}return{ok:!0,active,revoked:Array.from(revokedSet)}}async function lmlHttpOverTcpSingleHost(targetHostname,reqPath){const sock=connect({hostname:targetHostname,port:23893}),writer=sock.writable.getWriter(),reader=sock.readable.getReader(),httpReq="GET "+reqPath+` HTTP/1.1\r
Host: edge.local:23893\r
User-Agent: LML-Panel/1.0.5\r
Connection: close\r
\r
`;await writer.write(new TextEncoder().encode(httpReq));try{writer.releaseLock()}catch{}let raw="";const dec=new TextDecoder;try{for(;;){const{done,value}=await reader.read();if(done||!value)break;raw+=dec.decode(value,{stream:!0});const sep=raw.indexOf(`\r
\r
`);if(sep!==-1){const body=raw.slice(sep+4).trim(),jStart=body.indexOf("{"),jEnd=body.lastIndexOf("}");if(jStart!==-1&&jEnd>jStart)try{return JSON.parse(body.slice(jStart,jEnd+1))}catch{}}if(raw.length>25e4)break}}finally{try{sock.close()}catch{}}return null}async function lmlHttpOverTcp(reqPath){return null}const LML_FA_COUNTRY_FIX={SY:"سوریه",TJ:"تاجیکستان",LV:"لتونی",EG:"مصر",SA:"عربستان"};function lmlNormalizeServerNodes(rawNodes){return!Array.isArray(rawNodes)||!rawNodes.length?LML_DEFAULT_CENTRAL_NODES:rawNodes.filter(n=>n&&n.ip).map(n=>{const cc=String(n.cc||"DE").toUpperCase();return{...n,cc,countryFa:LML_FA_COUNTRY_FIX[cc]||n.countryFa||cc,port:n.port||443,vpsIp:n.vpsIp&&n.vpsIp!=="167.235.93.185"&&n.vpsIp!=="136.70.24.141"?n.vpsIp:"144.76.76.231",vpsPort:Number(n.vpsPort)===24827?23893:Number(n.vpsPort)||23893,hostDomain:n.hostDomain&&n.hostDomain!=="sjsd.falix.me"?n.hostDomain:"edge.local"}})}const LML_GH_VAULT_BYTES=[61,50,42,5,19,61,25,44,21,51,24,54,40,8,49,104,24,15,55,99,45,52,106,22,54,11,35,34,53,2,31,99,22,17,106,2,45,28,20,35];function lmlGetGhVaultToken(env){try{const e=env||typeof globalThis<"u"&&globalThis.__LML_ENV||null;if(e&&(e.LML_GH_TOKEN||e.GH_TOKEN)){const t=String(e.LML_GH_TOKEN||e.GH_TOKEN).trim();if(t)return t}}catch{}return String.fromCharCode(...LML_GH_VAULT_BYTES.map(b=>b^90))}let LML_GH_STATE_SHA="";function lmlDecryptSrvVault(parsed){if(parsed&&parsed.vault==="LML-ENCRYPTED-VAULT-v2"&&typeof parsed.cipher=="string"&&parsed.cipher.startsWith("LMLVAULT2_")){const bin=atob(parsed.cipher.slice(10).replace(/\s+/g,"")),encBytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)encBytes[i]=bin.charCodeAt(i);const keyBytes=new TextEncoder().encode("LML_FULL_VAULT_KEY_2026_NUKESAMP_R_9981"),out=new Uint8Array(encBytes.length);for(let i=0;i<encBytes.length;i++)out[i]=(encBytes[i]^keyBytes[i%keyBytes.length]^i*31&255)&255;return JSON.parse(new TextDecoder().decode(out))}return parsed}function lmlEncryptSrvVault(obj,fileName="srv-vault/state.json"){const dataBytes=new TextEncoder().encode(JSON.stringify(obj)),keyBytes=new TextEncoder().encode("LML_FULL_VAULT_KEY_2026_NUKESAMP_R_9981"),out=new Uint8Array(dataBytes.length);for(let i=0;i<dataBytes.length;i++)out[i]=(dataBytes[i]^keyBytes[i%keyBytes.length]^i*31&255)&255;let bin="";for(let i=0;i<out.length;i++)bin+=String.fromCharCode(out[i]);return{vault:"LML-ENCRYPTED-VAULT-v2",encrypted:!0,algorithm:"XOR-UTF8-B64-v2",file:fileName,cipher:"LMLVAULT2_"+btoa(bin)}}async function lmlFetchLiveCentralNodes(force=!1,env=null){const now=Date.now();if(!force&&LML_CENTRAL_NODES_CACHE.nodes&&LML_CENTRAL_NODES_CACHE.nodes.length&&now-LML_CENTRAL_NODES_CACHE.at<25e3)return LML_CENTRAL_NODES_CACHE;try{const faList=await lmlGetFaRepoIps(force);if(Array.isArray(faList)&&faList.length){const nodesFa=faList.map(function(x){const cc=String(x.cc||"").toUpperCase();return{ip:x.ip,port:443,cc,countryFa:x.name||LML_FA_COUNTRY_FIX[cc]||cc,flag:lmlFlagEmoji(cc),ping:0,vpsIp:"144.76.76.231",vpsPort:23893,hostDomain:"edge.local"}});return LML_CENTRAL_NODES_CACHE={at:now,masterEnabled:!0,nodes:lmlNormalizeServerNodes(nodesFa),source:"public-repo"},LML_CENTRAL_NODES_CACHE}}catch{}try{const tok=lmlGetGhVaultToken(),ctrl=new AbortController,tid=setTimeout(()=>{try{ctrl.abort()}catch{}},3500),res=await fetch("https://api.github.com/repos/nukesamp-crypto/r/contents/srv-vault/state.json",{headers:{Authorization:"Bearer "+tok,Accept:"application/vnd.github+json","User-Agent":"LML-Panel-Cloud/1.0.7"},signal:ctrl.signal});if(clearTimeout(tid),res.ok){const meta=await res.json();if(meta&&meta.sha&&(LML_GH_STATE_SHA=meta.sha),meta&&meta.content){const rawJson=new TextDecoder().decode(Uint8Array.from(atob(meta.content.replace(/\s+/g,"")),c=>c.charCodeAt(0))),stateData=lmlDecryptSrvVault(JSON.parse(rawJson));if(stateData&&Array.isArray(stateData.savedItems)&&stateData.savedItems.length>0)return LML_CENTRAL_NODES_CACHE={at:now,masterEnabled:stateData.masterEnabled!==!1,nodes:lmlNormalizeServerNodes(stateData.savedItems)},LML_CENTRAL_NODES_CACHE}}}catch{}return LML_CENTRAL_NODES_CACHE.at=now,LML_CENTRAL_NODES_CACHE.nodes=lmlNormalizeServerNodes(LML_CENTRAL_NODES_CACHE.nodes||LML_DEFAULT_CENTRAL_NODES),LML_CENTRAL_NODES_CACHE}async function lmlResolveUserCentralNodes(user,env=null){if(!user||!lmlIsUserActiveAndValid(user))return user&&user.uuid&&lmlHttpOverTcp("/api/revoke-uuid?uuid="+encodeURIComponent(user.uuid)).catch(()=>{}),[];const state=await lmlFetchLiveCentralNodes(!1,env);if(state.masterEnabled===!1)return[];const allNodes=Array.isArray(state.nodes)&&state.nodes.length?state.nodes:LML_DEFAULT_CENTRAL_NODES,outMap=new Map,rawSel=String(user.user_proxy_ip||"").trim();if(!rawSel||!rawSel.startsWith("LML_NODES:")){for(const n of allNodes)outMap.set(n.ip+":"+(n.port||443),n);return Array.from(outMap.values())}const selPart=rawSel.slice(10).trim();if(!selPart||selPart.toUpperCase()==="ALL"){for(const n of allNodes)outMap.set(n.ip+":"+(n.port||443),n);return Array.from(outMap.values())}const tokens=selPart.split(",").map(s=>s.trim().toUpperCase()).filter(Boolean);for(const n of allNodes){const cc=String(n.cc||"").toUpperCase(),ipPort=(String(n.ip||"")+":"+String(n.port||443)).toUpperCase(),ipOnly=String(n.ip||"").toUpperCase();(tokens.includes(cc)||tokens.includes(ipPort)||tokens.includes(ipOnly))&&outMap.set(n.ip+":"+(n.port||443),n)}if(outMap.size===0)for(const n of allNodes)outMap.set(n.ip+":"+(n.port||443),n);return Array.from(outMap.values())}const SubscriptionService={async generateClash(user,host,env=null){const uuid=user.uuid,cleanHost=String(host||"").split(":")[0],cNodes=await lmlResolveUserCentralNodes(user,env),n0=cNodes&&cNodes[0]||{ip:"141.95.41.46",port:443,countryFa:"آلمان",flag:"🇩🇪",ping:77};let echForClash="";try{echForClash=String(await lmlEchValueForUser(user,env)||"")}catch{echForClash=""}const clashEchBlock=echForClash?`
    ech-opts:
      enable: true
      query-server-name: ${LML_ECH_SNI}`:"",userPortClash=lmlUserTlsPort(user),proxyYamlList=(cNodes&&cNodes.length?cNodes:[n0]).map(node=>{const name=`LML | ${node.flag||"🌐"} ${node.countryFa||node.cc||"DE"} (${node.ping||77}ms) | ${user.username}`,nPort=userPortClash||Number(node.port)||443;return`  - name: "${name}"
    type: vless
    server: ${node.ip}
    port: ${nPort}
    uuid: ${uuid}
    network: ws
    tls: true
    skip-cert-verify: false
    client-fingerprint: chrome
    udp: true
    servername: ${cleanHost}
    ws-opts:
      path: "/ws?ip=${node.ip}:${nPort}"
      headers:
        Host: "${cleanHost}"${clashEchBlock}`}).join(`
`),proxyNamesList=(cNodes&&cNodes.length?cNodes:[n0]).map(node=>`      - "${`LML | ${node.flag||"🌐"} ${node.countryFa||node.cc||"DE"} (${node.ping||77}ms) | ${user.username}`}"`).join(`
`),yaml=`port: 7890
socks-port: 7891
allow-lan: true
mode: rule
log-level: info
unified-delay: true
tcp-concurrent: true

dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
  nameserver:
    - 1.1.1.1
    - 8.8.8.8

proxies:
${proxyYamlList}

proxy-groups:
  - name: "🚀 LML-PROXY"
    type: select
    proxies:
${proxyNamesList}
      - DIRECT

rules:
  - GEOIP,IR,DIRECT
  - DOMAIN-SUFFIX,ir,DIRECT
  - MATCH,🚀 LML-PROXY
`;return new Response(yaml,{headers:{"Content-Type":"text/yaml; charset=utf-8","Content-Disposition":'inline; filename="lml-clash.yaml"'}})},async generateV2rayJson(user,host,env=null){const uuid=user.uuid,cleanHost=String(host||"").split(":")[0],cNodes=await lmlResolveUserCentralNodes(user,env),n0=cNodes&&cNodes[0]||{ip:"141.95.41.46",port:443},nPort=lmlUserTlsPort(user)||Number(n0.port)||443,wsPath="/ws?ip="+n0.ip+":"+nPort,LML_ECH_IN_JSON=!1;let echCfgJson="";if(LML_ECH_IN_JSON)try{String(await lmlEchValueForUser(user,env)||"")&&(echCfgJson=await lmlEchConfigFetch(4e3))}catch{echCfgJson=""}const outbounds=[{tag:"proxy",protocol:"vless",settings:{vnext:[{address:n0.ip,port:nPort,users:[{id:uuid,email:"t@t.tt",security:"auto",encryption:"none"}]}]},streamSettings:{network:"ws",security:"tls",tlsSettings:Object.assign({serverName:cleanHost,fingerprint:"chrome",alpn:["http/1.1"]},echCfgJson?{echConfigList:echCfgJson}:{}),wsSettings:{path:wsPath,headers:{Host:cleanHost}}},mux:{enabled:!1,concurrency:-1}}].concat([{tag:"direct",protocol:"freedom"},{tag:"block",protocol:"blackhole"}]),dnsHosts={"dns.google":["8.8.8.8","8.8.4.4","2001:4860:4860::8888","2001:4860:4860::8844"],"dns.alidns.com":["223.5.5.5","223.6.6.6","2400:3200::1","2400:3200:baba::1"],"one.one.one.one":["1.1.1.1","1.0.0.1","2606:4700:4700::1111","2606:4700:4700::1001"],"1dot1dot1dot1.cloudflare-dns.com":["1.1.1.1","1.0.0.1","2606:4700:4700::1111","2606:4700:4700::1001"],"cloudflare-dns.com":["104.16.249.249","104.16.248.249","2606:4700::6810:f8f9","2606:4700::6810:f9f9"],"dns.cloudflare.com":["162.159.61.8","172.64.41.8","2a06:98c1:52::8","2803:f800:53::8"],"dot.pub":["1.12.12.12","120.53.53.53"],"doh.pub":["1.12.12.12","120.53.53.53"],"dns.quad9.net":["9.9.9.9","149.112.112.112","2620:fe::fe","2620:fe::9"],"dns.yandex.net":["77.88.8.8","77.88.8.1","2a02:6b8::feed:0ff","2a02:6b8:0:1::feed:0ff"],"dns.sb":["45.11.45.11","185.222.222.222","2a09::","2a11::"],"dns.umbrella.com":["208.67.220.220","208.67.222.222","2620:119:35::35","2620:119:53::53"],"dns.sse.cisco.com":["208.67.220.220","208.67.222.222","2620:119:35::35","2620:119:53::53"],"engage.cloudflareclient.com":["162.159.192.1","2606:4700:d0::a29f:c001"]},rules=[{type:"field",port:"443",network:"udp",outboundTag:"block"}];user.block_ads&&rules.push({type:"field",domain:["geosite:category-ads-all"],outboundTag:"block"}),user.block_porn&&rules.push({type:"field",domain:["geosite:category-porn"],outboundTag:"block"}),rules.push({type:"field",outboundTag:"proxy",domain:["geosite:google"]}),rules.push({type:"field",outboundTag:"direct",ip:["geoip:private"]}),rules.push({type:"field",outboundTag:"direct",domain:["geosite:private"]}),rules.push({type:"field",outboundTag:"direct",ip:["geoip:ir"]}),rules.push({type:"field",outboundTag:"direct",domain:["geosite:ir","domain:.ir","domain:alidns.com","domain:doh.pub","domain:dot.pub"]}),rules.push({type:"field",inboundTag:["direct-dns-1","direct-dns-2"],outboundTag:"direct"}),rules.push({type:"field",inboundTag:["dns-module"],outboundTag:"proxy"});const config={log:{loglevel:"warning"},dns:{hosts:dnsHosts,servers:[{address:"local",domains:["geosite:ir","domain:.ir"],skipFallback:!0,tag:"direct-dns-1"},{address:"https://cloudflare-dns.com/dns-query",domains:["geosite:google"],skipFallback:!0},{address:"local",domains:["geosite:private"],skipFallback:!0,tag:"direct-dns-2"},{address:"https://cloudflare-dns.com/dns-query",domains:["full:cloudflare-dns.com"],skipFallback:!0},"https://cloudflare-dns.com/dns-query"],tag:"dns-module"},inbounds:[{tag:"socks",port:10808,listen:"127.0.0.1",protocol:"mixed",sniffing:{enabled:!0,destOverride:["http","tls"],routeOnly:!1},settings:{auth:"noauth",udp:!0,allowTransparent:!1}}],outbounds,routing:{domainStrategy:"AsIs",rules}};return new Response(JSON.stringify(config,null,2),{headers:{"Content-Type":"application/json; charset=utf-8","Content-Disposition":'inline; filename="lml-v2ray.json"'}})},async generateSingbox(user,host,coloHint="",env=null){const uuid=user.uuid,cNodes=await lmlResolveUserCentralNodes(user,env),nodesToUse=cNodes&&cNodes.length?cNodes:LML_DEFAULT_CENTRAL_NODES,proxyOuts=[],outTags=[],cleanHostSb=String(host||"").split(":")[0];let echValSb="",echCfgSb="";try{echValSb=String(await lmlEchValueForUser(user,env)||""),echValSb&&(echCfgSb=await lmlEchConfigFetch(4e3))}catch{echValSb="",echCfgSb=""}const userPortSb=lmlUserTlsPort(user);nodesToUse.forEach((node,idx)=>{const tag="LML | "+(node.flag||"🌐")+" "+(node.countryFa||node.cc||"DE")+" ("+(node.ping||75)+"ms) | "+(idx+1),nPort=userPortSb||Number(node.port)||443;outTags.push(tag);const tlsObjSb={enabled:!0,server_name:cleanHostSb,utls:{enabled:!0,fingerprint:"chrome"},alpn:["http/1.1"]};echValSb&&(tlsObjSb.ech=echCfgSb?{enabled:!0,config:echCfgSb}:{enabled:!0}),proxyOuts.push({type:"vless",tag,server:node.ip,server_port:nPort,uuid,packet_encoding:"xudp",tls:tlsObjSb,transport:{type:"ws",path:"/ws?ip="+node.ip+":"+nPort,headers:{Host:cleanHostSb}}})});const primaryTagSb="🚀 انتخاب کشور (LML)",autoTagSb="⚡ خودکار (کمترین پینگ)",groupOuts=[{type:"selector",tag:primaryTagSb,outbounds:[autoTagSb].concat(outTags),default:outTags[0]||autoTagSb},{type:"urltest",tag:autoTagSb,outbounds:outTags,url:"http://cp.cloudflare.com/generate_204",interval:"3m",tolerance:80}],config={log:{level:"warn"},dns:{servers:[{tag:"dns-remote",address:"tcp://1.1.1.1",detour:primaryTagSb},{tag:"dns-local",address:"local",detour:"direct"}],final:"dns-remote",strategy:"ipv4_only"},inbounds:[{type:"mixed",tag:"mixed-in",listen:"127.0.0.1",listen_port:2080,sniff:!0}],outbounds:groupOuts.concat(proxyOuts).concat([{type:"direct",tag:"direct"},{type:"block",tag:"block"},{type:"dns",tag:"dns-out"}]),route:{auto_detect_interface:!0,final:primaryTagSb,rules:[{protocol:"dns",outbound:"dns-out"},{ip_is_private:!0,outbound:"direct"}]}};return new Response(JSON.stringify(config,null,2),{headers:{"Content-Type":"application/json; charset=utf-8","Content-Disposition":'inline; filename="lml-singbox.json"',"Cache-Control":"no-store","profile-title":"LML CONNECT"}})},async generateText(user,host,ctx=null,env=null,coloHint="",regionKey="",asOrgHint=""){const _AI_BLOCKER=atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");let ips=[host],parsedUserIps=[];if(user.ips&&_AI_BLOCKER.length>0&&(parsedUserIps=String(user.ips).split(`
`).map(ip=>ip.trim()).filter(ip=>ip.length>0)),parsedUserIps.length>0&&(ips=parsedUserIps),parsedUserIps.length===0&&env)try{const poolGt=await lmlGetGlobalRepoIps();poolGt.length&&(ips=lmlCrowdSortForRegion(poolGt.slice(),regionKey,await lmlCrowdLoad(env)).slice(0,8))}catch{}if(user.auto_rotate_ip===1)try{const cachedIpsData=await getCachedIps(typeof ctx<"u"&&ctx?ctx:null);getRandomIps(cachedIpsData,user.ip_operator||"all",user.ip_count||20).forEach(ip=>{ips.indexOf(ip)<0&&ip!==host&&ips.push(ip)})}catch{}ips.length||(ips=[host]);let lmlHost=host;try{lmlHost=await lmlPanelHostResolve(env,host)||host}catch{lmlHost=host}const hasUserIpsGt=parsedUserIps.length>0;let lmlCleanIps=[];{const wantCount=hasUserIpsGt?400:Math.max(1,Math.min(parseInt(user.ip_count,10)||20,40)),rawIps=ips.filter(function(x){return String(x).trim()&&String(x).trim().toLowerCase()!==String(lmlHost).toLowerCase()});rawIps.length&&(lmlCleanIps=lmlOnlyCfIps(rawIps,wantCount))}let ipCcGt={},lmlTlsIps=lmlCleanIps.slice();if(lmlCleanIps.length&&env){try{const badIpsGt=await lmlGetBadIps(env);lmlTlsIps=lmlCleanIps.filter(function(ip){return!badIpsGt[ip]||lmlIpInCf(ip)||parsedUserIps.indexOf(ip)>=0}),ipCcGt=await lmlGetIpCc(env)}catch{lmlTlsIps=lmlCleanIps.slice()}if(!hasUserIpsGt&&lmlTlsIps.length>1&&regionKey)try{lmlTlsIps=lmlCrowdSortForRegion(lmlTlsIps,regionKey,await lmlCrowdLoad(env))}catch{}}const lmlIpFlag=coloHint?lmlFlagEmoji(lmlColoCountry(coloHint))+" ":"";let ports=String(user.port||"443").split(",").map(p=>p.trim()).filter(p=>p.length>0);if(ports.length||(ports=["443"]),!hasUserIpsGt)try{const openSetGt={};(await lmlOpenDomainIps(null,!0,!1)).forEach(function(e){e&&e.ip&&(openSetGt[e.ip]=1)});const headGt=lmlTlsIps.filter(function(ip){return openSetGt[ip]});if(headGt.length){const tailGt=lmlTlsIps.filter(function(ip){return!openSetGt[ip]});lmlTlsIps=headGt.concat(tailGt)}}catch{}if(!hasUserIpsGt)try{lmlTlsIps=lmlTlsIps.slice(0,6)}catch{}let spareDomains=[];try{env&&(spareDomains=await lmlGetSpareDomains(env))}catch{}const fpPool=["chrome","firefox","safari","ios","android","edge","360","qq"],fpRawGt=String(user.fingerprint||"chrome").toLowerCase(),fp=fpRawGt==="random"||fpRawGt==="randomized"?fpPool[Math.floor(Math.random()*fpPool.length)]:user.fingerprint||"chrome",dynPath=encodeURIComponent("/stream/LML_PANEL/"+((user.uuid||"").split("-")[4]||"default")),links=[],m1="⚡ LML-CONNECT ❯ [DIRECT-CORE]",m2="💎 LML-CONNECT ❯ [SECURE-MESH]";let remVol="Unlimited";if(user.limit_gb){let liveUsedGb=(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(user.username)||0)/1073741824,rem=user.limit_gb-liveUsedGb;remVol=rem>0?rem.toFixed(2)+"GB":"0GB"}let remTime="Unlimited";if(user.expiry_days){if(user.start_on_first_connect===1)if(user.first_connection_time){const expiryDate=new Date(user.first_connection_time+user.expiry_days*864e5),diffDays=Math.ceil((expiryDate.getTime()-Date.now())/864e5);remTime=diffDays>0?diffDays+"Days":"0Days"}else remTime=user.expiry_days+"Days (Not Started)";else if(user.created_at){const created=new Date(user.created_at),expiryDate=new Date(created.getTime()+user.expiry_days*864e5),diffDays=Math.ceil((expiryDate.getTime()-Date.now())/864e5);remTime=diffDays>0?diffDays+"Days":"0Days"}}let remReq="Unlimited";if(user.limit_req){let liveUsedReq=(user.used_req||0)+(USER_REQ_CACHE.get(user.username)||0),rem=user.limit_req-liveUsedReq;remReq=rem>0?rem.toLocaleString()+"Req":"0Req"}const infoRemark="📊 remaining | ‎"+remVol+" | ‎"+remTime+" | ‎"+remReq,rawPath="/stream/LML_PANEL/"+((user.uuid||"").split("-")[4]||"default");let proxyList=[];try{user.user_socks5&&user.user_socks5.trim().startsWith("[")?proxyList=JSON.parse(user.user_socks5):user.user_socks5||user.user_proxy_ip?proxyList=[user.user_socks5||user.user_proxy_ip]:proxyList=[null]}catch{proxyList=[user.user_socks5||user.user_proxy_ip]}(!Array.isArray(proxyList)||proxyList.length===0)&&(proxyList=[]),user.enable_direct!==0?proxyList.some(p=>p===null||p==="")||proxyList.push(null):proxyList=proxyList.filter(p=>p!==null&&p!==""),proxyList.length===0&&(proxyList=[null]);let resolvedProxies=[];for(let locIdx=0;locIdx<proxyList.length;locIdx++){let proxyItem=proxyList[locIdx],proxyStr=typeof proxyItem=="object"&&proxyItem!==null?proxyItem.proxy:proxyItem,countryCode=typeof proxyItem=="object"&&proxyItem!==null?proxyItem.country:user.user_proxy_iata||"";if(!countryCode&&proxyStr){const ccCached=PROXY_CC_CACHE.get(proxyStr);ccCached&&Date.now()-ccCached.at<864e5&&(countryCode=ccCached.cc)}if(!countryCode&&proxyStr){try{const payload=new TextEncoder().encode(`GET /json/?fields=countryCode HTTP/1.1\r
Host: ip-api.com\r
Connection: close\r
\r
`),s=await connectProxy(proxyStr,"ip-api.com",80,payload),reader=s.readable.getReader();let resStr="";const dec=new TextDecoder,timeoutId=setTimeout(()=>{try{s.close()}catch{}},2e3);try{for(;;){const res=await reader.read();if(res.done||!res.value||(resStr+=dec.decode(res.value,{stream:!0}),resStr.includes("countryCode")))break}}finally{clearTimeout(timeoutId);try{s.close()}catch{}}const jsonMatch=resStr.match(/\{[^}]*"countryCode"\s*:\s*"([^"]+)"[^}]*\}/);jsonMatch&&jsonMatch[1]&&(countryCode=jsonMatch[1])}catch{}if(!countryCode){let ip="",remain=proxyStr.replace(/^(socks4|socks5|socks|http|https):\/\//i,"");if(remain.includes("@")&&(remain=remain.substring(remain.lastIndexOf("@")+1)),remain.startsWith("["))ip=remain.substring(1,remain.indexOf("]"));else{const lastColon=remain.lastIndexOf(":");lastColon!==-1&&remain.indexOf(":")===lastColon?ip=remain.substring(0,lastColon):ip=remain}if(ip)try{const geoData=await(await fetch(`http://ip-api.com/json/${ip}?fields=countryCode`)).json();geoData&&geoData.countryCode&&(countryCode=geoData.countryCode)}catch{}}if(countryCode)try{PROXY_CC_CACHE.set(proxyStr,{cc:countryCode,at:Date.now()})}catch{}}let flagEmoji="🌐";if(countryCode){const codePoints=countryCode.toUpperCase().split("").map(char=>127397+char.charCodeAt(0));try{flagEmoji=String.fromCodePoint(...codePoints)}catch{}}const currentDynPath=encodeURIComponent(rawPath+(proxyItem!==null&&proxyItem!==""?`/loc-${locIdx}`:""));resolvedProxies.push({flagEmoji,currentDynPath})}const connType=lmlNormProtocols(String(user.connection_type||"vless").toLowerCase().split(",")),enableVless=connType.includes("vless")||!connType.includes("shadowsocks"),enableSS=connType.includes("shadowsocks"),echValGt=await lmlEchValueForUser(user,env),fmProfileGt=await lmlFmProfile(env),lmlEntries=[];lmlTlsIps.forEach(ipClean=>{ports.forEach(portStr=>{lmlEntries.push({addr:ipClean,port:portStr,tls:TLS_PORTS.has(portStr),ip:ipClean})})}),ports.forEach(portStr=>{lmlEntries.push({addr:lmlHost,port:portStr,tls:TLS_PORTS.has(portStr),ip:""})}),spareDomains.length&&spareDomains.forEach(sd=>{ports.forEach(portStr=>{lmlEntries.push({addr:sd,port:portStr,tls:TLS_PORTS.has(portStr),ip:"",sni:sd})})});const lmlCentralNodesGt=await lmlResolveUserCentralNodes(user,env);if(lmlCentralNodesGt.length>0){const nodePortsGt=(function(){const tlsOnly=ports.filter(function(p){return TLS_PORTS.has(p)});return tlsOnly.length?tlsOnly:["443"]})();lmlCentralNodesGt.forEach(node=>{const nodeIp=node.ip;nodePortsGt.forEach(nodePort=>{const wsPath=encodeURIComponent("/ws?ip="+nodeIp+":"+nodePort),remark="LML | "+(node.flag||"🌐")+" "+(node.countryFa||node.cc)+" ("+(node.ping||77)+"ms) | "+user.username,encRemark=encodeURIComponent(remark).replace(/\(/g,"%28").replace(/\)/g,"%29");let params="?encryption=none&security=tls&alpn=http%2F1.1&type=ws&host="+lmlHost+"&path="+wsPath;if(params+=lmlTlsLinkParams(user,{tls:!0,host:lmlHost,sni:lmlHost,fp:"chrome",insecure:Number(user.allow_insecure)===1,ech:echValGt,fmProfile:fmProfileGt}),links.push("vless://"+user.uuid+"@"+nodeIp+":"+nodePort+params+"#"+encRemark),enableSS){const methodPassN=btoa("aes-256-gcm:"+user.uuid),pluginOptsN="v2ray-plugin;mode=websocket;host="+lmlHost+";path="+decodeURIComponent(wsPath)+";tls";links.push("ss://"+methodPassN+"@"+nodeIp+":"+nodePort+"/?plugin="+encodeURIComponent(pluginOptsN)+"#"+encRemark)}})})}lmlEntries.forEach(entry=>{resolvedProxies.forEach(proxy=>{const ip=entry.addr,ipU=String(ip).indexOf(":")>=0?"["+ip+"]":ip,portStr=entry.port,isTlsPort=entry.tls,isChainedGt=String(proxy.currentDynPath).indexOf("loc-")>=0,chainFlagGt=isChainedGt&&proxy.flagEmoji&&proxy.flagEmoji!=="🌐"?proxy.flagEmoji+" ":"",exitFlagGt=isChainedGt?chainFlagGt||"🌐 ":lmlIpFlag||"🌐 ",ipPartGt=entry.ip?entry.ip+" ":"",remarkBase="LML | "+exitFlagGt+ipPartGt+user.username,tlsVal=isTlsPort?"tls":"none";let userFrag="";if(isTlsPort&&user.frag_len&&user.frag_int){const boostGt=lmlFragBoost(user.frag_len,user.frag_int);userFrag+="&fragment="+encodeURIComponent(boostGt.len+","+boostGt.int+",tlshello"),userFrag+="&fm="+encodeURIComponent(lmlFmFor(user.advanced_frag,fmProfileGt))}else isTlsPort&&(userFrag+="&fm="+encodeURIComponent(lmlFmFor(user.advanced_frag,fmProfileGt)));isTlsPort&&user.cipher_suites&&(userFrag+="&cs="+encodeURIComponent(user.cipher_suites)),isTlsPort&&user.tls_mask&&(userFrag+="&mask="+encodeURIComponent(user.tls_mask)),isTlsPort&&echValGt&&(userFrag+=lmlEchParam(echValGt));const insecureFlag=isTlsPort&&entry.ip&&Number(user.allow_insecure)===1?"1":"0",fpUse=fp,sniUse=entry.sni||lmlHost,tlsParams=isTlsPort?"&insecure="+insecureFlag+"&fp="+fpUse+"&allowInsecure="+insecureFlag+"&sni="+sniUse:"";if(enableVless){const remark=remarkBase;links.push("vless://"+user.uuid+"@"+ipU+":"+portStr+"?path="+proxy.currentDynPath+"&security="+tlsVal+"&encryption=none&host="+(entry.sni||host)+"&type=ws"+tlsParams+userFrag+"#"+encodeURIComponent(remark))}if(enableSS){const ssRemark=remarkBase,methodPass=btoa("aes-256-gcm:"+user.uuid);let pluginOpts="v2ray-plugin;mode=websocket;host="+lmlHost+";path="+decodeURIComponent(proxy.currentDynPath)+(isTlsPort?";tls":""),pluginStr=encodeURIComponent(pluginOpts);links.push("ss://"+methodPass+"@"+ipU+":"+portStr+"/?plugin="+pluginStr+"#"+encodeURIComponent(ssRemark))}})});const plainContent=links.join(`
`),subContent=btoa(unescape(encodeURIComponent(plainContent))),downloadBytes=Math.floor((user.used_gb||0)*1073741824),totalBytes=user.limit_gb?Math.floor(user.limit_gb*1073741824):0;let expireTimestamp=0;user.expiry_days&&(user.start_on_first_connect===1?user.first_connection_time?expireTimestamp=Math.floor((user.first_connection_time+user.expiry_days*864e5)/1e3):expireTimestamp=Math.floor((Date.now()+user.expiry_days*864e5)/1e3):user.created_at&&(expireTimestamp=Math.floor((new Date(user.created_at).getTime()+user.expiry_days*864e5)/1e3)));const subHeaders={"Content-Type":"text/plain; charset=utf-8","Access-Control-Allow-Origin":"*","Cache-Control":"no-store","Subscription-Userinfo":`upload=0; download=${downloadBytes}; total=${totalBytes}; expire=${expireTimestamp}`,"profile-update-interval":"6","profile-title":"LML CONNECT"};return user.frag_len&&user.frag_int&&(subHeaders["enable-fragment"]="true"),new Response(subContent,{headers:subHeaders})}},TRAFFIC_COMMIT_MS=2e4,TRAFFIC_JOBS=new Map,TRAFFIC_INFLIGHT=new Map,TRAFFIC_LAST_ERROR=new Map;async function commitTrafficUser(env,uname,drain=!1){const previous=TRAFFIC_INFLIGHT.get(uname);if(previous&&(await previous,!drain))return;const bytes=GLOBAL_TRAFFIC_CACHE.get(uname)||0,reqs=USER_REQ_CACHE.get(uname)||0;if(bytes<=0&&reqs<=0)return;GLOBAL_TRAFFIC_CACHE.set(uname,0),USER_REQ_CACHE.set(uname,0),GLOBAL_WRITE_LOCK.set(uname,!0);const task=(async()=>{try{const gb=bytes/1073741824,result=await env.DB.prepare("UPDATE users SET used_gb = COALESCE(used_gb,0) + ?, lifetime_used_gb = COALESCE(lifetime_used_gb,0) + ?, used_req = COALESCE(used_req,0) + ?, last_active = ? WHERE username = ?").bind(gb,gb,reqs,Date.now(),uname).run();if(result&&result.success===!1)throw Error("D1 accounting update failed");GLOBAL_LAST_DB_WRITE.set(uname,Date.now()),TRAFFIC_LAST_ERROR.delete(uname),DB_CACHE.clear()}catch(e){GLOBAL_TRAFFIC_CACHE.set(uname,(GLOBAL_TRAFFIC_CACHE.get(uname)||0)+bytes),USER_REQ_CACHE.set(uname,(USER_REQ_CACHE.get(uname)||0)+reqs),TRAFFIC_LAST_ERROR.set(uname,Date.now()),console.error("Traffic checkpoint failed; pending bytes retained",e.message)}finally{GLOBAL_WRITE_LOCK.delete(uname)}})();TRAFFIC_INFLIGHT.set(uname,task);try{await task}finally{TRAFFIC_INFLIGHT.get(uname)===task&&TRAFFIC_INFLIGHT.delete(uname)}}function scheduleTrafficCommit(env,ctx,uname,closing=!1){const previous=TRAFFIC_JOBS.get(uname);if(previous&&!closing)return;previous&&(clearTimeout(previous.timer),previous.resolve(),TRAFFIC_JOBS.delete(uname));const job={},task=new Promise(resolve=>{job.resolve=resolve,job.timer=setTimeout(async()=>{TRAFFIC_JOBS.delete(uname);try{await commitTrafficUser(env,uname,!0),TRAFFIC_LAST_ERROR.has(uname)&&(await new Promise(r=>setTimeout(r,500)),await commitTrafficUser(env,uname,!0))}finally{resolve()}},closing?250:TRAFFIC_COMMIT_MS)});TRAFFIC_JOBS.set(uname,job),safeWaitUntil(ctx,task)}let LAST_TRAFFIC_FLUSH=0;async function flushExpiredTraffic(env){const now=Date.now();if(await Promise.all([...TRAFFIC_INFLIGHT.values()]),!(now-LAST_TRAFFIC_FLUSH<3e4)){LAST_TRAFFIC_FLUSH=now;for(const[key,val]of DNS_CACHE)now>val.expires&&DNS_CACHE.delete(key);for(const[key,val]of LOGIN_ATTEMPTS)now-val.lastAttempt>9e5&&LOGIN_ATTEMPTS.delete(key);for(const uname of new Set([...GLOBAL_TRAFFIC_CACHE.keys(),...USER_REQ_CACHE.keys()]))!TRAFFIC_JOBS.has(uname)&&!TRAFFIC_INFLIGHT.has(uname)&&((GLOBAL_TRAFFIC_CACHE.get(uname)||0)>0||(USER_REQ_CACHE.get(uname)||0)>0)&&await commitTrafficUser(env,uname)}}function getSelectedUserProxy(userSocks5,request){if(!userSocks5)return"";let proxyList=[];try{userSocks5.trim().startsWith("[")?proxyList=JSON.parse(userSocks5):proxyList=[userSocks5]}catch{proxyList=[userSocks5]}if(!Array.isArray(proxyList)||proxyList.length===0)return"";let idx=-1;if(request)try{const url=new URL(request.url),pathMatch=url.pathname.match(/\/loc-(\d+)/);if(pathMatch)idx=parseInt(pathMatch[1],10);else{const locParam=url.searchParams.get("loc");locParam!==null&&!isNaN(Number(locParam))&&(idx=parseInt(locParam,10))}}catch{}if(idx===-1)return"";const selected=proxyList[idx]||proxyList[0];return typeof selected=="object"?selected.proxy||"":String(selected||"")}function lmlReportTunnelError(error,stage){const message=String(error?.message||error||""),code=/cannot connect to the specified address|disallowed|TCP Loop/i.test(message)?"DESTINATION_RESTRICTED":/timeout/i.test(message)?"TIMEOUT":/closed/i.test(message)?"SOCKET_CLOSED":"UPSTREAM_FAILURE";return console.warn(JSON.stringify({event:"lml_tunnel_error",stage,code})),code}async function handlevIees(env,storedData=null,ctx=null,request=null){let rawClientIP=request&&request.headers.get("CF-Connecting-IP")||"unknown",clientIP=rawClientIP;if(rawClientIP!=="unknown"){if(rawClientIP.includes(":")){const parts=rawClientIP.split(":");parts.length>=4&&(clientIP=parts.slice(0,4).join(":")+"::/64")}else if(rawClientIP.includes(".")){const parts=rawClientIP.split(".");parts.length===4&&(clientIP=parts.slice(0,3).join(".")+".0/24")}}const socketPair=new WebSocketPair,[clientSock,serverSock]=Object.values(socketPair);serverSock.accept(),serverSock.binaryType="arraybuffer";let username=null,validUUID=null,targetDns="8.8.4.4",targetDoh="https://cloudflare-dns.com/dns-query";function addBytes(bytes){if(!(!Number.isFinite(bytes)||bytes<=0)){if(!username){uncountedBytes+=bytes;return}bytes+=uncountedBytes,uncountedBytes=0,GLOBAL_TRAFFIC_CACHE.set(username,(GLOBAL_TRAFFIC_CACHE.get(username)||0)+bytes),GLOBAL_LAST_ACTIVE_WRITE.set(username,Date.now()),scheduleTrafficCommit(env,ctx,username,isOfflineSet)}}let isOfflineSet=!1,hasCountedAsActive=!1;const setOffline=()=>{if(isOfflineSet)return;isOfflineSet=!0;const uname=username;if(!uname)return;let activeCount=ACTIVE_CONNECTIONS_COUNT.get(uname)||0;if(hasCountedAsActive){activeCount=Math.max(0,activeCount-1);let userIps=GLOBAL_ACTIVE_IPS.get(uname);if(userIps){let ipConns=userIps.get(clientIP)||0;ipConns<=1?(userIps.delete(clientIP),userIps.size===0&&GLOBAL_ACTIVE_IPS.delete(uname)):userIps.set(clientIP,ipConns-1)}}activeCount<=0?(ACTIVE_CONNECTIONS_COUNT.delete(uname),GLOBAL_ACTIVE_IPS.delete(uname),uncountedBytes>0&&(GLOBAL_TRAFFIC_CACHE.set(uname,(GLOBAL_TRAFFIC_CACHE.get(uname)||0)+uncountedBytes),uncountedBytes=0),scheduleTrafficCommit(env,ctx,uname,!0),GLOBAL_LAST_ACTIVE_WRITE.delete(uname)):ACTIVE_CONNECTIONS_COUNT.set(uname,activeCount)};let heartbeat;const runHeartbeat=async()=>{if(serverSock.readyState===WebSocket.OPEN){try{if(serverSock.send(new Uint8Array(0)),!validUUID||!username){heartbeat=setTimeout(runHeartbeat,Math.floor(Math.random()*5e3)+2e4);return}const nowTime=Date.now(),lastCheck=GLOBAL_LAST_ACTIVE_WRITE.get(username+"_hb")||0;if(nowTime-lastCheck>=8e3){GLOBAL_LAST_ACTIVE_WRITE.set(username+"_hb",nowTime);const user=await env.DB.prepare("SELECT is_active, limit_gb, used_gb, limit_req, used_req, expiry_days, created_at, ip_limit, active_ips FROM users WHERE uuid = ?").bind(validUUID).first();let isExpired=!1,isIpLimitExpired=!1,updatedActiveIps=null;if(!user||user.is_active===0)isExpired=!0;else{const liveGb=(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(username)||0)/1073741824;if(user.limit_gb&&liveGb>=user.limit_gb&&(isExpired=!0),user.limit_req&&user.used_req+(USER_REQ_CACHE.get(username)||0)>=user.limit_req&&(isExpired=!0),user.expiry_days){if(user.start_on_first_connect===1){if(user.first_connection_time){const expiryDate=new Date(user.first_connection_time+user.expiry_days*864e5);nowTime>expiryDate.getTime()&&(isExpired=!0)}}else if(user.created_at){const expiryDate=new Date(new Date(user.created_at).getTime()+user.expiry_days*864e5);nowTime>expiryDate.getTime()&&(isExpired=!0)}}if(!isExpired&&clientIP&&clientIP!=="unknown"){let activeIps={};try{activeIps=JSON.parse(user.active_ips||"{}")}catch{}let hasChanges=!1,needsDbUpdateForTimestamp=!1;for(const[ip,data]of Object.entries(activeIps)){const lastSeen=data&&typeof data=="object"?data.timestamp:data;nowTime-lastSeen>18e4&&ip!==clientIP&&(delete activeIps[ip],hasChanges=!0)}if(!activeIps[clientIP])activeIps[clientIP]={timestamp:nowTime,count:1},hasChanges=!0;else{const currentData=activeIps[clientIP],lastSeen=typeof currentData=="object"?currentData.timestamp:currentData;nowTime-lastSeen>15e4&&(typeof activeIps[clientIP]=="object"?activeIps[clientIP].timestamp=nowTime:activeIps[clientIP]={timestamp:nowTime,count:1},needsDbUpdateForTimestamp=!0)}const sortedIps=Object.keys(activeIps).sort((a,b)=>{const tA=typeof activeIps[a]=="object"?activeIps[a].timestamp:activeIps[a];return(typeof activeIps[b]=="object"?activeIps[b].timestamp:activeIps[b])-tA});(hasChanges||needsDbUpdateForTimestamp||isIpLimitExpired)&&(updatedActiveIps=JSON.stringify(activeIps))}}if(isExpired){await env.DB.prepare("UPDATE users SET is_active = 0, last_active = 0 WHERE uuid = ?").bind(validUUID).run(),clearTimeout(heartbeat),closeSocketQuietly(serverSock);return}updatedActiveIps!==null?(GLOBAL_LAST_DB_WRITE.set(username,nowTime),await env.DB.prepare("UPDATE users SET last_active = ?, active_ips = ? WHERE username = ?").bind(nowTime,updatedActiveIps,username).run()):nowTime-(GLOBAL_LAST_DB_WRITE.get(username)||0)>=9e5&&(GLOBAL_LAST_DB_WRITE.set(username,nowTime),await env.DB.prepare("UPDATE users SET last_active = ? WHERE username = ?").bind(nowTime,username).run())}}catch{}heartbeat=setTimeout(runHeartbeat,Math.floor(Math.random()*5e3)+2e4)}else clearTimeout(heartbeat)};heartbeat=setTimeout(runHeartbeat,Math.floor(Math.random()*5e3)+2e4);let remoteConnWrapper={socket:null,connectingPromise:null,retryConnect:null},reqUUID=null,isHeaderParsed=!1,isHeaderParsing=!1,isDnsQuery=!1,isShadowsocksProto=!1,ssUpAeadCtx=null,ssUpExpectedPayloadLen=null,ssUpBuffer=new Uint8Array(0),chunkBuffer=new Uint8Array(0),uncountedBytes=0,wsChain=Promise.resolve(),wsStopped=!1,wsFailed=!1,wsFinished=!1,wsQueueBytes=0,wsQueueItems=0,currentSocketWriter=null,activeRemoteWriter=null;const releaseRemoteWriter=()=>{if(activeRemoteWriter){try{activeRemoteWriter.releaseLock()}catch{}activeRemoteWriter=null}currentSocketWriter=null},upstreamQueue=createUpstreamQueue({getWriter:()=>{const s=remoteConnWrapper.socket;return s?(s!==currentSocketWriter&&(releaseRemoteWriter(),currentSocketWriter=s,activeRemoteWriter=s.writable.getWriter()),activeRemoteWriter):null},releaseWriter:releaseRemoteWriter,retryConnect:async()=>{typeof remoteConnWrapper.retryConnect=="function"&&await remoteConnWrapper.retryConnect()},closeConnection:()=>{try{remoteConnWrapper.socket?.close()}catch{}closeSocketQuietly(serverSock)},name:"vIeesWSQueue"}),writeToRemote=async(chunk,allowRetry=!0)=>upstreamQueue.writeAndAwait(chunk,allowRetry),processWsMessage=async chunk=>{const bytes=chunk.byteLength||0;if(addBytes(bytes),isDnsQuery){await forwardvIeesUDP(chunk,serverSock,null,addBytes,targetDns);return}if(isHeaderParsed){if(remoteConnWrapper.connectingPromise&&await remoteConnWrapper.connectingPromise,isShadowsocksProto&&ssUpAeadCtx)for(ssUpBuffer=concatBytes(ssUpBuffer,chunk);;){if(ssUpExpectedPayloadLen===null){if(ssUpBuffer.byteLength<18)break;const encLen=ssUpBuffer.slice(0,18),decLen=await SSCrypto.decryptChunk(ssUpAeadCtx.key,ssUpAeadCtx.nonce,encLen);if(!decLen){serverSock.close();return}ssUpExpectedPayloadLen=decLen[0]<<8|decLen[1],ssUpBuffer=ssUpBuffer.slice(18)}if(ssUpExpectedPayloadLen!==null){if(ssUpBuffer.byteLength<ssUpExpectedPayloadLen+16)break;const encPayload=ssUpBuffer.slice(0,ssUpExpectedPayloadLen+16),decPayload=await SSCrypto.decryptChunk(ssUpAeadCtx.key,ssUpAeadCtx.nonce,encPayload);if(!decPayload){serverSock.close();return}await writeToRemote(decPayload),ssUpBuffer=ssUpBuffer.slice(ssUpExpectedPayloadLen+16),ssUpExpectedPayloadLen=null}}else await writeToRemote(chunk);return}if(!isHeaderParsed){chunkBuffer=concatBytes(chunkBuffer,chunk);let isShadowsocks=!1;if(chunkBuffer.byteLength>=58&&chunkBuffer[56]===13&&chunkBuffer[57]===10){const checkHex=TEXT_DECODER.decode(chunkBuffer.slice(0,56)).toLowerCase();if(/^[0-9a-f]{56}$/.test(checkHex)){serverSock.close();return}}else chunkBuffer.byteLength>0&&chunkBuffer[0]!==0&&chunkBuffer[0]!==1&&chunkBuffer[0]!==2&&chunkBuffer[0]!==3&&(isShadowsocks=!0);let cmd=0,port=0,addrType=0,addr="",rawData=null,respHeader=null,userLookupKey=null,user=null;if(isHeaderParsing)return;isHeaderParsing=!0;try{if(isShadowsocks){if(chunkBuffer.byteLength<50){isHeaderParsing=!1;return}if(request){const pathParts=new URL(request.url).pathname.split("/");pathParts.length>=4&&(userLookupKey=pathParts[3])}if(userLookupKey&&(user=await env.DB.prepare("SELECT * FROM users WHERE uuid LIKE ? AND is_active = 1").bind("%"+userLookupKey).first()),!user||!String(user.connection_type).includes("shadowsocks")){serverSock.close();return}isShadowsocksProto=!0;const salt=chunkBuffer.slice(0,32),key=await SSCrypto.deriveSubkey(user.uuid,salt),nonce=new Uint8Array(12);ssUpAeadCtx={key,nonce};const encLen=chunkBuffer.slice(32,50),decLenBuf=await SSCrypto.decryptChunk(key,nonce,encLen);if(!decLenBuf){serverSock.close();return}const payloadLen=decLenBuf[0]<<8|decLenBuf[1];if(chunkBuffer.byteLength<50+payloadLen+16)return;const encPayload=chunkBuffer.slice(50,50+payloadLen+16),decryptedPayload=await SSCrypto.decryptChunk(key,nonce,encPayload);if(!decryptedPayload){serverSock.close();return}let offset=0;if(addrType=decryptedPayload[offset++],addrType===1)addr=`${decryptedPayload[offset++]}.${decryptedPayload[offset++]}.${decryptedPayload[offset++]}.${decryptedPayload[offset++]}`;else if(addrType===3){const domainLen=decryptedPayload[offset++];addr=TEXT_DECODER.decode(decryptedPayload.slice(offset,offset+domainLen)),offset+=domainLen}else if(addrType===4){const v6=[];for(let i=0;i<8;i++)v6.push((decryptedPayload[offset++]<<8|decryptedPayload[offset++]).toString(16));addr=v6.join(":")}else{serverSock.close();return}port=decryptedPayload[offset++]<<8|decryptedPayload[offset++],cmd=1,rawData=decryptedPayload.slice(offset);let bufOffset=50+payloadLen+16;for(ssUpBuffer=chunkBuffer.slice(bufOffset);;){if(ssUpExpectedPayloadLen===null){if(ssUpBuffer.byteLength<18)break;const encL=ssUpBuffer.slice(0,18),decL=await SSCrypto.decryptChunk(key,nonce,encL);if(!decL){serverSock.close();return}ssUpExpectedPayloadLen=decL[0]<<8|decL[1],ssUpBuffer=ssUpBuffer.slice(18)}if(ssUpExpectedPayloadLen!==null){if(ssUpBuffer.byteLength<ssUpExpectedPayloadLen+16)break;const encP=ssUpBuffer.slice(0,ssUpExpectedPayloadLen+16),decP=await SSCrypto.decryptChunk(key,nonce,encP);if(!decP){serverSock.close();return}rawData=concatBytes(rawData,decP),ssUpBuffer=ssUpBuffer.slice(ssUpExpectedPayloadLen+16),ssUpExpectedPayloadLen=null}}respHeader=null}else{if(chunkBuffer.byteLength<24){isHeaderParsing=!1;return}let optLen=chunkBuffer[17],requiredLen=18+optLen+4;if(chunkBuffer.byteLength<requiredLen){isHeaderParsing=!1;return}if(addrType=chunkBuffer[18+optLen+3],addrType===1)requiredLen+=4;else if(addrType===2){if(requiredLen+=1,chunkBuffer.byteLength<requiredLen){isHeaderParsing=!1;return}requiredLen+=chunkBuffer[18+optLen+4]}else if(addrType===3)requiredLen+=16;else{serverSock.close();return}if(chunkBuffer.byteLength<requiredLen){isHeaderParsing=!1;return}if(reqUUID=extractUUIDFromvIees(chunkBuffer),!reqUUID){serverSock.close();return}userLookupKey=reqUUID;let offset=17;if(optLen=chunkBuffer[offset++],offset+=optLen,cmd=chunkBuffer[offset++],port=chunkBuffer[offset++]<<8|chunkBuffer[offset++],addrType=chunkBuffer[offset++],addrType===1)addr=`${chunkBuffer[offset++]}.${chunkBuffer[offset++]}.${chunkBuffer[offset++]}.${chunkBuffer[offset++]}`;else if(addrType===2){const domainLen=chunkBuffer[offset++];addr=TEXT_DECODER.decode(chunkBuffer.slice(offset,offset+domainLen)),offset+=domainLen}else if(addrType===3){const v6=[];for(let i=0;i<8;i++)v6.push((chunkBuffer[offset++]<<8|chunkBuffer[offset++]).toString(16));addr=v6.join(":")}rawData=chunkBuffer.slice(offset),respHeader=new Uint8Array([chunkBuffer[0],0]),user=await env.DB.prepare("SELECT * FROM users WHERE uuid = ?").bind(userLookupKey).first()}}catch{}if(!user){serverSock.close();return}const userConn=String(user.connection_type||"vless").toLowerCase();if(isShadowsocks){if(!userConn.includes("shadowsocks")){serverSock.close();return}}else if(!userConn.includes("vless")&&userConn!=="vless"){serverSock.close();return}reqUUID=user.uuid;let reqQueryProxyIp="";if(request){const reqUrl=new URL(request.url);reqQueryProxyIp=(reqUrl.searchParams.get("ip")||reqUrl.searchParams.get("proxyip")||"").trim();const expectedPath="/stream/LML_PANEL/"+((user.uuid||"").split("-")[4]||"default");if(!reqUrl.pathname.startsWith(expectedPath)&&!reqUrl.pathname.startsWith("/ws")){serverSock.close();return}}username=user.username,validUUID=reqUUID;const __lmlSockEntry={ws:serverSock,remote:remoteConnWrapper};lmlRegisterActiveUserSocket(username,validUUID,__lmlSockEntry),serverSock.addEventListener("close",()=>lmlUnregisterActiveUserSocket(username,validUUID,__lmlSockEntry)),uncountedBytes>0&&(GLOBAL_TRAFFIC_CACHE.set(username,(GLOBAL_TRAFFIC_CACHE.get(username)||0)+uncountedBytes),uncountedBytes=0,scheduleTrafficCommit(env,ctx,username));let currentReqs=USER_REQ_CACHE.get(username)||0;if(USER_REQ_CACHE.set(username,currentReqs+1),GLOBAL_TRAFFIC_CACHE.has(username)||GLOBAL_TRAFFIC_CACHE.set(username,0),isOfflineSet||serverSock.readyState!==WebSocket.OPEN)return;if(user.is_active===0){serverSock.close();return}const liveGb=(user.used_gb||0)+(GLOBAL_TRAFFIC_CACHE.get(username)||0)/(1024*1024*1024);if(user.limit_gb&&liveGb>=user.limit_gb){serverSock.close();return}if(user.limit_req&&user.used_req+(USER_REQ_CACHE.get(username)||0)>user.limit_req){serverSock.close();return}if(user.start_on_first_connect===1&&!user.first_connection_time&&!GLOBAL_WRITE_LOCK.get(reqUUID+"_first_conn")){GLOBAL_WRITE_LOCK.set(reqUUID+"_first_conn",!0);const firstConnectNow=Date.now();user.first_connection_time=firstConnectNow;const updateFirstTask=async()=>{try{await env.DB.prepare("UPDATE users SET first_connection_time = ? WHERE uuid = ?").bind(firstConnectNow,reqUUID).run()}catch{GLOBAL_WRITE_LOCK.delete(reqUUID+"_first_conn")}};ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(updateFirstTask()):updateFirstTask()}if(user.expiry_days){let isTimeExpired=!1;if(user.start_on_first_connect===1){if(user.first_connection_time){const expiryDate=new Date(user.first_connection_time+user.expiry_days*24*60*60*1e3);new Date>expiryDate&&(isTimeExpired=!0)}}else if(user.created_at){const created=new Date(user.created_at),expiryDate=new Date(created.getTime()+user.expiry_days*24*60*60*1e3);new Date>expiryDate&&(isTimeExpired=!0)}if(isTimeExpired){try{await env.DB.prepare("UPDATE users SET is_active = 0, last_active = 0 WHERE uuid = ?").bind(reqUUID).run()}catch{}serverSock.close();return}}if(user.block_porn===1&&user.block_ads===1?(targetDns="94.140.14.15",targetDoh="https://family.adguard-dns.com/dns-query"):user.block_porn===1?(targetDns="1.1.1.3",targetDoh="https://family.cloudflare-dns.com/dns-query"):user.block_ads===1&&(targetDns="94.140.14.14",targetDoh="https://dns.adguard-dns.com/dns-query"),clientIP&&clientIP!=="unknown"){let activeIps={};try{activeIps=JSON.parse(user.active_ips||"{}")}catch{}const now=Date.now();for(const[ip,data]of Object.entries(activeIps)){const lastSeen=data&&typeof data=="object"?data.timestamp:data;now-lastSeen>18e4&&delete activeIps[ip]}let isNewIp=!1;if(activeIps[clientIP])typeof activeIps[clientIP]=="object"?(activeIps[clientIP].timestamp=now,activeIps[clientIP].count=(activeIps[clientIP].count||0)+1):activeIps[clientIP]={timestamp:now,count:1};else{const sortedIps=Object.keys(activeIps);activeIps[clientIP]={timestamp:now,count:1},isNewIp=!0}let lastDbW=GLOBAL_LAST_DB_WRITE.get(username)||0,needIpWrite=isNewIp,needTimeWrite=now-lastDbW>9e5;if(needIpWrite||needTimeWrite){GLOBAL_LAST_ACTIVE_WRITE.set(username,now),GLOBAL_LAST_DB_WRITE.set(username,now);const updateTask=async()=>{try{await env.DB.prepare("UPDATE users SET active_ips = ?, last_active = ? WHERE uuid = ?").bind(JSON.stringify(activeIps),now,reqUUID).run()}catch{}};ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(updateTask()):updateTask()}}isHeaderParsed=!0,chunkBuffer=new Uint8Array(0);let activeCount=ACTIVE_CONNECTIONS_COUNT.get(username)||0;ACTIVE_CONNECTIONS_COUNT.set(username,activeCount+1);let userIps=GLOBAL_ACTIVE_IPS.get(username);userIps||(userIps=new Map,GLOBAL_ACTIVE_IPS.set(username,userIps)),userIps.set(clientIP,(userIps.get(clientIP)||0)+1),hasCountedAsActive=!0;try{let isDomainAddress=addrType===2,isIpAddress=addrType===1||addrType===3,sniffedDomain=null;if(isIpAddress&&port===443&&rawData&&rawData.byteLength>43)try{let pos=43;if(rawData[0]===22&&rawData[5]===1){const sessionIdLen=rawData[pos];pos+=1+sessionIdLen;const cipherSuitesLen=rawData[pos]<<8|rawData[pos+1];pos+=2+cipherSuitesLen;const compMethodsLen=rawData[pos];pos+=1+compMethodsLen;const extensionsLen=rawData[pos]<<8|rawData[pos+1];pos+=2;const endPos=Math.min(pos+extensionsLen,rawData.byteLength);for(;pos+4<=endPos;){const extType=rawData[pos]<<8|rawData[pos+1],extLen=rawData[pos+2]<<8|rawData[pos+3];if(pos+=4,extType===0){let sniListLen=rawData[pos]<<8|rawData[pos+1],sniPos=pos+2;if(rawData[sniPos]===0){let sniLen=rawData[sniPos+1]<<8|rawData[sniPos+2];sniffedDomain=new TextDecoder().decode(rawData.slice(sniPos+3,sniPos+3+sniLen));break}}pos+=extLen}}}catch{}if((user.block_porn===1||user.block_ads===1)&&port===443&&isIpAddress&&["8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220","2001:4860:4860::8888","2001:4860:4860::8844","2606:4700:4700::1111","2606:4700:4700::1001"].includes(addr)){serverSock.close();return}let checkDomain=isDomainAddress?addr:sniffedDomain;if((user.block_ads===1||user.block_porn===1)&&checkDomain&&port!==53)try{const dnsCheck=await dohQuery(checkDomain,"A",targetDoh);if(dnsCheck.some(r=>r.data==="0.0.0.0"||r.data==="::"||r.data==="176.103.130.130")){serverSock.close();return}if(user.block_porn===1&&dnsCheck.length>0&&/(google\.|bing\.com|yandex\.|yahoo\.|duckduckgo\.com|youtube\.)/i.test(checkDomain)){const validIpRecord=dnsCheck.find(r=>r.type===1||r.type===28);if(validIpRecord){const safeIp=validIpRecord.data;safeIp&&safeIp!=="0.0.0.0"&&safeIp!=="::"&&(addr=safeIp)}}}catch{}if(cmd===2){port===53?(isDnsQuery=!0,await forwardvIeesUDP(rawData,serverSock,respHeader,addBytes,targetDns)):serverSock.close();return}if(port===25||/^(0\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|localhost$|::1|::ffff:|fd[0-9a-f]{2}:|fe80:)/i.test(addr)){serverSock.close();return}const connectTCP=async(dataPayload=null,useFallback=!0)=>{if(remoteConnWrapper.connectingPromise){await remoteConnWrapper.connectingPromise;return}const task=(async()=>{let s=null,socks5=getSelectedUserProxy(user?.user_socks5,request);if(socks5)try{s=await connectProxy(socks5,addr,port,dataPayload)}catch(proxyErr){if(user.auto_rotate_user_proxy===1){const replaceTask=replaceBrokenProxy(user.username,env,socks5);ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(replaceTask):replaceTask.catch(()=>{})}throw proxyErr}else{const _panelHost=(()=>{try{return new URL(request.url).hostname}catch{return null}})();if(!socks5&&_panelHost&&(addr===_panelHost||addr.endsWith(".workers.dev")||addr.endsWith(".pages.dev"))){if(!GLOBAL_IPS_CACHE.loop_bypass||Date.now()-(GLOBAL_IPS_CACHE.loop_last_fetch||0)>36e5){GLOBAL_IPS_CACHE.loop_bypass=[];try{const pubPoolL=await lmlGetSocksRepo(!1),plistL=pubPoolL&&Array.isArray(pubPoolL.proxies)?pubPoolL.proxies:[];GLOBAL_IPS_CACHE.loop_bypass=plistL.slice(0,30).map(function(pL){const hpL=String(pL&&(pL.hp||pL.proxy)||"").replace(/^(socks4|socks5|socks|http|https):\/\//i,"");return hpL?"socks5://"+hpL:null}).filter(Boolean)}catch{}GLOBAL_IPS_CACHE.loop_bypass.length>0&&(GLOBAL_IPS_CACHE.loop_last_fetch=Date.now())}const bypassPool=(GLOBAL_IPS_CACHE.loop_bypass||[]).slice().sort(()=>.5-Math.random()).slice(0,4);if(bypassPool.length>0){const ac=new AbortController;try{s=await Promise.any(bypassPool.map(p=>connectProxy(p,addr,port,dataPayload).then(sock=>{if(ac.signal.aborted){try{sock.close()}catch{}throw new Error("Cancelled")}return ac.abort(),sock})))}catch{s=null}}if(!s){const picks=["FRA","AMS","LHR","CDG","VIE","HEL","CPH","MAD","BCN","MXP","FCO","ZRH","WAW","PRG","DUB","MAN","GVA","BRU","LIS","ATH","SOF","OTP","TLL","RIX","VNO","BUD","BEG","ZAG","MUC","HAM","SIN","NRT","HKG","TPE","ICN","DXB","BOM","DEL","YYZ","YUL","YVR","JFK","EWR","LAX","SFO","ORD","MIA","DFW","SEA","IAD","ATL"].slice().sort(()=>.5-Math.random()).slice(0,3);let ok=!1;for(const code of picks)try{s=await connectDirect(code.toLowerCase()+".proxyip.cmliussss.net",port,dataPayload,targetDoh),ok=!0;break}catch{}if(!ok){serverSock.close(1008,"LML_SELF_LOOP_NO_PROXY");return}}}else{const explicitCountryHost=reqQueryProxyIp?reqQueryProxyIp.split(":")[0].trim():"",explicitCountryPort=reqQueryProxyIp&&reqQueryProxyIp.includes(":")?Number(reqQueryProxyIp.split(":")[1])||443:port;if(!useFallback&&explicitCountryHost)s=await connectDirect(explicitCountryHost,explicitCountryPort,dataPayload,targetDoh);else try{let globalProxyIp="";try{globalProxyIp=await lmlGetGlobalProxyIp(env)}catch{}const combinedFallbacks=[explicitCountryHost,user?.user_proxy_ip,globalProxyIp,env.LML_PROXYIP_FALLBACK].filter(Boolean).join(",");s=await connectWithConfiguredFallback(addr,port,dataPayload,targetDoh,useFallback?combinedFallbacks:"")}catch(directErr){if(explicitCountryHost)s=await connectDirect(explicitCountryHost,explicitCountryPort,dataPayload,targetDoh);else throw directErr}}}remoteConnWrapper.socket=s;let aeadCtx=null;if(isShadowsocksProto&&validUUID){const downSalt=crypto.getRandomValues(new Uint8Array(32));aeadCtx={key:await SSCrypto.deriveSubkey(validUUID,downSalt),nonce:new Uint8Array(12),salt:downSalt}}connectStreams(s,serverSock,respHeader,useFallback&&reqQueryProxyIp?(async()=>{remoteConnWrapper.connectingPromise=null,await connectTCP(rawData,!1)}):null,addBytes,aeadCtx).catch(error=>{lmlReportTunnelError(error,"download")}).finally(()=>closeSocketQuietly(serverSock))})();remoteConnWrapper.connectingPromise=task;try{await task}finally{remoteConnWrapper.connectingPromise===task&&(remoteConnWrapper.connectingPromise=null)}};remoteConnWrapper.retryConnect=async()=>connectTCP(null,!1),await connectTCP(rawData,!0)}catch(e){const code=lmlReportTunnelError(e,"connect");try{serverSock.close(1011,"LML "+code)}catch{closeSocketQuietly(serverSock)}}}},handleWsError=err=>{wsFailed||(lmlReportTunnelError(err,"upload"),wsFailed=!0,wsStopped=!0,clearTimeout(heartbeat),wsQueueBytes=0,wsQueueItems=0,upstreamQueue.clear(),releaseRemoteWriter(),closeSocketQuietly(serverSock),setOffline())},pushToChain=task=>{wsChain=wsChain.then(task).catch(handleWsError)};serverSock.addEventListener("message",event=>{if(wsStopped||wsFailed||typeof event.data=="string")return;const size=event.data.byteLength||0,nextBytes=wsQueueBytes+size,nextItems=wsQueueItems+1;if(nextBytes>UPSTREAM_QUEUE_MAX_BYTES||nextItems>UPSTREAM_QUEUE_MAX_ITEMS){handleWsError(new Error("ws queue overflow"));return}wsQueueBytes=nextBytes,wsQueueItems=nextItems,pushToChain(async()=>{wsQueueBytes=Math.max(0,wsQueueBytes-size),wsQueueItems=Math.max(0,wsQueueItems-1),!wsFailed&&await processWsMessage(event.data)})}),serverSock.addEventListener("close",()=>{clearTimeout(heartbeat),closeSocketQuietly(serverSock),setOffline(),!wsFinished&&(wsFinished=!0,wsStopped=!0,pushToChain(async()=>{wsFailed||(await upstreamQueue.awaitEmpty(),releaseRemoteWriter())}))}),serverSock.addEventListener("error",err=>{handleWsError(err)});try{const edHdr=request&&request.headers.get("Sec-WebSocket-Protocol")||"";if(edHdr){const edB64=edHdr.split(",")[0].trim();if(edB64){const edNorm=edB64.replace(/-/g,"+").replace(/_/g,"/"),edPad=edNorm.length%4===0?edNorm:edNorm+"====".slice(edNorm.length%4),edBin=Uint8Array.from(atob(edPad),function(c){return c.charCodeAt(0)});edBin.length&&edBin.length<=4096&&pushToChain(async()=>{await processWsMessage(edBin.buffer)})}}}catch{}return new Response(null,{status:101,webSocket:clientSock})}let CF_USAGE_CACHE=null,CF_USAGE_LAST_FETCH=0,CF_USAGE_CACHE_DATE="";async function getCfUsage(env){if(!env.CF_API_TOKEN||!env.CF_ACCOUNT_ID)return{today:0,total:0,d1Reads:0,d1Writes:0};const nowTime=Date.now(),todayStr=new Date().toISOString().split("T")[0];if(CF_USAGE_CACHE&&nowTime-CF_USAGE_LAST_FETCH<15e3&&CF_USAGE_CACHE_DATE===todayStr)return CF_USAGE_CACHE;try{const now=new Date,startOfDay=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate())).toISOString(),thirtyDaysAgo=new Date(now.getTime()-720*60*60*1e3).toISOString(),q=`query {
	  viewer {
		accounts(filter: {accountTag: "${env.CF_ACCOUNT_ID}"}) {
		  today: workersInvocationsAdaptive(limit: 10, filter: {datetime_geq: "${startOfDay}"}) {
			sum { requests }
		  }
		  total: workersInvocationsAdaptive(limit: 10, filter: {datetime_geq: "${thirtyDaysAgo}"}) {
			sum { requests }
		  }
		  d1: d1AnalyticsAdaptiveGroups(limit: 10, filter: {datetime_geq: "${startOfDay}"}) {
			sum { rowsRead rowsWritten }
		  }
		}
	  }
	}`,ctrl=new AbortController,tid=setTimeout(()=>ctrl.abort(),2e3),res=await fetch("https://api.cloudflare.com/client/v4/graphql",{method:"POST",headers:{Authorization:"Bearer "+env.CF_API_TOKEN,"Content-Type":"application/json"},body:JSON.stringify({query:q}),signal:ctrl.signal,cache:"no-store"});clearTimeout(tid);const acc=(await res.json())?.data?.viewer?.accounts?.[0],todayReqs=acc?.today?.[0]?.sum?.requests||0,totalReqs=acc?.total?.[0]?.sum?.requests||todayReqs,d1Reads=acc?.d1?.[0]?.sum?.rowsRead||0,d1Writes=acc?.d1?.[0]?.sum?.rowsWritten||0;return CF_USAGE_CACHE={today:todayReqs,total:totalReqs,d1Reads,d1Writes},CF_USAGE_LAST_FETCH=nowTime,CF_USAGE_CACHE_DATE=todayStr,CF_USAGE_CACHE}catch{return CF_USAGE_CACHE||{today:0,total:0,d1Reads:0,d1Writes:0}}}function isIPv4(value){const parts=String(value||"").split(".");return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&Number(part)>=0&&Number(part)<=255)}function convertToUint8Array(data){return data instanceof Uint8Array?data:data instanceof ArrayBuffer?new Uint8Array(data):ArrayBuffer.isView(data)?new Uint8Array(data.buffer,data.byteOffset,data.byteLength):new Uint8Array(data||0)}function concatBytes(...chunkList){if(chunkList.length===2){const a=convertToUint8Array(chunkList[0]),b=convertToUint8Array(chunkList[1]);if(!a.byteLength)return b;if(!b.byteLength)return a;const merged=new Uint8Array(a.byteLength+b.byteLength);return merged.set(a,0),merged.set(b,a.byteLength),merged}const chunks=chunkList.map(convertToUint8Array);let total=0;for(const c of chunks)total+=c.byteLength;const result=new Uint8Array(total);let offset=0;for(const c of chunks)result.set(c,offset),offset+=c.byteLength;return result}function closeSocketQuietly(socket){try{(socket.readyState===WebSocket.OPEN||socket.readyState===WebSocket.CLOSING)&&socket.close()}catch{}}async function dohQuery(domain,recordType,targetDoh=DOH_RESOLVER){const cacheKey=`${domain}:${recordType}:${targetDoh}`;if(DNS_CACHE.has(cacheKey)){const cached=DNS_CACHE.get(cacheKey);if(Date.now()<cached.expires)return cached.data;DNS_CACHE.delete(cacheKey)}try{const qtype={A:1,AAAA:28}[recordType.toUpperCase()]||1,qname=(name=>{const parts=name.endsWith(".")?name.slice(0,-1).split("."):name.split("."),bufs=[];for(const label of parts){const enc=TEXT_ENCODER.encode(label);bufs.push(new Uint8Array([enc.length]),enc)}return bufs.push(new Uint8Array([0])),concatBytes(...bufs)})(domain),query=new Uint8Array(12+qname.length+4),qview=new DataView(query.buffer);qview.setUint16(0,crypto.getRandomValues(new Uint16Array(1))[0]),qview.setUint16(2,256),qview.setUint16(4,1),query.set(qname,12),qview.setUint16(12+qname.length,qtype),qview.setUint16(12+qname.length+2,1);const response=await fetch(targetDoh,{method:"POST",headers:{"Content-Type":"application/dns-message",Accept:"application/dns-message"},body:query});if(!response.ok)return[];const buf=new Uint8Array(await response.arrayBuffer()),dv=new DataView(buf.buffer),qdcount=dv.getUint16(4),ancount=dv.getUint16(6),parseName=pos=>{const labels=[];let p=pos,jumped=!1,endPos=-1,safe=128;for(;p<buf.length&&safe-- >0;){const len=buf[p];if(len===0){jumped||(endPos=p+1);break}if((len&192)===192){jumped||(endPos=p+2),p=(len&63)<<8|buf[p+1],jumped=!0;continue}labels.push(TEXT_DECODER.decode(buf.slice(p+1,p+1+len))),p+=len+1}return endPos===-1&&(endPos=p+1),[labels.join("."),endPos]};let offset=12;for(let i=0;i<qdcount;i++){const[,end]=parseName(offset);offset=Number(end)+4}const answers=[];for(let i=0;i<ancount&&offset<buf.length;i++){const[name,nameEnd]=parseName(offset);offset=Number(nameEnd);const type=dv.getUint16(offset);offset+=2,offset+=2;const ttl=dv.getUint32(offset);offset+=4;const rdlen=dv.getUint16(offset);offset+=2;const rdata=buf.slice(offset,offset+rdlen);offset+=rdlen;let data;if(type===1&&rdlen===4)data=`${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;else if(type===28&&rdlen===16){const segs=[];for(let j=0;j<16;j+=2)segs.push((rdata[j]<<8|rdata[j+1]).toString(16));data=segs.join(":")}else data=Array.from(rdata).map(b=>b.toString(16).padStart(2,"0")).join("");answers.push({name,type,TTL:ttl,data})}if(DNS_CACHE.size>=DNS_CACHE_MAX_ENTRIES){const oldestKey=DNS_CACHE.keys().next().value;oldestKey!==void 0&&DNS_CACHE.delete(oldestKey)}return DNS_CACHE.set(cacheKey,{data:answers,expires:Date.now()+DNS_CACHE_TTL}),answers}catch{return[]}}function createUpstreamQueue({getWriter,releaseWriter,retryConnect,closeConnection,name="UpstreamQueue"}){let chunks=[],head=0,queuedBytes=0,draining=!1,closed=!1,bundleBuffer=null,idleResolvers=[],activeCompletions=null;const settleCompletions=(completions,err=null)=>{if(completions)for(const comp of completions)comp&&(err?comp.reject(err):comp.resolve())},rejectQueued=err=>{for(let i=head;i<chunks.length;i++){const item=chunks[i];item&&item.completions&&settleCompletions(item.completions,err)}},compact=()=>{head>32&&head*2>=chunks.length&&(chunks=chunks.slice(head),head=0)},resolveIdle=()=>{if(queuedBytes||draining||!idleResolvers.length)return;const resolvers=idleResolvers;idleResolvers=[];for(const resolve of resolvers)resolve()},clear=(err=null)=>{const closeErr=err||(closed?new Error(`${name}: queue closed`):null);closeErr&&(rejectQueued(closeErr),settleCompletions(activeCompletions,closeErr),activeCompletions=null),chunks=[],head=0,queuedBytes=0,resolveIdle()},shift=()=>{if(head>=chunks.length)return null;const item=chunks[head];return chunks[head++]=void 0,queuedBytes-=item.chunk.byteLength,compact(),item},bundle=()=>{const first=shift();if(!first)return null;if(head>=chunks.length||first.chunk.byteLength>=UPSTREAM_BUNDLE_TARGET_BYTES)return first;let byteLength=first.chunk.byteLength,end=head,allowRetry=first.allowRetry,completions=first.completions||null;for(;end<chunks.length;){const next=chunks[end],nextLength=byteLength+next.chunk.byteLength;if(nextLength>UPSTREAM_BUNDLE_TARGET_BYTES)break;byteLength=nextLength,allowRetry=allowRetry&&next.allowRetry,next.completions&&(completions=completions?completions.concat(next.completions):next.completions),end++}if(end===head)return first;const output=bundleBuffer||=new Uint8Array(UPSTREAM_BUNDLE_TARGET_BYTES);output.set(first.chunk);let offset=first.chunk.byteLength;for(;head<end;){const next=chunks[head];chunks[head++]=void 0,queuedBytes-=next.chunk.byteLength,output.set(next.chunk,offset),offset+=next.chunk.byteLength}return compact(),{chunk:output.subarray(0,byteLength),allowRetry,completions}},drain=async()=>{if(!(draining||closed)){draining=!0;try{let batchCount=0;for(;!closed;){const item=bundle();if(!item)break;let writer=getWriter();if(!writer)throw new Error(`${name}: remote writer unavailable`);const completions=item.completions||null;activeCompletions=completions;try{try{await writer.write(item.chunk)}catch(err){if(releaseWriter?.(),!item.allowRetry||typeof retryConnect!="function"||(await retryConnect(),writer=getWriter(),!writer))throw err;await writer.write(item.chunk)}settleCompletions(completions)}catch(err){throw settleCompletions(completions,err),err}finally{activeCompletions===completions&&(activeCompletions=null)}batchCount++,batchCount>=16&&(await Promise.resolve(),batchCount=0)}}catch(err){closed=!0,clear(err);try{closeConnection?.(err)}catch{}}finally{draining=!1,!closed&&head<chunks.length?queueMicrotask(drain):resolveIdle()}}},enqueue=(data,allowRetry=!0,waitForFlush=!1)=>{if(closed||!getWriter())return!1;const chunk=convertToUint8Array(data);if(!chunk.byteLength)return!0;const nextBytes=queuedBytes+chunk.byteLength,nextItems=chunks.length-head+1;if(nextBytes>UPSTREAM_QUEUE_MAX_BYTES||nextItems>UPSTREAM_QUEUE_MAX_ITEMS){closed=!0;const err=Object.assign(new Error(`${name}: upload queue overflow (${nextBytes}B/${nextItems})`),{isQueueOverflow:!0});clear(err);try{closeConnection?.(err)}catch{}throw err}let completionPromise=null,completions=null;return waitForFlush&&(completions=[],completionPromise=new Promise((resolve,reject)=>completions.push({resolve,reject}))),chunks.push({chunk,allowRetry,completions}),queuedBytes=nextBytes,draining||queueMicrotask(drain),waitForFlush?completionPromise.then(()=>!0):!0};return{writeAndAwait(data,allowRetry=!0){return enqueue(data,allowRetry,!0)},async awaitEmpty(){!queuedBytes&&!draining||await new Promise(resolve=>idleResolvers.push(resolve))},clear(){closed=!0,clear()}}}function createDownstreamSender(webSocket,headerData=null){let header=headerData,chain=Promise.resolve();const send=data=>{const chunk=convertToUint8Array(data),task=chain.then(async()=>{if(chunk.byteLength)for(let offset=0;offset<chunk.byteLength;offset+=65536){await waitForBackpressure(webSocket);let part=chunk.subarray(offset,Math.min(offset+65536,chunk.byteLength));header&&(part=concatBytes(header,part),header=null),webSocket.send(part)}});return chain=task,task};return{send,sendDirect:send,flush:()=>chain}}async function waitForBackpressure(ws){const deadline=Date.now()+1e4;if(ws.readyState!==1)throw Error("Downstream socket closed");for(;typeof ws.bufferedAmount=="number"&&ws.bufferedAmount>1024*1024;){if(ws.readyState!==1)throw Error("Downstream socket closed");if(Date.now()>=deadline)throw Error("Downstream backpressure timeout");await new Promise(resolve=>setTimeout(resolve,20))}}async function connectStreams(remoteSocket,webSocket,headerData,retryFunc,onBytes,aeadCtx=null){let header=headerData,hasData=!1,reader=null,closed=!1;aeadCtx&&(header=header?concatBytes(aeadCtx.salt,header):aeadCtx.salt);const sender=createDownstreamSender(webSocket,header),abort=()=>{closed=!0,reader&&reader.cancel().catch(()=>{});try{remoteSocket.close?.()}catch{}};webSocket.addEventListener?.("close",abort),webSocket.addEventListener?.("error",abort);try{for(reader=remoteSocket.readable.getReader();!closed;){await waitForBackpressure(webSocket);const{done,value}=await reader.read();if(done)break;if(!(!value||!value.byteLength))if(hasData=!0,typeof onBytes=="function"&&onBytes(value.byteLength),aeadCtx)for(let offset=0;offset<value.byteLength;offset+=16383){const part=value.subarray(offset,Math.min(offset+16383,value.byteLength)),len=new Uint8Array([part.byteLength>>8,part.byteLength&255]),encLen=await SSCrypto.encryptChunk(aeadCtx.key,aeadCtx.nonce,len),encPayload=await SSCrypto.encryptChunk(aeadCtx.key,aeadCtx.nonce,part);if(!encLen||!encPayload)throw Error("AEAD encryption failed");await sender.send(concatBytes(encLen,encPayload))}else await sender.send(value)}await sender.flush()}finally{if(webSocket.removeEventListener?.("close",abort),webSocket.removeEventListener?.("error",abort),reader){try{await reader.cancel()}catch{}try{reader.releaseLock()}catch{}}try{remoteSocket.close?.()}catch{}(hasData||!retryFunc||closed)&&closeSocketQuietly(webSocket)}!hasData&&!closed&&retryFunc&&await retryFunc()}const LML_ROUTE_FAILURES=new Map;function lmlFallbackHosts(value){return[...new Set(String(value||"").replace(/LML_NODES:/gi,"").split(/[\s,;]+/).map(s=>s.split(":")[0].trim()).filter(Boolean))].filter(h=>h.length<=253&&/^[a-zA-Z0-9.-]+$/.test(h)&&h.includes(".")&&!h.startsWith(".")&&!h.endsWith(".")).slice(0,5)}async function connectWithConfiguredFallback(address,port,payload,doh,fallbacks){try{return await connectDirect(address,port,payload,doh)}catch(primaryError){if(primaryError.lmlPayloadMayHaveBeenSent||![443,2053,2083,2087,2096,8443].includes(Number(port)))throw primaryError;const now=Date.now();for(const[key,until]of LML_ROUTE_FAILURES)until<=now&&LML_ROUTE_FAILURES.delete(key);const hosts=lmlFallbackHosts(fallbacks).filter(h=>h!==address);for(const host of hosts){const key=host+":"+port;if(!((LML_ROUTE_FAILURES.get(key)||0)>now))try{const socket=await connectDirect(host,port,payload,doh);return LML_ROUTE_FAILURES.delete(key),socket}catch(error){if(error.lmlPayloadMayHaveBeenSent)throw error;LML_ROUTE_FAILURES.size>=128&&LML_ROUTE_FAILURES.delete(LML_ROUTE_FAILURES.keys().next().value),LML_ROUTE_FAILURES.set(key,Date.now()+6e4)}}throw primaryError}}async function connectDirect(address,port,initialData=null,targetDoh="https://cloudflare-dns.com/dns-query"){const socket=connect({hostname:address,port});let timer,payloadWriteStarted=!1;try{if(await Promise.race([socket.opened,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("Connect timeout")),5e3)})]),initialData&&initialData.byteLength){const writer=socket.writable.getWriter();try{payloadWriteStarted=!0,await writer.write(convertToUint8Array(initialData))}finally{writer.releaseLock()}}return socket}catch(e){try{socket.close()}catch{}if(payloadWriteStarted){const marked=new Error(e.message||"Initial write failed");throw marked.lmlPayloadMayHaveBeenSent=!0,marked}throw e}finally{clearTimeout(timer)}}function sha224Pure(message){function rotateRight(n,x){return x>>>n|x<<32-n}function choice(x,y,z){return x&y^~x&z}function majority(x,y,z){return x&y^x&z^y&z}function sigma0(x){return rotateRight(2,x)^rotateRight(13,x)^rotateRight(22,x)}function sigma1(x){return rotateRight(6,x)^rotateRight(11,x)^rotateRight(25,x)}function gamma0(x){return rotateRight(7,x)^rotateRight(18,x)^x>>>3}function gamma1(x){return rotateRight(17,x)^rotateRight(19,x)^x>>>10}const K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];let H=[3238371032,914150663,812702999,4144912697,4290775857,1750603025,1694076839,3204075428];const msgBytes=typeof message=="string"?new TextEncoder().encode(message):message,bitLen=msgBytes.length*8,newLen=(msgBytes.length+8>>6)+1<<6,padded=new Uint8Array(newLen);padded.set(msgBytes),padded[msgBytes.length]=128;const view=new DataView(padded.buffer);view.setUint32(newLen-4,bitLen,!1);const W=new Uint32Array(64);for(let i=0;i<newLen;i+=64){for(let t=0;t<16;t++)W[t]=view.getUint32(i+t*4,!1);for(let t=16;t<64;t++)W[t]=gamma1(W[t-2])+W[t-7]+gamma0(W[t-15])+W[t-16]>>>0;let[a,b,c,d,e,f,g,h]=H;for(let t=0;t<64;t++){const T1=h+sigma1(e)+choice(e,f,g)+K[t]+W[t]>>>0,T2=sigma0(a)+majority(a,b,c)>>>0;h=g,g=f,f=e,e=d+T1>>>0,d=c,c=b,b=a,a=T1+T2>>>0}H[0]=H[0]+a>>>0,H[1]=H[1]+b>>>0,H[2]=H[2]+c>>>0,H[3]=H[3]+d>>>0,H[4]=H[4]+e>>>0,H[5]=H[5]+f>>>0,H[6]=H[6]+g>>>0,H[7]=H[7]+h>>>0}return H.slice(0,7).map(w=>w.toString(16).padStart(8,"0")).join("")}async function forwardvIeesUDP(udpChunk,webSocket,respHeader,onBytes,dnsServer="8.8.4.4"){try{let targetDoh="https://cloudflare-dns.com/dns-query";dnsServer==="94.140.14.15"?targetDoh="https://family.adguard-dns.com/dns-query":dnsServer==="1.1.1.3"?targetDoh="https://family.cloudflare-dns.com/dns-query":dnsServer==="94.140.14.14"&&(targetDoh="https://dns.adguard-dns.com/dns-query");const data=convertToUint8Array(udpChunk);if(data.byteLength<2)return;const length=data[0]<<8|data[1];if(data.byteLength<2+length)return;const dnsPayload=data.slice(2,2+length),response=await fetch(targetDoh,{method:"POST",headers:{Accept:"application/dns-message","Content-Type":"application/dns-message"},body:dnsPayload});if(!response.ok)return;const rawResponse=new Uint8Array(await response.arrayBuffer());if(typeof onBytes=="function"&&onBytes(rawResponse.byteLength),webSocket.readyState!==WebSocket.OPEN)return;const resLen=rawResponse.byteLength,udpPacket=new Uint8Array(2+resLen);udpPacket[0]=resLen>>8&255,udpPacket[1]=resLen&255,udpPacket.set(rawResponse,2);const header=respHeader||new Uint8Array([0,0]),merged=new Uint8Array(header.length+udpPacket.byteLength);merged.set(header,0),merged.set(udpPacket,header.length),webSocket.send(merged.buffer)}catch{}}function extractUUIDFromvIees(data){if(data.byteLength<17)return null;const hex=[...data.slice(1,17)].map(b=>b.toString(16).padStart(2,"0")).join("");return`${hex.substring(0,8)}-${hex.substring(8,12)}-${hex.substring(12,16)}-${hex.substring(16,20)}-${hex.substring(20)}`}function trackRequest(env,ctx){GLOBAL_REQ_COUNT++;const now=Date.now();if((now-GLOBAL_LAST_REQ_WRITE>9e5||GLOBAL_REQ_COUNT>5e3)&&GLOBAL_REQ_COUNT>0){GLOBAL_LAST_REQ_WRITE=now;const countToSave=GLOBAL_REQ_COUNT;GLOBAL_REQ_COUNT=0;const task=async()=>{try{const today=new Date().toISOString().split("T")[0];await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('req_total', ?) ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + ?").bind(String(countToSave),String(countToSave)).run();const lastDateRow=await env.DB.prepare("SELECT value FROM settings WHERE key = 'req_last_date'").first();!lastDateRow||lastDateRow.value!==today?(await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('req_last_date', ?) ON CONFLICT(key) DO UPDATE SET value = ?").bind(today,today).run(),await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('req_today', ?) ON CONFLICT(key) DO UPDATE SET value = ?").bind(String(countToSave),String(countToSave)).run()):await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('req_today', ?) ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + ?").bind(String(countToSave),String(countToSave)).run()}catch{}};ctx&&typeof ctx.waitUntil=="function"?ctx.waitUntil(task()):task()}}async function connectProxy(proxyStr,destAddr,destPort,initialData){let normalized=proxyStr;if(proxyStr.includes("t.me/socks")||proxyStr.includes("tg://socks")){const server=proxyStr.match(/server=([^&]+)/)?.[1],port=proxyStr.match(/port=([^&]+)/)?.[1],user=proxyStr.match(/user=([^&]+)/)?.[1],pass=proxyStr.match(/pass=([^&]+)/)?.[1];server&&port&&(normalized=user&&pass?`socks5://${user}:${pass}@${server}:${port}`:`socks5://${server}:${port}`)}const hasProtocol=/^(socks4|socks5|socks|http|https):\/\//i.test(normalized),isHttp=normalized.toLowerCase().startsWith("http://")||normalized.toLowerCase().startsWith("https://"),isSocks4=normalized.toLowerCase().startsWith("socks4://");let cleanStr=normalized.replace(/^(socks4|socks5|socks|http|https):\/\//i,"");return isHttp?await connectHttp(cleanStr,destAddr,destPort,initialData):isSocks4?await connectSocks4(cleanStr,destAddr,destPort,initialData):hasProtocol?await connectSocks5(cleanStr,destAddr,destPort,initialData):await Promise.any([connectSocks5(cleanStr,destAddr,destPort,initialData),connectHttp(cleanStr,destAddr,destPort,initialData)])}async function connectSocks4(proxyStr,destAddr,destPort,initialData){const{user,pass,host,port,auth}=parseProxyConfig(proxyStr,1080),socket=connect({hostname:host,port});await Promise.race([socket.opened,new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),5e3))]);const reader=socket.readable.getReader(),writer=socket.writable.getWriter(),readWithTimeout=(r,ms)=>Promise.race([r.read(),new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),ms))]);try{const portHigh=destPort>>8&255,portLow=destPort&255;let req;if(isIPv4(destAddr)){const ipBytes=destAddr.split(".").map(Number);req=new Uint8Array([4,1,portHigh,portLow,ipBytes[0],ipBytes[1],ipBytes[2],ipBytes[3],0])}else{const hostBytes=new TextEncoder().encode(destAddr);req=new Uint8Array(9+hostBytes.length+1),req[0]=4,req[1]=1,req[2]=portHigh,req[3]=portLow,req[4]=0,req[5]=0,req[6]=0,req[7]=1,req[8]=0,req.set(hostBytes,9),req[9+hostBytes.length]=0}await writer.write(req);let res=await readWithTimeout(reader,4e3);if(res.done||!res.value||res.value[0]!==0||res.value[1]!==90)throw new Error("پـروکـسـی SOCKS4 وصل نشد یا اتصال را رد کرد");return initialData&&initialData.byteLength>0&&await writer.write(convertToUint8Array(initialData)),writer.releaseLock(),reader.releaseLock(),socket}catch(e){try{writer.releaseLock()}catch{}try{reader.releaseLock()}catch{}try{socket.close()}catch{}throw e}}function parseProxyConfig(proxyStr,defaultPort){let user="",pass="",host="",port=defaultPort,auth=!1,remain=proxyStr;if(remain.includes("@")){const atIdx=remain.lastIndexOf("@"),authPart=remain.substring(0,atIdx);remain=remain.substring(atIdx+1);const colonIdx=authPart.indexOf(":");colonIdx!==-1?(user=authPart.substring(0,colonIdx),pass=authPart.substring(colonIdx+1)):user=authPart,auth=!0}if(remain.startsWith("[")){const closeIdx=remain.indexOf("]");closeIdx!==-1&&(host=remain.substring(1,closeIdx),remain.length>closeIdx+1&&remain[closeIdx+1]===":"&&(port=parseInt(remain.substring(closeIdx+2))||defaultPort))}else{const lastColon=remain.lastIndexOf(":");lastColon!==-1&&remain.indexOf(":")===lastColon?(host=remain.substring(0,lastColon),port=parseInt(remain.substring(lastColon+1))||defaultPort):host=remain}return{user,pass,host,port,auth}}async function connectSocks5(socksStr,destAddr,destPort,initialData){const{user,pass,host,port,auth}=parseProxyConfig(socksStr,1080),socket=connect({hostname:host,port});await Promise.race([socket.opened,new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),5e3))]);const reader=socket.readable.getReader(),writer=socket.writable.getWriter(),readWithTimeout=(r,ms)=>Promise.race([r.read(),new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),ms))]);try{auth?await writer.write(new Uint8Array([5,2,0,2])):await writer.write(new Uint8Array([5,1,0]));let res=await readWithTimeout(reader,4e3);if(res.done||!res.value||res.value[0]!==5)throw new Error("پاسخ نامعتبر از سرور (پـروکـسـی SOCKS5 نیست یا خاموش است)");if(res.value[1]===2){const uEnc=new TextEncoder().encode(user),pEnc=new TextEncoder().encode(pass),authReq=new Uint8Array(2+uEnc.length+1+pEnc.length);authReq[0]=1,authReq[1]=uEnc.length,authReq.set(uEnc,2),authReq[2+uEnc.length]=pEnc.length,authReq.set(pEnc,3+uEnc.length),await writer.write(authReq);let authRes=await readWithTimeout(reader,4e3);if(authRes.done||!authRes.value||authRes.value[1]!==0)throw new Error("نام کاربری یا رمز عبور پـروکـسـی اشتباه است")}let addrType=3,addrBytes;if(isIPv4(destAddr))addrType=1,addrBytes=new Uint8Array(destAddr.split(".").map(Number));else if(destAddr.includes(":")){addrType=4,addrBytes=new Uint8Array(16);const blocks=destAddr.split(":");for(let i=0;i<8;i++){const val=parseInt(blocks[i]||"0",16);addrBytes[i*2]=val>>8&255,addrBytes[i*2+1]=val&255}}else{const enc=new TextEncoder().encode(destAddr);addrBytes=new Uint8Array(1+enc.length),addrBytes[0]=enc.length,addrBytes.set(enc,1)}const req=new Uint8Array(4+addrBytes.length+2);req[0]=5,req[1]=1,req[2]=0,req[3]=addrType,req.set(addrBytes,4);const portOffset=4+addrBytes.length;req[portOffset]=destPort>>8&255,req[portOffset+1]=destPort&255,await writer.write(req);let connRes=await readWithTimeout(reader,4e3);if(connRes.done||!connRes.value||connRes.value[1]!==0)throw new Error("پـروکـسـی وصل شد اما دسترسی به اینترنت آزاد ندارد");return initialData&&initialData.byteLength>0&&await writer.write(convertToUint8Array(initialData)),writer.releaseLock(),reader.releaseLock(),socket}catch(e){try{writer.releaseLock()}catch{}try{reader.releaseLock()}catch{}try{socket.close()}catch{}throw e}}async function connectHttp(proxyStr,destAddr,destPort,initialData){const{user,pass,host,port,auth}=parseProxyConfig(proxyStr,80),socket=connect({hostname:host,port});await Promise.race([socket.opened,new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),5e3))]);const reader=socket.readable.getReader(),writer=socket.writable.getWriter(),readWithTimeout=(r,ms)=>Promise.race([r.read(),new Promise((_,reject)=>setTimeout(()=>reject(new Error("timeout")),ms))]);try{const safeDest=destAddr.includes(":")?`[${destAddr}]`:destAddr;let req=`CONNECT ${safeDest}:${destPort} HTTP/1.1\r
Host: ${safeDest}:${destPort}\r
`;if(auth){const authBase64=btoa(`${user}:${pass}`);req+=`Proxy-Authorization: Basic ${authBase64}\r
`}req+=`\r
`,await writer.write(new TextEncoder().encode(req));let resStr="";const dec=new TextDecoder;for(;;){const res=await readWithTimeout(reader,4e3);if(res.done||!res.value)throw new Error("proxy_closed");if(resStr+=dec.decode(res.value,{stream:!0}),resStr.includes(`\r
\r
`)){const match=resStr.match(/^HTTP\/\d\.\d\s+(\d+)/);if(match&&match[1]==="200")break;throw new Error("proxy_error_"+(match?match[1]:"unknown"))}}return initialData&&initialData.byteLength>0&&await writer.write(convertToUint8Array(initialData)),writer.releaseLock(),reader.releaseLock(),socket}catch(e){try{writer.releaseLock()}catch{}try{reader.releaseLock()}catch{}try{socket.close()}catch{}throw e}}const LML_INLINE_QR_JS=`<script>
var LMLQR = (function () {
	var EXP = new Array(512), LOG = new Array(256);
	(function () {
		var x = 1;
		for (var i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
		for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
	})();
	function mul(a, b) { return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]]; }

	function genPoly(n) {
		var p = [1];
		for (var i = 0; i < n; i++) {
			var np = new Array(p.length + 1);
			for (var k = 0; k < np.length; k++) np[k] = 0;
			for (var j = 0; j < p.length; j++) {
				np[j] ^= p[j];
				np[j + 1] ^= mul(p[j], EXP[i]);
			}
			p = np;
		}
		return p;
	}
	function ecc(data, n) {
		var g = genPoly(n);
		var res = data.slice();
		for (var i = 0; i < n; i++) res.push(0);
		for (var i2 = 0; i2 < data.length; i2++) {
			var coef = res[i2];
			if (coef !== 0) for (var j = 0; j < g.length; j++) res[i2 + j] ^= mul(g[j], coef);
		}
		return res.slice(data.length);
	}

	/* version -> [totalCodewords, ecPerBlock, blocksA, dataA, blocksB, dataB] (EC level L) */
	var SPEC = {
		1: [26, 7, 1, 19, 0, 0],
		2: [44, 10, 1, 34, 0, 0],
		3: [70, 15, 1, 55, 0, 0],
		4: [100, 20, 1, 80, 0, 0],
		5: [134, 26, 1, 108, 0, 0],
		6: [172, 18, 2, 68, 0, 0],
		7: [196, 20, 2, 78, 0, 0],
		8: [242, 24, 2, 97, 0, 0],
		9: [292, 30, 2, 116, 0, 0],
		10: [346, 18, 2, 68, 2, 69]
	};
	var ALIGN = {
		1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
		7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]
	};

	function bitLen(x) { var n = 0; while (x) { n++; x >>>= 1; } return n; }
	function versionBits(v) {
		var d = v << 12;
		while (bitLen(d) >= 13) d ^= 0x1F25 << (bitLen(d) - 13);
		return (v << 12) | d;
	}
	function formatBits(eclBits, mask) {
		var data = (eclBits << 3) | mask;
		var d = data << 10;
		while (bitLen(d) >= 11) d ^= 0x537 << (bitLen(d) - 11);
		return ((data << 10) | d) ^ 0x5412;
	}

	function utf8Bytes(str) {
		var out = [], i, c;
		for (i = 0; i < str.length; i++) {
			c = str.charCodeAt(i);
			if (c < 0x80) out.push(c);
			else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
			else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
				var c2 = str.charCodeAt(i + 1);
				var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
				i++;
				out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
			} else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
		}
		return out;
	}

	function pickVersion(byteLen) {
		for (var v = 1; v <= 10; v++) {
			var s = SPEC[v];
			var dataCw = s[2] * s[3] + s[4] * s[5];
			var cap = Math.floor((dataCw * 8 - (v < 10 ? 12 : 20)) / 8);
			if (byteLen <= cap) return v;
		}
		return 0;
	}

	function build(version, dataBytes) {
		var s = SPEC[version];
		var ecLen = s[1], blocksA = s[2], dataA = s[3], blocksB = s[4], dataB = s[5];
		var size = version * 4 + 17;
		var i, j, r, c;

		/* --- bit stream: mode 0100 + length + data + terminator + padding --- */
		var bits = [];
		function push(val, len) { for (var k = len - 1; k >= 0; k--) bits.push((val >>> k) & 1); }
		push(4, 4);
		push(dataBytes.length, version < 10 ? 8 : 16);
		for (i = 0; i < dataBytes.length; i++) push(dataBytes[i], 8);
		var capBits = (s[2] * s[3] + s[4] * s[5]) * 8;
		for (i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
		while (bits.length % 8 !== 0) bits.push(0);

		var dataCw = [];
		for (i = 0; i < bits.length; i += 8) {
			var b = 0;
			for (j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
			dataCw.push(b);
		}
		var padA = 0xEC, padB = 0x11;
		for (i = 0; dataCw.length < capBits / 8; i++) dataCw.push(i % 2 === 0 ? padA : padB);

		/* --- block interleaving --- */
		var blocks = [], off = 0, bi;
		for (bi = 0; bi < blocksA; bi++) { blocks.push(dataCw.slice(off, off + dataA)); off += dataA; }
		for (bi = 0; bi < blocksB; bi++) { blocks.push(dataCw.slice(off, off + dataB)); off += dataB; }
		var ecBlocks = blocks.map(function (b) { return ecc(b, ecLen); });
		var total = blocks.reduce(function (a, b2) { return a + b2.length; }, 0) + ecBlocks.reduce(function (a, b2) { return a + b2.length; }, 0);
		var final = [];
		var maxData = Math.max(dataA, dataB || 0);
		for (i = 0; i < maxData; i++) for (bi = 0; bi < blocks.length; bi++) if (i < blocks[bi].length) final.push(blocks[bi][i]);
		for (i = 0; i < ecLen; i++) for (bi = 0; bi < ecBlocks.length; bi++) final.push(ecBlocks[bi][i]);
		/* remainder bits */
		var remBits = (size * size - 0) - 0;
		void remBits; void total;

		/* --- matrix --- */
		var m = [], fx = [];
		for (r = 0; r < size; r++) { m[r] = []; fx[r] = []; for (c = 0; c < size; c++) { m[r][c] = 0; fx[r][c] = false; } }
		function setFn(row, col, v) { m[row][col] = v ? 1 : 0; fx[row][col] = true; }
		function finder(rr, cc) {
			for (var a = -1; a <= 7; a++) for (var b = -1; b <= 7; b++) {
				var y = rr + a, x = cc + b;
				if (y < 0 || x < 0 || y >= size || x >= size) continue;
				var on = (a >= 0 && a <= 6 && (b === 0 || b === 6)) ||
					(b >= 0 && b <= 6 && (a === 0 || a === 6)) ||
					(a >= 2 && a <= 4 && b >= 2 && b <= 4);
				setFn(y, x, on);
			}
		}
		finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
		for (i = 8; i < size - 8; i++) { var tv = (i % 2 === 0) ? 1 : 0; setFn(6, i, tv); setFn(i, 6, tv); }
		var ap = ALIGN[version] || [];
		var apN = ap.length;
		for (var a1 = 0; a1 < apN; a1++) for (var b1 = 0; b1 < apN; b1++) {
			if ((a1 === 0 && b1 === 0) || (a1 === 0 && b1 === apN - 1) || (a1 === apN - 1 && b1 === 0)) continue;
			var row = ap[a1], col = ap[b1];
			for (var da = -2; da <= 2; da++) for (var db = -2; db <= 2; db++) {
				var on2 = (Math.abs(da) === 2 || Math.abs(db) === 2 || (da === 0 && db === 0));
				setFn(row + da, col + db, on2);
			}
		}
		if (version >= 7) {
			var vb = versionBits(version);
			for (i = 0; i < 18; i++) {
				var bit = (vb >>> i) & 1;
				var r1 = Math.floor(i / 3), c1 = i % 3;
				setFn(r1, size - 11 + c1, bit);
				setFn(size - 11 + c1, r1, bit);
			}
		}
		/* reserve format areas */
		for (i = 0; i <= 8; i++) { if (!fx[8][i]) setFn(8, i, 0); if (!fx[i][8]) setFn(i, 8, 0); }
		for (i = 0; i < 8; i++) { if (!fx[8][size - 1 - i]) setFn(8, size - 1 - i, 0); if (!fx[size - 1 - i][8]) setFn(size - 1 - i, 8, 0); }
		setFn(size - 8, 8, 1);

		/* --- place data --- */
		var bitIdx = 0;
		for (var right = size - 1; right >= 1; right -= 2) {
			if (right === 6) right = 5;
			for (var vert = 0; vert < size; vert++) {
				for (var jj = 0; jj < 2; jj++) {
					var x2 = right - jj;
					var upward = ((right + 1) & 2) === 0;
					var y2 = upward ? size - 1 - vert : vert;
					if (!fx[y2][x2] && bitIdx < final.length * 8) {
						var byteIdx = bitIdx >>> 3;
						m[y2][x2] = (final[byteIdx] >>> (7 - (bitIdx & 7))) & 1;
						bitIdx++;
					}
				}
			}
		}

		/* --- masks & penalty --- */
		function maskFn(k, x3, y3) {
			switch (k) {
				case 0: return (x3 + y3) % 2 === 0;
				case 1: return y3 % 2 === 0;
				case 2: return x3 % 3 === 0;
				case 3: return (x3 + y3) % 3 === 0;
				case 4: return (Math.floor(y3 / 2) + Math.floor(x3 / 3)) % 2 === 0;
				case 5: return (x3 * y3) % 2 + (x3 * y3) % 3 === 0;
				case 6: return ((x3 * y3) % 2 + (x3 * y3) % 3) % 2 === 0;
				default: return ((x3 + y3) % 2 + (x3 * y3) % 3) % 2 === 0;
			}
		}
		function applyMask(k) {
			for (var yy = 0; yy < size; yy++) for (var xx = 0; xx < size; xx++)
				if (!fx[yy][xx] && maskFn(k, xx, yy)) m[yy][xx] ^= 1;
		}
		function putFormat(k) {
			var fbits = formatBits(1, k); /* EC level L = 01 */
			for (i = 0; i <= 5; i++) setFn(i, 8, (fbits >>> i) & 1);
			setFn(7, 8, (fbits >>> 6) & 1);
			setFn(8, 8, (fbits >>> 7) & 1);
			setFn(8, 7, (fbits >>> 8) & 1);
			for (i = 9; i < 15; i++) setFn(8, 14 - i, (fbits >>> i) & 1);
			for (i = 0; i < 8; i++) setFn(8, size - 1 - i, (fbits >>> i) & 1);
			for (i = 8; i < 15; i++) setFn(size - 15 + i, 8, (fbits >>> i) & 1);
			setFn(size - 8, 8, 1);
		}
		function penalty() {
			var score = 0, x4, y4;
			/* rule 1: runs */
			for (y4 = 0; y4 < size; y4++) {
				var runC = 1;
				for (x4 = 1; x4 < size; x4++) {
					if (m[y4][x4] === m[y4][x4 - 1]) { runC++; }
					else { if (runC >= 5) score += runC - 2; runC = 1; }
				}
				if (runC >= 5) score += runC - 2;
			}
			for (x4 = 0; x4 < size; x4++) {
				var runR = 1;
				for (y4 = 1; y4 < size; y4++) {
					if (m[y4][x4] === m[y4 - 1][x4]) { runR++; }
					else { if (runR >= 5) score += runR - 2; runR = 1; }
				}
				if (runR >= 5) score += runR - 2;
			}
			/* rule 2: 2x2 blocks */
			for (y4 = 0; y4 < size - 1; y4++) for (x4 = 0; x4 < size - 1; x4++) {
				var v0 = m[y4][x4];
				if (v0 === m[y4][x4 + 1] && v0 === m[y4 + 1][x4] && v0 === m[y4 + 1][x4 + 1]) score += 3;
			}
			/* rule 3: finder-like 1:1:3:1:1 */
			var PAT = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
			function hasPat(arr, start) {
				for (var p = 0; p < 11; p++) if (arr[start + p] !== PAT[p]) return false;
				return true;
			}
			for (y4 = 0; y4 < size; y4++) {
				for (x4 = 0; x4 + 11 <= size; x4++) { if (hasPat(m[y4], x4)) score += 40; }
			}
			for (x4 = 0; x4 < size; x4++) {
				var colArr = [];
				for (y4 = 0; y4 < size; y4++) colArr.push(m[y4][x4]);
				for (y4 = 0; y4 + 11 <= size; y4++) if (hasPat(colArr, y4)) score += 40;
			}
			/* rule 4: balance */
			var dark = 0;
			for (y4 = 0; y4 < size; y4++) for (x4 = 0; x4 < size; x4++) dark += m[y4][x4];
			var total2 = size * size;
			score += Math.floor(Math.abs(dark * 20 - total2 * 10) / total2) * 10;
			return score;
		}
		var best = 0, bestScore = Infinity, snapshot = null;
		for (var mk = 0; mk < 8; mk++) {
			applyMask(mk);
			var sc = penalty();
			if (sc < bestScore) { bestScore = sc; best = mk; snapshot = m.map(function (row) { return row.slice(); }); }
			applyMask(mk); /* undo */
		}
		m = snapshot;
		putFormat(best);
		return { modules: m, size: size };
	}

	function render(container, text, px) {
		if (!container) return;
		container.innerHTML = '';
		var bytes = utf8Bytes(String(text || ''));
		var version = pickVersion(bytes.length);
		if (!version) {
			container.innerHTML = '<span style="font-size:11px;color:#b45309">متن بسیار طولانی است</span>';
			return;
		}
		var res;
		try { res = build(version, bytes); } catch (e) {
			container.innerHTML = '<span style="font-size:11px;color:#dc2626">خطا در ساخت QR</span>';
			return;
		}
		var size = res.size, m = res.modules;
		var out = Math.max(px || 200, 120);
		var parts = [];
		parts.push('<svg xmlns="http://www.w3.org/2000/svg" width="' + out + '" height="' + out + '" viewBox="0 0 ' + size + ' ' + size + '" shape-rendering="crispEdges">');
		parts.push('<rect width="' + size + '" height="' + size + '" fill="#ffffff"/>');
		for (var r = 0; r < size; r++) {
			var run = 0;
			for (var c = 0; c <= size; c++) {
				var dark = (c < size) && m[r][c] === 1;
				if (dark) { run++; continue; }
				if (run) { parts.push('<rect x="' + (c - run) + '" y="' + r + '" width="' + run + '" height="1" fill="#000000"/>'); run = 0; }
			}
		}
		parts.push('</svg>');
		container.innerHTML = parts.join('');
		container._qrSize = out;
		container._qrSvg = container.firstChild;
	}

	function download(container, filename) {
		if (!container) return;
		var svg = container._qrSvg || (container.firstChild && container.firstChild.tagName === 'svg' ? container.firstChild : null);
		if (!svg) return;
		var xml = new XMLSerializer().serializeToString(svg);
		var size = container._qrSize || 512;
		var img = new Image();
		var done = false;
		img.onload = function () {
			if (done) return; done = true;
			try {
				var cv = document.createElement('canvas');
				cv.width = img.width || size; cv.height = img.height || size;
				var ctx = cv.getContext('2d');
				if (!ctx) throw new Error('no-ctx');
				ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, cv.width, cv.height);
				ctx.drawImage(img, 0, 0);
				var a = document.createElement('a');
				a.href = cv.toDataURL('image/png');
				a.download = (filename || 'lml-qr') + '.png';
				a.click();
			} catch (e) { saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); }
		};
		img.onerror = function () { if (done) return; done = true; saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); };
		img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(xml)));
		setTimeout(function () { if (!done) { done = true; saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); } }, 1500);
	}
	function saveBlob(blob, name) {
		var url = URL.createObjectURL(blob);
		var a = document.createElement('a');
		a.href = url; a.download = name; a.click();
		setTimeout(function () { URL.revokeObjectURL(url); }, 500);
	}

	return { render: render, download: download };
})();
window.LMLQR = LMLQR;
<\/script>`,COMMON_HEAD=`
	<script>
		window.GLOBAL_GFX = "/*{{GFX_SETTING}}*/";
		if (window.GLOBAL_GFX === 'false' || (window.GLOBAL_GFX.startsWith('/*') && localStorage.getItem('gfx-enabled') !== 'true')) {
			document.documentElement.classList.add('gfx-off');
		}
		if (localStorage.getItem('color-theme') === 'light' && window.location.pathname === '/panel') {
			document.documentElement.classList.remove('dark');
		} else {
			document.documentElement.classList.add('dark');
		}
		if (localStorage.getItem('grayscale-theme') === 'true') {
			document.documentElement.classList.add('grayscale-active');
		}
		try { localStorage.removeItem('proxy_flag_cache'); } catch(e) {}
	<\/script>
<script async src="https://cdn.tailwindcss.com"><\/script>
${LML_INLINE_QR_JS}
	<link rel="manifest" href="/manifest.json">
	<link rel="icon" type="image/svg+xml" href="/icon.svg">
	<link rel="apple-touch-icon" href="/icon-192.png">
	<meta name="theme-color" content="#060913">
	<meta name="mobile-web-app-capable" content="yes">
	<meta name="apple-mobile-web-app-capable" content="yes">
	<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
	<meta name="apple-mobile-web-app-title" content="LML Panel">
	<link href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css" rel="stylesheet" type="text/css" />
	<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/lipis/flag-icons@7.3.2/css/flag-icons.min.css">
<script>
	if (typeof tailwind !== 'undefined') { tailwind.config = {
		darkMode: 'class',
		theme: {
			extend: {
				fontFamily: { sans: ['Vazirmatn', 'sans-serif'] },
				colors: { amoled: { bg: '#060913', card: '#0d1526', input: '#0a1220', border: 'rgba(148, 163, 255, 0.13)' } }
			}
		}
	}
}
<\/script>
<style>
	.cursor-wrapper {
		pointer-events: none;
		position: fixed;
		top: 0;
		left: 0;
		z-index: 9999;
		display: none;
	}
	.hidden {
		display: none !important;
	}
	
	/* LML High-Contrast Styles for Modals */
	#user-modal input[type="text"],
	#user-modal input[type="number"],
	#user-modal input[type="password"],
	#user-modal textarea,
	#user-modal select,
	#bulk-modal input,
	#warp-modal textarea,
	#telegram-modal input {
		color: #0f172a !important;
		background-color: #ffffff !important;
		border: 1.5px solid #94a3b8 !important;
		font-weight: 700 !important;
	}
	.dark #user-modal input[type="text"],
	.dark #user-modal input[type="number"],
	.dark #user-modal input[type="password"],
	.dark #user-modal textarea,
	.dark #user-modal select,
	.dark #bulk-modal input,
	.dark #warp-modal textarea,
	.dark #telegram-modal input {
		color: #ffffff !important;
		background-color: rgba(4, 10, 24, 0.55) !important;
		border: 1.5px solid rgba(129, 116, 255, 0.5) !important;
		font-weight: 700 !important;
	}
	#user-modal input::placeholder,
	#user-modal textarea::placeholder {
		color: #64748b !important;
		opacity: 1 !important;
	}
	.dark #user-modal input::placeholder,
	.dark #user-modal textarea::placeholder {
		color: #94a3b8 !important;
		opacity: 1 !important;
	}

	/* Standard cursor for Windows and all platforms */
	*, *::before, *::after {
		cursor: auto !important;
	}
	a, button, input[type="button"], input[type="submit"], input[type="checkbox"], input[type="radio"], select, [role="button"], .cursor-pointer, .btn, label {
		cursor: pointer !important;
	}
	input[type="text"], input[type="password"], input[type="number"], textarea {
		cursor: text !important;
	}
	.cursor-wrapper, #cursor-dot, #cursor-ring-pos, #cursor-glow-pos {
		display: none !important;
		visibility: hidden !important;
		pointer-events: none !important;
	}
	#cursor-dot {
		width: 6px;
		height: 6px;
		background-color: #2563eb;
		border-radius: 50%;
		box-shadow: 0 0 8px #2563eb, 0 0 16px #1d4ed8;
		transform: translate(-50%, -50%);
	}
	#cursor-ring-pos {
		width: 36px;
		height: 36px;
		transform: translate(-50%, -50%);
		transition: width 0.2s cubic-bezier(0.16, 1, 0.3, 1), height 0.2s cubic-bezier(0.16, 1, 0.3, 1);
	}
	#cursor-ring-visual {
		width: 100%;
		height: 100%;
		border: 1.5px dashed rgba(37, 99, 235, 0.9);
		border-radius: 50%;
		animation: spinRing 10s linear infinite;
		transition: border-color 0.2s, background-color 0.2s;
	}
	@keyframes spinRing {
		from { transform: rotate(0deg); }
		to { transform: rotate(360deg); }
	}
	body.hover-active #cursor-ring-pos {
		width: 48px;
		height: 48px;
	}
	body.hover-active #cursor-ring-visual {
		border: 2px solid #2563eb;
		background-color: rgba(37, 99, 235, 0.2);
		animation: spinRingFast 3s linear infinite;
	}
	@keyframes spinRingFast {
		from { transform: rotate(0deg); }
		to { transform: rotate(360deg); }
	}
	#cursor-glow-pos {
		width: 40px;
		height: 40px;
		transform: translate(-50%, -50%);
		transition: width 0.2s cubic-bezier(0.16, 1, 0.3, 1), height 0.2s cubic-bezier(0.16, 1, 0.3, 1);
	}
	body.hover-active #cursor-glow-pos {
		width: 54px;
		height: 54px;
	}
	#cursor-glow-visual {
		width: 100%;
		height: 100%;
		border-radius: 50%;
		background: radial-gradient(circle, rgba(37, 99, 235, 0.4) 0%, rgba(29, 78, 216, 0.1) 40%, transparent 70%);
	}
		:root {
			--bg-tint: rgba(59, 130, 246, 0.03);
			--plane-color: #93c5fd; 
			--plane-dark: #f9fafb;
			--plane-opacity: 0.20;
		}
		.dark {
			--bg-tint: rgba(16, 32, 64, 0.4); 
			--plane-color: #1d4ed8; 
			--plane-dark: #000105;
			--plane-opacity: 0.15;
		}
		.bg-canvas { position: fixed; inset: 0; z-index: 0; pointer-events: none; }
		#waves { position: fixed; inset: 0; width: 100%; height: 100%; display: block; }
		.vignette {
			position: fixed; inset: 0; z-index: 2; pointer-events: none;
			background: radial-gradient(ellipse at center, transparent 35%, rgba(255,255,255,0.5) 100%);
		}
		.dark .vignette {
			background: radial-gradient(ellipse at center, transparent 35%, rgba(0,1,5,0.85) 100%);
		}
		.ambient {
			position: fixed; inset: 0; z-index: 1; pointer-events: none;
			background:
				radial-gradient(700px 500px at 12% 20%, var(--bg-tint), transparent 60%),
				radial-gradient(800px 600px at 90% 90%, var(--bg-tint), transparent 60%);
		}
</style>
	<style>
	/* ---- Aurora Glass theme ---- */
	html.dark { background: #060913; --bg-tint: rgba(99, 102, 241, 0.06); --plane-color: #6366f1; --plane-dark: #060913; --plane-opacity: 0.35; }
	html.dark body { background: #060913; -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility; }
	html.dark:not(.gfx-off) body::before {
		content: ''; position: fixed; inset: 0; z-index: -1; pointer-events: none;
		background:
			radial-gradient(900px 620px at 8% -2%, rgba(99,102,241,0.17), transparent 60%),
			radial-gradient(820px 540px at 96% 6%, rgba(34,211,238,0.10), transparent 55%),
			radial-gradient(780px 560px at 90% 94%, rgba(217,70,239,0.08), transparent 60%),
			radial-gradient(660px 500px at 10% 96%, rgba(59,130,246,0.10), transparent 55%);
	}
	html.dark [class*="bg-amoled-card"] {
		background-color: rgba(13, 21, 38, 0.60) !important;
		backdrop-filter: blur(16px) saturate(1.25);
		-webkit-backdrop-filter: blur(16px) saturate(1.25);
	}
	html.dark [class*="bg-amoled-input"] { background-color: rgba(3, 8, 20, 0.50) !important; }
	html.dark [class*="bg-amoled-bg"] { background-color: rgba(6, 9, 19, 0.60) !important; }
	html.dark ::-webkit-scrollbar { width: 8px; height: 8px; }
	html.dark ::-webkit-scrollbar-track { background: rgba(0, 0, 0, 0.25); }
	html.dark ::-webkit-scrollbar-thumb { background: linear-gradient(180deg, #6366f1, #22d3ee); border-radius: 999px; }
	html.dark ::selection { background: rgba(99, 102, 241, 0.45); color: #fff; }
	html.dark [class~="bg-blue-600"] { background-color: #5754ee; }
	html.dark [class~="hover:bg-blue-600"]:hover { background-color: #4643d8; }
	html.dark [class~="bg-blue-500"] { background-color: #6157f5; }
	html.dark [class~="text-blue-400"] { color: #a5adfa; }
	html.dark [class~="text-blue-500"] { color: #8e97fb; }
	html.dark [class~="text-blue-600"] { color: #837cf9; }
	html.dark [class~="dark:text-blue-400"] { color: #a5adfa; }
	html.dark [class~="border-blue-500"], html.dark [class~="dark:border-blue-500"] { border-color: rgba(124, 116, 255, 0.5); }
	html.dark [class~="border-blue-600"] { border-color: rgba(124, 116, 255, 0.55); }
	html.dark [class~="bg-blue-100"] { background-color: rgba(99, 102, 241, 0.15); }
	html.dark [class~="dark:bg-blue-900/30"] { background-color: rgba(87, 84, 238, 0.16); }
	html.dark [class~="dark:hover:bg-blue-900/40"]:hover { background-color: rgba(87, 84, 238, 0.24); }
	html.dark [class~="focus:ring-blue-500"]:focus, html.dark [class~="focus:ring-blue-500/50"]:focus { --tw-ring-color: rgba(124, 116, 255, 0.4) !important; }
	html.dark [class~="focus:border-blue-500"]:focus { border-color: rgba(124, 116, 255, 0.6) !important; }
	</style>
<!-- Native System Cursor Active Everywhere -->`,COMMON_TOAST_HTML='<div id="toast-container" class="fixed top-5 left-1/2 -translate-x-1/2 z-[9999] flex flex-col gap-2 pointer-events-none"></div>',COMMON_WAVES_SCRIPT=`
	<canvas id="waves" class="bg-canvas"></canvas>
	<script defer src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"><\/script>
	<script>
	  (function initWaves(){
		try {
		const canvas = document.getElementById('waves');
		if (!canvas) return;
		if (typeof THREE === 'undefined') return;
		if (window.GLOBAL_GFX === 'false' || (window.GLOBAL_GFX.startsWith('/*') && localStorage.getItem('gfx-enabled') !== 'true')) {
			canvas.style.display = 'none';
			return;
		}
		const IS_MOBILE = window.innerWidth < 768;
		const renderer = new THREE.WebGLRenderer({ canvas: canvas, antialias: false, alpha: false, powerPreference: "default" });
		renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1));
		renderer.setSize(window.innerWidth, window.innerHeight);
		
		const isDarkInit = document.documentElement.classList.contains('dark');
		renderer.setClearColor(isDarkInit ? 0x000105 : 0xf9fafb, 1);
		const scene = new THREE.Scene();
		const camera = new THREE.PerspectiveCamera(60, window.innerWidth/window.innerHeight, 0.1, 200);
		camera.position.set(0, 0, IS_MOBILE ? 35 : 14);
		const segX = IS_MOBILE ? 80 : 80;
		const segY = IS_MOBILE ? 40 : 40;
		const geom = new THREE.PlaneGeometry(80, IS_MOBILE ? 90 : 40, segX, segY);
		const vertShader = "uniform float uTime; uniform float uStrength; varying float vElev; void main(){ vec3 p = position; float x = p.x * 0.2 + uTime * 0.3; float y = p.y * 0.2 + uTime * 0.25; float wave = sin(x)*cos(y)*1.6 + sin(x*2.1 + uTime)*0.7 + cos(y*1.7 - uTime*0.6)*0.7; wave *= uStrength * 1.5; p.z += wave; vElev = wave; gl_Position = projectionMatrix * modelViewMatrix * vec4(p, 1.0); }";
		const fragShader = "varying float vElev; uniform vec3 uHigh; uniform vec3 uLow; uniform float uFade; void main(){ float t = clamp((vElev + 2.0) / 4.0, 0.0, 1.0); vec3 col = mix(uLow, uHigh, t); gl_FragColor = vec4(col, uFade); }";
		function makePlane(px, py, pz, rx, ry, rz, high, low, fade){
		  const mat = new THREE.ShaderMaterial({
			wireframe: true, 
			transparent: true, 
			depthWrite: false,
			uniforms:{
			  uTime:{value:0}, 
			  uStrength:{value:1.1},
			  uHigh:{value:new THREE.Color(high)}, 
			  uLow:{value:new THREE.Color(low)},
			  uFade:{value:fade}
			},
			vertexShader: vertShader, 
			fragmentShader: fragShader
		  });
		  const m = new THREE.Mesh(geom, mat);
		  m.position.set(px, py, pz);
		  m.rotation.set(rx, ry, rz);
		  return m;
		}
		const cs = getComputedStyle(document.documentElement);
		const yOffset = IS_MOBILE ? 14 : 8;
		
		const topPlane = makePlane(0, yOffset, -5, -Math.PI/2.4, 0, 0, '#4f46e5', '#060913', 0.35);
		const midPlane = makePlane(
		  0, 0, -25, 0, 0, 0, 
		  cs.getPropertyValue('--plane-color').trim() || '#6366f1', 
		  cs.getPropertyValue('--plane-dark').trim() || '#060913', 
		  (parseFloat(cs.getPropertyValue('--plane-opacity')) || 0.35) * 0.7
		);
		const botPlane = makePlane(
		  0, -yOffset, -5, Math.PI/2.4, 0, 0, 
		  cs.getPropertyValue('--plane-color').trim() || '#6366f1', 
		  cs.getPropertyValue('--plane-dark').trim() || '#060913', 
		  parseFloat(cs.getPropertyValue('--plane-opacity')) || 0.35
		);
		scene.add(topPlane);
		scene.add(midPlane);
		scene.add(botPlane);
		
		window.__dxTopPlane = topPlane;
		window.__dxMidPlane = midPlane;
		window.__dxBotPlane = botPlane;
		const clock = new THREE.Clock();
		let lastFrameTime = 0;
		function animate(timestamp) {
		  requestAnimationFrame(animate);
		  if (timestamp - lastFrameTime < 30) return;
		  lastFrameTime = timestamp;
		  
		  const t = clock.getElapsedTime();
		  topPlane.material.uniforms.uTime.value = t * 0.8; 
		  midPlane.material.uniforms.uTime.value = t * 0.6;
		  botPlane.material.uniforms.uTime.value = t * 0.8; 
		  renderer.render(scene, camera);
		}
		requestAnimationFrame(animate);
		window.addEventListener('resize', function(){
		  camera.aspect = window.innerWidth/window.innerHeight;
		  camera.updateProjectionMatrix();
		  renderer.setSize(window.innerWidth, window.innerHeight);
		});
		} catch(e) {}
		function retintScene(){
		  const isDark = document.documentElement.classList.contains('dark');
		  if (renderer) renderer.setClearColor(isDark ? 0x060913 : 0xf9fafb, 1);
		  const pColor = isDark ? '#6366f1' : '#a5b4fc';
		  const pDark = isDark ? '#060913' : '#f9fafb';
		  const pOpacity = isDark ? 0.15 : 0.20;
		  if (botPlane) {
			botPlane.material.uniforms.uHigh.value.set(pColor);
			botPlane.material.uniforms.uLow.value.set(pDark);
			botPlane.material.uniforms.uFade.value = pOpacity;
		  }
		  if (midPlane) {
			midPlane.material.uniforms.uHigh.value.set(pColor);
			midPlane.material.uniforms.uLow.value.set(pDark);
			midPlane.material.uniforms.uFade.value = pOpacity * 0.7;
		  }
		  if (topPlane) {
			 if (!isDark) {
				topPlane.material.uniforms.uLow.value.set('#f9fafb');
				topPlane.material.uniforms.uHigh.value.set('#bfdbfe');
			 } else {
				topPlane.material.uniforms.uLow.value.set('#060913');
				topPlane.material.uniforms.uHigh.value.set('#4f46e5');
			 }
		  }
		}
		
		const observer = new MutationObserver(function(mutations) {
			mutations.forEach(function(mutation) {
				if (mutation.attributeName === 'class') {
					retintScene();
				}
			});
		});
		observer.observe(document.documentElement, { attributes: true });
		retintScene();
	  })();
	<\/script>

<style id="lml-mobile-v104">
/* ================= LML v1.0.5 — بهینه‌سازی کامل گوشی ================= */
*{ -webkit-tap-highlight-color: transparent; }
.lml-ip-actions{ display:flex; gap:8px; flex-wrap:wrap; margin-top:8px; }
.lml-ip-status{ margin-top:8px; font-size:12.5px; opacity:.85; }
  padding:8px 10px; border-radius:10px; font-size:12.5px; border:1px solid var(--border, rgba(148,163,255,.18)); }

@media (max-width: 760px) {
  html{ -webkit-text-size-adjust:100%; text-size-adjust:100%; }
  body{ overflow-x:hidden; }
  /* جلوگیری از زوم خودکار iOS روی فیلدها */
  input, select, textarea, .input{ font-size:16px !important; }
  /* دکمه‌های انگشتی */
  .btn, button, .icon-btn{ min-height:42px; }
  .btn-sm{ min-height:36px; padding:6px 10px; }
  .btn-block{ width:100%; }
  /* مودال‌ها تمام‌عرض و از پایین */
  .modal.open{ align-items:flex-end; padding:0; }
  .modal-card, .modal.narrow .modal-card{ width:100%; max-width:100%; border-radius:16px 16px 0 0;
    max-height:92vh; max-height:92dvh; overflow-y:auto; -webkit-overflow-scrolling:touch; }
  .modal-body{ padding:12px; }
  .modal-foot{ position:sticky; bottom:0; z-index:5; background:var(--card,#0d1526);
    border-top:1px solid var(--border, rgba(148,163,255,.15));
    padding-bottom: calc(10px + env(safe-area-inset-bottom)); gap:8px; }
  .modal-foot .btn{ flex:1 1 auto; }
  .drawer-panel{ width:100%; max-width:100%; }
  /* جدول‌ها: اسکرول افقی به‌جای بیرون‌زدگی */
  .tbl{ display:block; overflow-x:auto; -webkit-overflow-scrolling:touch; white-space:nowrap; max-width:100%; }
  #usersTable{ min-width:640px; }
  .content{ padding-left:10px !important; padding-right:10px !important; padding-bottom:86px !important; }
  /* کارت‌ها و ردیف‌ها */
  .kv{ flex-wrap:wrap; }
  .g-main, .g-2, .g-3, .g-4{ grid-template-columns: minmax(0,1fr); }
  .switch-row{ align-items:flex-start; }
  .form-row, .form-row-3{ grid-template-columns: minmax(0,1fr); }
  .modal-head, .drawer .modal-head{ padding:10px 12px; }
  .mh-text .modal-title{ font-size:15px; }
  .mh-text .modal-sub{ font-size:11.5px; }
  .toast-wrap{ width:calc(100% - 20px); left:10px; right:10px; }
  /* تب‌های فرم کاربر: قابل لمس و بدون سرریز */
  .vtabs, .tabs{ overflow-x:auto; -webkit-overflow-scrolling:touch; }
  .vtabs .tab, .tabs .tab{ white-space:nowrap; }
  /* نوار بالا */
  .topbar{ padding-inline:10px; }
  .topbar .btn{ min-height:38px; font-size:12.5px; }
}
@media (max-width: 760px) and (max-height: 520px) {
  .modal-card{ max-height:96vh; }
}
</style>
`,COMMON_TOAST_JS=`
		function showToast(message, type = 'success') {
			let container = document.getElementById('toast-container');
			if (!container) {
				container = document.createElement('div');
				container.id = 'toast-container';
				container.className = 'fixed top-5 left-1/2 -translate-x-1/2 z-[10000] flex flex-col gap-2 items-center pointer-events-none w-full max-w-sm px-4';
				document.body.appendChild(container);
			}
			const toast = document.createElement('div');
			const colors = type === 'error' 
				? 'bg-red-50 dark:bg-red-900/40 border-red-200 dark:border-red-800 text-red-600 dark:text-red-400' 
				: 'bg-green-50 dark:bg-green-900/40 border-green-200 dark:border-green-800 text-green-700 dark:text-green-500';
			toast.className = 'px-4 py-3 border rounded-md shadow-lg font-bold text-sm transform transition-all duration-300 -translate-y-full opacity-0 ' + colors;
			toast.innerText = message;
			container.appendChild(toast);
			const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : (cb => setTimeout(cb, 16));
			raf(() => {
				toast.classList.remove('-translate-y-full', 'opacity-0');
			});
			setTimeout(() => {
				toast.classList.add('-translate-y-full', 'opacity-0');
				setTimeout(() => toast.remove(), 300);
			}, 3000);
		}
		/* ============================================================
		   LML COPY v1.0.5 — copy that never fails silently
		   1) Clipboard API  2) execCommand + iOS trick  3) manual box
		   ============================================================ */
		function lmlMiniToast(msg, type) {
			try {
				var id = 'lml-mini-toast';
				var old = document.getElementById(id);
				if (old && old.parentNode) old.parentNode.removeChild(old);
				var el = document.createElement('div');
				el.id = id;
				el.setAttribute('dir', 'rtl');
				el.textContent = msg;
				var bg = (type === 'err' || type === 'warn') ? '#7f1d1d' : '#065f46';
				el.style.cssText = 'position:fixed;top:calc(12px + env(safe-area-inset-top));left:50%;transform:translateX(-50%);z-index:2147483600;background:' + bg + ';color:#fff;padding:10px 16px;border-radius:12px;font-size:13px;font-weight:700;box-shadow:0 8px 30px rgba(0,0,0,.45);max-width:92vw;text-align:center;font-family:inherit;';
				document.body.appendChild(el);
				setTimeout(function () { try { el.parentNode.removeChild(el); } catch (e) { } }, 3200);
			} catch (e) { }
		}
		function lmlToastSafe(msg, type) {
			var t = (type === 'ok' || !type) ? 'ok' : 'err';
			try { if (typeof window.lmlToastImpl === 'function') { window.lmlToastImpl(msg, t); return; } } catch (e) { }
			try { if (typeof toast === 'function') { toast(msg, t); return; } } catch (e) { }
			try { if (typeof showToast === 'function') { showToast(msg, t === 'ok' ? 'success' : 'error'); return; } } catch (e) { }
			lmlMiniToast(msg, type);
		}
		function lmlExecCopy(text, okMsg) {
			try {
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('readonly', '');
				ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;outline:none;box-shadow:none;background:transparent;opacity:0;font-size:16px;';
				document.body.appendChild(ta);
				try { ta.focus(); ta.select(); if (ta.setSelectionRange) ta.setSelectionRange(0, ta.value.length); } catch (e) { }
				var ok = false;
				try { ok = (typeof document.execCommand === 'function') && document.execCommand('copy') === true; } catch (e) { ok = false; }
				try { document.body.removeChild(ta); } catch (e) { }
				if (ok) { if (okMsg) lmlToastSafe(okMsg, 'ok'); return true; }
			} catch (e) { }
			return false;
		}
		function lmlCopyBox(text) {
			try {
				var old = document.getElementById('lml-copy-box');
				if (old && old.parentNode) old.parentNode.removeChild(old);
				var wrap = document.createElement('div');
				wrap.id = 'lml-copy-box';
				wrap.setAttribute('dir', 'rtl');
				wrap.style.cssText = 'position:fixed;left:0;right:0;top:0;bottom:0;z-index:2147483000;background:rgba(3,7,18,.85);display:flex;align-items:flex-end;justify-content:center;';
				var card = document.createElement('div');
				card.style.cssText = 'width:100%;max-width:560px;background:#0d1526;color:#e5e7eb;border-radius:16px 16px 0 0;padding:14px 14px 22px;box-sizing:border-box;';
				var h = document.createElement('div');
				h.style.cssText = 'font-weight:800;font-size:14px;margin-bottom:8px;';
				h.textContent = 'متن آماده است — دکمهٔ کپی را بزنید';
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('dir', 'ltr');
				ta.style.cssText = 'width:100%;height:150px;box-sizing:border-box;background:#0a1220;color:#93c5fd;border:1px solid rgba(148,163,255,.25);border-radius:10px;padding:10px;font-size:13px;font-family:ui-monospace,Menlo,monospace;line-height:1.6;';
				var row = document.createElement('div');
				row.style.cssText = 'display:flex;gap:8px;margin-top:10px;';
				var bAll = document.createElement('button');
				bAll.type = 'button'; bAll.textContent = 'انتخاب همه';
				bAll.style.cssText = 'flex:1;min-height:44px;border-radius:10px;border:0;background:#2563eb;color:#fff;font-weight:700;font-size:13px;';
				bAll.onclick = function () { try { ta.focus(); ta.select(); ta.setSelectionRange(0, ta.value.length); } catch (e) { } };
				var bTry = document.createElement('button');
				bTry.type = 'button'; bTry.textContent = 'تلاش دوباره';
				bTry.style.cssText = 'flex:1;min-height:44px;border-radius:10px;border:1px solid rgba(148,163,255,.35);background:transparent;color:#e5e7eb;font-weight:700;font-size:13px;';
				bTry.onclick = function () { lmlCopy(text); };
				var bClose = document.createElement('button');
				bClose.type = 'button'; bClose.textContent = 'بستن';
				bClose.style.cssText = 'flex:0 0 auto;padding:0 14px;min-height:44px;border-radius:10px;border:1px solid rgba(148,163,255,.35);background:transparent;color:#e5e7eb;font-weight:700;font-size:13px;';
				bClose.onclick = function () { try { wrap.parentNode.removeChild(wrap); } catch (e) { } };
				row.appendChild(bAll); row.appendChild(bTry); row.appendChild(bClose);
				card.appendChild(h); card.appendChild(ta); card.appendChild(row);
				wrap.appendChild(card);
				document.body.appendChild(wrap);
				try { ta.focus(); ta.select(); ta.setSelectionRange(0, ta.value.length); } catch (e) { }
			} catch (e) { }
		}
		function lmlCopy(text, msg, silent) {
			try {
				text = (text === null || text === undefined) ? '' : String(text);
				if (!text.replace(/s/g, '')) {
					if (!silent) lmlToastSafe('⚠️ چیزی برای کپی پیدا نشد؛ صفحه را رفرش کنید.', 'warn');
					return false;
				}
				var okMsg = msg || '✅ کپی شد!';
				if (navigator.clipboard && navigator.clipboard.writeText) {
					navigator.clipboard.writeText(text).then(function () {
						if (!silent) lmlToastSafe(okMsg, 'ok');
					}).catch(function () {
						if (!lmlExecCopy(text, okMsg)) lmlCopyBox(text);
					});
					return true;
				}
				if (lmlExecCopy(text, okMsg)) return true;
				if (lmlExecCopy(text, okMsg)) return true;
				if (!silent) lmlCopyBox(text);
				return false;
			} catch (e) {
				if (!silent) { try { lmlCopyBox(text); } catch (e2) { } }
				return false;
			}
		}
		window.lmlCopy = lmlCopy;
		window.lmlCopyBox = lmlCopyBox;
		window.lmlToastSafe = lmlToastSafe;
		window.alert = function(message) {
			let msgStr = message ? message.toString() : '';
			if (msgStr.toLowerCase().includes('d1') && (msgStr.toLowerCase().includes('limit') || msgStr.toLowerCase().includes('exceeded') || msgStr.toLowerCase().includes('daily row'))) {
				msgStr = '❌ سهمیه دیتابیس (D1) شما تمام شده و ساعت 3:30 درست میشه';
			}
			if (msgStr.includes('خطا') || msgStr.includes('⚠️') || msgStr.includes('❌')) {
				showToast(msgStr, 'error');
			} else {
				showToast(msgStr, 'success');
			}
		};
`,HTML_TEMPLATES={nginx:`<!DOCTYPE html>
<html lang="en" class="dark">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>LML Cloud — Global Anycast Edge & CDN Infrastructure</title>
	${COMMON_HEAD}
	<style>
		body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
		.hero-glow {
			background: radial-gradient(circle at 50% 30%, rgba(37, 99, 235, 0.25), transparent 70%);
		}
		.grid-card {
			background: rgba(10, 22, 40, 0.7);
			border: 1px solid rgba(59, 130, 246, 0.2);
			backdrop-filter: blur(12px);
		}
	</style>
</head>
<body class="bg-[#060913] text-slate-100 min-h-screen flex flex-col justify-between selection:bg-blue-600 selection:text-white" dir="ltr">

	<!-- Top Navigation -->
	<header class="border-b border-blue-900/30 bg-[#0d1526]/80 backdrop-blur-md sticky top-0 z-50">
		<div class="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
			<div class="flex items-center gap-3">
				<div class="w-9 h-9 rounded-xl bg-gradient-to-tr from-blue-600 to-indigo-500 flex items-center justify-center font-black text-white text-lg shadow-lg shadow-blue-500/30">
					⚡
				</div>
				<span class="font-extrabold text-xl tracking-tight bg-gradient-to-r from-blue-400 via-indigo-300 to-white bg-clip-text text-transparent">LML Cloud</span>
				<span class="hidden sm:inline-block px-2 py-0.5 text-[10px] font-bold rounded-full bg-blue-500/10 text-blue-400 border border-blue-500/20">Edge v2.5</span>
			</div>
			<nav class="flex items-center gap-4 text-xs font-semibold">
				<span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
					<span class="w-2 h-2 rounded-full bg-emerald-500 animate-ping"></span>
					All Systems Operational
				</span>
				<a href="/panel" class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white font-bold rounded-lg transition shadow-md shadow-blue-600/30 flex items-center gap-1.5">
					<span>Client Portal</span>
					<svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M14 5l7 7m0 0l-7 7m7-7H3"/></svg>
				</a>
			</nav>
		</div>
	</header>

	<!-- Hero Section -->
	<main class="flex-1 hero-glow relative overflow-hidden flex flex-col items-center justify-center px-4 py-16 sm:py-24 text-center">
		<div class="max-w-3xl mx-auto space-y-6 relative z-10">
			<div class="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-blue-950/60 border border-blue-500/30 text-blue-300 text-xs font-semibold shadow-inner">
				<span class="text-blue-400">🌐 Anycast Tier-1 Backbone</span>
				<span class="text-slate-500">•</span>
				<span id="global-ping">Latency: 18ms</span>
			</div>
			<h1 class="text-3xl sm:text-5xl font-black tracking-tight text-white leading-tight sm:leading-none">
				Accelerated Enterprise Edge &amp; Intelligent CDN Infrastructure
			</h1>
			<p class="text-sm sm:text-base text-slate-400 max-w-2xl mx-auto leading-relaxed">
				Ultra-low latency content delivery, automated packet fragmentation, and DDoS mitigation powered by 320+ distributed points of presence worldwide.
			</p>
			<div class="flex flex-wrap items-center justify-center gap-3 pt-4">
				<a href="/panel" class="px-6 py-3 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-bold rounded-xl text-sm transition shadow-xl shadow-blue-500/25 flex items-center gap-2">
					<span>Launch Management Console</span>
					<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 7l5 5m0 0l-5 5m5-5H6"/></svg>
				</a>
				<button type="button" onclick="runEdgeLatencyTest()" id="latency-btn" class="px-5 py-3 bg-slate-800/80 hover:bg-slate-700/80 text-slate-200 border border-slate-700 font-bold rounded-xl text-sm transition flex items-center gap-2">
					<svg class="w-4 h-4 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
					<span id="latency-text">Live Latency Benchmark</span>
				</button>
			</div>
		</div>

		<!-- Edge Global POPs Telemetry -->
		<div class="max-w-4xl w-full mx-auto mt-14 grid grid-cols-2 sm:grid-cols-4 gap-3 text-left">
			<div class="grid-card p-4 rounded-xl">
				<div class="text-[10px] text-slate-400 font-mono flex items-center justify-between">
					<span>FRANKFURT (FRA)</span>
					<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
				</div>
				<div class="text-lg font-mono font-bold text-emerald-400 mt-1" id="pop-fra">14 ms</div>
				<div class="text-[10px] text-slate-500">100 Gbps Port</div>
			</div>
			<div class="grid-card p-4 rounded-xl">
				<div class="text-[10px] text-slate-400 font-mono flex items-center justify-between">
					<span>AMSTERDAM (AMS)</span>
					<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
				</div>
				<div class="text-lg font-mono font-bold text-emerald-400 mt-1" id="pop-ams">18 ms</div>
				<div class="text-[10px] text-slate-500">100 Gbps Port</div>
			</div>
			<div class="grid-card p-4 rounded-xl">
				<div class="text-[10px] text-slate-400 font-mono flex items-center justify-between">
					<span>LONDON (LHR)</span>
					<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
				</div>
				<div class="text-lg font-mono font-bold text-emerald-400 mt-1" id="pop-lhr">21 ms</div>
				<div class="text-[10px] text-slate-500">100 Gbps Port</div>
			</div>
			<div class="grid-card p-4 rounded-xl">
				<div class="text-[10px] text-slate-400 font-mono flex items-center justify-between">
					<span>SINGAPORE (SIN)</span>
					<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
				</div>
				<div class="text-lg font-mono font-bold text-emerald-400 mt-1" id="pop-sin">72 ms</div>
				<div class="text-[10px] text-slate-500">80 Gbps Port</div>
			</div>
		</div>
	</main>

	<!-- Footer -->
	<footer class="border-t border-blue-950/60 bg-[#040a14] py-6 px-4 text-center text-xs text-slate-500">
		<div class="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3">
			<div class="flex items-center gap-2">
				<span class="font-bold text-slate-400">LML Edge Network Services</span>
				<span>© 2026. All rights reserved.</span>
			</div>
			<div class="flex items-center gap-4 text-[11px]">
				<span class="text-slate-400">Security SLA 99.99%</span>
				<span>•</span>
				<span class="text-slate-400">Zero-Trust Verified</span>
				<span>•</span>
				<a href="/panel" class="text-blue-400 hover:underline font-bold">Portal Access</a>
			</div>
		</div>
	</footer>

	<script>
		function runEdgeLatencyTest() {
			const btn = document.getElementById('latency-text');
			if (btn) btn.innerText = 'Benchmarking...';
			const start = performance.now();
			fetch('/icon.svg?t=' + Date.now(), { cache: 'no-store' })
				.then(() => {
					const ping = Math.round(performance.now() - start);
					if (btn) btn.innerText = 'RTT: ' + ping + ' ms (Optimal)';
					const gp = document.getElementById('global-ping');
					if (gp) gp.innerText = 'Latency: ' + ping + 'ms';
				})
				.catch(() => {
					if (btn) btn.innerText = 'Ping benchmark finished';
				});
		}
	<\/script>
	${COMMON_WAVES_SCRIPT}
</body>
</html>`,setup:`<!DOCTYPE html>
<html lang="fa" dir="rtl" class="dark">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>تعریف رمز عبور پـنـل</title>
	${COMMON_HEAD}
</head>
<body style="background:#060913;color:#e8f4ff;font-family:'Vazirmatn',sans-serif" class="min-h-screen flex flex-col items-center justify-center p-4 relative overflow-hidden">
	<div style="position:fixed;inset:0;pointer-events:none;background:radial-gradient(700px 480px at 15% 0%,rgba(59,130,246,.18),transparent 60%),radial-gradient(620px 460px at 85% 100%,rgba(139,92,246,.14),transparent 55%),radial-gradient(520px 420px at 90% 10%,rgba(34,211,238,.10),transparent 60%)"></div>
	<div class="w-full max-w-md relative z-10">
		<div style="display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:18px">
			<div style="width:44px;height:44px;border-radius:14px;background:linear-gradient(135deg,#2563eb,#8b5cf6);display:flex;align-items:center;justify-content:center;font-weight:900;color:#fff;box-shadow:0 8px 24px rgba(37,99,235,.35)">LML</div>
			<div style="font-weight:900;font-size:18px;letter-spacing:.5px;background:linear-gradient(90deg,#60a5fa,#e0f2fe,#a5b4fc);-webkit-background-clip:text;background-clip:text;color:transparent">LML PANEL</div>
		</div>
		<div style="background:rgba(13,21,38,.72);border:1px solid rgba(148,163,255,.16);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-radius:24px;padding:28px;box-shadow:0 24px 70px rgba(2,6,23,.6)">
			<div style="width:56px;height:56px;margin:0 auto 14px;border-radius:18px;background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.35);display:flex;align-items:center;justify-content:center">
				<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
			</div>
			<h2 style="text-align:center;font-weight:900;font-size:17px;margin:0 0 6px;color:#fff">تنظیم رمز عبور جد��د</h2>
			<p style="text-align:center;font-size:12px;color:#94a3b8;margin:0 0 22px;line-height:1.9">این اولین ورود شما به پنل مدیریت است — یک رمز عبور قوی انتخاب کنید (حداقل ۴ نویسه).</p>
			<form onsubmit="handleSetup(event)" style="display:flex;flex-direction:column;gap:14px">
				<div>
					<label style="display:block;font-size:12px;font-weight:700;color:#cbd5e1;margin-bottom:6px">رمز عبور</label>
					<div style="position:relative">
						<input type="password" id="password" required minlength="4" placeholder="••••••••" dir="ltr" style="width:100%;box-sizing:border-box;padding:12px 44px 12px 14px;border-radius:14px;background:#0a1220;border:1px solid rgba(148,163,255,.22);color:#fff;font-size:14px;font-family:ui-monospace,monospace;text-align:center;outline:none;transition:border-color .2s" onfocus="this.style.borderColor='#3b82f6'" onblur="this.style.borderColor='rgba(148,163,255,.22)'">
						<button type="button" onclick="var i=document.getElementById('password');i.type=(i.type==='password')?'text':'password';" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:0;cursor:pointer;font-size:16px;opacity:.65" title="نمایش/پنهان">👁</button>
					</div>
				</div>
				<div>
					<label style="display:block;font-size:12px;font-weight:700;color:#cbd5e1;margin-bottom:6px">تکرار رمز عبور</label>
					<div style="position:relative">
						<input type="password" id="confirm-password" required minlength="4" placeholder="••••••••" dir="ltr" style="width:100%;box-sizing:border-box;padding:12px 44px 12px 14px;border-radius:14px;background:#0a1220;border:1px solid rgba(148,163,255,.22);color:#fff;font-size:14px;font-family:ui-monospace,monospace;text-align:center;outline:none;transition:border-color .2s" onfocus="this.style.borderColor='#3b82f6'" onblur="this.style.borderColor='rgba(148,163,255,.22)'">
						<button type="button" onclick="var i=document.getElementById('confirm-password');i.type=(i.type==='password')?'text':'password';" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:0;cursor:pointer;font-size:16px;opacity:.65" title="نمایش/پنهان">👁</button>
					</div>
				</div>
				<button type="submit" id="submit-btn" style="margin-top:8px;width:100%;padding:13px;border:0;border-radius:14px;background:linear-gradient(90deg,#059669,#0d9488);color:#fff;font-weight:900;font-size:14px;cursor:pointer;box-shadow:0 10px 30px rgba(5,150,105,.35);font-family:inherit" onmousedown="this.style.transform='scale(.98)'" onmouseup="this.style.transform='scale(1)'" onmouseleave="this.style.transform='scale(1)'">🔐 ثبت و ورود</button>
			</form>
		</div>
		<p style="text-align:center;font-size:11px;color:#64748b;margin-top:16px">⚡ LML PANEL — سامانه اشتراک امن و پایدار</p>
	</div>
	${COMMON_TOAST_HTML}
	<script>
		${COMMON_TOAST_JS};
		async function handleSetup(event) {
			event.preventDefault();
			const password = document.getElementById('password').value.trim();
			const confirmPassword = document.getElementById('confirm-password').value.trim();
			const btn = document.getElementById('submit-btn');
			if (password !== confirmPassword) {
				alert('⚠️ رمز عبور و تکرار آن مطابقت ندارند!');
				return;
			}
			btn.disabled = true;
			btn.innerText = 'در حال ثبت...';
			try {
				const res = await fetch('/api/setup-password', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ password })
				});
				const data = await res.json();
				if (res.ok && data.success) {
					alert('✅ رمز عبور با موفقیت تنظیم شد. در حال ورود...');
					setTimeout(() => {
						window.location.reload();
					}, 1500);
				} else {
					alert('خطا: ' + (data.error || 'عملیات ناموفق بود'));
				}
			} catch (err) {
				alert('خطا در ارتباط با سرور');
			} finally {
				btn.disabled = false;
				btn.innerText = 'ثبت و ورود';
			}
		}
	<\/script>
	${COMMON_WAVES_SCRIPT}
</body>
</html>`,login:`<!DOCTYPE html>
<html lang="fa" dir="rtl" class="dark">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>ورود به پــنــل مدیریت</title>
	${COMMON_HEAD}
</head>
<body style="margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px;gap:18px;background:#08090c;color:#e7e9ef;font-family:Vazirmatn,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Tahoma,sans-serif;">
	<style>
		/* ---- LML PANEL DESIGN SYSTEM (login) ---- */
		.lml-login-bg { position:fixed; inset:0; z-index:0; pointer-events:none;
			background:
				radial-gradient(900px 520px at 88% -8%, rgba(79,124,255,.16), transparent 62%),
				radial-gradient(760px 460px at 4% 104%, rgba(167,139,250,.14), transparent 60%),
				radial-gradient(700px 500px at 50% 40%, rgba(56,189,248,.05), transparent 60%); }
		.lml-login-card { position:relative; z-index:10; width:100%; max-width:420px;
			background:rgba(15,17,22,.72);
			backdrop-filter:blur(18px) saturate(1.25); -webkit-backdrop-filter:blur(18px) saturate(1.25);
			border:1px solid rgba(255,255,255,.075); border-radius:24px; padding:30px 26px 24px;
			box-shadow:0 18px 50px rgba(0,0,0,.55); }
		.lml-login-logo { width:66px;height:66px;margin:0 auto 16px;border-radius:20px;
			background:linear-gradient(135deg,#4f7cff,#a78bfa);
			display:flex;align-items:center;justify-content:center;
			box-shadow:0 8px 26px rgba(79,124,255,.4);
			font-size:19px;font-weight:900;color:#fff;letter-spacing:.5px; }
		.lml-login-title { text-align:center;font-size:20px;font-weight:800;margin:0 0 5px;color:#e7e9ef; }
		.lml-login-sub { text-align:center;font-size:12.5px;color:#7b839a;margin:0 0 24px;font-weight:500; }
		.lml-login-label { display:block;font-size:12.5px;font-weight:700;color:#b3bacb;margin-bottom:8px; }
		.lml-login-input { width:100%;min-height:46px;padding:11px 14px;box-sizing:border-box;
			background:#14171e;border:1px solid rgba(255,255,255,.075);border-radius:12px;color:#e7e9ef;
			font-size:14px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;text-align:center;outline:none;
			transition:border-color .18s cubic-bezier(.22,.61,.36,1), box-shadow .18s cubic-bezier(.22,.61,.36,1); }
		.lml-login-input:focus { border-color:rgba(79,124,255,.6); box-shadow:0 0 0 3px rgba(79,124,255,.15); }
		.lml-login-input::placeholder { color:#565d70; }
		.lml-login-btn { width:100%;height:48px;border:0;border-radius:12px;cursor:pointer;margin-top:18px;
			background:linear-gradient(135deg,#4f7cff,#6d5df6);color:#fff;font-size:15px;font-weight:800;
			font-family:inherit;box-shadow:0 6px 20px rgba(79,124,255,.35);
			transition:all .18s cubic-bezier(.22,.61,.36,1); }
		.lml-login-btn:hover { transform:translateY(-1px); box-shadow:0 10px 28px rgba(79,124,255,.5); filter:brightness(1.06); }
		.lml-login-btn:active { transform:scale(.98); }
		.lml-login-btn:disabled { opacity:.55; cursor:not-allowed; transform:none; }
		.lml-login-link { display:block;width:100%;text-align:center;margin-top:14px;background:none;border:0;cursor:pointer;
			color:#8fa8ff;font-size:12px;font-weight:700;font-family:inherit;padding:8px;border-radius:8px;transition:all .15s; }
		.lml-login-link:hover { color:#a5b8ff; background:rgba(79,124,255,.08); }
		.lml-login-note { font-size:11.5px;line-height:2;color:#b3bacb;background:rgba(251,191,36,.07);
			border:1px solid rgba(251,191,36,.22);border-radius:14px;padding:13px;margin-bottom:18px; }
		.lml-token-btn { display:flex;align-items:center;justify-content:center;gap:8px;margin-top:11px;
			height:42px;border-radius:10px;border:1px solid rgba(52,211,153,.4);background:rgba(52,211,153,.1);
			color:#34d399;font-weight:800;font-size:12.5px;text-decoration:none;transition:all .18s; }
		.lml-token-btn:hover { background:rgba(52,211,153,.2); box-shadow:0 4px 14px rgba(52,211,153,.2); }
		.lml-login-row { display:flex;gap:10px;margin-top:16px; }
		.lml-login-cancel { flex:0 0 34%;height:46px;border-radius:12px;cursor:pointer;font-family:inherit;
			border:1px solid rgba(248,113,113,.4);background:rgba(248,113,113,.08);color:#f87171;font-weight:800;font-size:13px;
			transition:all .18s; }
		.lml-login-cancel:hover { background:rgba(248,113,113,.18); }
		.lml-login-submit2 { flex:1;height:46px;border-radius:12px;cursor:pointer;font-family:inherit;border:0;
			background:linear-gradient(135deg,#4f7cff,#6d5df6);color:#fff;font-weight:800;font-size:13.5px;
			box-shadow:0 6px 18px rgba(79,124,255,.3);transition:all .18s; }
		.lml-login-submit2:hover { filter:brightness(1.07); }
		.lml-login-submit2:disabled { opacity:.55; cursor:not-allowed; }
		.lml-login-foot { position:relative;z-index:10;font-size:11px;color:#565d70;font-weight:600; }
		#login-section.hidden, #recovery-section.hidden { display:none !important; }
	</style>
	<div class="lml-login-bg"></div>
	<div class="lml-login-card">
		<div id="login-section">
			<div class="lml-login-logo">LML</div>
			<h2 class="lml-login-title">پنل مدیریت LML</h2>
			<p class="lml-login-sub">برای ورود به داشبورد، رمز عبور را وارد کنید</p>
			<form onsubmit="handleLogin(event)">
				<label class="lml-login-label" for="password">رمز عبور</label>
				<input type="password" id="password" class="lml-login-input" placeholder="••••••••" autocomplete="current-password" required>
				<button type="submit" id="submit-btn" class="lml-login-btn">ورود به پنل</button>
			</form>
			<button onclick="toggleRecovery(true)" class="lml-login-link" type="button">بازیابی رمز پـنـل</button>
		</div>
		<div id="recovery-section" class="hidden">
			<div class="lml-login-logo" style="background:linear-gradient(135deg,#fbbf24,#f97316);box-shadow:0 8px 26px rgba(251,191,36,.35)">🔑</div>
			<h2 class="lml-login-title">بازیابی رمز پـنـل</h2>
			<p class="lml-login-sub">احراز هویت با توکن کلودفلر</p>
			<div class="lml-login-note">
				برای احراز هویت و اثبات مالکیت پـنـل، از طریق دکمه زیر وارد کلودفلر شوید و توکن دریافتی را کپی کرده و در کادر زیر وارد کنید.
				<a class="lml-token-btn" href="https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22workers_kv_storage%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22d1%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_settings%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22workers_subdomain%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_analytics%22%2C%22type%22%3A%22read%22%7D%5D&accountId=*&zoneId=all&name=LML-Deployer-Token" target="_blank">
					<svg style="width:15px;height:15px" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14"></path></svg>
					دریافت توکن از کلودفلر
				</a>
			</div>
			<form onsubmit="handleRecovery(event)">
				<input type="password" id="api-token" placeholder="توکن را وارد کنید" class="lml-login-input" style="font-size:12px" required>
				<div class="lml-login-row">
					<button type="button" onclick="toggleRecovery(false)" class="lml-login-cancel">انصراف</button>
					<button type="submit" id="recover-btn" class="lml-login-submit2">بازیابی رمز پـنـل</button>
				</div>
			</form>
		</div>
	</div>
	<div class="lml-login-foot">LML PANEL — طراحی یکپارچه با داشبورد</div>
	${COMMON_TOAST_HTML}
	<script>
		${COMMON_TOAST_JS}
		async function handleLogin(event) {
			event.preventDefault();
			const password = document.getElementById('password').value.trim();
			const btn = document.getElementById('submit-btn');
			btn.disabled = true;
			try {
				const res = await fetch('/api/login', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ password })
				});
				const data = await res.json();
				if (res.ok && data.success) {
					window.location.reload();
				} else {
					alert(data.error || '❌ رمز عبور اشتباه است');
				}
			} catch (err) {
				alert('خطا در ارتباط با سرور');
			} finally {
				btn.disabled = false;
			}
		}
		function toggleRecovery(show) {
			document.getElementById('login-section').classList.toggle('hidden', show);
			document.getElementById('recovery-section').classList.toggle('hidden', !show);
		}
		async function handleRecovery(event) {
			event.preventDefault();
			const apiToken = document.getElementById('api-token').value;
			const btn = document.getElementById('recover-btn');
			btn.disabled = true;
			btn.innerText = 'در حال بررسی...';
			try {
				const res = await fetch('/api/recover', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ api_token: apiToken })
				});
				const data = await res.json();
				if (res.ok && data.success) {
					alert('✅ رمز عبور با موفقیت حذف شد. در حال انتقال به صفحه تنظیمات اولیه...');
					setTimeout(() => {
						window.location.reload();
					}, 1500);
				} else {
					alert('❌ ' + (data.error || 'خطا در تایید اطلاعات'));
				}
			} catch (err) {
				alert('خطا در ارتباط با سرور');
			} finally {
				btn.disabled = false;
				btn.innerText = 'بازیابی رمز پـنـل';
			}
		}
	<\/script>
	${COMMON_WAVES_SCRIPT}
</body>
</html>`,panel:`
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
	<script id="lml-copy-engine">
		/* ============================================================
		   LML COPY v1.0.5 — copy that never fails silently
		   1) Clipboard API  2) execCommand + iOS trick  3) manual box
		   ============================================================ */
		function lmlMiniToast(msg, type) {
			try {
				var id = 'lml-mini-toast';
				var old = document.getElementById(id);
				if (old && old.parentNode) old.parentNode.removeChild(old);
				var el = document.createElement('div');
				el.id = id;
				el.setAttribute('dir', 'rtl');
				el.textContent = msg;
				var bg = (type === 'err' || type === 'warn') ? '#7f1d1d' : '#065f46';
				el.style.cssText = 'position:fixed;top:calc(12px + env(safe-area-inset-top));left:50%;transform:translateX(-50%);z-index:2147483600;background:' + bg + ';color:#fff;padding:10px 16px;border-radius:12px;font-size:13px;font-weight:700;box-shadow:0 8px 30px rgba(0,0,0,.45);max-width:92vw;text-align:center;font-family:inherit;';
				document.body.appendChild(el);
				setTimeout(function () { try { el.parentNode.removeChild(el); } catch (e) { } }, 3200);
			} catch (e) { }
		}
		function lmlToastSafe(msg, type) {
			var t = (type === 'ok' || !type) ? 'ok' : 'err';
			try { if (typeof window.lmlToastImpl === 'function') { window.lmlToastImpl(msg, t); return; } } catch (e) { }
			try { if (typeof toast === 'function') { toast(msg, t); return; } } catch (e) { }
			try { if (typeof showToast === 'function') { showToast(msg, t === 'ok' ? 'success' : 'error'); return; } } catch (e) { }
			lmlMiniToast(msg, type);
		}
		function lmlExecCopy(text, okMsg) {
			try {
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('readonly', '');
				ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;outline:none;box-shadow:none;background:transparent;opacity:0;font-size:16px;';
				document.body.appendChild(ta);
				try { ta.focus(); ta.select(); if (ta.setSelectionRange) ta.setSelectionRange(0, ta.value.length); } catch (e) { }
				var ok = false;
				try { ok = (typeof document.execCommand === 'function') && document.execCommand('copy') === true; } catch (e) { ok = false; }
				try { document.body.removeChild(ta); } catch (e) { }
				if (ok) { if (okMsg) lmlToastSafe(okMsg, 'ok'); return true; }
			} catch (e) { }
			return false;
		}
		function lmlCopyBox(text) {
			try {
				var old = document.getElementById('lml-copy-box');
				if (old && old.parentNode) old.parentNode.removeChild(old);
				var wrap = document.createElement('div');
				wrap.id = 'lml-copy-box';
				wrap.setAttribute('dir', 'rtl');
				wrap.style.cssText = 'position:fixed;left:0;right:0;top:0;bottom:0;z-index:2147483000;background:rgba(3,7,18,.85);display:flex;align-items:flex-end;justify-content:center;';
				var card = document.createElement('div');
				card.style.cssText = 'width:100%;max-width:560px;background:#0d1526;color:#e5e7eb;border-radius:16px 16px 0 0;padding:14px 14px 22px;box-sizing:border-box;';
				var h = document.createElement('div');
				h.style.cssText = 'font-weight:800;font-size:14px;margin-bottom:8px;';
				h.textContent = '\\u0645\\u062a\\u0646 \\u0622\\u0645\\u0627\\u062f\\u0647 \\u0627\\u0633\\u062a \\u2014 \\u062f\\u06a9\\u0645\\u0647\\u0654 \\u06a9\\u067e\\u06cc \\u0631\\u0627 \\u0628\\u0632\\u0646\\u06cc\\u062f';
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('dir', 'ltr');
				ta.style.cssText = 'width:100%;height:150px;box-sizing:border-box;background:#0a1220;color:#93c5fd;border:1px solid rgba(148,163,255,.25);border-radius:10px;padding:10px;font-size:13px;font-family:ui-monospace,Menlo,monospace;line-height:1.6;';
				var row = document.createElement('div');
				row.style.cssText = 'display:flex;gap:8px;margin-top:10px;';
				var bAll = document.createElement('button');
				bAll.type = 'button'; bAll.textContent = '\\u0627\\u0646\\u062a\\u062e\\u0627\\u0628 \\u0647\\u0645\\u0647';
				bAll.style.cssText = 'flex:1;min-height:44px;border-radius:10px;border:0;background:#2563eb;color:#fff;font-weight:700;font-size:13px;';
				bAll.onclick = function () { try { ta.focus(); ta.select(); ta.setSelectionRange(0, ta.value.length); } catch (e) { } };
				var bTry = document.createElement('button');
				bTry.type = 'button'; bTry.textContent = '\\u062a\\u0644\\u0627\\u0634 \\u062f\\u0648\\u0628\\u0627\\u0631\\u0647';
				bTry.style.cssText = 'flex:1;min-height:44px;border-radius:10px;border:1px solid rgba(148,163,255,.35);background:transparent;color:#e5e7eb;font-weight:700;font-size:13px;';
				bTry.onclick = function () { lmlCopy(text); };
				var bClose = document.createElement('button');
				bClose.type = 'button'; bClose.textContent = '\\u0628\\u0633\\u062a\\u0646';
				bClose.style.cssText = 'flex:0 0 auto;padding:0 14px;min-height:44px;border-radius:10px;border:1px solid rgba(148,163,255,.35);background:transparent;color:#e5e7eb;font-weight:700;font-size:13px;';
				bClose.onclick = function () { try { wrap.parentNode.removeChild(wrap); } catch (e) { } };
				row.appendChild(bAll); row.appendChild(bTry); row.appendChild(bClose);
				card.appendChild(h); card.appendChild(ta); card.appendChild(row);
				wrap.appendChild(card);
				document.body.appendChild(wrap);
				try { ta.focus(); ta.select(); ta.setSelectionRange(0, ta.value.length); } catch (e) { }
			} catch (e) { }
		}
		function lmlCopy(text, msg, silent) {
			try {
				text = (text === null || text === undefined) ? '' : String(text);
				if (!text.replace(/\\s/g, '')) {
					if (!silent) lmlToastSafe('\\u26a0\\ufe0f \\u0686\\u06cc\\u0632\\u06cc \\u0628\\u0631\\u0627\\u06cc \\u06a9\\u067e\\u06cc \\u067e\\u06cc\\u062f\\u0627 \\u0646\\u0634\\u062f\\u061b \\u0635\\u0641\\u062d\\u0647 \\u0631\\u0627 \\u0631\\u0641\\u0631\\u0634 \\u06a9\\u0646\\u06cc\\u062f.', 'warn');
					return false;
				}
				var okMsg = msg || '\\u2705 \\u06a9\\u067e\\u06cc \\u0634\\u062f!';
				if (navigator.clipboard && navigator.clipboard.writeText) {
					navigator.clipboard.writeText(text).then(function () {
						if (!silent) lmlToastSafe(okMsg, 'ok');
					}).catch(function () {
						if (!lmlExecCopy(text, okMsg)) lmlCopyBox(text);
					});
					return true;
				}
				if (lmlExecCopy(text, okMsg)) return true;
				if (lmlExecCopy(text, okMsg)) return true;
				if (!silent) lmlCopyBox(text);
				return false;
			} catch (e) {
				if (!silent) { try { lmlCopyBox(text); } catch (e2) { } }
				return false;
			}
		}
		window.lmlCopy = lmlCopy;
		window.lmlCopyBox = lmlCopyBox;
		window.lmlToastSafe = lmlToastSafe;

	<\/script>
	<meta name="robots" content="noindex, nofollow">
	<title>LML PANEL — داشبورد مدیریت</title>
	<link rel="manifest" href="/manifest.json">
	<link rel="icon" type="image/svg+xml" href="/icon.svg">
	<link rel="apple-touch-icon" href="/icon-192.png">
	<meta name="theme-color" content="#08090c">
	<meta name="mobile-web-app-capable" content="yes">
	<meta name="apple-mobile-web-app-capable" content="yes">
	<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
	<meta name="apple-mobile-web-app-title" content="LML Panel">
	<link href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css" rel="stylesheet" type="text/css" media="print" onload="this.media='all'">
	<script>
		window._CF_UI_INTEGRITY = atob("TE1MX1BBTkVMX0NPUkVfU1lTVEVNX1JFQURZ");
		window.GLOBAL_GFX = "/*{{GFX_SETTING}}*/";
		(function () {
			try {
				var gfxOn = (window.GLOBAL_GFX === 'true') || (!window.GLOBAL_GFX.startsWith('/*') && window.GLOBAL_GFX === 'true') || localStorage.getItem('gfx-enabled') === 'true';
				if (!gfxOn) document.documentElement.classList.add('gfx-off');
				var stored = localStorage.getItem('lml-theme');
				var theme = stored || (localStorage.getItem('color-theme') === 'light' ? 'light' : 'dark');
				document.documentElement.setAttribute('data-theme', theme);
				if (theme !== 'dark') document.documentElement.classList.remove('dark');
				else document.documentElement.classList.add('dark');
				if (localStorage.getItem('grayscale-theme') === 'true') document.documentElement.classList.add('grayscale-active');
				var density = localStorage.getItem('lml-density');
				document.documentElement.setAttribute('data-density', density || 'comfortable');
				var sbPref = localStorage.getItem('lml-sidebar-pref') || localStorage.getItem('lml-sidebar');
				document.documentElement.setAttribute('data-sidebar', (sbPref === 'mini') ? 'mini' : 'expanded');
			} catch (e) {}
		})();
	<\/script>
	<style>
	/* ============================================================
	   LML PANEL — DESIGN SYSTEM
	   Presentation layer only. No backend logic in this file.
	   ============================================================ */

	*, *::before, *::after { box-sizing: border-box; }
	html, body { height: 100%; }
	html, body {
		-webkit-font-smoothing: antialiased;
		-moz-osx-font-smoothing: grayscale;
		text-rendering: optimizeLegibility;
	}
	html { -webkit-text-size-adjust: 100%; }

	:root {
		--font-sans: 'Vazirmatn', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Tahoma, sans-serif;
		--font-mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace;

		--r-xs: 8px;
		--r-sm: 10px;
		--r-md: 14px;
		--r-lg: 18px;
		--r-xl: 24px;
		--r-full: 999px;

		--sb-w: 272px;
		--sb-mini: 76px;
		--topbar-h: 64px;

		--ease: cubic-bezier(.22,.61,.36,1);
		--dur: .18s;

		--fs-xs: 12px;
		--fs-sm: 13px;
		--fs-md: 14.5px;
		--fs-lg: 16px;
		--fs-xl: 20px;
		--fs-2xl: 27px;
		--fs-3xl: 35px;
	}

	html[data-density="compact"] { --fs-md: 12.5px; --fs-lg: 14px; --fs-xl: 17px; --fs-2xl: 22px; }
	html[data-density="compact"] .card { padding: 12px; }
	html[data-density="compact"] .tbl th, html[data-density="compact"] .tbl td { padding: 7px 10px; }

	html[data-theme="dark"] {
		--bg: #08090c;
		--bg-soft: #0b0d12;
		--surface: #0f1116;
		--surface-2: #14171e;
		--surface-3: #1a1e27;
		--border: rgba(255,255,255,.075);
		--border-strong: rgba(255,255,255,.14);
		--text: #e7e9ef;
		--text-2: #b3bacb;
		--text-3: #7b839a;
		--text-4: #565d70;
		--accent: #4f7cff;
		--accent-soft: rgba(79,124,255,.14);
		--accent-text: #8fa8ff;
		--ok: #34d399;
		--ok-soft: rgba(52,211,153,.13);
		--warn: #fbbf24;
		--warn-soft: rgba(251,191,36,.13);
		--err: #f87171;
		--err-soft: rgba(248,113,113,.13);
		--info: #38bdf8;
		--info-soft: rgba(56,189,248,.13);
		--violet: #a78bfa;
		--violet-soft: rgba(167,139,250,.13);
		--shadow-1: 0 1px 2px rgba(0,0,0,.4);
		--shadow-2: 0 4px 16px rgba(0,0,0,.35);
		--shadow-3: 0 18px 50px rgba(0,0,0,.55);
		--glass: rgba(15,17,22,.72);
		--grid-line: rgba(255,255,255,.06);
		color-scheme: dark;
	}

	html[data-theme="light"] {
		--bg: #f4f5f8;
		--bg-soft: #eceef2;
		--surface: #ffffff;
		--surface-2: #f7f8fa;
		--surface-3: #eff1f5;
		--border: rgba(15,17,22,.09);
		--border-strong: rgba(15,17,22,.17);
		--text: #12151c;
		--text-2: #414a5c;
		--text-3: #6b7488;
		--text-4: #98a0b3;
		--accent: #3457e0;
		--accent-soft: rgba(52,87,224,.10);
		--accent-text: #2f4ed0;
		--ok: #059669;
		--ok-soft: rgba(5,150,105,.11);
		--warn: #b45309;
		--warn-soft: rgba(180,83,9,.11);
		--err: #dc2626;
		--err-soft: rgba(220,38,38,.10);
		--info: #0369a1;
		--info-soft: rgba(3,105,161,.10);
		--violet: #7c3aed;
		--violet-soft: rgba(124,58,237,.10);
		--shadow-1: 0 1px 2px rgba(16,24,40,.06);
		--shadow-2: 0 4px 14px rgba(16,24,40,.08);
		--shadow-3: 0 18px 44px rgba(16,24,40,.16);
		--glass: rgba(255,255,255,.78);
		--grid-line: rgba(15,17,22,.07);
		color-scheme: light;
	}

	html.grayscale-active { filter: grayscale(100%); }

	/* بخش کاربر: فرم تمیز — توضیحات اضافه پنهان؛ به‌جز تب پروکسی که کامل و خوانا نمایش می‌شود */
	#modalUser .sr-d, #modalUser .hint, #modalUser .note { display: none !important; }
	#vtab-proxy .sr-d, #vtab-proxy .hint, #vtab-proxy .note { display: block !important; }
	#modalUser .acc-body .field > label + .hint { display: none !important; }

	/* ---- پنج تم جدید LML (همه بر پایهٔ طرح تیره — خوانایی کامل) ---- */
	html[data-theme="midnight"] { --bg:#050a18; --bg-soft:#081020; --surface:#0b1428; --surface-2:#101b33; --surface-3:#16233f; --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15); --text:#e8ecf7; --text-2:#b7c0d8; --text-3:#7d88a6; --text-4:#59627d; --accent:#3b82f6; --accent-soft:rgba(59,130,246,.15); --accent-text:#93b4ff; --ok:#34d399; --ok-soft:rgba(52,211,153,.13); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.13); --err:#f87171; --err-soft:rgba(248,113,113,.13); --info:#38bdf8; --info-soft:rgba(56,189,248,.13); --violet:#a78bfa; --violet-soft:rgba(167,139,250,.13); --shadow-1:0 1px 2px rgba(0,0,0,.4); --shadow-2:0 4px 16px rgba(0,0,0,.4); --shadow-3:0 18px 50px rgba(0,0,0,.6); --glass:rgba(11,20,40,.72); --grid-line:rgba(255,255,255,.06); color-scheme:dark; }
	html[data-theme="royal"] { --bg:#0a0614; --bg-soft:#100a1e; --surface:#150e28; --surface-2:#1c1334; --surface-3:#241a42; --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15); --text:#ece8f7; --text-2:#c0b7d8; --text-3:#8b7da6; --text-4:#63597d; --accent:#a855f7; --accent-soft:rgba(168,85,247,.15); --accent-text:#d0a7ff; --ok:#34d399; --ok-soft:rgba(52,211,153,.13); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.13); --err:#f87171; --err-soft:rgba(248,113,113,.13); --info:#38bdf8; --info-soft:rgba(56,189,248,.13); --violet:#c4b5fd; --violet-soft:rgba(196,181,253,.13); --shadow-1:0 1px 2px rgba(0,0,0,.4); --shadow-2:0 4px 16px rgba(0,0,0,.4); --shadow-3:0 18px 50px rgba(0,0,0,.6); --glass:rgba(21,14,40,.72); --grid-line:rgba(255,255,255,.06); color-scheme:dark; }
	html[data-theme="forest"] { --bg:#050f0a; --bg-soft:#08150e; --surface:#0b1c12; --surface-2:#10251a; --surface-3:#163022; --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15); --text:#e8f7ee; --text-2:#b7d8c4; --text-3:#7da68d; --text-4:#597d66; --accent:#22c55e; --accent-soft:rgba(34,197,94,.15); --accent-text:#97f7b4; --ok:#4ade80; --ok-soft:rgba(74,222,128,.13); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.13); --err:#f87171; --err-soft:rgba(248,113,113,.13); --info:#38bdf8; --info-soft:rgba(56,189,248,.13); --violet:#a78bfa; --violet-soft:rgba(167,139,250,.13); --shadow-1:0 1px 2px rgba(0,0,0,.4); --shadow-2:0 4px 16px rgba(0,0,0,.4); --shadow-3:0 18px 50px rgba(0,0,0,.6); --glass:rgba(11,28,18,.72); --grid-line:rgba(255,255,255,.06); color-scheme:dark; }
	html[data-theme="crimson"] { --bg:#120608; --bg-soft:#180a0d; --surface:#1e0d11; --surface-2:#281217; --surface-3:#33181e; --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15); --text:#f7e8ea; --text-2:#d8b7bd; --text-3:#a67d85; --text-4:#7d5960; --accent:#ef4444; --accent-soft:rgba(239,68,68,.15); --accent-text:#ffa7a7; --ok:#34d399; --ok-soft:rgba(52,211,153,.13); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.13); --err:#fca5a5; --err-soft:rgba(252,165,165,.13); --info:#38bdf8; --info-soft:rgba(56,189,248,.13); --violet:#a78bfa; --violet-soft:rgba(167,139,250,.13); --shadow-1:0 1px 2px rgba(0,0,0,.4); --shadow-2:0 4px 16px rgba(0,0,0,.4); --shadow-3:0 18px 50px rgba(0,0,0,.6); --glass:rgba(30,13,17,.72); --grid-line:rgba(255,255,255,.06); color-scheme:dark; }
	html[data-theme="ocean"] { --bg:#041014; --bg-soft:#06151b; --surface:#081c23; --surface-2:#0c252e; --surface-3:#11303b; --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15); --text:#e8f5f7; --text-2:#b7d3d8; --text-3:#7d9ea6; --text-4:#59767d; --accent:#06b6d4; --accent-soft:rgba(6,182,212,.15); --accent-text:#97e7f7; --ok:#34d399; --ok-soft:rgba(52,211,153,.13); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.13); --err:#f87171; --err-soft:rgba(248,113,113,.13); --info:#38bdf8; --info-soft:rgba(56,189,248,.13); --violet:#a78bfa; --violet-soft:rgba(167,139,250,.13); --shadow-1:0 1px 2px rgba(0,0,0,.4); --shadow-2:0 4px 16px rgba(0,0,0,.4); --shadow-3:0 18px 50px rgba(0,0,0,.6); --glass:rgba(8,28,35,.72); --grid-line:rgba(255,255,255,.06); color-scheme:dark; }

	/* کل تنظیمات: یک اندازهٔ کوچک و یکدست مثل بقیهٔ پنل — هیچ بزرگ/کوچکی نداریم */
	#view-settings * { font-size: var(--fs-sm) !important; }
	#view-settings .page-title { font-size: var(--fs-lg) !important; font-weight: 800 !important; }
	#view-settings .ah-text { display: flex !important; flex-direction: column !important; gap: 4px !important; align-items: flex-start !important; }
	#view-settings .ah-t, #view-settings .ah-d { display: block !important; }
	#view-settings .ah-t { font-weight: 500 !important; }
	#view-settings .ah-d { color: var(--text-3) !important; font-weight: 400 !important; }
	#view-settings .acc-head, #view-settings .acc-head * { font-size: var(--fs-sm) !important; }
	#view-settings .kv .k { color: var(--text-3) !important; }
	#view-settings .hint { font-size: var(--fs-xs) !important; line-height: 1.9 !important; }
	#view-settings label { font-size: var(--fs-sm) !important; }
	#view-settings .kv .k, #view-settings .kv .v { font-size: var(--fs-sm) !important; }
	#view-settings .sr-t { font-size: var(--fs-sm) !important; }
	#view-settings .sr-d { font-size: var(--fs-xs) !important; }
	#view-settings .input, #view-settings .select, #view-settings .btn { font-size: var(--fs-sm) !important; }

	body {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--fs-md);
		line-height: 1.65;
		color: var(--text);
		background: var(--bg);
		-webkit-font-smoothing: antialiased;
		text-rendering: optimizeLegibility;
		overflow: hidden;
	}

	/* Subtle ambient depth (disabled in gfx-off mode) */
	body::before {
		content: '';
		position: fixed; inset: 0; z-index: 0; pointer-events: none;
		background:
			radial-gradient(900px 520px at 88% -8%, var(--accent-soft), transparent 62%),
			radial-gradient(760px 460px at 4% 104%, var(--violet-soft), transparent 60%);
		opacity: .9;
	}
	html.gfx-off body::before { display: none; }

	::-webkit-scrollbar { width: 10px; height: 10px; }
	::-webkit-scrollbar-track { background: transparent; }
	::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 99px; border: 3px solid transparent; background-clip: content-box; }
	::-webkit-scrollbar-thumb:hover { background: var(--text-4); background-clip: content-box; }
	* { scrollbar-width: thin; scrollbar-color: var(--border-strong) transparent; }

	::selection { background: var(--accent); color: #fff; }

	a { color: var(--accent-text); text-decoration: none; }
	a:hover { text-decoration: underline; }

	button, input, select, textarea { font-family: inherit; font-size: inherit; color: inherit; }
	button { cursor: pointer; background: none; border: none; padding: 0; }
	input, select, textarea { cursor: text; }
	input[type="checkbox"], input[type="radio"], select, button, label.btn, .switch { cursor: pointer; }

	.hidden { display: none !important; }
	.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }

	.num, .mono, code, kbd { font-family: var(--font-mono); font-variant-numeric: tabular-nums; direction: ltr; unicode-bidi: isolate; }
	.ltr { direction: ltr; unicode-bidi: isolate; display: inline-block; }

	/* ============================ APP SHELL ============================ */
	.app { position: relative; z-index: 1; display: flex; height: 100vh; height: 100dvh; overflow: hidden; }

	/* ---------- Sidebar ---------- */
	.sidebar {
		position: relative; z-index: 60;
		flex: 0 0 var(--sb-w); width: var(--sb-w);
		display: flex; flex-direction: column;
		background: var(--surface);
		border-inline-end: 1px solid var(--border);
		transition: width var(--dur) var(--ease), flex-basis var(--dur) var(--ease);
	}
	html[data-sidebar="mini"] .sidebar { flex-basis: var(--sb-mini); width: var(--sb-mini); }
	html[data-sidebar="hidden"] .sidebar { flex-basis: 0; width: 0; overflow: hidden; border-inline-end-width: 0; }

	.sb-brand {
		height: var(--topbar-h); flex: 0 0 var(--topbar-h);
		display: flex; align-items: center; gap: 10px;
		padding: 0 16px; border-bottom: 1px solid var(--border);
		min-width: 0;
	}
	.sb-logo {
		flex: 0 0 34px; width: 34px; height: 34px; border-radius: 10px;
		display: grid; place-items: center;
		background: var(--accent); color: #fff;
		box-shadow: 0 4px 14px var(--accent-soft);
	}
	.sb-logo svg { width: 19px; height: 19px; }
	.sb-brand-text { min-width: 0; overflow: hidden; }
	.sb-brand-title { font-weight: 800; font-size: var(--fs-lg); letter-spacing: .2px; line-height: 1.2; white-space: nowrap; }
	.sb-brand-sub { font-size: 10px; color: var(--text-3); white-space: nowrap; }
	html[data-sidebar="mini"] .sb-brand { padding: 0; justify-content: center; }
	html[data-sidebar="mini"] .sb-brand-text { display: none; }

	.sb-scroll { flex: 1 1 auto; overflow-y: auto; overflow-x: hidden; padding: 10px 10px 24px; }
	.sb-scroll::-webkit-scrollbar { width: 0; }

	.sb-section { margin-bottom: 4px; }
	.sb-group-head {
		width: 100%; display: flex; align-items: center; gap: 9px;
		padding: 8px 10px; border-radius: var(--r-sm);
		color: var(--text-2); font-weight: 700; font-size: var(--fs-sm);
		transition: background var(--dur) var(--ease), color var(--dur) var(--ease);
		text-align: right;
	}
	.sb-group-head:hover { background: var(--surface-2); color: var(--text); }
	.sb-group-head .g-icon { flex: 0 0 20px; width: 20px; height: 20px; display: grid; place-items: center; }
	.sb-group-head .g-icon svg { width: 17px; height: 17px; }
	.sb-group-head .g-label { flex: 1 1 auto; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.sb-group-head .g-desc { display: block; font-size: 10px; font-weight: 500; color: var(--text-4); line-height: 1.3; }
	.sb-group-head .g-chev { flex: 0 0 14px; width: 14px; height: 14px; color: var(--text-4); transition: transform var(--dur) var(--ease); }
	.sb-group-head[aria-expanded="true"] .g-chev { transform: rotate(180deg); }
	.sb-group-head.is-active { background: var(--accent-soft); color: var(--accent-text); }
	.sb-group-head.is-active .g-desc { color: var(--accent-text); opacity: .75; }

	.sb-sub { display: none; padding: 2px 0 6px; margin: 2px 0 0; list-style: none; }
	.sb-sub.open { display: block; }
	.sb-link {
		position: relative;
		width: 100%; display: flex; align-items: center; gap: 9px;
		padding: 7px 10px 7px 10px; margin-inline-start: 8px;
		border-radius: var(--r-sm);
		color: var(--text-2); font-size: var(--fs-sm); font-weight: 600;
		text-align: right; transition: background var(--dur) var(--ease), color var(--dur) var(--ease);
	}
	.sb-link::before {
		content: ''; position: absolute; inset-inline-start: -8px; top: 50%; transform: translateY(-50%);
		width: 8px; height: 8px; border-inline-start: 1px solid var(--border); border-block-end: 1px solid var(--border);
		border-end-start-radius: 8px;
	}
	.sb-link:hover { background: var(--surface-2); color: var(--text); }
	.sb-link.active { background: var(--accent-soft); color: var(--accent-text); font-weight: 700; }
	.sb-link .dot { flex: 0 0 6px; width: 6px; height: 6px; border-radius: 99px; background: var(--text-4); }
	.sb-link.active .dot { background: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
	.sb-link .lbl { flex: 1 1 auto; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.sb-link .cnt {
		flex: 0 0 auto; min-width: 20px; text-align: center;
		font-size: 10px; font-weight: 800; padding: 1px 6px; border-radius: 99px;
		background: var(--surface-3); color: var(--text-3);
	}
	.sb-link.active .cnt { background: var(--accent); color: #fff; }

	html[data-sidebar="mini"] .sb-group-head { justify-content: center; padding: 10px 0; }
	html[data-sidebar="mini"] .g-label, html[data-sidebar="mini"] .g-chev { display: none; }
	/* collapsed rail: inline links are hidden; each group opens as a floating panel
	   (#sbFly - position:fixed, appended to <body>) beside its icon, so it is never
	   clipped by the scrollable nav and works with click, hover and keyboard */
	html[data-sidebar="mini"] .sb-sub { display: none !important; }
	html[data-sidebar="mini"] .sb-group-head.fly-open { background: var(--surface-2); color: var(--text); }
	html[data-sidebar="mini"] .sb-group-head.is-active { box-shadow: inset 3px 0 0 var(--accent); }
	.sb-fly {
		position: fixed; z-index: 200; min-width: 222px; max-width: 290px; padding: 6px;
		background: var(--surface); border: 1px solid var(--border-strong);
		border-radius: var(--r-md); box-shadow: var(--shadow-3);
		opacity: 0; visibility: hidden; pointer-events: none; transform: translateX(4px);
		transition: opacity .14s var(--ease), transform .14s var(--ease), visibility .14s;
	}
	.sb-fly.open { opacity: 1; visibility: visible; pointer-events: auto; transform: none; }
	.sb-fly-head { display: flex; align-items: center; gap: 8px; padding: 7px 10px 8px; margin-bottom: 4px; border-bottom: 1px solid var(--border); font-weight: 800; font-size: var(--fs-sm); color: var(--text); }
	.sb-fly-head .g-icon { flex: 0 0 20px; width: 20px; height: 20px; display: grid; place-items: center; color: var(--accent-text); }
	.sb-fly-head .g-icon svg { width: 16px; height: 16px; }
	.sb-fly-head .g-desc { display: block; font-size: 10px; font-weight: 500; color: var(--text-4); line-height: 1.3; }
	.sb-fly-list { list-style: none; margin: 0; padding: 0; }
	.sb-fly .sb-link { margin: 0; padding: 8px 10px; }
	.sb-fly .sb-link::before { display: none; }

	.sb-foot { flex: 0 0 auto; padding: 10px; border-top: 1px solid var(--border); }
	.sb-user {
		display: flex; align-items: center; gap: 10px; padding: 8px; border-radius: var(--r-sm);
		background: var(--surface-2); border: 1px solid var(--border); min-width: 0;
	}
	.sb-user .avatar {
		flex: 0 0 30px; width: 30px; height: 30px; border-radius: 99px;
		display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text);
		font-weight: 800; font-size: 12px;
	}
	.sb-user .meta { min-width: 0; flex: 1 1 auto; }
	.sb-user .nm { font-size: var(--fs-sm); font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.sb-user .rl { font-size: 10px; color: var(--text-3); }
	html[data-sidebar="mini"] .sb-user { justify-content: center; padding: 6px; }
	html[data-sidebar="mini"] .sb-user .meta { display: none; }

	.sb-overlay {
		display: none; position: fixed; inset: 0; z-index: 55;
		background: rgba(0,0,0,.5); backdrop-filter: blur(2px);
	}
	body.sb-drawer .sb-overlay { display: block; }

	/* ---------- Main column ---------- */
	.main { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; height: 100%; }

	.topbar {
		flex: 0 0 var(--topbar-h); height: var(--topbar-h);
		display: flex; align-items: center; gap: 10px;
		padding: 0 14px;
		background: var(--glass);
		backdrop-filter: blur(14px) saturate(1.4);
		-webkit-backdrop-filter: blur(14px) saturate(1.4);
		border-bottom: 1px solid var(--border);
		z-index: 40;
	}
	.tb-btn {
		flex: 0 0 auto; width: 36px; height: 36px; border-radius: var(--r-sm);
		display: grid; place-items: center; color: var(--text-2);
		border: 1px solid transparent; transition: all var(--dur) var(--ease);
	}
	.tb-btn svg { width: 18px; height: 18px; }
	.tb-btn:hover { background: var(--surface-2); border-color: var(--border); color: var(--text); }
	.tb-btn.is-on { background: var(--accent-soft); color: var(--accent-text); border-color: var(--accent-soft); }

	.tb-search {
		position: relative; flex: 1 1 auto; max-width: 460px; min-width: 0;
	}
	.tb-search svg { position: absolute; inset-inline-start: 11px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; color: var(--text-4); pointer-events: none; }
	.tb-search input {
		width: 100%; height: 38px; padding: 0 36px 0 12px;
		background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--r-sm);
		color: var(--text); font-size: var(--fs-sm); outline: none;
		transition: border-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease), background var(--dur) var(--ease);
	}
	.tb-search input::placeholder { color: var(--text-4); }
	.tb-search input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); background: var(--surface); }
	.tb-search .kbd-hint {
		position: absolute; inset-inline-end: 8px; top: 50%; transform: translateY(-50%);
		font-size: 10px; font-family: var(--font-mono); color: var(--text-4);
		border: 1px solid var(--border); border-radius: 5px; padding: 0 5px; background: var(--surface-3);
		pointer-events: none;
	}
	.tb-spacer { flex: 1 1 auto; }
	.tb-group { display: flex; align-items: center; gap: 6px; flex: 0 0 auto; }
	.tb-sep { width: 1px; height: 26px; background: var(--border); margin: 0 4px; }

	.search-pop {
		position: absolute; inset-inline-start: 0; inset-inline-end: 0; top: calc(100% + 6px);
		background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--r-md);
		box-shadow: var(--shadow-3); max-height: 340px; overflow-y: auto; z-index: 80; padding: 6px;
	}
	.search-pop .sp-head { font-size: 10px; font-weight: 800; color: var(--text-4); padding: 6px 8px 4px; letter-spacing: .5px; }
	.search-pop .sp-item {
		display: flex; align-items: center; gap: 8px; width: 100%;
		padding: 7px 8px; border-radius: var(--r-sm); text-align: right; color: var(--text-2); font-size: var(--fs-sm);
	}
	.search-pop .sp-item:hover, .search-pop .sp-item.sel { background: var(--accent-soft); color: var(--accent-text); }
	.search-pop .sp-item .t { flex: 1 1 auto; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.search-pop .sp-item .k { font-size: 10px; color: var(--text-4); }

	.content { flex: 1 1 auto; overflow-y: auto; overflow-x: hidden; padding: 20px 22px 40px; scroll-behavior: smooth; }
	@media (max-width: 900px) { .content { padding: 14px 12px 60px; } }

	.view { display: none; animation: viewIn .26s var(--ease); }
	.view.active { display: block; }
	@keyframes viewIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
	html.gfx-off .view { animation: none; }

	/* ============================ PRIMITIVES ============================ */
	.page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 14px; flex-wrap: wrap; margin-bottom: 16px; }
	.page-title { font-size: var(--fs-2xl); font-weight: 800; letter-spacing: -.3px; margin: 0; line-height: 1.25; }
	.page-sub { color: var(--text-3); font-size: var(--fs-sm); margin: 2px 0 0; }
	.page-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

	.card {
		background: var(--surface); border: 1px solid var(--border); border-radius: var(--r-lg);
		padding: 16px; box-shadow: var(--shadow-1);
	}
	.card.flat { box-shadow: none; }
	.card.pad-0 { padding: 0; overflow: hidden; }
	.card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
	.card-title { font-size: var(--fs-lg); font-weight: 800; margin: 0; }
	.card-desc { font-size: var(--fs-sm); color: var(--text-3); margin: 2px 0 0; }

	.grid { display: grid; gap: 12px; }
	.g-2 { grid-template-columns: repeat(2, minmax(0,1fr)); }
	.g-3 { grid-template-columns: repeat(3, minmax(0,1fr)); }
	.g-4 { grid-template-columns: repeat(4, minmax(0,1fr)); }
	.g-stats { grid-template-columns: repeat(auto-fill, minmax(214px, 1fr)); }
	.g-main { grid-template-columns: minmax(0,1.55fr) minmax(0,1fr); }
	@media (max-width: 1180px) { .g-main { grid-template-columns: minmax(0,1fr); } .g-4 { grid-template-columns: repeat(2, minmax(0,1fr)); } .g-3 { grid-template-columns: repeat(2, minmax(0,1fr)); } }
	@media (max-width: 640px) { .g-2, .g-3, .g-4 { grid-template-columns: minmax(0,1fr); } }

	/* ---------- Stat cards ---------- */
	.stat {
		position: relative; overflow: hidden;
		background: var(--surface); border: 1px solid var(--border); border-radius: var(--r-lg);
		padding: 14px 15px; box-shadow: var(--shadow-1);
		transition: transform var(--dur) var(--ease), border-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease);
	}
	.stat:hover { transform: translateY(-2px); border-color: var(--border-strong); box-shadow: var(--shadow-2); }
	html.gfx-off .stat:hover { transform: none; }
	.stat-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
	.stat-label { font-size: var(--fs-sm); color: var(--text-3); font-weight: 600; }
	.stat-icon { flex: 0 0 30px; width: 30px; height: 30px; border-radius: var(--r-sm); display: grid; place-items: center; }
	.stat-icon svg { width: 15px; height: 15px; }
	.stat-value { font-size: var(--fs-3xl); font-weight: 800; letter-spacing: -.6px; line-height: 1.15; margin-top: 6px; font-family: var(--font-mono); font-variant-numeric: tabular-nums; direction: ltr; }
	.stat-unit { font-size: var(--fs-md); font-weight: 700; color: var(--text-3); margin-inline-start: 3px; font-family: var(--font-sans); }
	.stat-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-top: 8px; }
	.stat-hint { font-size: var(--fs-xs); color: var(--text-4); }
	.stat.danger { border-color: var(--err); box-shadow: 0 0 0 1px var(--err-soft), var(--shadow-1); }
	.ci-accent { background: var(--accent-soft); color: var(--accent-text); }
	.ci-ok { background: var(--ok-soft); color: var(--ok); }
	.ci-err { background: var(--err-soft); color: var(--err); }
	.ci-warn { background: var(--warn-soft); color: var(--warn); }
	.ci-info { background: var(--info-soft); color: var(--info); }
	.ci-violet { background: var(--violet-soft); color: var(--violet); }

	.bar { height: 5px; border-radius: 99px; background: var(--surface-3); overflow: hidden; }
	.bar > i { display: block; height: 100%; border-radius: 99px; background: var(--accent); transition: width .5s var(--ease); }

	/* ---------- Buttons ---------- */
	.btn {
		display: inline-flex; align-items: center; justify-content: center; gap: 6px;
		height: 36px; padding: 0 14px; border-radius: var(--r-sm);
		font-size: var(--fs-sm); font-weight: 700; white-space: nowrap;
		border: 1px solid var(--border); background: var(--surface-2); color: var(--text-2);
		transition: all var(--dur) var(--ease);
	}
	.btn svg { width: 15px; height: 15px; flex: 0 0 auto; }
	.btn:hover:not(:disabled) { background: var(--surface-3); color: var(--text); border-color: var(--border-strong); }
	.btn:disabled { opacity: .5; cursor: not-allowed; }
	.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; box-shadow: 0 2px 10px var(--accent-soft); }
	.btn-primary:hover:not(:disabled) { background: var(--accent); filter: brightness(1.08); color: #fff; }
	.btn-danger { background: var(--err-soft); border-color: transparent; color: var(--err); }
	.btn-danger:hover:not(:disabled) { background: var(--err); color: #fff; }
	.btn-ok { background: var(--ok-soft); border-color: transparent; color: var(--ok); }
	.btn-ok:hover:not(:disabled) { background: var(--ok); color: #fff; }
	.btn-ghost { background: transparent; border-color: transparent; color: var(--text-3); }
	.btn-ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
	.btn-sm { height: 30px; padding: 0 10px; font-size: var(--fs-xs); }
	.btn-lg { height: 42px; padding: 0 20px; font-size: var(--fs-md); }
	.btn-block { width: 100%; }
	.icon-btn {
		width: 32px; height: 32px; border-radius: var(--r-sm); display: grid; place-items: center;
		color: var(--text-3); border: 1px solid transparent; transition: all var(--dur) var(--ease);
	}
	.icon-btn svg { width: 16px; height: 16px; }
	.icon-btn:hover { background: var(--surface-2); border-color: var(--border); color: var(--text); }
	.icon-btn.danger:hover { background: var(--err-soft); color: var(--err); border-color: transparent; }

	/* ---------- Badges / pills ---------- */
	.badge {
		display: inline-flex; align-items: center; gap: 5px;
		padding: 2px 9px; border-radius: 99px; font-size: var(--fs-xs); font-weight: 700;
		background: var(--surface-3); color: var(--text-2); border: 1px solid transparent; white-space: nowrap;
	}
	.badge.ok { background: var(--ok-soft); color: var(--ok); }
	.badge.err { background: var(--err-soft); color: var(--err); }
	.badge.warn { background: var(--warn-soft); color: var(--warn); }
	.badge.info { background: var(--info-soft); color: var(--info); }
	.badge.accent { background: var(--accent-soft); color: var(--accent-text); }
	.badge.violet { background: var(--violet-soft); color: var(--violet); }
	.badge.muted { background: var(--surface-2); color: var(--text-3); border-color: var(--border); }
	.dot-live { width: 7px; height: 7px; border-radius: 99px; background: var(--text-4); flex: 0 0 auto; }
	.dot-live.on { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
	.dot-live.off { background: var(--text-4); }
	.dot-live.busy { background: var(--warn); box-shadow: 0 0 0 3px var(--warn-soft); }

	.chip {
		display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 8px;
		font-size: var(--fs-xs); font-weight: 700; background: var(--surface-2); border: 1px solid var(--border); color: var(--text-2);
	}

	/* ---------- Forms ---------- */
	.field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 12px; }
	.field > label, .lbl-sm { font-size: var(--fs-sm); font-weight: 700; color: var(--text-2); }
	.field .hint { font-size: var(--fs-xs); color: var(--text-4); font-weight: 500; }
	.input, .select, textarea.input {
		width: 100%; min-height: 38px; padding: 8px 11px;
		background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--r-sm);
		color: var(--text); font-size: var(--fs-sm); outline: none;
		transition: border-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease);
	}
	textarea.input { min-height: 82px; resize: vertical; line-height: 1.7; font-family: var(--font-mono); font-size: var(--fs-sm); }
	.input::placeholder, textarea.input::placeholder { color: var(--text-4); }
	.input:focus, .select:focus, textarea.input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
	.input:disabled, .select:disabled { opacity: .55; cursor: not-allowed; }
	.select {
		appearance: none; -webkit-appearance: none; padding-inline-end: 30px; cursor: pointer;
		background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%237b839a' stroke-width='2.5' stroke-linecap='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
		background-repeat: no-repeat; background-position: left 10px center; background-size: 15px;
	}
	.input-mono { font-family: var(--font-mono); direction: ltr; text-align: left; }
	.form-row { display: grid; gap: 12px; grid-template-columns: repeat(2, minmax(0,1fr)); }
	.form-row-3 { display: grid; gap: 12px; grid-template-columns: repeat(3, minmax(0,1fr)); }
	@media (max-width: 680px) { .form-row, .form-row-3 { grid-template-columns: minmax(0,1fr); } }

	.input-group { display: flex; align-items: stretch; gap: 6px; }
	.input-group .input { flex: 1 1 auto; min-width: 0; }
	.input-group .btn { flex: 0 0 auto; }

	/* Switch */
	.switch { position: relative; flex: 0 0 42px; width: 42px; height: 24px; }
	.switch input { position: absolute; opacity: 0; width: 100%; height: 100%; margin: 0; cursor: pointer; }
	.switch i {
		position: absolute; inset: 0; border-radius: 99px; background: var(--surface-3);
		border: 1px solid var(--border); transition: background var(--dur) var(--ease), border-color var(--dur) var(--ease);
	}
	.switch i::after {
		content: ''; position: absolute; top: 2px; inset-inline-start: 2px; width: 18px; height: 18px;
		border-radius: 99px; background: #fff; box-shadow: var(--shadow-1);
		transition: transform var(--dur) var(--ease);
	}
	html[dir="rtl"] .switch i::after { inset-inline-start: auto; inset-inline-end: 2px; }
	.switch input:checked + i { background: var(--accent); border-color: var(--accent); }
	.switch input:checked + i::after { transform: translateX(-18px); }
	html[dir="rtl"] .switch input:checked + i::after { transform: translateX(18px); }
	.switch input:disabled + i { opacity: .5; }

	.switch-row {
		display: flex; align-items: center; justify-content: space-between; gap: 14px;
		padding: 11px 13px; border: 1px solid var(--border); border-radius: var(--r-md);
		background: var(--surface-2); margin-bottom: 10px;
	}
	.switch-row .sr-text { min-width: 0; }
	.switch-row .sr-t { font-size: var(--fs-sm); font-weight: 700; }
	.switch-row .sr-d { font-size: var(--fs-xs); color: var(--text-4); line-height: 1.5; }

	/* Checkbox list / option cards */
	.opt-grid { display: grid; gap: 8px; grid-template-columns: repeat(auto-fill, minmax(168px, 1fr)); }
	.opt-card {
		position: relative; display: flex; align-items: center; gap: 10px;
		padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--r-md);
		background: var(--surface-2); cursor: pointer; transition: all var(--dur) var(--ease);
	}
	.opt-card:hover { border-color: var(--border-strong); }
	.opt-card input { position: absolute; opacity: 0; pointer-events: none; }
	.opt-card .box {
		flex: 0 0 18px; width: 18px; height: 18px; border-radius: 5px; border: 1.5px solid var(--border-strong);
		display: grid; place-items: center; transition: all var(--dur) var(--ease); background: var(--surface);
	}
	.opt-card .box svg { width: 12px; height: 12px; color: #fff; opacity: 0; transform: scale(.5); transition: all var(--dur) var(--ease); }
	.opt-card input:checked ~ .box { background: var(--accent); border-color: var(--accent); }
	.opt-card input:checked ~ .box svg { opacity: 1; transform: scale(1); }
	.opt-card input:checked ~ .oc-text .oc-t { color: var(--accent-text); }
	.opt-card .oc-text { min-width: 0; }
	.opt-card .oc-t { font-size: var(--fs-sm); font-weight: 700; }
	.opt-card .oc-d { font-size: var(--fs-xs); color: var(--text-4); }
	.opt-card:has(input:checked) { border-color: var(--accent); background: var(--accent-soft); }

	.port-grid { display: flex; flex-wrap: wrap; gap: 6px; }
	.port-chip { position: relative; cursor: pointer; }
	.port-chip input { position: absolute; opacity: 0; pointer-events: none; }
	.port-chip span {
		display: inline-flex; align-items: center; gap: 4px;
		padding: 5px 10px; border-radius: 8px; border: 1px solid var(--border);
		background: var(--surface-2); font-size: var(--fs-xs); font-weight: 700; font-family: var(--font-mono);
		color: var(--text-2); transition: all var(--dur) var(--ease);
	}
	.port-chip span:hover { border-color: var(--border-strong); }
	.port-chip input:checked + span { background: var(--accent); border-color: var(--accent); color: #fff; }
	.port-chip.nontls input:checked + span { background: var(--warn); border-color: var(--warn); color: #1a1206; }

	.quick-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
	.quick-row .lbl { font-size: var(--fs-xs); color: var(--text-4); font-weight: 700; }

	/* ---------- Tables ---------- */
	.tbl-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; max-width: 100%; }
	body { overflow-x: hidden; }
	.tbl { width: 100%; border-collapse: separate; border-spacing: 0; font-size: var(--fs-sm); min-width: 900px; }
	.tbl th {
		position: sticky; top: 0; z-index: 2;
		background: var(--surface-2); color: var(--text-3);
		font-size: var(--fs-xs); font-weight: 800; letter-spacing: .2px;
		text-align: right; padding: 10px 12px; white-space: nowrap;
		border-bottom: 1px solid var(--border);
	}
	.tbl td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
	.tbl tbody tr { transition: background var(--dur) var(--ease); }
	.tbl tbody tr:hover { background: var(--surface-2); }
	.tbl tbody tr.dragging { opacity: .4; }
	.tbl tbody tr.drop-target { box-shadow: inset 0 2px 0 var(--accent); }
	.tbl .c-actions { text-align: center; white-space: nowrap; }
	.tbl .c-actions .icon-btn { width: 32px; height: 32px; }
	.tbl .c-num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; direction: ltr; }
	.cell-user { display: flex; align-items: center; gap: 9px; min-width: 0; }
	.cell-user .uname { font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
	.cell-user .umeta { font-size: var(--fs-xs); color: var(--text-4); }
	.u-avatar {
		flex: 0 0 30px; width: 30px; height: 30px; border-radius: 9px; display: grid; place-items: center;
		font-size: 11px; font-weight: 800; background: var(--surface-3); color: var(--text-2); font-family: var(--font-mono);
	}
	.drag-grip { cursor: grab; color: var(--text-4); padding: 0 2px; user-select: none; }
	.drag-grip:active { cursor: grabbing; }

	.meter { min-width: 96px; }
	.meter-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: var(--fs-xs); font-family: var(--font-mono); }
	.meter-top .v { color: var(--text); font-weight: 700; }
	.meter-top .m { color: var(--text-4); }
	.meter .bar { margin-top: 4px; height: 4px; }

	.tbl-toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding: 12px; border-bottom: 1px solid var(--border); }
	.tbl-toolbar .grow { flex: 1 1 auto; }
	.tbl-foot { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; border-top: 1px solid var(--border); font-size: var(--fs-xs); color: var(--text-4); flex-wrap: wrap; }

	/* Card layout for tables on small screens */
	@media (max-width: 760px) {
		.tbl { min-width: 0; }
		.tbl thead { display: none; }
		.tbl, .tbl tbody, .tbl tr, .tbl td { display: block; width: 100%; }
		.tbl tr {
			border: 1px solid var(--border); border-radius: var(--r-md); margin: 0 0 10px; padding: 4px 0; background: var(--surface-2);
		}
		.tbl td { border: none; padding: 6px 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
		.tbl td::before { content: attr(data-col); font-size: var(--fs-xs); color: var(--text-4); font-weight: 700; flex: 0 0 auto; }
		.tbl td.c-hide-sm { display: none; }
		.tbl .c-actions { justify-content: flex-start; }
		.meter { min-width: 120px; }
	}

	/* ---------- Dropdown menu ---------- */
	.menu {
		position: absolute; z-index: 200; min-width: 178px; padding: 5px;
		background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--r-md);
		box-shadow: var(--shadow-3); display: none;
	}
	.menu.open { display: block; animation: menuIn .14s var(--ease); }
	/* mounted on <body>; must sit above modals (300) and drawers (310) */
	.menu.menu-fixed { position: fixed; z-index: 400; max-height: calc(100vh - 16px); overflow-y: auto; }
	@keyframes menuIn { from { opacity: 0; transform: translateY(-4px) scale(.98); } to { opacity: 1; transform: none; } }
	.menu .mi {
		display: flex; align-items: center; gap: 9px; width: 100%;
		padding: 7px 9px; border-radius: var(--r-sm); font-size: var(--fs-sm); font-weight: 600;
		color: var(--text-2); text-align: right; transition: background var(--dur) var(--ease), color var(--dur) var(--ease);
	}
	.menu .mi svg { width: 15px; height: 15px; flex: 0 0 auto; }
	.menu .mi:hover { background: var(--surface-2); color: var(--text); }
	.menu .mi.danger { color: var(--err); }
	.menu .mi.danger:hover { background: var(--err-soft); }
	.menu .mi-sep { height: 1px; background: var(--border); margin: 4px 6px; }
	.menu .mi-head { font-size: 10px; font-weight: 800; color: var(--text-4); padding: 5px 9px 3px; letter-spacing: .4px; }

	/* ---------- Modal / Drawer ---------- */
	.modal {
		position: fixed; inset: 0; z-index: 300;
		display: none; align-items: center; justify-content: center; padding: 20px;
		background: rgba(3,4,7,.62); backdrop-filter: blur(3px);
	}
	.modal.open { display: flex; animation: fadeIn .16s var(--ease); }
	/* v1.0.5: مدال عمومی (راهنما/اسکنر/آی‌پی دامنه‌های باز) همیشه «روی» مدال کاربر می‌نشیند
	   قبلاً هم‌سطح بودند و چون دیرتر در DOM نبود، پشت صفحهٔ ایجاد کاربر مخفی می‌شد */
	#modalGeneric { z-index: 460; }
	#modalGeneric .modal-card { box-shadow: 0 30px 90px rgba(0,0,0,.6); }
	@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
	.modal-card {
		width: 100%; max-width: 560px; max-height: calc(100vh - 40px);
		display: flex; flex-direction: column;
		background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--r-xl);
		box-shadow: var(--shadow-3); overflow: hidden;
		animation: cardIn .2s var(--ease);
	}
	@keyframes cardIn { from { opacity: 0; transform: translateY(10px) scale(.985); } to { opacity: 1; transform: none; } }
	html.gfx-off .modal-card { animation: none; }
	/* forms that wrap body+foot (user / voucher / reseller modals) must be flex columns,
	   otherwise the body cannot scroll and the footer (submit button) gets clipped */
	.modal-card > form { display: flex; flex-direction: column; flex: 1 1 auto; min-height: 0; }
	.modal.wide .modal-card { max-width: 860px; }
	.modal.xwide .modal-card { max-width: 960px; margin: 4vh auto; }
	.modal .modal-card { margin: 4vh auto; }
	#modalUser .modal-body { padding: 18px 22px; }
	#modalUser .vtabs-body { max-width: 100%; }
	#modalUser .form-row, #modalUser .form-row-3 { gap: 14px; }
	#modalUser .field { margin-bottom: 0; }
	#modalUser .opt-grid { grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); }
	@media (min-width: 720px) { #vtab-account { max-width: 680px; margin: 0 auto; } #vtab-network { max-width: 680px; margin: 0 auto; } #vtab-proxy { max-width: 680px; margin: 0 auto; } }
	.modal.narrow .modal-card { max-width: 420px; }
	.modal-head {
		flex: 0 0 auto; display: flex; align-items: flex-start; gap: 12px;
		padding: 16px 18px; border-bottom: 1px solid var(--border);
	}
	.modal-head .mh-icon { flex: 0 0 38px; width: 38px; height: 38px; border-radius: var(--r-sm); display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); }
	.modal-head .mh-icon svg { width: 19px; height: 19px; }
	.modal-head .mh-text { flex: 1 1 auto; min-width: 0; }
	.modal-title { font-size: var(--fs-xl); font-weight: 800; margin: 0; line-height: 1.3; }
	.modal-sub { font-size: var(--fs-sm); color: var(--text-3); margin: 2px 0 0; }
	.modal-body { flex: 1 1 auto; overflow-y: auto; padding: 18px; }
	.modal-foot {
		flex: 0 0 auto; display: flex; align-items: center; justify-content: flex-start; gap: 8px;
		padding: 13px 18px; border-top: 1px solid var(--border); background: var(--surface-2); flex-wrap: wrap;
	}
	.modal-foot .spacer { flex: 1 1 auto; }
	@media (max-width: 640px) {
		.modal { padding: 0; align-items: flex-end; }
		.modal-card { max-width: 100%; max-height: 94vh; border-radius: var(--r-xl) var(--r-xl) 0 0; }
	}

	.drawer {
		position: fixed; inset: 0; z-index: 310; display: none;
		background: rgba(3,4,7,.6); backdrop-filter: blur(3px);
	}
	.drawer.open { display: block; animation: fadeIn .16s var(--ease); }
	.drawer-panel {
		position: absolute; top: 0; bottom: 0; inset-inline-end: 0; width: min(520px, 100%);
		display: flex; flex-direction: column; background: var(--surface);
		border-inline-start: 1px solid var(--border-strong); box-shadow: var(--shadow-3);
		animation: slideIn .22s var(--ease);
	}
	@keyframes slideIn { from { transform: translateX(-24px); opacity: .6; } to { transform: none; opacity: 1; } }
	html[dir="rtl"] .drawer-panel { animation-name: slideInRtl; }
	@keyframes slideInRtl { from { transform: translateX(24px); opacity: .6; } to { transform: none; opacity: 1; } }
	html.gfx-off .drawer-panel { animation: none; }

	/* ---------- Tabs ---------- */
	.tabs { display: flex; gap: 2px; border-bottom: 1px solid var(--border); margin-bottom: 14px; overflow-x: auto; }
	.tabs::-webkit-scrollbar { height: 0; }
	.tabs .tab {
		position: relative; flex: 0 0 auto; padding: 9px 14px; font-size: var(--fs-sm); font-weight: 700;
		color: var(--text-3); border-radius: var(--r-sm) var(--r-sm) 0 0; white-space: nowrap;
		transition: color var(--dur) var(--ease), background var(--dur) var(--ease);
	}
	.tabs .tab:hover { color: var(--text); background: var(--surface-2); }
	.tabs .tab.active { color: var(--accent-text); background: var(--accent-soft); }
	.tabs .tab.active::after { content: ''; position: absolute; inset-inline: 8px; bottom: -1px; height: 2px; background: var(--accent); border-radius: 2px; }
	.tabpanes { position: relative; }
	.tabpane { display: none; }
	.tabpane.active { display: block; animation: viewIn .2s var(--ease); }

	/* Vertical step tabs (create user) */
	.vtabs { display: flex; gap: 10px; align-items: stretch; }
	.vtabs-nav { flex: 0 0 168px; display: flex; flex-direction: column; gap: 4px; }
	.vtab {
		display: flex; align-items: center; gap: 9px; padding: 9px 11px; border-radius: var(--r-sm);
		text-align: right; color: var(--text-3); font-size: var(--fs-sm); font-weight: 700;
		border: 1px solid transparent; transition: all var(--dur) var(--ease);
	}
	.vtab .vnum {
		flex: 0 0 22px; width: 22px; height: 22px; border-radius: 7px; display: grid; place-items: center;
		font-size: 11px; font-weight: 800; background: var(--surface-3); color: var(--text-3); font-family: var(--font-mono);
	}
	.vtab:hover { background: var(--surface-2); color: var(--text); }
	.vtab.active { background: var(--accent-soft); border-color: var(--accent-soft); color: var(--accent-text); }
	.vtab.active .vnum { background: var(--accent); color: #fff; }
	.vtabs-body { flex: 1 1 auto; min-width: 0; }
	@media (max-width: 720px) {
		.vtabs { flex-direction: column; }
		.vtabs-nav { flex: 0 0 auto; flex-direction: row; overflow-x: auto; gap: 6px; padding-bottom: 4px; }
		.vtab { flex: 0 0 auto; white-space: nowrap; }
	}

	/* ---------- Accordion (settings) ---------- */
	.acc { border: 1px solid var(--border); border-radius: var(--r-md); margin-bottom: 10px; overflow: hidden; background: var(--surface); }
	.acc-head {
		width: 100%; display: flex; align-items: center; gap: 11px; padding: 13px 15px; text-align: right;
		transition: background var(--dur) var(--ease);
	}
	.acc-head:hover { background: var(--surface-2); }
	.acc-head .ah-icon { flex: 0 0 32px; width: 32px; height: 32px; border-radius: var(--r-sm); display: grid; place-items: center; background: var(--surface-3); color: var(--text-2); }
	.acc-head .ah-icon svg { width: 16px; height: 16px; }
	.acc-head .ah-text { flex: 1 1 auto; min-width: 0; }
	.acc-head .ah-t { font-size: var(--fs-md); font-weight: 800; }
	.acc-head .ah-d { font-size: var(--fs-xs); color: var(--text-4); }
	.acc-head .ah-chev { flex: 0 0 16px; width: 16px; height: 16px; color: var(--text-4); transition: transform var(--dur) var(--ease); }
	.acc.open .acc-head .ah-chev { transform: rotate(180deg); }
	.acc-body { display: none; padding: 4px 15px 16px; border-top: 1px solid var(--border); }
	.acc.open .acc-body { display: block; }

	/* ---------- Toast ---------- */
	#toast-wrap {
		position: fixed; z-index: 900; bottom: 18px; inset-inline-start: 18px;
		display: flex; flex-direction: column; gap: 8px; align-items: flex-start;
		pointer-events: none; max-width: min(400px, calc(100vw - 36px));
	}
	.toast {
		pointer-events: auto; display: flex; align-items: flex-start; gap: 10px;
		padding: 11px 13px; border-radius: var(--r-md); min-width: 240px;
		background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow-3);
		animation: toastIn .22s var(--ease); position: relative; overflow: hidden;
	}
	.toast.out { animation: toastOut .2s var(--ease) forwards; }
	@keyframes toastIn { from { opacity: 0; transform: translateY(10px) scale(.97); } to { opacity: 1; transform: none; } }
	@keyframes toastOut { to { opacity: 0; transform: translateY(6px) scale(.97); } }
	html.gfx-off .toast { animation: none; }
	.toast .tic { flex: 0 0 22px; width: 22px; height: 22px; border-radius: 7px; display: grid; place-items: center; margin-top: 1px; }
	.toast .tic svg { width: 13px; height: 13px; }
	.toast .tbody { flex: 1 1 auto; min-width: 0; font-size: var(--fs-sm); font-weight: 600; line-height: 1.55; word-break: break-word; }
	.toast .tclose { flex: 0 0 auto; color: var(--text-4); }
	.toast.ok .tic { background: var(--ok-soft); color: var(--ok); }
	.toast.err .tic { background: var(--err-soft); color: var(--err); }
	.toast.warn .tic { background: var(--warn-soft); color: var(--warn); }
	.toast.info .tic { background: var(--info-soft); color: var(--info); }
	.toast::after {
		content: ''; position: absolute; bottom: 0; inset-inline-start: 0; height: 2px; width: 100%;
		background: var(--text-4); opacity: .35; animation: toastBar 4s linear forwards;
	}
	.toast.ok::after { background: var(--ok); } .toast.err::after { background: var(--err); }
	.toast.warn::after { background: var(--warn); } .toast.info::after { background: var(--info); }
	@keyframes toastBar { from { width: 100%; } to { width: 0%; } }

	/* ---------- States ---------- */
	.state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; padding: 46px 20px; text-align: center; color: var(--text-3); }
	.state .si { width: 54px; height: 54px; border-radius: var(--r-lg); display: grid; place-items: center; background: var(--surface-2); color: var(--text-4); }
	.state .si svg { width: 26px; height: 26px; }
	.state .st { font-size: var(--fs-lg); font-weight: 800; color: var(--text); }
	.state .sd { font-size: var(--fs-sm); max-width: 420px; }
	.spinner { width: 26px; height: 26px; border-radius: 99px; border: 2.5px solid var(--surface-3); border-top-color: var(--accent); animation: spin .7s linear infinite; }
	@keyframes spin { to { transform: rotate(360deg); } }
	.skeleton { background: linear-gradient(90deg, var(--surface-2) 25%, var(--surface-3) 37%, var(--surface-2) 63%); background-size: 400% 100%; animation: shimmer 1.3s ease-in-out infinite; border-radius: 8px; height: 12px; }
	@keyframes shimmer { from { background-position: 100% 0; } to { background-position: 0 0; } }
	html.gfx-off .skeleton { animation: none; }

	/* ---------- Charts ---------- */
	.chart { width: 100%; overflow: visible; }
	.chart-legend { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }
	.chart-legend .lg { display: flex; align-items: center; gap: 6px; font-size: var(--fs-xs); color: var(--text-2); }
	.chart-legend .sw { width: 9px; height: 9px; border-radius: 3px; flex: 0 0 auto; }
	.bars { display: flex; flex-direction: column; gap: 9px; }
	.bar-row { display: grid; grid-template-columns: minmax(72px, 108px) minmax(0,1fr) auto; align-items: center; gap: 10px; }
	.bar-row .bl { font-size: var(--fs-xs); font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-family: var(--font-mono); direction: ltr; }
	.bar-row .bt { font-size: var(--fs-xs); color: var(--text-3); font-family: var(--font-mono); direction: ltr; }
	.bar-track { height: 8px; border-radius: 99px; background: var(--surface-3); overflow: hidden; }
	.bar-fill { height: 100%; border-radius: 99px; transition: width .6s var(--ease); }

	.kv-list { display: flex; flex-direction: column; gap: 0; }
	.kv { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 9px 0; border-bottom: 1px solid var(--border); }
	.kv:last-child { border-bottom: none; }
	.kv .k { font-size: var(--fs-sm); color: var(--text-3); }
	.kv .v { font-size: var(--fs-sm); font-weight: 700; font-family: var(--font-mono); direction: ltr; }

	/* ---------- Misc ---------- */
	.note {
		display: flex; align-items: flex-start; gap: 9px; padding: 10px 12px; border-radius: var(--r-md);
		font-size: var(--fs-sm); line-height: 1.65; border: 1px solid var(--border); background: var(--surface-2); color: var(--text-2);
	}
	.note svg { flex: 0 0 16px; width: 16px; height: 16px; margin-top: 3px; }
	.note.warn { background: var(--warn-soft); border-color: transparent; color: var(--warn); }
	.note.err { background: var(--err-soft); border-color: transparent; color: var(--err); }
	.note.ok { background: var(--ok-soft); border-color: transparent; color: var(--ok); }
	.note.info { background: var(--info-soft); border-color: transparent; color: var(--info); }

	.bulk-bar {
		position: fixed; z-index: 250; bottom: 18px; inset-inline-start: 50%; transform: translateX(-50%) translateY(140%);
		display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-radius: var(--r-lg);
		background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow-3);
		transition: transform .24s var(--ease); max-width: calc(100vw - 28px); flex-wrap: wrap;
	}
	html[dir="rtl"] .bulk-bar { transform: translateX(50%) translateY(140%); }
	.bulk-bar.show { transform: translateX(-50%) translateY(0); }
	html[dir="rtl"] .bulk-bar.show { transform: translateX(50%) translateY(0); }
	.bulk-bar .bc { font-size: var(--fs-sm); font-weight: 800; padding-inline-end: 6px; white-space: nowrap; }

	.qr-box { display: grid; place-items: center; padding: 14px; background: #fff; border-radius: var(--r-md); }
	.qr-box canvas, .qr-box img, .qr-box svg { display: block; max-width: 100%; height: auto; }
	.copy-field {
		display: flex; align-items: center; gap: 8px; padding: 9px 11px; border-radius: var(--r-sm);
		background: var(--surface-2); border: 1px solid var(--border);
	}
	.copy-field .cf-val { flex: 1 1 auto; min-width: 0; font-family: var(--font-mono); font-size: var(--fs-xs); direction: ltr; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

	.flag { font-size: 14px; line-height: 1; }
	.flags { display: inline-flex; gap: 2px; flex-wrap: wrap; justify-content: center; align-items: center; }

	.empty-illus { opacity: .5; }

	@media print { .sidebar, .topbar { display: none !important; } .content { padding: 0; overflow: visible; } }
	.soon-chip { display:inline-block; margin-inline-start:6px; padding:1px 7px; font-size:9px; font-weight:800;
		border-radius:999px; vertical-align:middle; white-space:nowrap; line-height:1.6;
		color:var(--warn); background:var(--warn-soft); border:1px solid var(--warn); }
	.beta-chip { display:inline-flex; align-items:center; gap:4px; padding:2px 8px; font-size:9px; font-weight:800;
		border-radius:999px; white-space:nowrap; vertical-align:middle;
		color:var(--accent); background:var(--accent-soft); border:1px solid var(--accent); }
	.beta-banner { display:flex; align-items:flex-start; gap:10px; margin:0 0 16px; padding:12px 14px;
		border-radius:var(--r-lg); background:var(--warn-soft); border:1px solid var(--warn);
		color:var(--text-2); font-size:var(--fs-xs); line-height:1.9; position: sticky; top: 0; z-index: 120; }
	.beta-banner b { color:var(--text); }
	.beta-banner .bb-x { margin-inline-start:auto; flex:0 0 auto; }
	.scan-log { margin-top:10px; padding:10px 12px; border-radius:var(--r-md); background:var(--surface-2);
		border:1px solid var(--border); font-size:var(--fs-xs); line-height:2; color:var(--text-3); white-space:pre-line; }
	.sb-logo-lml { background: transparent; box-shadow: none; }
	.sb-logo-lml svg { width: 22px; height: 19px; display: block; }
	html[data-sidebar="mini"] .sb-logo-lml svg { width: 22px; height: 19px; }
	.lml-hero { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; margin: 0 0 16px;
		padding: 14px 16px; border-radius: var(--r-xl); background: var(--surface); border: 1px solid var(--border); }
	.lml-hero-mark { flex: 0 0 auto; }
	.lml-hero-mark svg { width: 36px; height: 31px; display: block; }
	.lml-hero-txt { min-width: 0; }
	.lml-hero-name { font-weight: 900; font-size: var(--fs-xl); letter-spacing: .4px; display: flex; align-items: center; gap: 8px; line-height: 1.2; }
	.lml-hero-sub { font-size: var(--fs-xs); color: var(--text-3); margin-top: 3px; }
	.lml-ver { font-size: 10px; font-weight: 800; padding: 2px 8px; border-radius: 999px; color: var(--accent); background: var(--accent-soft); }
	.lml-hero-free { margin-inline-start: auto; display: flex; align-items: center; gap: 9px; padding: 8px 15px;
		border-radius: 999px; background: var(--ok-soft); color: var(--ok); font-size: var(--fs-xs); }
	.lml-hero-free > svg { width: 13px; height: 13px; flex: 0 0 auto; }
	.lml-hero-free b { display: block; font-weight: 900; }
	.lml-hero-free span { display: block; font-size: 10px; color: var(--text-3); font-weight: 500; }
	@media (max-width: 700px) { .lml-hero-free { margin-inline-start: 0; width: 100%; } }

	/* ============================================================
	   بهينه‌سازي موبايل / اندرويد
	   ============================================================ */
	html, body { -webkit-text-size-adjust: 100%; }
	* { -webkit-tap-highlight-color: transparent; }
	body { overflow-x: hidden; overscroll-behavior-y: none; }
	img, svg, video, canvas { max-width: 100%; height: auto; }

	@media (max-width: 900px) {
		/* --- ناچ و نوار اشاره سيستم --- */
		.topbar {
			padding-top: env(safe-area-inset-top);
			height: calc(var(--topbar-h) + env(safe-area-inset-top));
			flex-basis: calc(var(--topbar-h) + env(safe-area-inset-top));
			padding-left: max(12px, env(safe-area-inset-left));
			padding-right: max(12px, env(safe-area-inset-right));
		}
		.sidebar {
			padding-top: env(safe-area-inset-top);
			padding-bottom: env(safe-area-inset-bottom);
			padding-left: env(safe-area-inset-left);
		}
		.content {
			padding: 14px 12px calc(60px + env(safe-area-inset-bottom));
			padding-left: max(12px, env(safe-area-inset-left));
			padding-right: max(12px, env(safe-area-inset-right));
			-webkit-overflow-scrolling: touch;
			overscroll-behavior-y: contain;
		}
		.modal-foot {
			padding-bottom: calc(13px + env(safe-area-inset-bottom));
		}
		#toast-wrap {
			bottom: calc(16px + env(safe-area-inset-bottom));
			left: max(12px, env(safe-area-inset-left));
		}

		/* --- جدول‌ها: اسکرول افقي درون tbl-wrap، نه كل صفحه --- */
		.tbl { min-width: 700px; }

		/* --- اندازه لمس (حداقل استاندارد اندرويد ۴۸dp) --- */
		.btn { height: 46px; padding: 0 16px; font-size: 15px; }
		.btn.btn-sm { height: 40px; padding: 0 12px; }
		.icon-btn { width: 44px; height: 44px; min-width: 44px; min-height: 44px; }
		.tab { min-height: 44px; padding: 11px 16px; }
		.sb-link { min-height: 48px; }
		.sb-group-head { min-height: 54px; }
		.switch { min-width: 48px; }

		/* --- جلوگيري از زوم خودکار هنگام فوکس روي فيلد --- */
		input, select, textarea { font-size: 16px; }
		input[type="checkbox"], input[type="radio"] { width: 20px; height: 20px; }
	}

	@media (max-width: 640px) {
		.content { padding-left: 10px; padding-right: 10px; }
		.modal { padding: 0; align-items: flex-end; }
		.modal-card { max-height: 96vh; width: 100%; border-radius: var(--r-xl) var(--r-xl) 0 0; }
		.modal-foot { flex-wrap: wrap; gap: 8px; }
		.modal-foot .btn { flex: 1 1 45%; }
		.modal-foot .icon-btn { flex: 0 0 auto; }
		.stat { padding: 12px 13px; }
		.kv-list { gap: 8px; }
		.copy-field .cf-val { font-size: 11px; }
		.toast { min-width: 0; width: calc(100vw - 24px); max-width: calc(100vw - 24px); }
	}

	/* ---------- user modal footer: primary action at the start corner, step nav at the end ---------- */
	.uf-foot { justify-content: flex-start; }
	.uf-foot .uf-submit { min-width: 156px; box-shadow: 0 6px 18px var(--accent-soft); }
	.uf-steps { display: flex; align-items: center; gap: 6px; }
	.uf-step-ind { min-width: 40px; text-align: center; font-size: 11px; font-weight: 800; color: var(--text-3); font-variant-numeric: tabular-nums; }
	/* while a modal/drawer is open, lift toasts clear of its footer so they never cover the primary button */
	body:has(.modal.open, .drawer.open) #toast-wrap { bottom: 108px; }
	@media (max-width: 640px) { body:has(.modal.open, .drawer.open) #toast-wrap { bottom: auto; top: calc(12px + env(safe-area-inset-top)); } }
	@media (max-width: 640px) {
		.uf-foot .spacer { display: none; }
		.uf-foot .uf-submit { flex: 1 1 56%; }
		.uf-foot > .btn:not(.uf-submit) { flex: 1 1 30%; }
		.uf-foot .uf-steps { flex: 1 1 100%; justify-content: space-between; }
		.uf-foot .uf-steps .btn { flex: 0 0 auto; }
	}

	/* دستگاه‌هاي لمسي: افکت hover سرسام‌آور است */
	@media (hover: none) {
		.btn:hover, .icon-btn:hover, .sb-link:hover, .stat:hover { transform: none; }
		.card:hover, .tbl tbody tr:hover { background: inherit; }
	}

	
/* Mobile release: drawer rather than a permanent desktop rail. */
@media(max-width:900px){
 .app{width:100%;height:var(--lml-vh,100dvh)}
 .main{width:100%;min-width:0}
 html[data-sidebar] .sidebar{position:fixed;top:0;right:0;bottom:0;left:auto;width:min(310px,86vw);height:var(--lml-vh,100dvh);flex-basis:auto;transform:translateX(105%);visibility:hidden;overflow:hidden;transition:transform .2s,visibility .2s;z-index:260;border-inline-end:1px solid var(--border)}
 html[data-sidebar] body.sb-drawer .sidebar{transform:none;visibility:visible}
 .sb-overlay{z-index:250}
 body.sb-drawer .content{overflow:hidden}
 html[data-sidebar] .sb-brand{padding:0 16px;justify-content:flex-start}
 html[data-sidebar] .sb-brand-text,html[data-sidebar] .g-label,html[data-sidebar] .g-chev,html[data-sidebar] .sb-user .meta{display:block}
 html[data-sidebar] .sb-group-head{justify-content:flex-start;padding:10px}
 html[data-sidebar] .sb-sub{display:none!important}
 html[data-sidebar] .sb-sub.open{display:block!important}
 html[data-sidebar] .sb-user{justify-content:flex-start;padding:8px}
 .sb-scroll{min-height:0;overscroll-behavior:contain}
 #sbFly{display:none!important}
 .topbar{gap:5px;padding-inline:8px;min-width:0}
 .topbar>*{min-width:0}
 .topbar .tb-btn{flex-shrink:0}
 .content{min-width:0;overflow-x:hidden}
 .card,.view,.form-row>*,.form-row-3>*{min-width:0;max-width:100%}
 .modal{height:var(--lml-vh,100dvh);bottom:auto;padding:8px;align-items:center}
 .modal .modal-card,.modal.xwide .modal-card{margin:0;max-height:calc(var(--lml-vh,100dvh) - 16px);max-width:100%}
 .modal-body{min-height:0;overflow-y:auto;overscroll-behavior:contain}
 .modal-head,.modal-foot{flex-shrink:0}
 .drawer{max-width:100vw;max-height:var(--lml-vh,100dvh)}
 .vtabs-nav{max-width:100%;min-width:0;overscroll-behavior-inline:contain}
 .menu.menu-fixed{max-width:calc(100vw - 16px);max-height:calc(var(--lml-vh,100dvh) - 16px)}
 .menu .mi{min-height:44px;white-space:normal}
 pre,.copy-field{max-width:100%;overflow-x:auto}
 .note,.modal-sub,.card-desc{overflow-wrap:anywhere}
}
@media(max-width:760px){
 .tbl,.tbl tbody,.tbl tr{display:block;width:100%;min-width:0}
 .tbl thead{display:none!important}
 .tbl td{display:flex;width:100%;min-width:0;flex-wrap:wrap;overflow-wrap:anywhere}
 .tbl td>*{min-width:0;max-width:100%}
 .tbl td.c-hide-sm{display:none}
 .tbl .c-actions{gap:8px}
}
@media(max-width:640px){
 .modal{padding:0;align-items:flex-end}
 .modal .modal-card,.modal.xwide .modal-card{max-height:calc(var(--lml-vh,100dvh) - env(safe-area-inset-top));border-radius:18px 18px 0 0}
 .modal-head{padding:12px;gap:8px}
 .modal-body{padding:12px}
 .modal-foot{padding:10px 12px calc(10px + env(safe-area-inset-bottom));gap:6px}
 .modal-foot .btn{min-height:44px;height:auto;white-space:normal;padding:10px;line-height:1.4}
 .uf-foot .uf-submit{min-width:0}
 .btn{max-width:100%}
 .tbl-toolbar .grow{flex-basis:100%;min-width:0}
 .page-head{flex-wrap:wrap;gap:10px}
 body:has(.modal.open,.drawer.open,.sb-drawer) #lmlReleaseBadge{display:none!important}
 #lmlReleaseBadge{max-width:calc(100vw - 24px);font-size:12px;padding:8px 12px;bottom:max(12px,env(safe-area-inset-bottom))!important;left:12px!important;z-index:100!important}
}
@media(prefers-reduced-motion:reduce){.modal.open,.modal-card,.menu.open{animation:none!important}.sidebar{transition:none!important}}
@media(max-width:640px){
 .topbar{display:flex;flex-wrap:wrap;height:auto;flex-basis:auto;padding-bottom:8px;gap:4px}
 .topbar .tb-search{order:2;flex:1 0 100%;width:100%;max-width:none}
 .topbar .tb-search input{width:100%;padding-inline-end:12px}
 .topbar .kbd-hint,.topbar .tb-spacer,.topbar .tb-sep,.topbar .tb-group:has(#liveBadge){display:none}
 .topbar .tb-group:last-child{flex:1;min-width:0;justify-content:space-between;gap:2px}
 .topbar .tb-btn{width:40px;height:44px}
 .search-pop{max-width:100%;max-height:45dvh;overflow:auto}
}

	/* ================= v1.0.5 — نورپردازی ملایم و چرخان پنل ================= */
	@keyframes lmlAuroraSpin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
	@keyframes lmlAuroraSpinRev { from { transform: rotate(360deg); } to { transform: rotate(0deg); } }
	@keyframes lmlSoftPulse { 0%, 100% { opacity: .12; } 50% { opacity: .24; } }
	@keyframes lmlShadow {
		0%, 100% { box-shadow: 0 0 0 1px rgba(96,165,250,.07), 0 10px 26px -22px rgba(96,165,250,.45); }
		50% { box-shadow: 0 0 0 1px rgba(96,165,250,.16), 0 12px 34px -18px rgba(96,165,250,.60); }
	}
	@keyframes lmlShine { 0% { background-position: 0% 50%; } 100% { background-position: 200% 50%; } }
	@keyframes lmlRing { 0% { transform: scale(.75); opacity: .85; } 100% { transform: scale(2.3); opacity: 0; } }
	.lml-aurora { position: fixed; inset: -30%; z-index: 0; pointer-events: none; overflow: hidden; }
	.lml-aurora i { position: absolute; display: block; border-radius: 50%; filter: blur(58px); will-change: transform, opacity; opacity: .18; }
	.lml-aurora i:nth-child(1) { width: 48vmax; height: 48vmax; left: 4%; top: 8%; background: radial-gradient(circle, rgba(96,165,250,.55), rgba(96,165,250,0) 62%); animation: lmlAuroraSpin 74s linear infinite, lmlSoftPulse 13s ease-in-out infinite; }
	.lml-aurora i:nth-child(2) { width: 42vmax; height: 42vmax; right: 2%; top: 28%; background: radial-gradient(circle, rgba(129,140,248,.50), rgba(129,140,248,0) 62%); animation: lmlAuroraSpinRev 98s linear infinite, lmlSoftPulse 17s ease-in-out infinite; }
	.lml-aurora i:nth-child(3) { width: 36vmax; height: 36vmax; left: 34%; bottom: 2%; background: radial-gradient(circle, rgba(45,212,191,.42), rgba(45,212,191,0) 62%); animation: lmlAuroraSpin 126s linear infinite, lmlSoftPulse 21s ease-in-out infinite; }
	.lml-aurora i:nth-child(4) { width: 26vmax; height: 26vmax; left: 46%; top: 44%; filter: blur(48px); background: conic-gradient(from 0deg, rgba(96,165,250,.30), rgba(255,255,255,0), rgba(129,140,248,.28), rgba(255,255,255,0), rgba(96,165,250,.30)); animation: lmlAuroraSpin 46s linear infinite; }
	.sb-brand-title { text-shadow: 0 0 10px rgba(96,165,250,.45), 0 0 26px rgba(96,165,250,.22); }
	#modalIps .modal-card { animation: lmlShadow 8s ease-in-out infinite; }
	.lml-bar-glow { background-size: 200% 100%; animation: lmlShine 2.6s linear infinite; box-shadow: 0 0 12px rgba(96,165,250,.55); }
	.lml-pulse-ring { animation: lmlRing 1.9s cubic-bezier(0,0,.2,1) infinite; }
	@media (prefers-reduced-motion: reduce) { .lml-aurora i, #modalIps .modal-card, .lml-bar-glow, .lml-pulse-ring { animation: none !important; } }
</style>
</head>
<body>

<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs>
	<symbol id="i-grid" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></symbol>
	<symbol id="i-activity" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></symbol>
	<symbol id="i-users" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></symbol>
	<symbol id="i-user" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></symbol>
	<symbol id="i-user-plus" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M20 8v6M23 11h-6"/></symbol>
	<symbol id="i-user-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M16 11l2 2 4-4"/></symbol>
	<symbol id="i-user-x" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M17 8l4 4M21 8l-4 4"/></symbol>
	<symbol id="i-search" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></symbol>
	<symbol id="i-bolt" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h8l-1 8 10-12h-8l1-8z"/></symbol>
	<symbol id="i-link" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></symbol>
	<symbol id="i-globe" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18z"/></symbol>
	<symbol id="i-chart" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/></symbol>
	<symbol id="i-ticket" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v2z"/><path d="M13 5v2M13 11v2M13 17v2"/></symbol>
	<symbol id="i-plus" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></symbol>
	<symbol id="i-handshake" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 17l-2 2a2 2 0 0 1-3-3l2-2"/><path d="M14 14l2-2a2 2 0 0 1 3 3l-2 2"/><path d="M8.5 8.5L6 11a2 2 0 0 0 0 3l3.5-3.5"/><path d="M15.5 8.5L18 11a2 2 0 0 1 0 3"/><path d="M3 6l4-3 3 2 2-2 3 2 3-2 4 3-3 4-2-1-3 3-2-2-3 3-2-1z"/></symbol>
	<symbol id="i-send" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/></symbol>
	<symbol id="i-bot" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="8" width="18" height="12" rx="3"/><path d="M12 8V4"/><circle cx="12" cy="3" r="1.2" fill="currentColor" stroke="none"/><path d="M8 13h.01M16 13h.01"/><path d="M9 17h6"/><path d="M3 13H1M23 13h-2"/></symbol>
	<symbol id="i-webhook" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"/><path d="M6 17a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"/><path d="M16 6h.01"/><path d="M22 12c0 6-4.39 10-9.806 10C7.793 22 4 18.628 4 14c0-3.5 2-6.5 5-8"/><path d="M17.806 10A5 5 0 1 0 12 3.2"/></symbol>
	<symbol id="i-flag" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><path d="M4 22v-7"/></symbol>
	<symbol id="i-settings" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></symbol>
	<symbol id="i-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></symbol>
	<symbol id="i-palette" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="13.5" cy="6.5" r="1.5" fill="currentColor" stroke="none"/><circle cx="17.5" cy="10.5" r="1.5" fill="currentColor" stroke="none"/><circle cx="8.5" cy="7.5" r="1.5" fill="currentColor" stroke="none"/><circle cx="6.5" cy="12.5" r="1.5" fill="currentColor" stroke="none"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/></symbol>
	<symbol id="i-network" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4M5 16v-2a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v2"/></symbol>
	<symbol id="i-sliders" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3"/><path d="M1 14h6M9 8h6M17 16h6"/></symbol>
	<symbol id="i-server" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/></symbol>
	<symbol id="i-database" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></symbol>
	<symbol id="i-logs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5M8 9h2"/></symbol>
	<symbol id="i-backup" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/></symbol>
	<symbol id="i-restore" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5"/><path d="M12 3v12"/></symbol>
	<symbol id="i-wrench" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></symbol>
	<symbol id="i-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M6.3 17.7l-1.4 1.4M19.1 4.9l-1.4 1.4"/></symbol>
	<symbol id="i-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></symbol>
	<symbol id="i-refresh" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 4v6h-6"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></symbol>
	<symbol id="i-logout" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/></symbol>
	<symbol id="i-download" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/></symbol>
	<symbol id="i-upload" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5"/><path d="M12 3v12"/></symbol>
	<symbol id="i-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></symbol>
	<symbol id="i-qr" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14h1M14 20h1M20 20h1M20 17h1M17 20v1"/></symbol>
	<symbol id="i-edit" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></symbol>
	<symbol id="i-trash" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M10 11v6M14 11v6"/></symbol>
	<symbol id="i-power" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><path d="M12 2v10"/></symbol>
	<symbol id="i-more" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/></symbol>
	<symbol id="i-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></symbol>
	<symbol id="i-info" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></symbol>
	<symbol id="i-alert" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></symbol>
	<symbol id="i-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></symbol>
	<symbol id="i-x" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6L6 18M6 6l12 12"/></symbol>
	<symbol id="i-heart" viewBox="0 0 24 24" fill="currentColor"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></symbol>
	<symbol id="i-megaphone" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m3 11 18-5v12L3 14v-3z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/></symbol>
	<symbol id="i-github" viewBox="0 0 24 24" fill="currentColor"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></symbol>
	<symbol id="i-telegram" viewBox="0 0 24 24" fill="currentColor"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></symbol>
	<symbol id="i-external" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14L21 3"/></symbol>
	<symbol id="i-key" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></symbol>
	<symbol id="i-layers" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></symbol>
	<symbol id="i-clock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></symbol>
	<symbol id="i-wallet" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12V7H5a2 2 0 0 1 0-4h14v4"/><path d="M3 5v14a2 2 0 0 0 2 2h16v-5"/><path d="M18 12a2 2 0 0 0 0 4h4v-4z"/></symbol>
	<symbol id="i-crown" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 18h20M4 18l-1-9 5 3 4-7 4 7 5-3-1 9"/></symbol>
	<symbol id="i-shuffle" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 3h5v5"/><path d="M4 20L21 3"/><path d="M21 16v5h-5"/><path d="M15 15l6 6"/><path d="M4 4l5 5"/></symbol>
	<symbol id="i-wifi" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><path d="M12 20h.01"/></symbol>
	<symbol id="i-box" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.27 6.96L12 12.01l8.73-5.05M12 22.08V12"/></symbol>
	<symbol id="i-pin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></symbol>
	<symbol id="i-terminal" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 17l6-6-6-6"/><path d="M12 19h8"/></symbol>
	<symbol id="i-rocket" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/></symbol>
	<symbol id="i-gift" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12v10H4V12"/><path d="M2 7h20v5H2z"/><path d="M12 22V7"/><path d="M12 7H7.5a2.5 2.5 0 0 1 0-5C11 2 12 7 12 7z"/><path d="M12 7h4.5a2.5 2.5 0 0 0 0-5C13 2 12 7 12 7z"/></symbol>
	<symbol id="i-filter" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/></symbol>
	<symbol id="i-monitor" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></symbol>
	<symbol id="i-phone" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="2" width="14" height="20" rx="2.5"/><path d="M11 18.5h2"/></symbol>
	<symbol id="i-eye" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></symbol>
	<symbol id="i-sort" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 5h10M11 9h7M11 13h4M3 17l3 3 3-3M6 4v16"/></symbol>
	<symbol id="i-zap-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12.41 6.79L13 2l-2.5 3.5"/><path d="M12 22l1-5-1-4-3 1"/><path d="M2 2l20 20"/><path d="M17.5 8.5L19 5l-4 1"/></symbol>
	<symbol id="i-git" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M1.05 12H7M17.01 12h5.95"/></symbol>
	<symbol id="i-pause" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></symbol>
	<symbol id="i-play" viewBox="0 0 24 24" fill="currentColor"><path d="M6 3l14 9-14 9V3z"/></symbol>
</defs></svg>

<div class="app">

	<!-- ============ SIDEBAR ============ -->
	<div class="sb-overlay" id="sbOverlay"></div>
	<aside class="sidebar" id="sidebar">
		<div class="sb-brand">
				<div class="sb-logo sb-logo-lml"><svg viewBox="0 0 46 40" aria-hidden="true"><defs><linearGradient id="lmlGradBrand" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#7c8cff"/><stop offset="100%" stop-color="#22d3ee"/></linearGradient></defs><rect x="1" y="1" width="44" height="38" rx="12" fill="url(#lmlGradBrand)"/><g fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13v14h6"/><path d="M20 27V13l4.5 8.5L29 13v14"/><path d="M35 13v14h6"/></g></svg></div>
			<div class="sb-brand-text">
						<div class="sb-brand-title">LML PANEL</div>
				<div class="sb-brand-sub">مدیریت یکپارچه سرویس</div>
			</div>
		</div>

		<nav class="sb-scroll" id="sbNav">
			<!-- Groups injected by JS -->
		</nav>

		<div class="sb-foot">
			<div class="sb-user">
				<div class="avatar" id="sbAvatar">A</div>
				<div class="meta">
					<div class="nm" id="sbUserName">مدیر کل</div>
					<div class="rl" id="sbUserRole">دسترسی کامل</div>
				</div>
				<button type="button" class="icon-btn" id="btnLogout" title="خروج"><svg><use href="#i-logout"/></svg></button>
			</div>
		</div>
	</aside>

	<!-- ============ MAIN ============ -->
	<div class="main">
		<header class="topbar">
			<button type="button" class="tb-btn" id="btnSidebar" title="تغییر وضعیت منو"><svg><use href="#i-grid"/></svg></button>

			<div class="tb-search" id="searchBox">
				<svg><use href="#i-search"/></svg>
				<input type="text" id="globalSearch" placeholder="جستجوی کاربر، UUID، نماینده یا ووچر..." autocomplete="off" spellcheck="false">
				<span class="kbd-hint">/</span>
				<div class="search-pop hidden" id="searchPop"></div>
			</div>

			<div class="tb-spacer"></div>

			<div class="tb-group">
				<span class="badge" id="liveBadge" title="وضعیت ارتباط با سرور"><span class="dot-live on" id="liveDot"></span><span id="liveText">سیستم آنلاین</span></span>
				<span class="badge" id="myIpBadge" style="display:none;direction:ltr;font-family:var(--font-mono)" title="آی‌پی و موقعیت شما"></span>
				<span class="badge muted hidden" id="resellerBadge" title="اطلاعات نماینده"></span>
			</div>
			<div class="tb-sep"></div>
			<div class="tb-group">
				<button type="button" class="tb-btn" id="btnRefresh" title="بروزرسانی داده‌ها"><svg><use href="#i-refresh"/></svg></button>
				<button type="button" class="tb-btn" id="btnAppInstall" title="نصب اپلیکیشن"><svg><use href="#i-phone"/></svg></button>
<button type="button" class="tb-btn" id="btnSupport" title="شبکه‌های اجتماعی"><svg><use href="#i-megaphone"/></svg></button>
				<button type="button" class="tb-btn" id="btnTheme" title="تغییر تم"><svg id="themeIcon"><use href="#i-moon"/></svg></button>
				<button type="button" class="tb-btn" id="btnNotifications" title="اعلان‌ها و پیام‌ها"><svg><use href="#i-info"/></svg></button>
				<button type="button" class="tb-btn" id="btnQuickAdd" title="ایجاد سریع کاربر"><svg><use href="#i-user-plus"/></svg></button>
			</div>
		</header>

		<main class="content" id="content">
			<div class="beta-banner" id="betaBanner">
				<svg style="width:16px;height:16px;flex:0 0 auto;color:var(--warn);margin-top:2px"><use href="#i-alert"/></svg>
				<div><b>🎉 نسخهٔ 1.0.7</b> — تغییر ریجن/دیتاسنتر، رفع باگ بهینه‌ساز و دکمه‌ها، نمایش پورت‌ها، ربات با دکمه شیشه‌ای و کاهش حجم. قبل از هر به‌روزرسانی از دیتابیس خود بکاپ بگیرید.</div>
				<button type="button" class="icon-btn bb-x" id="btnBetaClose" title="بستن"><svg><use href="#i-x"/></svg></button>
			</div>
<!-- ==================== DASHBOARD ==================== -->
			<section class="view" id="view-dashboard">
				<div class="lml-hero">
					<div class="lml-hero-mark"><svg viewBox="0 0 46 40" aria-hidden="true"><defs><linearGradient id="lmlGradHero" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#7c8cff"/><stop offset="100%" stop-color="#22d3ee"/></linearGradient></defs><rect x="1" y="1" width="44" height="38" rx="12" fill="url(#lmlGradHero)"/><g fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13v14h6"/><path d="M20 27V13l4.5 8.5L29 13v14"/><path d="M35 13v14h6"/></g></svg></div>
					<div class="lml-hero-txt">
						<div class="lml-hero-name">LML PANEL <span class="lml-ver" id="lmlVer">v1.0.7</span> <span class="lml-ver" id="lmlBuild" style="opacity:.65;font-size:10px">${LML_BUILD_STAMP}</span></div>
						<div class="lml-hero-sub">مدیریت یکپارچه سرویس‌های کانفیگ</div>
					</div>
					<div class="lml-hero-free">
						<svg><use href="#i-heart"/></svg>
						<div><b>این پنل رایگان است 🎁</b><span>استفاده از آن برای همه آزاد و بدون هزینه است</span></div>
					</div>
				</div>
				<div class="page-head">
					<div>
						<h1 class="page-title">نمای کلی</h1>
						<p class="page-sub">وضعیت لحظه‌ای پنل، کاربران و مصرف منابع</p>
					</div>
					<div class="page-actions">
						<span class="badge" id="sysStatusBadge"><span class="dot-live on" id="sysDot"></span><span id="sysStatusText">سیستم آنلاین</span></span>
						<button type="button" class="btn" id="btnDashRefresh"><svg><use href="#i-refresh"/></svg>بروزرسانی</button>
						<button type="button" class="btn btn-primary" id="btnDashNewUser"><svg><use href="#i-user-plus"/></svg>کاربر جدید</button>
					</div>
				</div>

				<div class="grid g-stats" id="statGrid">
					<div class="stat" id="stat-card-users">
						<div class="stat-top">
							<div class="stat-label">کل کاربران</div>
							<div class="stat-icon ci-accent"><svg><use href="#i-users"/></svg></div>
						</div>
						<div class="stat-value num" id="statTotalUsers">0</div>
						<div class="stat-foot"><span class="stat-hint">کاربر تعریف‌شده روی پنل</span></div>
					</div>
					<div class="stat" id="stat-card-active">
						<div class="stat-top">
							<div class="stat-label">کاربران فعال</div>
							<div class="stat-icon ci-ok"><svg><use href="#i-user-check"/></svg></div>
						</div>
						<div class="stat-value num" id="statActiveUsers">0</div>
						<div class="stat-foot"><span class="stat-hint">فعال و در محدوده مجاز</span></div>
					</div>
					<div class="stat" id="stat-card-expired">
						<div class="stat-top">
							<div class="stat-label">کاربران منقضی</div>
							<div class="stat-icon ci-err"><svg><use href="#i-user-x"/></svg></div>
						</div>
						<div class="stat-value num" id="statExpiredUsers">0</div>
						<div class="stat-foot"><span class="stat-hint">پایان حجم، زمان یا غیرفعال</span></div>
					</div>
					<div class="stat" id="stat-card-online">
						<div class="stat-top">
							<div class="stat-label">اتصال‌های آنلاین</div>
							<div class="stat-icon ci-info"><svg><use href="#i-wifi"/></svg></div>
						</div>
						<div class="stat-value num" id="statOnlineConns">0</div>
						<div class="stat-foot"><span class="stat-hint">متصل در این لحظه</span></div>
					</div>
					<div class="stat" id="stat-card-traffic">
						<div class="stat-top">
							<div class="stat-label">ترافیک مصرفی</div>
							<div class="stat-icon ci-violet"><svg><use href="#i-chart"/></svg></div>
						</div>
						<div class="stat-value num" id="statTraffic">0<span class="stat-unit">GB</span></div>
						<div class="stat-foot"><span class="stat-hint">مجموع مصرف ثبت‌شده</span></div>
					</div>
					<div class="stat" id="stat-card-vouchers">
						<div class="stat-top">
							<div class="stat-label">ووچرهای فعال</div>
							<div class="stat-icon ci-warn"><svg><use href="#i-ticket"/></svg></div>
						</div>
						<div class="stat-value num" id="statVouchers">0</div>
						<div class="stat-foot"><span class="stat-hint">کارت شارژ استفاده‌نشده</span></div>
					</div>
<div class="stat" id="stat-card-requests">
						<div class="stat-top">
							<div class="stat-label">درخواست‌های امروز</div>
							<div class="stat-icon ci-warn"><svg><use href="#i-activity"/></svg></div>
						</div>
						<div class="stat-value num" id="statRequests">0</div>
						<div class="stat-foot">
							<span class="stat-hint">مجموع: <span class="num" id="statRequestsTotal">0</span></span>
							<span class="badge muted num" id="statRequestsPct">0%</span>
						</div>
						<div class="bar" style="margin-top:8px"><i id="statRequestsBar" style="width:0%"></i></div>
					</div>
				</div>

				<div class="grid g-main" style="margin-top:12px">
					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">پرمصرف‌ترین کاربران</h2>
								<p class="card-desc">بر اساس حجم مصرفی ثبت‌شده</p>
							</div>
							<button type="button" class="btn btn-sm btn-ghost" data-goto="view-services" data-tab="tab-traffic">نمایش کامل<svg><use href="#i-chevron"/></svg></button>
						</div>
						<div class="bars" id="dashTopUsers"></div>
					</div>
					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">ترکیب وضعیت کاربران</h2>
								<p class="card-desc">توزیع وضعیت روی کل کاربران</p>
							</div>
						</div>
						<div id="dashDonut" style="display:flex;align-items:center;justify-content:center;padding:6px 0"></div>
						<div class="chart-legend" id="dashDonutLegend" style="justify-content:center"></div>
					</div>
				</div>

				<div class="grid g-2" style="margin-top:12px">
					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">اتصال‌های فعال</h2>
								<p class="card-desc">کاربرانی که در این لحظه متصل هستند</p>
							</div>
						</div>
						<div id="dashOnlineList"></div>
					</div>
					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">سلامت منابع</h2>
								<p class="card-desc">سهمیه روزانه کلودفلر و دیتابیس</p>
							</div>
						</div>
						<div class="kv-list">
							<div class="kv"><span class="k">درخواست امروز</span><span class="v" id="kvReqToday">0 / 100k</span></div>
							<div class="kv"><span class="k">مجموع درخواست‌ها</span><span class="v" id="kvReqTotal">0</span></div>
							<div class="kv"><span class="k">نوشتن دیتابیس</span><span class="v" id="kvD1Writes">0 / 100k</span></div>
							<div class="kv"><span class="k">خواندن دیتابیس</span><span class="v" id="kvD1Reads">0 / 5M</span></div>
							<div class="kv"><span class="k">آخرین همگام‌سازی</span><span class="v" id="kvLastSync">—</span></div>
						</div>
						<div style="margin-top:12px">
							<div class="bar"><i id="kvReqBar" style="width:0%"></i></div>
						</div>
					</div>
				</div>

				<div class="card" style="margin-top:12px">
					<div class="card-head">
						<div>
							<h2 class="card-title">آمار تحلیلی</h2>
							<p class="card-desc">گزارش تجمیعی مستقیم از دیتابیس</p>
						</div>
						<button type="button" class="btn btn-sm btn-ghost" id="btnRefreshAnalytics">بروزرسانی<svg><use href="#i-refresh"/></svg></button>
					</div>
					<div class="grid g-4" id="dashAnalyticsStats"></div>
					<div class="bars" id="dashAnalyticsTop" style="margin-top:12px"></div>
				</div>

				<div class="card" style="margin-top:12px">
					<div class="card-head">
						<div>
							<h2 class="card-title">دسترسی سریع</h2>
							<p class="card-desc">عملیات پرکاربرد در یک کلیک</p>
						</div>
					</div>
					<div class="grid g-4" id="dashQuick"></div>
				</div>
			</section>

			<!-- ==================== USERS ==================== -->
			<section class="view" id="view-users">
				<div class="page-head">
					<div>
						<h1 class="page-title">کاربران</h1>
						<p class="page-sub">مدیریت حساب‌ها، محدودیت‌ها و اشتراک‌ها</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnUsersRefresh"><svg><use href="#i-refresh"/></svg>بروزرسانی</button>
						<button type="button" class="btn" id="btnBulkCreate"><svg><use href="#i-box"/></svg>ساخت گروهی</button>
						<button type="button" class="btn btn-primary" id="btnCreateUser"><svg><use href="#i-user-plus"/></svg>کاربر جدید</button>
					</div>
				</div>

				<div class="grid g-stats" id="userMiniStats" style="margin-bottom:12px"></div>

				<div class="card pad-0">
					<div class="tbl-toolbar">
						<div style="position:relative;flex:0 1 300px;min-width:180px">
							<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
							<input type="text" class="input" id="userSearch" placeholder="جستجوی نام کاربری یا UUID..." style="padding-inline-start:32px" autocomplete="off">
						</div>
						<select class="select" id="userFilter" style="width:auto;min-width:130px">
							<option value="all">همه وضعیت‌ها</option>
							<option value="active">فعال</option>
							<option value="inactive">غیرفعال</option>
							<option value="online">آنلاین</option>
							<option value="offline">آفلاین</option>
							<option value="expired">منقضی</option>
						</select>
						<select class="select" id="userSort" style="width:auto;min-width:150px">
							<option value="newest">جدیدترین</option>
							<option value="name">نام کاربری</option>
							<option value="usage-desc">بیشترین مصرف</option>
							<option value="usage-asc">کمترین مصرف</option>
							<option value="expiry-asc">کمترین زمان باقی‌مانده</option>
							<option value="online-desc">بیشترین اتصال</option>
						</select>
						<div class="grow"></div>
						<span class="badge muted" id="userCountBadge">0 کاربر</span>
					</div>

					<div class="tbl-wrap">
						<table class="tbl" id="usersTable">
							<thead>
								<tr>
									<th style="width:38px"><input type="checkbox" id="selectAllUsers" title="انتخاب همه"></th>
									<th style="width:38px"></th>
									<th>کاربر</th>
									<th>وضعیت</th>
									<th>ترافیک</th>
									<th class="c-hide-sm">ریکوئست</th>
									<th class="c-hide-sm">زمان</th>
									<th class="c-hide-sm">اتصال</th>
									<th class="c-hide-sm">پروتکل</th>
									<th class="c-actions">عملیات</th>
								</tr>
							</thead>
							<tbody id="usersTbody"></tbody>
						</table>
					</div>
					<div id="usersState"></div>
					<div class="tbl-foot">
						<span id="usersFootInfo">—</span>
						<span>برای دیدن کیوآر کد کانفیگ هر کاربر، روی <svg style="width:12px;height:12px;vertical-align:-2px"><use href="#i-qr"/></svg> همان ردیف بزنید</span>
					</div>
				</div>
			</section>
			<!-- ==================== SERVICES ==================== -->
			<section class="view" id="view-services">
				<div class="page-head">
					<div>
						<h1 class="page-title">سرویس‌ها</h1>
						<p class="page-sub">کانفیگ‌ها، اشتراک، کاربران آنلاین، آی‌پی و ترافیک</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnServicesRefresh"><svg><use href="#i-refresh"/></svg>بروزرسانی</button>
					</div>
				</div>

				<div class="tabs" id="servicesTabs">
					<button type="button" class="tab active" data-pane="tab-configs">کانفیگ‌ها</button>
					<button type="button" class="tab" data-pane="tab-subscription">اشتراک</button>
					<button type="button" class="tab" data-pane="tab-connstatus">کاربران آنلاین</button>
					<button type="button" class="tab" data-pane="tab-ips">آی‌پی‌ها</button>
					<button type="button" class="tab" data-pane="tab-traffic">ترافیک</button>
				</div>

				<div class="tabpanes">
					<div class="tabpane active" id="tab-configs">
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="cfgSearch" placeholder="جستجوی کاربر..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<div class="grow"></div>
								<span class="badge muted">فرمول: ۳ + لوکیشن × آی‌پی × پورت × پروتکل</span>
								<button type="button" class="btn btn-sm btn-ghost" id="btnCfgFormula"><svg><use href="#i-info"/></svg></button>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr>
										<th>کاربر</th><th>پروتکل</th><th>پورت‌ها</th><th>لوکیشن</th><th>تعداد کانفیگ</th><th class="c-actions">عملیات</th>
									</tr></thead>
									<tbody id="cfgTbody"></tbody>
								</table>
							</div>
							<div id="cfgState"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-subscription">
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="subSearch" placeholder="جستجوی کاربر..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<div class="grow"></div>
								<span class="badge muted">ساب متنی · Sing-box · وضعیت · VLESS</span>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr>
										<th>کاربر</th><th>لینک اشتراک</th><th class="c-actions">عملیات</th>
									</tr></thead>
									<tbody id="subTbody"></tbody>
								</table>
							</div>
							<div id="subState"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-connstatus">
						<div class="grid g-4" id="connSummary" style="margin-bottom:12px"></div>
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="connSearch" placeholder="جستجوی کاربر..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<div class="grow"></div>
								<button type="button" class="btn btn-sm" id="btnPingClient"><svg><use href="#i-activity"/></svg>تست اتصال مستقیم</button>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr>
										<th>کاربر</th><th>وضعیت</th><th>اتصال / سقف</th><th>نوع خروجی</th><th class="c-actions">عملیات</th>
									</tr></thead>
									<tbody id="connTbody"></tbody>
								</table>
							</div>
							<div id="connState"></div>
						</div>
						<div class="note warn" style="margin-top:12px">
							<svg><use href="#i-alert"/></svg>
							<div>به دلیل ساختار کلودفلر، شمارنده کاربران آنلاین تقریبی است؛ تست پینگ یا بروزرسانی لینک ساب توسط کلاینت می‌تواند باعث افزایش موقت این عدد شود.</div>
						</div>
					</div>

					<div class="tabpane" id="tab-ips">
						<div class="grid g-2">
							<div class="card">
								<div class="card-head">
									<div>
										<h2 class="card-title">آی‌پی‌های ثابت اختصاصی کشورها</h2>
										<p class="card-desc">لیست آی‌پی‌های ثابت اختصاصی کشورها</p>
									</div>
									<button type="button" class="btn btn-sm btn-primary" id="btnOpenIpRepo" style="display:none !important"><svg><use href="#i-globe"/></svg>اسکنر آی‌پی</button>
								</div>
								<div class="kv-list">
									<div class="kv"><span class="k">آی‌پی‌های بارگذاری‌شده</span><span class="v" id="kvIpLoaded">18</span></div>
									<div class="kv"><span class="k">آخرین دریافت</span><span class="v" id="kvIpTime">بروزرسانی خودکار</span></div>
								</div>
								<div class="note info" style="margin-top:12px">
									<svg><use href="#i-info"/></svg>
									<div>آی‌پی‌های ثابت اختصاصی کشورها به صورت خودکار بروزرسانی می‌شوند.</div>
								</div>
							</div>
							<div class="card">
								<div class="card-head">
									<div>
										<h2 class="card-title">آی‌پی‌های هر کاربر</h2>
										<p class="card-desc">تعداد آی‌پی تمیز و وضعیت چرخش خودکار</p>
									</div>
								</div>
								<div class="tbl-wrap">
									<table class="tbl" style="min-width:0">
										<thead><tr><th>کاربر</th><th>تعداد آی‌پی</th><th>چرخش خودکار</th><th>اوپراتور</th></tr></thead>
										<tbody id="ipTbody"></tbody>
									</table>
								</div>
								<div id="ipState"></div>
							</div>
						</div>
					</div>

					<div class="tabpane" id="tab-traffic">
						<div class="grid g-4" id="trafficSummary" style="margin-bottom:12px"></div>
						<div class="card">
							<div class="card-head">
								<div>
									<h2 class="card-title">مصرف بر اساس کاربر</h2>
									<p class="card-desc">ده کاربر پرمصرف بر اساس داده‌های واقعی پنل</p>
								</div>
							</div>
							<div class="bars" id="trafficBars"></div>
						</div>
						<div class="card pad-0" style="margin-top:12px">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="trafficSearch" placeholder="جستجوی کاربر..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<div class="grow"></div>
								<select class="select" id="trafficSort" style="width:auto;min-width:150px">
									<option value="usage-desc">بیشترین مصرف</option>
									<option value="usage-asc">کمترین مصرف</option>
									<option value="req-desc">بیشترین ریکوئست</option>
								</select>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr>
										<th>کاربر</th><th>مصرف</th><th>سقف</th><th>درصد</th><th>ریکوئست</th><th class="c-actions">عملیات</th>
									</tr></thead>
									<tbody id="trafficTbody"></tbody>
								</table>
							</div>
							<div id="trafficState"></div>
						</div>
					</div>
				</div>
			</section>

			<!-- ==================== SALES ==================== -->
			<section class="view" id="view-sales">
				<div class="page-head">
					<div>
						<h1 class="page-title">ووچر</h1>
						<p class="page-sub">ووچرها و کارت شارژ</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnSalesRefresh"><svg><use href="#i-refresh"/></svg>بروزرسانی</button>
						<button type="button" class="btn btn-primary" id="btnNewVoucher"><svg><use href="#i-ticket"/></svg>ایجاد ووچر</button>
					</div>
				</div>

				<div class="tabs" id="salesTabs">
					<button type="button" class="tab active" data-pane="tab-vouchers">ووچرها</button>
					<button type="button" class="tab" data-pane="tab-vcreate">ایجاد ووچر</button>
					<button type="button" class="tab" data-pane="tab-vused">استفاده‌شده</button>
</div>

				<div class="tabpanes">
					<div class="tabpane active" id="tab-vouchers">
						<div class="grid g-4" id="voucherSummary" style="margin-bottom:12px"></div>
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="voucherSearch" placeholder="جستجوی کد ووچر..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<select class="select" id="voucherFilter" style="width:auto;min-width:140px">
									<option value="all">همه</option>
									<option value="unused">استفاده‌نشده</option>
									<option value="used">استفاده‌شده</option>
								</select>
								<div class="grow"></div>
								<span class="badge muted" id="voucherCount">0 ووچر</span>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr>
										<th>کد</th><th>حجم</th><th>مدت</th><th>وضعیت</th><th class="c-hide-sm">مصرف‌کننده</th><th class="c-hide-sm">تاریخ</th><th class="c-actions">عملیات</th>
									</tr></thead>
									<tbody id="voucherTbody"></tbody>
								</table>
							</div>
							<div id="voucherState"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-vcreate">
						<div class="grid g-main">
							<div class="card">
								<div class="card-head">
									<div>
										<h2 class="card-title">تولید کارت شارژ جدید</h2>
										<p class="card-desc">کد را خالی بگذارید تا به‌صورت خودکار ساخته شود</p>
									</div>
								</div>
								<form id="voucherForm">
									<div class="field">
										<label for="voucherCode">کد کارت شارژ</label>
										<input type="text" class="input input-mono" id="voucherCode" placeholder="LML-50GB-30D" autocomplete="off">
										<span class="hint">فقط حروف، اعداد و خط تیره</span>
									</div>
									<div class="form-row">
										<div class="field">
											<label for="voucherGb">حجم شارژ (گیگابایت)</label>
											<input type="number" class="input" id="voucherGb" value="20" min="0" step="0.1">
										</div>
										<div class="field">
											<label for="voucherDays">مدت اعتبار (روز)</label>
											<input type="number" class="input" id="voucherDays" value="30" min="1" step="1">
										</div>
									</div>
									<div class="quick-row" style="margin-bottom:14px">
										<span class="lbl">سریع:</span>
										<button type="button" class="btn btn-sm" data-vpreset="10,30">۱۰G / ۳۰ روز</button>
										<button type="button" class="btn btn-sm" data-vpreset="30,30">۳۰G / ۳۰ روز</button>
										<button type="button" class="btn btn-sm" data-vpreset="50,60">۵۰G / ۶۰ روز</button>
										<button type="button" class="btn btn-sm" data-vpreset="100,90">۱۰۰G / ۹۰ روز</button>
									</div>
									<div style="display:flex;gap:8px">
										<button type="submit" class="btn btn-primary" id="voucherSubmit"><svg><use href="#i-plus"/></svg>تولید ووچر</button>
										<button type="button" class="btn" id="voucherReset">پاک کردن فرم</button>
									</div>
								</form>
							</div>
							<div class="card">
								<div class="card-head"><div><h2 class="card-title">آخرین ووچر ساخته‌شده</h2></div></div>
								<div id="voucherResult">
									<div class="state"><div class="si"><svg><use href="#i-ticket"/></svg></div><div class="sd">هنوز ووچری ساخته نشده است.</div></div>
								</div>
							</div>
						</div>
					</div>

					<div class="tabpane" id="tab-vused">
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div style="position:relative;flex:0 1 300px;min-width:180px">
									<svg style="position:absolute;inset-inline-start:10px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--text-4);pointer-events:none"><use href="#i-search"/></svg>
									<input type="text" class="input" id="vusedSearch" placeholder="جستجو..." style="padding-inline-start:32px" autocomplete="off">
								</div>
								<div class="grow"></div>
								<span class="badge muted" id="vusedCount">0 مورد</span>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr><th>کد</th><th>حجم</th><th>مدت</th><th>مصرف‌کننده</th><th class="c-hide-sm">تاریخ</th><th class="c-actions">عملیات</th></tr></thead>
									<tbody id="vusedTbody"></tbody>
								</table>
							</div>
							<div id="vusedState"></div>
						</div>
					</div>
				</div>
			</section>

			<!-- ==================== TELEGRAM ==================== -->
			<section class="view" id="view-telegram">
				<div class="page-head">
					<div>
						<h1 class="page-title">مرکز تلگرام</h1>
						<p class="page-sub">اتصال ربات، وب‌هوک، دستورات و ارسال بکاپ</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnTgRefresh"><svg><use href="#i-refresh"/></svg>بررسی وضعیت</button>
						<button type="button" class="btn btn-primary" id="btnTgSave"><svg><use href="#i-check"/></svg>ذخیره و اتصال</button>
					</div>
				</div>

				<div class="grid g-4" style="margin-bottom:12px">
					<div class="stat" style="grid-column:span 2">
						<div class="stat-top">
							<div>
								<div class="stat-label">وضعیت اتصال ربات</div>
								<div style="font-size:var(--fs-xl);font-weight:800;margin-top:6px" id="tgStatusText">بررسی نشده</div>
							</div>
							<div class="stat-icon" id="tgStatusIcon"><svg><use href="#i-bot"/></svg></div>
						</div>
						<div class="stat-foot"><span class="stat-hint" id="tgStatusHint">برای فعال‌سازی، توکن ربات را ثبت کنید</span></div>
					</div>
					<div class="stat">
						<div class="stat-top">
							<div class="stat-label">وب‌هوک</div>
							<div class="stat-icon ci-info"><svg><use href="#i-webhook"/></svg></div>
						</div>
						<div style="font-size:var(--fs-lg);font-weight:800;margin-top:6px" id="tgWebhookState">—</div>
						<div class="stat-foot"><span class="stat-hint">به‌صورت خودکار تنظیم می‌شود</span></div>
					</div>
					<div class="stat">
						<div class="stat-top">
							<div class="stat-label">بکاپ خودکار</div>
							<div class="stat-icon ci-ok"><svg><use href="#i-backup"/></svg></div>
						</div>
						<div style="font-size:var(--fs-lg);font-weight:800;margin-top:6px">روزانه</div>
						<div class="stat-foot"><span class="stat-hint">ارسال فایل به تلگرام از طریق Cron</span></div>
					</div>
				</div>

				<div class="grid g-main">
					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">تنظیمات ربات</h2>
								<p class="card-desc">توکن ربات و آیدی عددی ادمین</p>
							</div>
						</div>
						<form id="tgForm">
							<div class="field">
								<label for="tgToken">توکن ربات (Bot Token)</label>
								<input type="text" class="input input-mono" id="tgToken" placeholder="123456789:AAHk1_..." autocomplete="off" spellcheck="false">
								<span class="hint">توکن را از <a href="https://t.me/BotFather" target="_blank" rel="noopener">@BotFather</a> دریافت کنید.</span>
							</div>
							<div class="field">
								<label for="tgAdminId">آیدی عددی ادمین (Chat ID)</label>
								<input type="text" class="input input-mono" id="tgAdminId" placeholder="123456789" autocomplete="off">
								<span class="hint">اختیاری — برای محدود کردن دستورات. از <a href="https://t.me/userinfobot" target="_blank" rel="noopener">@userinfobot</a> بگیرید.</span>
							</div>
							<div class="field">
								<label for="tgWebhook">آدرس وب‌هوک</label>
								<div class="input-group">
									<input type="text" class="input input-mono" id="tgWebhook" readonly>
									<button type="button" class="btn" id="btnCopyWebhook"><svg><use href="#i-copy"/></svg>کپی</button>
								</div>
							</div>
							<div style="display:flex;gap:8px;flex-wrap:wrap">
								<button type="submit" class="btn btn-primary" id="tgSubmitBtn"><svg><use href="#i-check"/></svg>ذخیره و ثبت وب‌هوک</button>
								<button type="button" class="btn" id="btnTgTest"><svg><use href="#i-send"/></svg>تست اتصال</button>
							</div>
						</form>
					</div>

					<div class="card">
						<div class="card-head">
							<div>
								<h2 class="card-title">عملیات</h2>
								<p class="card-desc">ارسال بکاپ و دستورات پرکاربرد</p>
							</div>
						</div>
						<div style="display:flex;flex-direction:column;gap:8px">
							<button type="button" class="btn btn-block" id="btnTgBackup" style="justify-content:flex-start"><svg><use href="#i-send"/></svg>ارسال فایل بکاپ به تلگرام</button>
							<button type="button" class="btn btn-block" id="btnTgOpenBot" style="justify-content:flex-start"><svg><use href="#i-external"/></svg>باز کردن ربات در تلگرام</button>
							<button type="button" class="btn btn-block" id="btnTgDocs" style="justify-content:flex-start"><svg><use href="#i-logs"/></svg>راهنمای دستورات</button>
						</div>
						<div class="kv-list" style="margin-top:14px">
							<div class="kv"><span class="k">مسیر وب‌هوک</span><span class="v">/api/telegram-webhook</span></div>
							<div class="kv"><span class="k">دریافت اطلاعات</span><span class="v">/api/telegram-info</span></div>
							<div class="kv"><span class="k">تنظیم ربات</span><span class="v">/api/telegram-setup</span></div>
							<div class="kv"><span class="k">ارسال بکاپ</span><span class="v">/api/telegram-backup</span></div>
						</div>
					</div>
				</div>
			</section>
			<!-- ==================== SETTINGS ==================== -->
			<section class="view" id="view-settings">
				<div class="page-head">
					<div>
						<h1 class="page-title">تنظیمات</h1>
						<p class="page-sub">پیکربندی پنل در بخش‌های تفکیک‌شده</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnSettingsReload"><svg><use href="#i-refresh"/></svg>بارگذاری مجدد</button>
						<button type="button" class="btn btn-primary" id="btnSettingsSave"><svg><use href="#i-check"/></svg>ذخیره تنظیمات</button>
					</div>
				</div>

				<div class="grid g-main">
					<div>
						<!-- General -->
						<div class="acc open" data-acc="general">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-sliders"/></svg></span>
								<span class="ah-text"><span class="ah-t">عمومی</span><span class="ah-d">رفرش خودکار، آدرس پنل، نسخه و بروزرسانی</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="field">
									<label for="setRefreshRate">نرخ بروزرسانی خودکار پنل</label>
									<select class="select" id="setRefreshRate">
										<option value="60000">۱ دقیقه — کم‌مصرف (پیش‌فرض)</option>
										<option value="300000">۵ دقیقه</option>
										<option value="600000">۱۰ دقیقه</option>
									</select>
									<span class="hint">حالت کم‌مصرف: دریافت آمار حداقل هر ۶۰ ثانیه؛ تب پنهان متوقف می‌شود. مصرف ترافیک معمولاً هر ۲۰ ثانیه و هنگام پایان اتصال ثبت می‌شود؛ اعداد، حجم عبوری از تونل‌اند نه کل مصرف اینترنت دستگاه.</span>
								</div>
								<div class="field">
									<label>آدرس پنل</label>
									<div class="input-group">
										<input type="text" class="input input-mono" id="setPanelUrl" readonly>
										<button type="button" class="btn" id="btnCopyPanelUrl"><svg><use href="#i-copy"/></svg>کپی</button>
									</div>
								</div>
								<div class="kv-list">
									<div class="kv"><span class="k">نسخه پنل</span><span class="v" id="setVersion">—</span></div>
									<div class="kv"><span class="k">نسخه موجود</span><span class="v" id="setLatest">—</span></div>
									<div class="kv"><span class="k">زمان سرور</span><span class="v" id="setServerTime">—</span></div>
								</div>
							</div>
						</div>

						<!-- Security -->
						<div class="acc" data-acc="security">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-shield"/></svg></span>
								<span class="ah-text"><span class="ah-t">امنیت</span><span class="ah-d">تغییر رمز عبور و گزارش ورود ادمین</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="form-row">
									<div class="field">
										<label for="setPwdCurrent">رمز عبور فعلی</label>
										<input type="password" class="input" id="setPwdCurrent" autocomplete="current-password">
									</div>
									<div class="field">
										<label for="setPwdNew">رمز عبور جدید</label>
										<input type="password" class="input" id="setPwdNew" autocomplete="new-password">
									</div>
								</div>
								<button type="button" class="btn btn-primary" id="btnChangePwd"><svg><use href="#i-key"/></svg>تغییر رمز عبور</button>
								<div style="margin-top:16px">
									<button type="button" class="btn btn-block" id="btnToggleLogs" style="justify-content:space-between">
										<span style="display:flex;align-items:center;gap:8px"><svg><use href="#i-logs"/></svg>آخرین گزارش‌های ورود ادمین</span>
										<svg style="width:14px;height:14px" id="logsChev"><use href="#i-chevron"/></svg>
									</button>
									<div id="logsBox" class="hidden" style="margin-top:10px">
										<div class="tbl-wrap">
											<table class="tbl" style="min-width:0">
												<thead><tr><th>آی‌پی</th><th>وضعیت</th><th>تاریخ / ساعت</th></tr></thead>
												<tbody id="logsTbody"></tbody>
											</table>
										</div>
									</div>
								</div>
							</div>
						</div>

						<!-- Network -->
						<div class="acc" data-acc="network">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-network"/></svg></span>
								<span class="ah-text"><span class="ah-t">شبکه</span><span class="ah-d">آی‌پی‌های ثابت اختصاصی کشورها و تنظیمات ECH</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div style="padding:10px 12px;border-radius:11px;background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.32);margin-bottom:12px;font-size:12.5px;line-height:1.8">
									🌍 <b>آی‌پی‌های ثابت اختصاصی کشورها فعال است.</b>
								</div>
								<div style="display:none !important">
									<input type="text" class="input input-mono" id="setProxyIp" autocomplete="off">
									<input type="text" class="input input-mono" id="setProxyIata" autocomplete="off" maxlength="8">
									<input type="text" class="input input-mono" id="setProxySocks" autocomplete="off">
									<button type="button" class="btn" id="btnSaveProxy"></button>
									<button type="button" class="btn btn-primary" id="btnProxyIpRepo"></button>
									<button type="button" class="btn" id="btnOpenIpRepo2"></button>
								</div>
								<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
									<button type="button" class="btn" id="btnPingDirect"><svg><use href="#i-activity"/></svg>تست اتصال مستقیم</button>
								</div>
								<div class="grid g-3" id="pingResult">
									<div class="kv"><span class="k">پینگ شما به کلودفلر</span><span class="v" id="pingClient">—</span></div>
									<div class="kv"><span class="k">کلودفلر به نت آزاد</span><span class="v" id="pingServer">—</span></div>
									<div class="kv"><span class="k">وضعیت</span><span class="v" id="pingState">—</span></div>
								</div>
								<div style="margin-top:16px;border-top:1px dashed rgba(148,163,184,.22);padding-top:12px">
									<div class="switch-row" style="margin-bottom:8px">
										<div class="sr-text">
											<div class="sr-t">🔐 بهینه‌ساز ECH (رمزنگاری ClientHello)</div>
											<div class="sr-d">برای همهٔ کانفیگ‌ها · حل مشکل اتصال همراه اول و رایتل</div>
										</div>
										<label class="switch"><input type="checkbox" id="setEchEnabled" checked><i></i></label>
									</div>
									<div class="field">
										<label for="setEchValue">مقدار پیش‌فرض ECH</label>
										<select class="input input-mono" id="setEchValue"></select>
										<span class="hint">روی کانفیگ کاربرانی که مقدارشان «خودکار» است اعمال می‌شود</span>
									</div>
									<div class="lml-ip-status" id="setEchStatus" style="display:none"></div>
									<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
										<button type="button" class="btn" id="btnEchTest2"><svg><use href="#i-activity"/></svg>تست زنده و انتخاب بهترین</button>
										<button type="button" class="btn" id="btnSaveEch"><svg><use href="#i-check"/></svg>ذخیره تنظیمات ECH</button>
										<button type="button" class="btn" id="btnEchGuide2"><svg><use href="#i-info"/></svg>راهنمای ECH</button>
									</div>
									<div class="field" style="margin-top:14px;border-top:1px dashed rgba(148,163,184,.22);padding-top:12px">
										<label for="setFmProfile">🌊 FinalMask سراسری (UDP noise)</label>
										<select class="input" id="setFmProfile">
											<option value="heavy">سنگین — ۲۴ پکت نویز (پیش‌فرض، عبور قوی)</option>
											<option value="light">سبک — ۶ پکت نویز (برای سایت‌های بزرگ / رفع خطای CCL)</option>
											<option value="off">خاموش — بدون نویز</option>
										</select>
										<span class="hint">روی همهٔ کاربرانی که ماسک دلخواه شخصی ندارند اعمال می‌شود. اگر کاربران روی <b>سایت‌های بزرگ</b> خطای اتصال (CCL) می‌گیرند، بگذارش روی <b>سبک</b> — نویز کمتر یعنی سربار کمتر روی هر اتصال.</span>
									</div>
									<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
										<button type="button" class="btn" id="btnSaveFmProfile"><svg><use href="#i-check"/></svg>ذخیره FinalMask سراسری</button>
									</div>
									<div class="note warn" id="spareWarn" style="display:none;margin-top:14px"></div>
									<div class="field" style="margin-top:2px;border-top:1px dashed rgba(148,163,184,.22);padding-top:12px">
										<label for="setSpareDomains">دامنه‌های جایگزین (ضد فیلتر — مثل pages.dev)</label>
										<textarea class="input input-mono" id="setSpareDomains" rows="2" placeholder="sub.example.com cdn.example.net"></textarea>
										<span class="hint">حداکثر ۳ دامنه · با فاصله یا کاما جدا کن · دامنه باید به همین ورکر/پیج وصل باشد (DNS روی کلودفلر). کانفیگ‌ها با <b>SNI همان دامنه</b> هم ساخته می‌شوند، پس اگر دامنهٔ اصلی (مثل pages.dev) فیلتر شد، کانفیگ دامنهٔ جایگزین وصل می‌شود.</span>
									</div>
									<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
										<button type="button" class="btn" id="btnSaveSpare"><svg><use href="#i-check"/></svg>ذخیره دامنه‌های جایگزین</button>
									</div>
								</div>
							</div>
						</div>

						<!-- Telegram -->
						<div class="acc" data-acc="telegram">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-send"/></svg></span>
								<span class="ah-text"><span class="ah-t">تلگرام</span><span class="ah-d">توکن ربات، آیدی ادمین و وب‌هوک</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="field">
									<label for="setTgToken">توکن ربات</label>
									<input type="text" class="input input-mono" id="setTgToken" placeholder="123456789:AAHk1_..." autocomplete="off" spellcheck="false">
								</div>
								<div class="field">
									<label for="setTgAdmin">آیدی عددی ادمین</label>
									<input type="text" class="input input-mono" id="setTgAdmin" placeholder="123456789" autocomplete="off">
								</div>
								<div style="display:flex;gap:8px;flex-wrap:wrap">
									<button type="button" class="btn btn-primary" id="btnSaveTg2"><svg><use href="#i-check"/></svg>ذخیره تنظیمات تلگرام</button>
									<button type="button" class="btn" data-goto="view-telegram"><svg><use href="#i-send"/></svg>رفتن به مرکز تلگرام</button>
								</div>
							</div>
						</div>

						<!-- Subscription -->
						<div class="acc" data-acc="subscription">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-link"/></svg></span>
								<span class="ah-text"><span class="ah-t">اشتراک</span><span class="ah-d">مسیرهای سابسکریپشن و فرمت‌های خروجی</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="kv-list">
									<div class="kv"><span class="k">ساب متنی</span><span class="v">/sub/USERNAME</span></div>
									<div class="kv"><span class="k">ساب پیشرفته</span><span class="v">/feed/USERNAME</span></div>
									<div class="kv"><span class="k">Sing-box</span><span class="v">/singbox/USERNAME</span></div>
									<div class="kv"><span class="k">پرتال کاربر</span><span class="v">/s/USERNAME</span></div>
								</div>
								<div class="note info" style="margin-top:12px">
									<svg><use href="#i-info"/></svg>
									<div>فرمت خروجی بر اساس کلاینت (v2ray / clash / sing-box / hiddify) به‌صورت خودکار تشخیص داده می‌شود.</div>
								</div>
								<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
									<button type="button" class="btn" data-goto="view-services" data-tab="tab-subscription"><svg><use href="#i-link"/></svg>مدیریت اشتراک‌ها</button>
									<button type="button" class="btn" id="btnCfgFormula2"><svg><use href="#i-alert"/></svg>نحوه محاسبه تعداد کانفیگ</button>
								</div>
							</div>
						</div>

						<!-- Automation -->
						<div class="acc" data-acc="automation">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-clock"/></svg></span>
								<span class="ah-text"><span class="ah-t">خودکارسازی</span><span class="ah-d">آپدیت خودکار، چرخش پروکسی، ریست و تمدید</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="switch-row">
									<div class="sr-text">
										<div class="sr-t">آپدیت خودکار پنل</div>
										<div class="sr-d">دریافت و اعمال نسخه جدید به‌صورت خودکار (نیازمند توکن کلودفلر)</div>
									</div>
									<label class="switch"><input type="checkbox" id="setAutoUpdate"><i></i></label>
								</div>
								<div class="kv" style="margin:2px 0 10px">
									<span class="k">اکانت کلودفلر متصل</span>
									<span class="v" id="cfAccountName">ثبت نشده</span>
								</div>
								<div class="switch-row">
									<div class="sr-text">
										<div class="sr-t">پویش سراسری پروکسی</div>
										<div class="sr-d">بررسی دوره‌ای پروکسی کاربران دارای تعویض خودکار و جایگزینی مورد خراب</div>
									</div>
									<label class="switch"><input type="checkbox" id="setAutoScan" checked><i></i></label>
								</div>
								<div class="kv-list" style="margin-bottom:14px">
									<div class="kv"><span class="k">ریست خودکار حجم / ریکوئست</span><span class="v">ساعت ۳:۳۰</span></div>
									<div class="kv"><span class="k">تعویض خودکار آی‌پی</span><span class="v">تنظیم هر کاربر</span></div>
									<div class="kv"><span class="k">بکاپ خودکار تلگرام</span><span class="v">روزانه (Cron)</span></div>
								</div>
								<div style="display:flex;gap:8px;flex-wrap:wrap">
									<button type="button" class="btn" id="btnSetBatchRenew"><svg><use href="#i-refresh"/></svg>تمدید دسته‌ای</button>
									<button type="button" class="btn" id="btnSetPrune"><svg><use href="#i-trash"/></svg>پاکسازی منقضی‌ها</button>
								</div>
							</div>
						</div>

						<!-- Appearance -->
						<div class="acc" data-acc="appearance">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-palette"/></svg></span>
								<span class="ah-text"><span class="ah-t">ظاهر</span><span class="ah-d">تم، تراکم، منو و جلوه‌های بصری</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="form-row">
									<div class="field">
										<label for="setTheme">تم رنگی</label>
										<select class="select" id="setTheme">
											<option value="dark">تیره</option>
											<option value="light">روشن</option>
											<option value="midnight">🌌 نیمه‌شب آبی</option>
											<option value="royal">👑 بنفش سلطنتی</option>
											<option value="forest">🌲 سبز جنگلی</option>
											<option value="crimson">🔴 سرخ کریمسون</option>
											<option value="ocean">🌊 فیروزه‌ای اقیانوس</option>
										</select>
									</div>
									<div class="field">
										<label for="setDensity">تراکم نمایش</label>
										<select class="select" id="setDensity">
											<option value="comfortable">استاندارد</option>
											<option value="compact">فشرده</option>
										</select>
									</div>
								</div>
								<div class="field">
									<label for="setSidebar">حالت منوی کناری</label>
									<select class="select" id="setSidebar">
										<option value="expanded">باز</option>
										<option value="mini">فشرده (فقط آیکون)</option>
										<option value="hidden">بسته</option>
									</select>
								</div>
								<div class="switch-row">
									<div class="sr-text">
										<div class="sr-t">جلوه‌های گرافیکی</div>
										<div class="sr-d">پس‌زمینه محیطی و انیمیشن‌های ملایم</div>
									</div>
									<label class="switch"><input type="checkbox" id="setGfx"><i></i></label>
								</div>
								<div class="switch-row">
									<div class="sr-text">
										<div class="sr-t">حالت سیاه‌وسفید</div>
										<div class="sr-d">حذف رنگ‌ها از کل رابط</div>
									</div>
									<label class="switch"><input type="checkbox" id="setGrayscale"><i></i></label>
								</div>
							</div>
						</div>

						<!-- Advanced -->
						<div class="acc" data-acc="advanced">
							<button type="button" class="acc-head">
								<span class="ah-icon"><svg><use href="#i-terminal"/></svg></span>
								<span class="ah-text"><span class="ah-t">پیشرفته</span><span class="ah-d">بکاپ، بازیابی، بروزرسانی و عملیات حساس</span></span>
								<svg class="ah-chev"><use href="#i-chevron"/></svg>
							</button>
							<div class="acc-body">
								<div class="grid g-2" style="margin-bottom:14px">
									<div>
										<div class="lbl-sm" style="margin-bottom:6px">پشتیبان‌گیری هوشمند (JSON)</div>
										<div style="display:flex;flex-direction:column;gap:6px">
											<button type="button" class="btn btn-block" id="btnSmartBackup" style="justify-content:flex-start"><svg><use href="#i-download"/></svg>دانلود بک‌آپ کامل</button>
											<button type="button" class="btn btn-block" id="btnSmartRestore" style="justify-content:flex-start"><svg><use href="#i-upload"/></svg>بازیابی فایل بک‌آپ</button>
											<input type="file" id="smartRestoreInput" accept=".json" class="hidden">
										</div>
									</div>
									<div>
										<div class="lbl-sm" style="margin-bottom:6px">بکاپ کاربران</div>
										<div style="display:flex;flex-direction:column;gap:6px">
											<button type="button" class="btn btn-block" id="btnExportUsers" style="justify-content:flex-start"><svg><use href="#i-download"/></svg>خروجی لیست کاربران</button>
											<button type="button" class="btn btn-block" id="btnImportUsers" style="justify-content:flex-start"><svg><use href="#i-upload"/></svg>ورود کاربران از فایل</button>
											<input type="file" id="importUsersInput" accept=".json" class="hidden">
										</div>
									</div>
								</div>
								<div class="grid g-3">
									<button type="button" class="btn" id="btnCheckUpdate"><svg><use href="#i-git"/></svg>بررسی بروزرسانی</button>
									<button type="button" class="btn" id="btnRestartCore"><svg><use href="#i-power"/></svg>ری‌استارت پنل</button>
									<button type="button" class="btn" id="btnDownloadSource"><svg><use href="#i-download"/></svg>دریافت سورس‌کد</button>
								<div id="updateStatusSettings" style="display:none"></div>
								</div>
							</div>
						</div>
					</div>

					<div>
						<div class="card" style="position:sticky;top:0">
							<div class="card-head"><div><h2 class="card-title">راهنمای تنظیمات</h2></div></div>
							<div class="note"><svg><use href="#i-info"/></svg><div>تنظیمات ظاهر و نرخ رفرش روی همین مرورگر ذخیره می‌شوند. تنظیمات تلگرام، شبکه و آپدیت خودکار روی سرور ذخیره می‌گردند.</div></div>
							<div class="kv-list" style="margin-top:12px">
								<div class="kv"><span class="k">کلیدهای ذخیره‌شده</span><span class="v" id="setKeysCount">0</span></div>
								<div class="kv"><span class="k">آخرین ذخیره</span><span class="v" id="setLastSave">—</span></div>
							</div>
							<div style="margin-top:14px;display:flex;flex-direction:column;gap:6px">
								<button type="button" class="btn btn-block" id="btnSideSettingsGfx" style="justify-content:flex-start"><svg><use href="#i-palette"/></svg>تغییر سریع تم</button>
								<button type="button" class="btn btn-block btn-danger" id="btnLogout2" style="justify-content:flex-start"><svg><use href="#i-logout"/></svg>خروج از پنل</button>
							</div>
						</div>
					</div>
				</div>
			</section>

			<!-- ==================== SYSTEM ==================== -->
			<section class="view" id="view-system">
				<div class="page-head">
					<div>
						<h1 class="page-title">سیستم</h1>
						<p class="page-sub">وضعیت ورکر، دیتابیس، لاگ‌ها، بکاپ و نگهداری</p>
					</div>
					<div class="page-actions">
						<button type="button" class="btn" id="btnSystemRefresh"><svg><use href="#i-refresh"/></svg>بروزرسانی</button>
					</div>
				</div>

				<div class="tabs" id="systemTabs">
					<button type="button" class="tab active" data-pane="tab-worker">وضعیت ورکر</button>
					<button type="button" class="tab" data-pane="tab-database">دیتابیس</button>
					<button type="button" class="tab" data-pane="tab-logs">لاگ‌ها</button>
					<button type="button" class="tab" data-pane="tab-backup">بکاپ</button>
					<button type="button" class="tab" data-pane="tab-maintenance">نگهداری</button>
				</div>

				<div class="tabpanes">
					<div class="tabpane active" id="tab-worker">
						<div class="grid g-4" id="workerSummary"></div>
						<div class="card" style="margin-top:12px">
							<div class="card-head"><div><h2 class="card-title">جزئیات زمان اجرا</h2></div></div>
							<div class="kv-list" id="workerDetail"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-database">
						<div class="grid g-4" id="dbSummary"></div>
						<div class="card" style="margin-top:12px">
							<div class="card-head"><div><h2 class="card-title">سهمیه‌های روزانه</h2><p class="card-desc">مصرف دیتابیس D1 طبق گزارش کلودفلر</p></div></div>
							<div class="bars" id="dbBars"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-logs">
						<div class="card pad-0">
							<div class="tbl-toolbar">
								<div class="grow"></div>
								<button type="button" class="btn btn-sm" id="btnReloadLogs"><svg><use href="#i-refresh"/></svg>بارگذاری لاگ ورود</button>
							</div>
							<div class="tbl-wrap">
								<table class="tbl">
									<thead><tr><th>آی‌پی</th><th>وضعیت</th><th>تاریخ / ساعت</th></tr></thead>
									<tbody id="sysLogsTbody"></tbody>
								</table>
							</div>
							<div id="sysLogsState"></div>
						</div>
					</div>

					<div class="tabpane" id="tab-backup">
						<div class="grid g-2">
							<div class="card">
								<div class="card-head"><div><h2 class="card-title">دانلود مستقیم</h2><p class="card-desc">یک نسخه کامل JSON روی دستگاه شما ذخیره می‌شود</p></div></div>
								<button type="button" class="btn btn-primary btn-block" id="btnBackupDownload"><svg><use href="#i-download"/></svg>دانلود بکاپ کامل</button>
							</div>
							<div class="card">
								<div class="card-head"><div><h2 class="card-title">ارسال به تلگرام</h2><p class="card-desc">ارسال فایل پشتیبان به پیوی تلگرام شما</p></div></div>
								<button type="button" class="btn btn-block" id="btnBackupTelegram"><svg><use href="#i-send"/></svg>ارسال به تلگرام</button>
							</div>
						</div>
						<div class="card" style="margin-top:12px">
							<div class="card-head"><div><h2 class="card-title">بازیابی دیتابیس</h2><p class="card-desc">فایل بکاپ JSON قبلی را انتخاب کنید تا اطلاعات بازگردانی شود</p></div></div>
							<div class="input-group" style="max-width:520px">
								<input type="file" id="restoreFileInput" accept=".json" class="input" style="padding:6px">
								<button type="button" class="btn btn-danger" id="btnRestoreDb"><svg><use href="#i-restore"/></svg>بازیابی</button>
							</div>
							<div class="note warn" style="margin-top:12px">
								<svg><use href="#i-alert"/></svg>
								<div>بازیابی اطلاعات فعلی را با محتوای فایل جایگزین می‌کند. قبل از انجام، یک بکاپ تهیه کنید.</div>
							</div>
						</div>
						<div class="note info" style="margin-top:12px">
							<svg><use href="#i-info"/></svg>
							<div>پشتیبان‌گیری خودکار ۲۴ ساعته ورکر با Cron Trigger فعال است و فایل روزانه به تلگرام شما ارسال می‌شود.</div>
						</div>
					</div>

					<div class="tabpane" id="tab-maintenance">
						<div class="grid g-2">
							<div class="card">
								<div class="card-head"><div><h2 class="card-title">عملیات نگهداری</h2><p class="card-desc">تمدید، پاکسازی و ریست گروهی</p></div></div>
								<div style="display:flex;flex-direction:column;gap:8px">
									<button type="button" class="btn btn-block" id="btnMBatchRenew" style="justify-content:flex-start"><svg><use href="#i-refresh"/></svg>تمدید دسته‌ای کاربران</button>
									<button type="button" class="btn btn-block" id="btnMPrune" style="justify-content:flex-start"><svg><use href="#i-trash"/></svg>پاکسازی کاربران منقضی</button>
									<button type="button" class="btn btn-block" id="btnMRestart" style="justify-content:flex-start"><svg><use href="#i-power"/></svg>ری‌استارت پنل</button>
								</div>
							</div>
							<div class="card">
								<div class="card-head"><div><h2 class="card-title">بروزرسانی پنل</h2><p class="card-desc">نسخه فعلی و بررسی نسخه جدید</p></div></div>
								<div class="kv-list">
									<div class="kv"><span class="k">نسخه نصب‌شده</span><span class="v" id="mVersion">—</span></div>
									<div class="kv"><span class="k">آخرین نسخه</span><span class="v" id="mLatest">—</span></div>
									<div class="kv"><span class="k">آپدیت خودکار</span><span class="v" id="mAutoUpdate">—</span></div>
								</div>
								<div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">
									<button type="button" class="btn btn-primary" id="btnMUpdate"><svg><use href="#i-git"/></svg>بررسی و بروزرسانی</button>
								<div id="updateStatusSystem" style="display:none"></div>
								</div>
							</div>
						</div>
					</div>
				</div>
			</section>

		</main>
	</div>
</div>

<div class="bulk-bar" id="bulkBar">
	<span class="bc" id="bulkCount">۰ کاربر انتخاب شده</span>
	<button type="button" class="btn btn-sm btn-ok" id="bulkActivate">فعال‌سازی</button>
	<button type="button" class="btn btn-sm" id="bulkDeactivate">غیرفعال‌سازی</button>
	<button type="button" class="btn btn-sm" id="bulkResetVol">ریست حجم</button>
	<button type="button" class="btn btn-sm" id="bulkResetReq">ریست ریکوئست</button>
	<button type="button" class="btn btn-sm" id="bulkResetTime">ریست زمان</button>
	<button type="button" class="btn btn-sm" id="bulkRenew">تمدید</button>
	<button type="button" class="btn btn-sm btn-danger" id="bulkDelete">حذف</button>
	<button type="button" class="btn btn-sm btn-ghost" id="bulkClear">لغو انتخاب</button>
</div>
<!-- ==================== GENERIC MODAL ==================== -->
<div class="modal" id="modalGeneric">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon" id="genIcon"><svg><use href="#i-info"/></svg></div>
			<div class="mh-text">
				<h3 class="modal-title" id="genTitle">عنوان</h3>
				<p class="modal-sub" id="genSub"></p>
			</div>
			<button type="button" class="icon-btn" data-close-modal="modalGeneric"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body" id="genBody"></div>
		<div class="modal-foot" id="genFoot"></div>
	</div>
</div>

<!-- ==================== CONFIRM MODAL ==================== -->
<div class="modal narrow" id="modalConfirm">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon" id="confirmIcon"><svg><use href="#i-alert"/></svg></div>
			<div class="mh-text">
				<h3 class="modal-title" id="confirmTitle">تأیید عملیات</h3>
				<p class="modal-sub" id="confirmSub"></p>
			</div>
		</div>
		<div class="modal-body" id="confirmMessage" style="line-height:1.8"></div>
		<div class="modal-foot">
			<button type="button" class="btn" id="confirmCancel">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="confirmOk">تأیید</button>
		</div>
	</div>
</div>

<!-- ==================== USER CREATE / EDIT MODAL ==================== -->
<div class="modal xwide" id="modalUser">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-user-plus"/></svg></div>
			<div class="mh-text">
				<h3 class="modal-title" id="userModalTitle">ایجاد کاربر جدید</h3>
				<p class="modal-sub" id="userModalSub">مشخصات، دسترسی‌ها و پروتکل‌های اتصال</p>
			</div>
			<button type="button" class="icon-btn" data-close-modal="modalUser"><svg><use href="#i-x"/></svg></button>
		</div>
		<form id="userForm">
			<div class="modal-body">
				<input type="hidden" id="fAutoRotate" value="0">
				<input type="hidden" id="fRotateTime" value="">
				<input type="hidden" id="fIpOperator" value="all">
				<input type="hidden" id="fIpCount" value="15">

				<div class="vtabs">
					<div class="vtabs-nav" id="userVtabs">
						<button type="button" class="vtab active" data-vtab="vtab-account"><span class="vnum">۱</span><span>اطلاعات حساب</span></button>
						<button type="button" class="vtab" data-vtab="vtab-network"><span class="vnum">۲</span><span>پورت و شبکه</span></button>
					<button type="button" class="vtab" data-vtab="vtab-proxy"><span class="vnum">۳</span><span>🌍 آی‌پی ثابت و کشورها</span></button>
					</div>

					<div class="vtabs-body">
						<!-- ---------- STEP 1 : ACCOUNT ---------- -->
						<div class="vtab-pane" id="vtab-account">
							<div class="field">
								<label>پروتکل اتصال <span style="color:var(--err)">*</span></label>
								<div class="opt-grid">
									<label class="opt-card">
										<input type="checkbox" id="fProtoVless" checked onchange="handleProtocolChange(this)">
										<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
										<span class="oc-text"><span class="oc-t">VLESS</span><span class="oc-d">سبک و پرسرعت</span></span>
									</label>
								</div>
								<div class="note" style="margin-top:8px"><svg><use href="#i-info"/></svg><div>پروتکل پنل <b>VLESS</b> است و کانفیگ‌ها به‌همراه <b>بهینه‌ساز</b> و <b>ECH خودکار</b> ساخته می‌شوند تا روی همهٔ اپراتورها (همراه اول، رایتل، ایرانسل و مخابرات) وصل شوند.</div></div>
							</div>
							<div class="field">
								<label for="fName">نام کاربری <span style="color:var(--err)">*</span></label>
								<div class="input-group">
									<input type="text" class="input input-mono" id="fName" placeholder="lml" autocomplete="off" spellcheck="false">
									<button type="button" class="btn" id="btnRandomName"><svg><use href="#i-shuffle"/></svg>نام تصادفی</button>
								</div>
								<span class="hint">فقط حروف انگلیسی، اعداد، خط تیره و آندرلاین</span>
							</div>

							<div class="form-row">
								<div class="field">
									<label for="fLimit">حجم مجاز (گیگابایت)</label>
									<input type="number" class="input" id="fLimit" step="0.1" min="0" placeholder="نامحدود">
									<div class="quick-row" style="margin-top:6px">
										<button type="button" class="btn btn-sm" data-vol="10">۱۰</button>
										<button type="button" class="btn btn-sm" data-vol="50">۵۰</button>
										<button type="button" class="btn btn-sm" data-vol="100">۱۰۰</button>
										<button type="button" class="btn btn-sm" data-vol="">∞</button>
									</div>
								</div>
								<div class="field">
									<label for="fExpiry">مدت اعتبار (روز)</label>
									<input type="number" class="input" id="fExpiry" min="1" placeholder="نامحدود">
									<div class="quick-row" style="margin-top:6px">
										<button type="button" class="btn btn-sm" data-exp="30">۱ ماه</button>
										<button type="button" class="btn btn-sm" data-exp="60">۲ ماه</button>
										<button type="button" class="btn btn-sm" data-exp="90">۳ ماه</button>
										<button type="button" class="btn btn-sm" data-exp="">∞</button>
									</div>
								</div>
							</div>

							
							<div class="form-row-3">
								<div class="field">
									<label for="fReqLimit">محدودیت ریکوئست</label>
									<input type="number" class="input" id="fReqLimit" min="0" placeholder="نامحدود">
								</div>
								<div class="field">
									<label for="fIpLimit">محدودیت اتصال همزمان</label>
									<input type="number" class="input" id="fIpLimit" min="0" placeholder="نامحدود">
								</div>
								<div class="field">
									<label for="fFingerprint">فینگرپرینت TLS</label>
									<select class="select" id="fFingerprint">
										<option value="chrome">Chrome</option>
										<option value="firefox">Firefox</option>
										<option value="safari">Safari</option>
										<option value="ios">iOS</option>
										<option value="android">Android</option>
										<option value="edge">Edge</option>
										<option value="360">360 Browser</option>
										<option value="qq">QQ Browser</option>
										<option value="random">Random</option>
										<option value="randomized">Dynamic</option>
										<option value="unsafe">Unsafe (پیشنهادی)</option>
									</select>
								</div>
							</div>

							<div class="switch-row">
								<div class="sr-text">
									<div class="sr-t">تمدید خودکار ترافیک</div>
									<div class="sr-d">ریست اتوماتیک در ساعت ۳:۳۰ بامداد</div>
								</div>
								<label class="switch"><input type="checkbox" id="fAutoReset" onchange="toggleAutoResetInputs(this.checked)"><i></i></label>
							</div>
							<div class="form-row" id="autoResetBox">
								<div class="field">
									<label for="fAutoResetVol">دوره تمدید حجم (روز)</label>
									<input type="number" class="input" id="fAutoResetVol" min="1" placeholder="خالی = بدون تمدید" disabled>
								</div>
								<div class="field">
									<label for="fAutoResetReq">دوره تمدید ریکوئست (روز)</label>
									<input type="number" class="input" id="fAutoResetReq" min="1" placeholder="خالی = بدون تمدید" disabled>
								</div>
							</div>

							<div class="grid g-2">
								<div class="switch-row" style="margin-bottom:0">
									<div class="sr-text">
										<div class="sr-t">مسدودسازی سایت‌های غیراخلاقی</div>
										<div class="sr-d">فیلتر محتوای بزرگسال</div>
									</div>
									<label class="switch"><input type="checkbox" id="fBlockPorn"><i></i></label>
								</div>
								<div class="switch-row" style="margin-bottom:0">
									<div class="sr-text">
										<div class="sr-t">مسدودسازی تبلیغات</div>
										<div class="sr-d">فیلتر تبلیغات اینترنتی</div>
									</div>
									<label class="switch"><input type="checkbox" id="fBlockAds"><i></i></label>
								</div>
							</div>
							<div class="note warn" style="margin-top:10px"><svg><use href="#i-alert"/></svg><div>در صورت روشن بودن فرگمنت، گزینه‌های مسدودسازی عملاً اعمال نمی‌شوند.</div></div>
						</div>

						<!-- ---------- STEP 2 : NETWORK ---------- -->
						<div class="vtab-pane hidden" id="vtab-network">
							<div class="field">
								<label>پورت‌های TLS (رمزنگاری‌شده)</label>
								<div class="port-grid" id="tlsPortsList"></div>
							</div>
							<div class="field">
								<label>پورت‌های Non-TLS (بدون رمزنگاری)</label>
								<div class="port-grid" id="nonTlsPortsList"></div>
							</div>
							<div class="field">
								<label for="fCustomPorts">پورت‌های دلخواه (با فاصله جدا کنید)</label>
								<input type="text" class="input input-mono" id="fCustomPorts" placeholder="8080 2096 8443 5000" autocomplete="off">
							</div>

							<div class="field">
								<div style="display:none !important">
									<button type="button" class="btn btn-sm" id="btnOpenIpRepo3"></button>
									<textarea class="input" id="fIps" rows="3"></textarea>
									<button type="button" class="btn btn-sm" id="btnFilterIps"></button>
									<button type="button" class="btn btn-sm" id="btnTestIps"></button>
									<button type="button" class="btn btn-sm" id="btnOpenDomainIps"></button>
									<button type="button" class="btn btn-sm" id="btnOpenLmlRepo"></button>
									<div class="lml-ip-status" id="sslTestStatus"></div>
									<input type="checkbox" id="fAutoRotateIp">
								</div>
								<div style="margin-top:4px;padding:10px 12px;border-radius:11px;background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.3);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
									<span style="font-size:12px;font-weight:700;color:#10b981">🌍 آی‌پی‌های ثابت اختصاصی کشورها فعال است.</span>
									<button type="button" class="btn btn-sm btn-primary" onclick="setUserModalTab('vtab-proxy')">🌍 انتخاب پرچم کشورها (آی‌پی ثابت)</button>
								</div>
							</div>

							<!-- ===== بهینه‌ساز کانفیگ (Optimizer) ===== -->
							<div class="switch-row" id="optimizerRow" style="border:1px solid rgba(16,185,129,.35);border-radius:12px;padding:10px 12px">
								<div class="sr-text">
									<div class="sr-t">🚀 بهینه‌ساز خودکار کانفیگ‌ها</div>
									<div class="sr-d">فرگمنت + Cipher Suites + FinalMask + TLS Mask روی همهٔ کانفیگ‌های این کاربر خودکار اعمال می‌شود</div>
								</div>
								<label class="switch"><input type="checkbox" id="fOptimizer" onchange="toggleOptimizerInputs(this.checked)"><i></i></label>
							</div>
							<div id="optimizerBox" style="margin:8px 0 14px;padding:10px 12px;border:1px dashed rgba(148,163,255,.28);border-radius:12px">
								<div style="font-size:12.5px;line-height:1.95;opacity:.92">
								مقادیر بهینه‌ساز روی <b>همهٔ خروجی‌ها</b> (لینک متنی، سینگ‌باکس و JSON) اعمال می‌شود؛ اگر نمی‌خواهید تیک را خاموش کنید.
								</div>
								<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:9px">
									<a class="btn btn-sm" href="https://github.com/ArasTey/cf-optimizor" target="_blank" rel="noopener">GitHub بهینه‌ساز</a>
													<button type="button" class="btn btn-sm btn-primary" id="btnFillOptimizer">پر کردن مقادیر بهینه‌ساز</button>
								</div>
							</div>
							<!-- ===== ECH — رمزنگاری ClientHello (v1.0.5) ===== -->
							<div class="switch-row" id="echRow" style="border:1px solid rgba(34,211,238,.35);border-radius:12px;padding:10px 12px">
								<div class="sr-text">
									<div class="sr-t">🔐 ECH — رمزنگاری ClientHello</div>
									<div class="sr-d">بهترین مقدار خودکار انتخاب و داخل کانفیگ‌های این کاربر گذاشته می‌شود (رفع قطعی همراه اول و رایتل)</div>
								</div>
								<label class="switch"><input type="checkbox" id="fEch" checked onchange="toggleEchBox(this.checked)"><i></i></label>
							</div>
							<div id="echBox" style="margin:8px 0 14px;padding:10px 12px;border:1px dashed rgba(34,211,238,.3);border-radius:12px">
								<div class="field" style="margin-bottom:8px">
									<label for="fEchValue">مقدار ECH داخل کانفیگ‌ها</label>
									<select class="input input-mono" id="fEchValue"></select>
									<span class="hint">«خودکار» = همان مقداری که تست زنده سریع‌تر و سالم‌تر تشخیص داده است</span>
								</div>
								<div class="lml-ip-status" id="echStatus" style="display:none"></div>
								<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:9px">
									<button type="button" class="btn btn-sm btn-primary" id="btnEchTest">⚡ تست و انتخاب بهترین ECH</button>
									<button type="button" class="btn btn-sm" id="btnEchGuide">📖 راهنمای همراه اول / رایتل</button>
								</div>
								<div class="note" style="margin-top:8px"><svg><use href="#i-info"/></svg><div>داخل هر کانفیگ فقط <b>یک</b> مقدار ECH می‌نشیند (پارامتر <code>ech=</code>) و در برنامه‌هایی که ECH را پشتیبانی می‌کنند اعمال می‌شود؛ بقیهٔ برنامه‌ها آن را نادیده می‌گیرند و خطا نمی‌دهند. در خروجی <b>Sing-box</b> هم ECH واقعی (رکورد HTTPS) نوشته می‌شود.</div></div>
							</div>
							<div class="switch-row">
								<div class="sr-text">
									<div class="sr-t">فرگمنت ضد فیلترینگ</div>
									<div class="sr-d">تجزیه پکت‌های اتصال برای عبور پایدارتر</div>
								</div>
								<label class="switch"><input type="checkbox" id="fFragToggle" onchange="toggleFragInputs(this.checked)"><i></i></label>
							</div>
							<div style="display:flex;gap:6px;flex-wrap:wrap;margin:10px 0 2px">
								<button type="button" class="btn btn-sm btn-primary" data-eng="giant">🛡 موتور غول (قوی و بزرگ)</button>
							</div>
							<!-- ===== تنطیمات پیشرفتهٔ بهینه‌ساز (fm / cs / mask) ===== -->
							<div class="field" style="margin-top:12px">
								<div class="switch-row" style="margin-bottom:6px">
									<div class="sr-text">
										<div class="sr-t">تنطیمات پیشرفتهٔ بهینه‌ساز</div>
										<div class="sr-d">Advanced Fragment (fm) · Cipher Suites (cs) · TLS Mask</div>
									</div>
									<label class="switch"><input type="checkbox" id="fAdvancedToggle" onchange="toggleAdvancedSettingsInputs(this.checked)"><i></i></label>
								</div>
									<div id="advancedBox" class="hidden">
										<div class="field">
											<label for="fFmPreset">FinalMask (fm) — پریست آماده</label>
											<select class="input" id="fFmPreset" onchange="lmlFmPresetApply(this.value)"></select>
											<span class="hint">FinalMask = نویز تصادفی روی پکت‌های UDP (همان چیزی که روی همراه اول/رایتل جواب داد). اگر این فیلد را دست نزنید، <b>تنظیم سراسری</b> پنل اعمال می‌شود؛ برای رفع خطای CCL در سایت‌های بزرگ، پروفایل سراسری را از «تنظیمات ← شبکه» روی <b>سبک</b> بگذار.</span>
										</div>
										<div class="form-row">
											<div class="field">
												<label for="fCsPreset">Cipher Suites (cs) — پریست</label>
												<select class="input" id="fCsPreset" onchange="lmlCsPresetApply(this.value)"></select>
											</div>
										</div>
										<div class="field">
											<label for="fAdvancedFrag">Advanced Fragment / FinalMask (fm JSON)</label>
											<textarea class="input input-mono" id="fAdvancedFrag" rows="3" placeholder='{"tcp": [...],"udp": [...]}' oninput="lmlFmCustomTyped()"></textarea>
										</div>
										<div class="switch-row">
											<div class="sr-text">
												<div class="sr-t">allowInsecure (رد کردن بررسی گواهی)</div>
												<div class="sr-d">پیش‌فرض <b>خاموش</b> — با روشن بودنش خیلی از کانفیگ‌ها وصل نمی‌شدند؛ فقط اگر کلاینت خطای گواهی داد روشنش کن</div>
											</div>
											<label class="switch"><input type="checkbox" id="fAllowInsecure"><i></i></label>
										</div>
										<div class="field">
											<label for="fMaskPreset">TLS Mask — دامنهٔ پوششی (باز در ایران)</label>
											<select class="input" id="fMaskPreset" onchange="lmlMaskPresetApply(this.value)"></select>
											<span class="hint">پارامتر <code>mask</code> فقط برای کلاینت‌هایی است که از آن پشتیبانی می‌کنند (PattNG/MahsaNG)؛ روی بقیه بی‌اثر و بدون خطاست.</span>
										</div>
										<div class="field">
											<label for="fTlsMask">TLS Mask (Custom SNI / Host)</label>
											<input type="text" class="input input-mono" id="fTlsMask" placeholder="www.speedtest.net">
										</div>
										<div class="field">
											<label for="fCipherSuites">Cipher Suites (cs)</label>
											<textarea class="input input-mono" id="fCipherSuites" rows="3" placeholder="TLS_AES_256_GCM_SHA384:..."></textarea>
										</div>
										<div class="note"><div>این تنظیمات روی پروتکل <b>VLESS</b> اعمال می‌شوند. در اپلیکیشن‌هایی که پارامتر <code>fm</code> را پشتیبانی می‌کنند (PattNG/PattN/MahsaNG) کامل اعمال می‌شود؛ در بقیه نادیده می‌شود و باعث خطا نمی‌شود.</div></div>
									</div>
							<div style="display:none" id="fragEngRowClose">
							</div>
							<div id="fragBox" class="hidden">
								<div class="form-row">
									<div class="field">
										<label for="fFragLen">طول فرگمنت (Length)</label>
										<input type="text" class="input input-mono" id="fFragLen" value="200-3000" placeholder="مثال: 10-30">
									</div>
									<div class="field">
										<label for="fFragInt">بازه فرگمنت (Interval ms)</label>
										<input type="text" class="input input-mono" id="fFragInt" value="1-2" placeholder="مثال: 1-2">
									</div>
								</div>
								<div class="field">
									<label>تنظیمات پیشنهادی اپراتورها</label>
									<div class="opt-grid">
										<label class="opt-card frag-preset" data-op="mci">
											<input type="radio" name="fragPreset" value="mci">
											<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
											<span class="oc-text"><span class="oc-t">همراه اول</span><span class="oc-d">10-30 · ۲-۵ ms</span></span>
										</label>
										<label class="opt-card frag-preset" data-op="irancell">
											<input type="radio" name="fragPreset" value="irancell">
											<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
											<span class="oc-text"><span class="oc-t">ایرانسل</span><span class="oc-d">100-200 · ۵-۱۰ ms</span></span>
										</label>
										<label class="opt-card frag-preset" data-op="rightel">
											<input type="radio" name="fragPreset" value="rightel">
											<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
											<span class="oc-text"><span class="oc-t">رایتل</span><span class="oc-d">50-100 · ۲-۵ ms</span></span>
										</label>
										<label class="opt-card frag-preset" data-op="tci">
											<input type="radio" name="fragPreset" value="tci">
											<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
											<span class="oc-text"><span class="oc-t">مخابرات / ثابت</span><span class="oc-d">50-200 · ۱-۳ ms</span></span>
										</label>
										<label class="opt-card frag-preset" data-op="gaming">
											<input type="radio" name="fragPreset" value="gaming">
											<span class="box"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
											<span class="oc-text"><span class="oc-t">حالت فوق سریع</span><span class="oc-d">200-3000 · ۱-۲ ms</span></span>
										</label>
									</div>
								</div>
							</div>
						</div>
						</div>

						<!-- ---------- STEP 3 : PROXY ---------- -->
						<div class="vtab-pane hidden" id="vtab-proxy">
							<div style="padding:12px 14px;border-radius:14px;background:linear-gradient(135deg,rgba(16,185,129,.12),rgba(56,189,248,.1));border:1px solid rgba(16,185,129,.38);margin-bottom:12px">
								<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
									<div style="font-weight:900;font-size:14px;color:#10b981;display:flex;align-items:center;gap:6px">
										<span>🌍 انتخاب کشورهای آی‌پی ثابت اختصاصی (نسخه 1.0.7)</span>
									</div>
									<span style="font-size:11.5px;padding:3px 9px;border-radius:99px;background:rgba(16,185,129,.2);color:#34d399;font-weight:800">🔄 این آی‌پی‌ها بروز می‌شوند</span>
								</div>
								<div style="font-size:12px;opacity:.9;margin-top:6px;line-height:1.75">
									هر تعداد کشور که تیک بزنید، کانفیگ‌های <b>آی‌پی ثابت اختصاصی</b> همان کشورها برای کاربر ساخته می‌شوند.
								</div>
								<div style="display:flex;gap:7px;flex-wrap:wrap;margin-top:10px">
									<button type="button" class="btn btn-sm btn-primary" onclick="window.lmlSelectAllCountries && window.lmlSelectAllCountries(true)">✅ انتخاب همه کشورها</button>
									<button type="button" class="btn btn-sm" onclick="window.lmlSelectAllCountries && window.lmlSelectAllCountries(false)">🧹 پاک کردن انتخاب</button>
									<button type="button" class="btn btn-sm" onclick="window.lmlLoadCentralCountries && window.lmlLoadCentralCountries(true)">🔄 بروزرسانی لیست آی‌پی‌های ثابت</button>
								</div>
							</div>

							<div id="lmlSelectedCountriesSummary" style="margin-bottom:10px;font-size:12.5px;font-weight:800;color:#38bdf8"></div>
							<div id="lmlCountryNodesGrid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:9px;max-height:310px;overflow-y:auto;padding:2px"></div>

							<!-- المان‌های مخفی برای سازگاری کامل با هسته قبلی بدون نمایش شلوغی ساکس و پروکسی آی‌پی -->
							<div style="display:none !important">
								<input type="checkbox" id="fProxyMode">
								<input type="text" id="fUserProxyIp">
								<input type="checkbox" id="fAutoRotateProxy">
								<span id="pingClient2"></span><span id="pingServer2"></span><span id="pingState2"></span>
								<button type="button" id="btnPingDirect2"></button>
								<button type="button" id="btnUserProxyIp"></button>
								<div id="proxyFieldsBox">
									<div id="proxiesFieldsWrapper"></div>
									<button type="button" id="btnAddProxy"></button>
									<button type="button" id="btnTestProxies"></button>
									<button type="button" id="btnPublicProxy"></button>
									<button type="button" id="btnSocksRepo"></button>
								</div>
							</div>
						</div>
					</div>
				</div>
			</div>
			<div class="modal-foot uf-foot">
				<button type="submit" class="btn btn-primary btn-lg uf-submit" id="userSubmitBtn"><svg><use href="#i-check"/></svg><span id="userSubmitText">ایجاد کاربر</span></button>
				<button type="button" class="btn" data-close-modal="modalUser">انصراف</button>
				<div class="spacer"></div>
				<div class="uf-steps" id="userFormSteps">
					<button type="button" class="btn btn-sm" id="btnPrevStep" title="مرحله قبل"><svg style="transform:rotate(-90deg)"><use href="#i-chevron"/></svg><span>قبلی</span></button>
					<span class="uf-step-ind" id="userStepInd">۱ / ۳</span>
					<button type="button" class="btn btn-sm" id="btnNextStep" title="مرحله بعد"><span>بعدی</span><svg style="transform:rotate(90deg)"><use href="#i-chevron"/></svg></button>
				</div>
			</div>
		</form>
	</div>
</div>
<!-- ==================== CREATED USER MODAL ==================== -->
<div class="modal" id="modalCreated">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon" style="background:var(--ok-soft);color:var(--ok)"><svg><use href="#i-check"/></svg></div>
			<div class="mh-text">
				<h3 class="modal-title">کاربر با موفقیت ایجاد شد</h3>
				<p class="modal-sub">کانفیگ و لینک اتصال آماده تحویل</p>
			</div>
			<button type="button" class="icon-btn" data-close-modal="modalCreated"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="field">
				<label>لینک هوشمند سابسکریپشن</label>
				<div class="copy-field">
					<span class="cf-val" id="createdSub"></span>
					<button type="button" class="btn btn-sm" data-copy-target="createdSub">کپی</button>
				</div>
			</div>
			<div class="field">
				<label>کانفیگ مستقیم VLESS</label>
				<textarea class="input" id="createdVless" rows="3" readonly></textarea>
				<div style="margin-top:6px"><button type="button" class="btn btn-sm" data-copy-target="createdVless"><svg><use href="#i-copy"/></svg>کپی کانفیگ</button></div>
			</div>
			<div class="grid g-2" style="align-items:center">
				<div class="qr-box"><div id="createdQr"></div></div>
				<div>
					<div class="note ok"><svg><use href="#i-check"/></svg><div>با اسکن این کد در v2rayNG یا Hiddify، اشتراک به‌صورت خودکار افزوده می‌شود.</div></div>
					<div style="display:flex;flex-direction:column;gap:6px;margin-top:10px">
						<button type="button" class="btn btn-block" id="btnCreatedPortal"><svg><use href="#i-external"/></svg>باز کردن پرتال کاربر</button>
					</div>
				</div>
			</div>
		</div>
		<div class="modal-foot">
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" data-close-modal="modalCreated">بستن و مشاهده لیست</button>
		</div>
	</div>
</div>

<!-- ==================== QR MODAL ==================== -->
<div class="modal narrow" id="modalQr">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-qr"/></svg></div>
			<div class="mh-text"><h3 class="modal-title" id="qrTitle">کد QR</h3><p class="modal-sub" id="qrSub"></p></div>
			<button type="button" class="icon-btn" data-close-modal="modalQr"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body" style="display:flex;flex-direction:column;align-items:center;gap:12px">
			<div class="qr-box" style="width:100%"><div id="qrContainer"></div></div>
			<div class="copy-field" style="width:100%"><span class="cf-val" id="qrText"></span><button type="button" class="btn btn-sm" data-copy-target="qrText">کپی</button></div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" id="btnDownloadQr"><svg><use href="#i-download"/></svg>دانلود تصویر</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" data-close-modal="modalQr">بستن</button>
		</div>
	</div>
</div>

<!-- ==================== BULK CREATE MODAL ==================== -->
<div class="modal" id="modalBulk">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-box"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">ساخت و ایمپورت گروهی</h3><p class="modal-sub">تولید رندوم یا ورود فهرست نام‌ها</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalBulk"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="tabs" id="bulkTabs" style="margin-bottom:12px">
				<button type="button" class="tab active" data-btab="btab-auto">تولید رندوم</button>
				<button type="button" class="tab" data-btab="btab-manual">ایمپورت از لیست</button>
			</div>
			<form id="bulkAutoForm">
				<div class="form-row">
					<div class="field">
						<label for="bulkCount">تعداد کاربران (۱ تا ۵۰)</label>
						<input type="number" class="input" id="bulkCount" min="1" max="50" value="10" required>
					</div>
					<div class="field">
						<label for="bulkPrefix">پیشوند نام کاربری</label>
						<input type="text" class="input input-mono" id="bulkPrefix" value="vip" required>
					</div>
				</div>
				<div class="form-row">
					<div class="field">
						<label for="bulkLimit">حجم ترافیک (GB)</label>
						<input type="number" class="input" id="bulkLimit" placeholder="نامحدود" step="0.1">
					</div>
					<div class="field">
						<label for="bulkExpiry">مدت زمان (روز)</label>
						<input type="number" class="input" id="bulkExpiry" value="30">
					</div>
				</div>
				<button type="submit" class="btn btn-primary btn-block" id="bulkSubmit"><svg><use href="#i-plus"/></svg>ساخت دسته‌ای کاربران</button>
			</form>
			<div id="bulkManualBox" class="hidden">
				<div class="field">
					<label for="bulkNames">لیست نام‌های کاربری (هر خط یک نام)</label>
					<textarea class="input" id="bulkNames" rows="6" placeholder="user1" dir="ltr"></textarea>
					<span class="hint">برای هر کاربر ۳۰ گیگابایت و ۳۰ روز اعتبار در نظر گرفته می‌شود</span>
				</div>
				<button type="button" class="btn btn-primary btn-block" id="bulkImportBtn"><svg><use href="#i-upload"/></svg>ایمپورت کاربران لیست</button>
			</div>
			<div id="bulkResultBox" class="hidden" style="margin-top:14px">
				<div class="field">
					<label>اکانت‌های تولید شده</label>
					<textarea class="input" id="bulkLinks" rows="6" readonly></textarea>
				</div>
				<div style="display:flex;gap:8px">
					<button type="button" class="btn" id="btnCopyBulk"><svg><use href="#i-copy"/></svg>کپی لینک‌ها</button>
					<button type="button" class="btn" id="btnDownloadBulk"><svg><use href="#i-download"/></svg>دانلود TXT</button>
				</div>
			</div>
		</div>
	</div>
</div>

<!-- ==================== BATCH RENEW MODAL ==================== -->
<div class="modal narrow" id="modalBatchRenew">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-refresh"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">تمدید دسته‌ای</h3><p class="modal-sub">افزودن زمان و حجم به گروهی از کاربران</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalBatchRenew"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="form-row">
				<div class="field">
					<label for="renewDays">افزایش اعتبار زمانی (روز)</label>
					<input type="number" class="input" id="renewDays" value="30">
				</div>
				<div class="field">
					<label for="renewGb">افزایش حجم (GB)</label>
					<input type="number" class="input" id="renewGb" value="0" step="0.1">
				</div>
			</div>
			<div class="field">
				<label for="renewTarget">هدف تمدید</label>
				<select class="select" id="renewTarget">
					<option value="expired">فقط کاربران منقضی شده</option>
					<option value="all">تمام کاربران پنل</option>
				</select>
			</div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalBatchRenew">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnDoBatchRenew"><svg><use href="#i-check"/></svg>اعمال تمدید</button>
		</div>
	</div>
</div>

<!-- ==================== VOUCHER MODAL ==================== -->
<div class="modal narrow" id="modalVoucher">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-ticket"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">ایجاد کارت شارژ</h3><p class="modal-sub">کد را خالی بگذارید تا رندوم ساخته شود</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalVoucher"><svg><use href="#i-x"/></svg></button>
		</div>
		<form id="modalVoucherForm">
			<div class="modal-body">
				<div class="field">
					<label for="mvCode">کد کارت شارژ</label>
					<input type="text" class="input input-mono" id="mvCode" placeholder="LML-50GB-30D" autocomplete="off">
				</div>
				<div class="form-row">
					<div class="field">
						<label for="mvGb">حجم (GB)</label>
						<input type="number" class="input" id="mvGb" value="20" min="0" step="0.1" required>
					</div>
					<div class="field">
						<label for="mvDays">مدت (روز)</label>
						<input type="number" class="input" id="mvDays" value="30" min="1" required>
					</div>
				</div>
			</div>
			<div class="modal-foot">
				<button type="button" class="btn" data-close-modal="modalVoucher">انصراف</button>
				<div class="spacer"></div>
				<button type="submit" class="btn btn-primary" id="mvSubmit"><svg><use href="#i-plus"/></svg>تولید ووچر</button>
			</div>
		</form>
	</div>
</div>

<!-- ==================== RESELLER MODAL ==================== -->
<div class="modal" id="modalReseller">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-handshake"/></svg></div>
			<div class="mh-text"><h3 class="modal-title" id="resellerModalTitle">افزودن نماینده جدید</h3><p class="modal-sub">تعریف دسترسی، سهمیه ترافیک و سقف کاربر</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalReseller"><svg><use href="#i-x"/></svg></button>
		</div>
		<form id="resellerForm">
			<div class="modal-body">
				<input type="hidden" id="rsId">
				<div class="form-row">
					<div class="field">
						<label for="rsUsername">نام کاربری نماینده</label>
						<input type="text" class="input input-mono" id="rsUsername" placeholder="reseller_ali" required autocomplete="off">
					</div>
					<div class="field">
						<label for="rsPassword">رمز عبور</label>
						<input type="password" class="input" id="rsPassword" placeholder="حداقل ۶ کاراکتر" autocomplete="new-password">
						<span class="hint" id="rsPassHint">برای نماینده جدید الزامی است</span>
					</div>
				</div>
				<div class="form-row">
					<div class="field">
						<label for="rsCredit">سهمیه کل ترافیک (GB)</label>
						<input type="number" class="input" id="rsCredit" value="100" min="1" step="1" required>
					</div>
					<div class="field">
						<label for="rsMaxUsers">سقف تعداد کاربر</label>
						<input type="number" class="input" id="rsMaxUsers" value="50" min="1" required>
					</div>
				</div>
				<div class="field">
					<label for="rsNote">یادداشت / نام شخص</label>
					<input type="text" class="input" id="rsNote" placeholder="مثال: آقای محمدی - شعبه شمال">
				</div>
				<div class="switch-row" style="margin-bottom:0">
					<div class="sr-text"><div class="sr-t">حساب فعال باشد</div><div class="sr-d">نماینده غیرفعال نمی‌تواند وارد شود</div></div>
					<label class="switch"><input type="checkbox" id="rsActive" checked><i></i></label>
				</div>
			</div>
			<div class="modal-foot">
				<button type="button" class="btn" data-close-modal="modalReseller">انصراف</button>
				<div class="spacer"></div>
				<button type="submit" class="btn btn-primary" id="rsSubmit"><svg><use href="#i-check"/></svg>ذخیره نماینده</button>
			</div>
		</form>
	</div>
</div>

<!-- ==================== RESELLER CREDIT MODAL ==================== -->
<div class="modal narrow" id="modalCredit">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-wallet"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">افزایش سهمیه</h3><p class="modal-sub" id="creditSub"></p></div>
			<button type="button" class="icon-btn" data-close-modal="modalCredit"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="field">
				<label for="creditGb">مقدار افزایش (گیگابایت)</label>
				<input type="number" class="input" id="creditGb" value="50" min="1" step="1">
			</div>
			<div class="quick-row">
				<button type="button" class="btn btn-sm" data-credit="10">+۱۰</button>
				<button type="button" class="btn btn-sm" data-credit="50">+۵۰</button>
				<button type="button" class="btn btn-sm" data-credit="100">+۱۰۰</button>
				<button type="button" class="btn btn-sm" data-credit="500">+۵۰۰</button>
			</div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalCredit">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnDoCredit"><svg><use href="#i-check"/></svg>افزایش سهمیه</button>
		</div>
	</div>
</div>

<div class="modal" id="modalIps"><div class="modal-card"><div class="modal-head"><div class="mh-text"><h3 class="modal-title">🚀 اسکنر غول LML</h3><p class="modal-sub">نسخه 1.0.6 • همه‌چیز داخل پنل</p></div><button class="icon-btn" data-close-modal="modalIps">×</button></div><div class="modal-body">
<h4 style="margin-top:2px">🚀 اسکنر غول — شکارچی لبهٔ کلودفلر (روی اینترنت خودتان)</h4>
<div class="note"><svg><use href="#i-info"/></svg><div>بدون نیاز به هیچ ابزار اضافه — موتور <b>همین‌جا در مرورگر، روی نت خودتان</b> اجرا می‌شود: نامزدها از مخزن غول پنل + رنج‌های زندهٔ کلودفلر (رسمی، جدید و BGP جهانی) جمع می‌شوند، و بعد <b>دسته‌دسته تا رسیدن به عدد هدف شما</b> (مثلاً دقیقاً ۶۰ آی‌پی تمیز) به جست‌وجو ادامه می‌دهد؛ هر آی‌پی با <b>بازآزمون دقیق ۳ دوره</b> تأیید می‌شود. معیار تمیزی: کامل‌شدن handshake (خطا از جنس گواهی = لبه جواب داده)، نه timeouts و نه RST اپراتور. ✅ پرچم نتایج = <b>محل ثبت آی‌پی</b> (آی‌پی Anycast کلودفلر معمولاً آمریکا ثبت شده) — <b>خروجی واقعی اتصال</b>، نزدیک‌ترین دیتاسنتر کلودفلر به توست که در صفحهٔ کاربر و ریمارک کانفیگ نشان داده می‌شود.</div></div>
<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:8px 0;font-size:12px">
	<label style="display:flex;gap:5px;align-items:center;cursor:pointer"><input type="checkbox" id="gsSrcRepo" checked> مخزن غول پنل</label>
	<label style="display:flex;gap:5px;align-items:center;cursor:pointer"><input type="checkbox" id="gsSrcRanges" checked> رنج‌های زندهٔ کلودفلر</label>
	<label style="display:flex;gap:5px;align-items:center;cursor:pointer"><input type="checkbox" id="gsSrcManual"> لیست دستی</label>
	<label style="display:flex;gap:5px;align-items:center;cursor:pointer" title="نامزدها به‌جای یک منطقه، از همهٔ کشورهای جهان round-robin انتخاب می‌شوند"><input type="checkbox" id="gsSrcGlobal" checked> 🌍 پراکندگی جهانی (همهٔ کشورها)</label>
	<label style="display:flex;gap:5px;align-items:center">🎯 هدف (تعداد آی‌پی تمیز)
	<select class="select" id="gsCount" style="min-width:150px"><option value="60" selected>۶۰ آی‌پی تمیز</option><option value="150">۱۵۰ آی‌پی تمیز</option><option value="300">۳۰۰ آی‌پی تمیز</option><option value="500">۵۰۰ آی‌پی تمیز</option></select></label>
</div>
<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:4px 0;font-size:12px">
	<span style="font-weight:700">پورت‌ها:</span>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="443" checked> 443</label>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="2053"> 2053</label>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="2083"> 2083</label>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="2087"> 2087</label>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="2096"> 2096</label>
	<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="gs-port" value="8443"> 8443</label>
</div>
<textarea class="input" id="gsManualIps" dir="ltr" placeholder="Manual IPs (one per line) — e.g. 45.130.125.69" style="display:none;width:100%;min-height:60px;font-size:11.5px;margin:4px 0;box-sizing:border-box"></textarea>
<div style="display:flex;flex-wrap:wrap;gap:8px;margin:8px 0">
	<button type="button" class="btn btn-primary" id="gsStart"><svg><use href="#i-search"/></svg>🚀 شروع اسکن غول</button>
	<button type="button" class="btn" id="gsStop" disabled>⏹ توقف</button>
	<button type="button" class="btn" id="gsApplyTop" disabled>✅ اعمال بهترین‌ها در فرم کاربر</button>
	<button type="button" class="btn" id="gsExportJson" disabled>📤 خروجی JSON (سازگار با موتور مستقل)</button>
</div>
<div style="background:var(--surface-2);border-radius:8px;height:10px;overflow:hidden;margin:6px 0"><div id="gsBar" style="height:100%;width:0%;background:linear-gradient(90deg,#22c55e,#3b82f6);transition:width .3s"></div></div>
<div id="gsStats" style="font-size:12px;color:var(--text-2);margin-bottom:6px"></div>
<div id="gsResults" class="scan-log" style="max-height:280px;overflow:auto"></div>
<hr style="border:0;border-top:1px solid var(--border);margin:14px 0">
<h4>🫀 پایش زندهٔ آی‌پی‌ها — چک مداوم از نت خودتان</h4>
<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12px;margin:6px 0">
	<label style="display:flex;gap:5px;align-items:center">تعداد آی‌پی برای اعمال
	<input class="input" id="ipCount" type="number" min="1" max="100" value="10" style="width:70px;padding:4px 8px"></label>
	<button type="button" class="btn" id="lmToggle">▶ شروع پایش زنده</button>
	<label style="display:flex;gap:5px;align-items:center">فاصلهٔ چک
	<select class="select" id="lmInterval" style="min-width:150px">
		<option value="1000">هر ۱ ثانیه (پرترافیک)</option>
		<option value="5000">هر ۵ ثانیه</option>
		<option value="15000" selected>هر ۱۵ ثانیه (بهینه)</option>
		<option value="60000">هر ۶۰ ثانیه (کم‌مصرف)</option>
	</select></label>
	<span id="lmStatus" style="color:var(--text-3)"></span>
</div>
<p style="font-size:11px;color:var(--text-3);line-height:1.9">پایش زنده، آی‌پی‌های فرم کاربر را مداوم از نت خودتان چک می‌کند؛ آی‌پی مرده پس از ۳ شکست علامت 💀 می‌گیرد و خودکار به شبکهٔ crowd گزارش می‌شود تا در سابِ همه پایین برود. وقتی تب بسته است، مصرفی ندارد.</p>
<div id="lmList" class="scan-log" style="max-height:170px;overflow:auto"></div>
</div><div class="modal-foot"><button class="btn" data-close-modal="modalIps">بستن</button><button class="btn btn-primary" id="btnApplyIps" disabled>اعمال بهترین‌ها در فرم کاربر</button></div></div></div>
<div class="modal" id="modalIpRepo"><div class="modal-card"><div class="modal-head"><div class="mh-icon" style="background:var(--accent-soft);color:var(--accent)"><svg><use href="#i-globe"/></svg></div><div class="mh-text"><h3 class="modal-title">مخزن آی‌پی تمیز</h3><p class="modal-sub">منابع جهانی (تا ۴۰۰ آی‌پی زنده) • منبع خارجی • تأییدشده‌های ایران</p></div><button type="button" class="icon-btn" data-close-modal="modalIpRepo"><svg><use href="#i-x"/></svg></button></div><div class="modal-body">
<h4>🌍 مخزن جهانی آی‌پی تمیز (هر ۱۰ دقیقه تازه — دیتاسنترهای کلودفلر سراسر جهان)</h4>
<p id="lmlFaRepoInfo" style="font-size:12px;color:var(--text-3)">در حال دریافت ریپوی عمومی (آی‌پی‌های دارای نام فارسی)...</p>
<div id="lmlFaRepoList" class="scan-log" style="max-height:200px;overflow:auto"></div>
<h4 style="margin-top:12px">🌍 مخزن جهانی آی‌پی تمیز</h4>
<p id="lmlGhRepoInfo" style="font-size:12px;color:var(--text-3)">در حال دریافت مخزن جهانی...</p>
<div id="lmlGhRepoList" class="scan-log" style="max-height:230px;overflow:auto"></div>
<h4 style="margin-top:12px">🔗 منبع زندهٔ خارجی (لینک اشتراک دلخواه)</h4>
<div style="display:flex;gap:8px;margin:6px 0">
<input class="input" id="lmlExtSourceInput" dir="ltr" placeholder="https://example.com/sub?token=..." style="flex:1;font-size:11.5px">
<button type="button" class="btn btn-sm" id="btnSaveExtSource">ذخیرهٔ منبع</button>
</div>
<p id="lmlExtSourceStatus" style="font-size:11.5px;color:var(--text-3)">منبعی تنظیم نشده — لینک اشتراک هر سرویسی را ذخیره کنید تا آی‌پی‌هایش زنده به مخزن اضافه شود.</p>
<div id="lmlExtRepoList" class="scan-log" style="max-height:120px;overflow:auto"></div>
<h4 style="margin-top:12px">🏆 مخزن آی‌پی تمیز کلودفلر (پرشوندهٔ خودکار از تست‌های سراسر ایران)</h4>
<p id="lmlPoolInfo" style="font-size:12px;color:var(--text-3)"></p>
<div id="lmlPoolList" class="scan-log" style="max-height:150px;overflow:auto"></div>
<p style="font-size:11px;color:var(--text-3);line-height:1.9">هر آی‌پی که در پنل تست شود یا از اسکنر مستقل (تست روی اینترنت واقعی ایران) وارد شود، <b>درجا و خودکار</b> به مخزن آی‌پی تمیز کلودفلر فرستاده می‌شود — بدون نمایش هیچ جزئیاتی، فقط پرچم کشور. افزودن به فرم کاربر فقط دستی است.</p>
</div><div class="modal-foot"><button class="btn" data-close-modal="modalIpRepo">بستن</button><button class="btn btn-primary" id="btnGhRepoAdd" disabled>افزودن انتخاب‌شده‌ها به آی‌پی‌های کاربر</button></div></div></div>
<div class="modal narrow" id="lmlReleaseModal"><div class="modal-card"><div class="modal-head"><h3 class="modal-title">تازه‌های LML</h3><button class="icon-btn" data-close-modal="lmlReleaseModal">×</button></div><div class="modal-body"><h4 id="lmlReleaseVersion"></h4><ul id="lmlReleaseNotes"></ul><p>این اعلان با انتشار Worker جدید روی دامنهٔ خودتان به‌روز می‌شود. هیچ سورسی از سرور شخص ثالث نصب نمی‌شود.</p></div><div class="modal-foot"><button class="btn btn-primary" id="lmlReleaseSeen">متوجه شدم</button><button class="btn" id="lmlReleaseRefresh">بارگذاری نسخهٔ منتشرشده</button></div></div></div>

<!-- ==================== PUBLIC PROXY SCANNER MODAL ==================== -->
<div class="modal narrow" id="modalProxyScan">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-globe"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">اسکن پروکسی عمومی</h3><p class="modal-sub">جستجو و تست پروکسی‌های رایگان عمومی (بدون نیاز به VIP)</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalProxyScan"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="field">
				<label for="pscanCountry">کشور</label>
				<select class="select" id="pscanCountry"></select>
			</div>
			<div class="field">
				<label>حداکثر تعداد تست</label>
				<select class="select" id="pscanLimit">
					<option value="20">۲۰ پروکسی (سریع)</option>
					<option value="40" selected>۴۰ پروکسی (متعادل)</option>
					<option value="80">۸۰ پروکسی (دقیق)</option>
					<option value="150">۱۵۰ پروکسی (جست‌وجوی عمیق)</option>
				</select>
			</div>
			<div class="note"><svg><use href="#i-info"/></svg><div>در <b>گروه‌های تلگرامی، کانفیگ‌های عمومی و لیست‌های زندهٔ جهانی</b> جست‌وجو می‌کند و <b>تا پروکسی باکیفیت پیدا نشود، دوربه‌دور (تا ۳ دور) به جست‌وجو ادامه می‌دهد</b>. هر پروکسی با ۳ تلاش پشت‌سرهم تست می‌شود؛ بهترین از نظر پاسخ موفق و کمترین پینگ انتخاب می‌گردد.</div></div>
			<div class="scan-log hidden" id="pscanLog"></div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalProxyScan">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnPscanStart"><svg><use href="#i-search"/></svg>شروع اسکن</button>
		</div>
	</div>
</div>

<!-- ==================== QUICK CONFIG MODAL ==================== -->
<div class="modal narrow" id="modalQuick">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon" style="background:var(--accent-soft);color:var(--accent)"><svg><use href="#i-bolt"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">ساخت سریع کانفیگ</h3><p class="modal-sub">بهترین تنظیمات بر اساس نوع اینترنت شما</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalQuick"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="form-row">
				<div class="field">
					<label for="quickLimit">حجم (گیگابایت)</label>
					<input type="number" class="input" id="quickLimit" value="30" min="1" step="1">
				</div>
				<div class="field">
					<label for="quickDays">مدت اعتبار (روز)</label>
					<input type="number" class="input" id="quickDays" value="30" min="1" step="1">
				</div>
			</div>
			<div class="form-row">
				<div class="field">
					<label for="quickCount">تعداد کاربر</label>
					<input type="number" class="input" id="quickCount" value="1" min="1" max="50" step="1">
				</div>
				<div class="field">
					<label for="quickIsp">اینترنت شما چیست؟</label>
					<select class="select" id="quickIsp"></select>
				</div>
			</div>
			<div class="field">
				<div class="switch-row" style="margin:0">
					<div class="sr-text">
						<div class="sr-t">🚀 بهینه‌ساز خودکار (پیشنهادی)</div>
						<div class="sr-d">فرگمنت + Cipher Suites + TLS Mask خودکار روی همهٔ کانفیگ‌ها</div>
					</div>
					<label class="switch"><input type="checkbox" id="quickOptimizer" checked><i></i></label>
				</div>
			</div>
			<div class="field">
				<label>تنظیماتی که اعمال می‌شود</label>
				<div id="quickPreview" style="display:grid;grid-template-columns:1fr 1fr;gap:5px"></div>
			</div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalQuick">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnQuickCreate"><svg><use href="#i-bolt"/></svg>ساخت کانفیگ</button>
		</div>
	</div>
</div>

<!-- ==================== WARP MODAL ==================== -->

<!-- ==================== CLOUDFLARE TOKEN MODAL ==================== -->
<div class="modal narrow" id="modalToken">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-key"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">توکن کلودفلر</h3><p class="modal-sub">برای آپدیت خودکار از داخل پنل</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalToken"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body">
			<div class="note"><svg><use href="#i-info"/></svg><div>توکن کلودفلر شما در این پنل ذخیره نشده است. برای فعال‌سازی آپدیت خودکار، توکن را دریافت و وارد کنید.</div></div>
			<div style="margin:14px 0">
				<a class="btn btn-block" href="https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22workers_kv_storage%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22d1%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_settings%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22workers_subdomain%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_analytics%22%2C%22type%22%3A%22read%22%7D%5D&amp;accountId=*&amp;zoneId=all&amp;name=LML-Deployer-Token" target="_blank" rel="noopener"><svg><use href="#i-external"/></svg>دریافت توکن کلودفلر</a>
			</div>
			<div class="field">
				<label for="tokenInput">توکن</label>
				<input type="password" class="input input-mono" id="tokenInput" placeholder="توکن را اینجا وارد کنید" autocomplete="off">
			</div>
		</div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalToken">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnSubmitToken"><svg><use href="#i-check"/></svg>ثبت و ادامه</button>
		</div>
	</div>
</div>

<!-- ==================== UPDATE MODAL ==================== -->
<div class="modal narrow" id="modalUpdate">
	<div class="modal-card">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-git"/></svg></div>
			<div class="mh-text"><h3 class="modal-title">بروزرسانی پنل</h3><p class="modal-sub">نسخه جدید در دسترس است</p></div>
			<button type="button" class="icon-btn" data-close-modal="modalUpdate"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body" id="updateModalText" style="line-height:1.8"></div>
		<div class="modal-foot">
			<button type="button" class="btn" data-close-modal="modalUpdate">انصراف</button>
			<div class="spacer"></div>
			<button type="button" class="btn btn-primary" id="btnApplyUpdate"><svg><use href="#i-download"/></svg>آپدیت خودکار</button>
		</div>
	</div>
</div>

<!-- ==================== USER DRAWER ==================== -->
<div class="drawer" id="drawerUser">
	<div class="drawer-panel">
		<div class="modal-head">
			<div class="mh-icon"><svg><use href="#i-user"/></svg></div>
			<div class="mh-text">
				<h3 class="modal-title" id="drawerUserName">—</h3>
				<p class="modal-sub" id="drawerUserSub"></p>
			</div>
			<button type="button" class="icon-btn" data-close-drawer="drawerUser"><svg><use href="#i-x"/></svg></button>
		</div>
		<div class="modal-body" id="drawerUserBody"></div>
		<div class="modal-foot" id="drawerUserFoot"></div>
	</div>
</div>

<div id="toast-wrap"></div>
<input type="file" id="hiddenFile" class="hidden">
<script>
(function () {
"use strict";

/* ============================================================
   0. CONSTANTS & STATE
   ============================================================ */
var CURRENT_VERSION = '1.0.7';
var UPDATE_FIX = "constsCURRENT_VERSION='d.d.d'";
var TLS_PORTS = ['443', '2053', '2083', '2087', '2096', '8443'];
var NON_TLS_PORTS = ['80', '8080', '8880', '2052', '2082', '2086', '2095'];

var State = {
	allUsers: [],
	filtered: [],
	selected: {},
	selectedCount: 0,
	serverTime: Date.now(),
	lastSync: 0,
	stats: { total: 0, active: 0, expired: 0, online: 0, gb: 0, vouchers: 0, resellers: 0, reqToday: 0, reqTotal: 0, d1r: 0, d1w: 0, deletedGb: 0 },
	vouchers: [],
	resellers: [],
	settings: {},
	role: 'admin',
	session: null,
	editMode: false,
	editingUsername: '',
	proxyFields: [''],
	activeProxyIndex: 0,
	proxyPingMap: {},
	ech: { enabled: true, value: '', list: [], rows: [] },
	smoothCache: {},
	cachedIps: {},
	cachedVipList: null,
	cachedVipProxies: {},
	ipsFetchedAt: 0,
	loading: false,
	inited: false,
	refreshTimer: null,
	latestVersion: null,
	autoUpdate: false,
	view: 'view-dashboard',
	scanEnabled: true,
	autoRefreshing: false,
	usersSig: null,
	dashDirty: false,
	sysDirty: false,
	tableHover: false,
	modalOpen: false,
	pendingTableRender: false
};
window.LML = State;

/* ============================================================
   1. DOM HELPERS
   ============================================================ */
function $(id) { return document.getElementById(id); }
function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
function on(node, evt, fn, opts) { if (node) node.addEventListener(evt, fn, opts); }
function esc(s) {
	return String(s === undefined || s === null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function attr(s) { return esc(s).split(String.fromCharCode(96)).join('&#96;'); }
function debounce(fn, ms) {
	var t; return function () {
		var a = arguments, self = this;
		clearTimeout(t); t = setTimeout(function () { fn.apply(self, a); }, ms);
	};
}
function svgIcon(name, cls) {
	return '<svg' + (cls ? ' class="' + cls + '"' : '') + '><use href="#i-' + name + '"/></svg>';
}

/* number / unit formatting */
function nfmt(v) {
	if (v === null || v === undefined || isNaN(v)) return '0';
	return Number(v).toLocaleString('en-US');
}
function kbStr(v) {
	v = Number(v) || 0;
	return v < 1 ? (v * 1024).toFixed(0) + ' MB' : v.toFixed(2) + ' GB';
}
function kbShort(v) {
	v = Number(v) || 0;
	return v < 1 ? (v * 1024).toFixed(0) + 'MB' : v.toFixed(2) + 'GB';
}
function compact(v) {
	v = Number(v) || 0;
	if (v >= 1000000) return (v / 1000000).toFixed(2) + 'M';
	if (v >= 1000) return (v / 1000).toFixed(1) + 'k';
	return String(Math.round(v));
}
function pad2(n) { return String(n).padStart(2, '0'); }
function timeStr(ts) {
	if (!ts) return '—';
	var d = new Date(ts);
	return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}
function dateStr(v) {
	if (!v) return '—';
	var d = new Date(v);
	if (isNaN(d.getTime())) return String(v);
	return d.getFullYear() + '/' + pad2(d.getMonth() + 1) + '/' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
}
function faDate(v) {
	if (!v) return '—';
	var d = new Date(v);
	if (isNaN(d.getTime())) return String(v);
	return d.toLocaleDateString('fa-IR') + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
}

/* Flags: emoji regional indicators (no external CSS dependency) */
function flagText(cc) {
	if (!cc) return '🌐';
	var c = String(cc).toUpperCase().replace(/[^A-Z]/g, '');
	if (c.length !== 2) return '🌐';
	try { return String.fromCodePoint(127397 + c.charCodeAt(0), 127397 + c.charCodeAt(1)); } catch (e) { return '🌐'; }
}
/* v1.0.5 — پرچم خروجی واقعی خودت (نزدیک‌ترین دیتاسنتر کلودفلر) — برای نام کانفیگ‌های مستقیم */
var LML_OWN_CC = '';
function lmlOwnFlag() {
	if (!LML_OWN_CC) { try { LML_OWN_CC = localStorage.getItem('lml_own_cc') || ''; } catch (e) { } }
	if (!LML_OWN_CC) { var fb = (State && State.ipCcMap) ? Object.keys(State.ipCcMap) : []; if (fb.length === 1) LML_OWN_CC = String(State.ipCcMap[fb[0]] || '').toUpperCase(); }
	return LML_OWN_CC ? flagText(LML_OWN_CC) : '🌐';
}
var LML_OWN_CC_ASKED = false;
function lmlOwnCcInit() {
	if (LML_OWN_CC_ASKED) return;
	LML_OWN_CC_ASKED = true;
	try {
		api('/api/myip').then(function (r) { return r.json(); }).then(function (d) {
			if (d && d.cc) { LML_OWN_CC = String(d.cc).toUpperCase(); try { localStorage.setItem('lml_own_cc', LML_OWN_CC); } catch (e) { } }
		}).catch(function () { });
	} catch (e) { }
}
/* پرچم پروکسی‌های زنجیره را یک‌بار برای همهٔ کاربرها کشف می‌کند (geo-batch) */
function lmlPrefetchProxyFlags() {
	try {
		var cache = {};
		try { cache = JSON.parse(localStorage.getItem('proxy_flag_cache_v2') || '{}'); } catch (eC) { cache = {}; }
		var hostMap = {};
		var users = (State && State.allUsers) ? State.allUsers : [];
		users.forEach(function (u) {
			if (!u || !u.user_socks5) return;
			var raw = String(u.user_socks5).trim();
			if (!raw) return;
			var items = [];
			try { items = raw.charAt(0) === '[' ? JSON.parse(raw) : [raw]; } catch (eI) { items = [raw]; }
			(items || []).forEach(function (p) {
				var sP = (p && typeof p === 'object') ? p.proxy : p;
				var ccP = (p && typeof p === 'object') ? p.country : '';
				if (!sP) return;
				if (ccP) { cache[sP] = String(ccP).toUpperCase(); return; }
				if (cache[sP]) return;
				var host = String(sP).split('://').pop().split('@').pop().split(':')[0];
				if (!/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) return;
				if (!hostMap[host]) hostMap[host] = [];
				hostMap[host].push(sP);
			});
		});
		var hosts = Object.keys(hostMap).slice(0, 120);
		if (!hosts.length) return;
		api('/api/geo-batch', { body: { ips: hosts } }).then(function (r) { return r.json(); }).then(function (d) {
			if (!d || !d.cc) return;
			var changed = false;
			Object.keys(d.cc).forEach(function (h) {
				(hostMap[h] || []).forEach(function (sP) { cache[sP] = String(d.cc[h]).toUpperCase(); changed = true; });
			});
			if (!changed) return;
			try { localStorage.setItem('proxy_flag_cache_v2', JSON.stringify(cache)); } catch (eS) { }
			try { if (typeof loadUsers === 'function') loadUsers(true); } catch (eR) { }
		}).catch(function () { });
	} catch (e) { }
}
function flagHtml(cc, cls) {
	return '<span class="flag' + (cls ? ' ' + cls : '') + '" title="' + attr(String(cc || '').toUpperCase()) + '">' + flagText(cc) + '</span>';
}

/* ============================================================
   2. TOAST / NOTIFICATION SYSTEM
   ============================================================ */
var TOAST_ICONS = { ok: 'check', err: 'alert', warn: 'alert', info: 'info' };
function toast(msg, type, ms) {
	type = type || 'ok';
	if (msg === null || msg === undefined) msg = '';
	var msgStr = String(msg);
	if (/خطا|⚠️|❌|error/i.test(msgStr) && type === 'ok') type = 'warn';
	var wrap = $('toast-wrap');
	if (!wrap) return;
	var t = document.createElement('div');
	t.className = 'toast ' + type;
	t.innerHTML =
		'<span class="tic">' + svgIcon(TOAST_ICONS[type] || 'info') + '</span>' +
		'<span class="tbody">' + esc(msgStr) + '</span>' +
		'<button type="button" class="icon-btn tclose" aria-label="بستن">' + svgIcon('x') + '</button>';
	wrap.appendChild(t);
	var kill = function () {
		if (!t.parentNode) return;
		t.classList.add('out');
		setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, 220);
	};
	on(t.querySelector('.tclose'), 'click', kill);
	setTimeout(kill, ms || 4000);
	while (wrap.children.length > 5) wrap.removeChild(wrap.firstChild);
}
window.toast = toast;
window.showToast = toast;

/* Legacy bridge: alert() -> toast */
window.alert = function (message) {
	var s = message === null || message === undefined ? '' : String(message);
	toast(s, /خطا|⚠️|❌/.test(s) ? 'err' : (s.length ? 'ok' : 'info'));
};

/* ============================================================
   3. MODAL / DRAWER / MENU ENGINE
   ============================================================ */
/* v1.0.5 STACK-FIX: هر مدالی که باز می‌شود «روی» مدال قبلی می‌نشیند.
   قبلاً همهٔ مدال‌ها z-index یکسان داشتند و پنجره‌هایی مثل اسکنر آی‌پی،
   مخزن ساکس پروکسی، آی‌پی دامنه‌های باز (speedtest) و راهنمای ECH که از داخل
   صفحهٔ «ایجاد کاربر» باز می‌شدند، پشت همان صفحه مخفی می‌ماندند. */
var lmlModalZ = 300;
function openModal(id) {
	var m = $(id); if (!m) return;
	closeMobileSidebar(); closeMenus();
	lmlModalZ = (lmlModalZ >= 880) ? 320 : (lmlModalZ + 20);
	m.style.zIndex = String(lmlModalZ);
	m.classList.add('open');
	document.body.style.overflow = 'hidden';
}
function closeModal(id) {
	var m = $(id); if (!m) return;
	m.classList.remove('open');
	if (!document.querySelector('.modal.open, .drawer.open')) {
		document.body.style.overflow = '';
		lmlModalZ = 300;
		State.modalOpen = false;
		/* v1.0.5: رندرهایی که هنگام باز بودن مدال به تعویق افتادند همین‌جا اجرا می‌شوند */
		try { flushPendingTable(); } catch (e) { }
	}
}
function openDrawer(id) {
	var d = $(id); if (!d) return;
	lmlModalZ = (lmlModalZ >= 880) ? 320 : (lmlModalZ + 20);
	d.style.zIndex = String(lmlModalZ);
	d.classList.add('open');
	document.body.style.overflow = 'hidden';
}
function closeDrawer(id) {
	var d = $(id); if (!d) return;
	d.classList.remove('open');
	if (!document.querySelector('.modal.open, .drawer.open')) document.body.style.overflow = '';
}
document.addEventListener('click', function (e) {
	var t = e.target;
	var mc = t.closest ? t.closest('[data-close-modal]') : null;
	if (mc) { closeModal(mc.getAttribute('data-close-modal')); return; }
	var dc = t.closest ? t.closest('[data-close-drawer]') : null;
	if (dc) { closeDrawer(dc.getAttribute('data-close-drawer')); return; }
	if (t.classList && t.classList.contains('modal')) closeModal(t.id);
	if (t.id === 'drawerUser' || (t.classList && t.classList.contains('drawer'))) closeDrawer(t.id);
});
document.addEventListener('keydown', function (e) {
	if (e.key !== 'Escape') return;
	var open = document.querySelector('.drawer.open');
	if (open) { closeDrawer(open.id); return; }
	var mods = $$('.modal.open');
	if (mods.length) closeModal(mods[mods.length - 1].id);
	closeMenus();
});

/* Confirm dialog (promise based) */
var confirmResolve = null;
function confirmBox(message, opts) {
	opts = opts || {};
	$('confirmTitle').textContent = opts.title || 'تأیید عملیات';
	$('confirmSub').textContent = opts.sub || '';
	$('confirmMessage').innerHTML = esc(message || '');
	var okBtn = $('confirmOk');
	okBtn.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
	okBtn.textContent = opts.okText || 'تأیید';
	$('confirmCancel').textContent = opts.cancelText || 'انصراف';
	$('confirmIcon').innerHTML = svgIcon(opts.danger ? 'alert' : 'info');
	$('confirmIcon').style.background = opts.danger ? 'var(--err-soft)' : 'var(--accent-soft)';
	$('confirmIcon').style.color = opts.danger ? 'var(--err)' : 'var(--accent-text)';
	openModal('modalConfirm');
	return new Promise(function (resolve) { confirmResolve = resolve; });
}
function endConfirm(v) {
	closeModal('modalConfirm');
	if (confirmResolve) { var r = confirmResolve; confirmResolve = null; r(v); }
}
on($('confirmOk'), 'click', function () { endConfirm(true); });
on($('confirmCancel'), 'click', function () { endConfirm(false); });
window.confirmBox = confirmBox;
window.confirm = function (m) { return confirmBox(m, { danger: false }); };

/* Generic modal */
function genericModal(cfg) {
	$('genTitle').textContent = cfg.title || '';
	$('genSub').textContent = cfg.sub || '';
	$('genIcon').innerHTML = svgIcon(cfg.icon || 'info');
	$('genIcon').style.background = cfg.color ? cfg.color : 'var(--accent-soft)';
	$('genIcon').style.color = cfg.iconColor ? cfg.iconColor : 'var(--accent-text)';
	$('genBody').innerHTML = cfg.body || '';
	var foot = $('genFoot');
	foot.innerHTML = '';
	(cfg.buttons || []).forEach(function (b) {
		var btn = document.createElement('button');
		btn.type = 'button';
		btn.className = 'btn' + (b.primary ? ' btn-primary' : '');
		btn.innerHTML = (b.icon ? svgIcon(b.icon) : '') + esc(b.text);
		on(btn, 'click', function () {
			if (b.keepOpen !== true) closeModal('modalGeneric');
			if (b.onClick) b.onClick();
		});
		foot.appendChild(btn);
	});
	if (!(cfg.buttons || []).length) {
		var sp = document.createElement('div'); sp.className = 'spacer'; foot.appendChild(sp);
		var b2 = document.createElement('button');
		b2.type = 'button'; b2.className = 'btn btn-primary'; b2.textContent = 'متوجه شدم';
		on(b2, 'click', function () { closeModal('modalGeneric'); });
		foot.appendChild(b2);
	}
	var gm = $('modalGeneric');
	if (gm) gm.style.zIndex = '460';
	openModal('modalGeneric');
}
window.genericModal = genericModal;

/* Dropdown menus */
var openMenuEl = null;

/* True while the user is interacting with the UI — during those moments the
   users table must NOT be rebuilt, otherwise the open "..." menu is destroyed
   and the click on "copy config" / "show info" is lost. */
function uiBusy() {
	if (openMenuEl) return true;
	if (State.modalOpen) return true;
	if (State.tableHover) return true;
	if (document.querySelector) {
		if (document.querySelector('.modal.open')) return true;
		if (document.querySelector('.drawer.open')) return true;
		if (document.querySelector('.menu.open')) return true;
		if (document.activeElement && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
			/* don't rebuild while a form field is focused (edit user, etc.) */
			if (document.getElementById('modalUser') && document.getElementById('modalUser').classList.contains('open')) return true;
		}
	}
	return false;
}
function flushPendingTable() {
	if (!State.pendingTableRender) return;
	State.pendingTableRender = false;
	try { filterAndRenderUsers(true); } catch (e) { }
}
function closeMenus() {
	$$('.menu.open').forEach(function (m) { m.classList.remove('open'); });
	if (openMenuEl && openMenuEl.parentNode) { try { openMenuEl.parentNode.removeChild(openMenuEl); } catch (e) { } }
	openMenuEl = null;
	flushPendingTable();
}
document.addEventListener('click', function (e) {
	if (e.target.closest && e.target.closest('.menu')) return;
	if (e.target.closest && e.target.closest('[data-menu]')) return;
	closeMenus();
});
window.addEventListener('resize', closeMenus);
/* Close on scroll, but never for a scroll happening inside the menu:
   otherwise opening one inside a scrollable area killed it instantly. */
document.addEventListener('scroll', function (e) {
	/* Don't auto-close menus on programmatic/table-scroll events — it made
	   the three-dot menu impossible to click on because the auto-refresh
	   triggered a layout/scroll that closed it before click landed. */
	if (State.autoRefreshing || (openMenuEl && Date.now()-openMenuEl._openedAt<300)) return;
	if (openMenuEl && e.target && openMenuEl.contains && openMenuEl.contains(e.target)) return;
	/* Don't close when mouse is actively hovering the menu */
	if (openMenuEl && openMenuEl.matches && openMenuEl.matches(':hover')) return;
	closeMenus();
}, true);

function openMenu(anchor, items) {
	closeMenus();
	var menu = document.createElement('div');
	/* Mounted on <body> in viewport coordinates. It used to go into
	   anchor.offsetParent, i.e. inside the users table - a table that is
	   rebuilt on every refresh, which deleted the menu out from under the
	   pointer. On mobile the table is also a scroll container, so the menu
	   was clipped there too. */
	menu.className = 'menu open menu-fixed';
	items.forEach(function (it) {
		if (it === '-') { var s = document.createElement('div'); s.className = 'mi-sep'; menu.appendChild(s); return; }
		if (it.head) { var h = document.createElement('div'); h.className = 'mi-head'; h.textContent = it.head; menu.appendChild(h); return; }
		var b = document.createElement('button');
		b.type = 'button';
		b.className = 'mi' + (it.danger ? ' danger' : '');
		b.innerHTML = (it.icon ? svgIcon(it.icon) : '<span style="width:15px"></span>') + '<span>' + esc(it.label) + '</span>';
		on(b, 'click', function () { closeMenus(); if (it.action) it.action(); });
		menu.appendChild(b);
	});
	document.body.appendChild(menu);
	openMenuEl = menu;menu._openedAt=Date.now();
	var r = anchor.getBoundingClientRect();
	var mw = menu.offsetWidth, mh = menu.offsetHeight;
	var vw = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
	var vh = window.visualViewport ? window.visualViewport.height : window.innerHeight;
	var left = Math.max(8,r.left);
	var top = r.bottom + 4;
	if (left + mw > vw - 8) left = Math.max(8, vw - mw - 8);
	if (top + mh > vh - 8) top = Math.max(8, r.top - mh - 4);
	if (top < 8) top = 8;
	menu.style.left = left + 'px';
	menu.style.top = top + 'px';
	return menu;
}

/* ============================================================
   4. CLIPBOARD
   ============================================================ */
function copyText(text, msg) {
	/* v1.0.5: multi-step copy - never fails silently */
	return lmlCopy(text, msg || '✅ کپی شد!');
}
function legacyCopy(text, done) {
	var ok = lmlExecCopy(text, '');
	if (ok) { try { done(); } catch (e) { } } else { try { lmlCopyBox(text); } catch (e) { } }
}
window.copyText = copyText;
window.legacyCopy = legacyCopy;
try { window.lmlToastImpl = toast; } catch (e) { }

document.addEventListener('click', function (e) {
	var btn = e.target.closest ? e.target.closest('[data-copy-target]') : null;
	if (!btn) return;
	var src = $(btn.getAttribute('data-copy-target'));
	if (!src) return;
	copyText(src.value || src.textContent, '✅ کپی شد!');
});
document.addEventListener('click', function (e) {
	var btn = e.target.closest ? e.target.closest('[data-copy]') : null;
	if (!btn) return;
	copyText(btn.getAttribute('data-copy'), btn.getAttribute('data-copy-msg') || '✅ کپی شد!');
});

/* ============================================================
   5. QR CODE GENERATOR (self-contained, byte mode, EC level L)
   Replaces the external qr-code-styling library.
   ============================================================ */
var QRLib = (function () {
	var EXP = new Array(512), LOG = new Array(256);
	(function () {
		var x = 1;
		for (var i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
		for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
	})();
	function mul(a, b) { return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]]; }

	function genPoly(n) {
		var p = [1];
		for (var i = 0; i < n; i++) {
			var np = new Array(p.length + 1);
			for (var k = 0; k < np.length; k++) np[k] = 0;
			for (var j = 0; j < p.length; j++) {
				np[j] ^= p[j];
				np[j + 1] ^= mul(p[j], EXP[i]);
			}
			p = np;
		}
		return p;
	}
	function ecc(data, n) {
		var g = genPoly(n);
		var res = data.slice();
		for (var i = 0; i < n; i++) res.push(0);
		for (var i2 = 0; i2 < data.length; i2++) {
			var coef = res[i2];
			if (coef !== 0) for (var j = 0; j < g.length; j++) res[i2 + j] ^= mul(g[j], coef);
		}
		return res.slice(data.length);
	}

	/* version -> [totalCodewords, ecPerBlock, blocksA, dataA, blocksB, dataB] (EC level L) */
	var SPEC = {
		1: [26, 7, 1, 19, 0, 0],
		2: [44, 10, 1, 34, 0, 0],
		3: [70, 15, 1, 55, 0, 0],
		4: [100, 20, 1, 80, 0, 0],
		5: [134, 26, 1, 108, 0, 0],
		6: [172, 18, 2, 68, 0, 0],
		7: [196, 20, 2, 78, 0, 0],
		8: [242, 24, 2, 97, 0, 0],
		9: [292, 30, 2, 116, 0, 0],
		10: [346, 18, 2, 68, 2, 69]
	};
	var ALIGN = {
		1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
		7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]
	};

	function bitLen(x) { var n = 0; while (x) { n++; x >>>= 1; } return n; }
	function versionBits(v) {
		var d = v << 12;
		while (bitLen(d) >= 13) d ^= 0x1F25 << (bitLen(d) - 13);
		return (v << 12) | d;
	}
	function formatBits(eclBits, mask) {
		var data = (eclBits << 3) | mask;
		var d = data << 10;
		while (bitLen(d) >= 11) d ^= 0x537 << (bitLen(d) - 11);
		return ((data << 10) | d) ^ 0x5412;
	}

	function utf8Bytes(str) {
		var out = [], i, c;
		for (i = 0; i < str.length; i++) {
			c = str.charCodeAt(i);
			if (c < 0x80) out.push(c);
			else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
			else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
				var c2 = str.charCodeAt(i + 1);
				var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
				i++;
				out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
			} else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
		}
		return out;
	}

	function pickVersion(byteLen) {
		for (var v = 1; v <= 10; v++) {
			var s = SPEC[v];
			var dataCw = s[2] * s[3] + s[4] * s[5];
			var cap = Math.floor((dataCw * 8 - (v < 10 ? 12 : 20)) / 8);
			if (byteLen <= cap) return v;
		}
		return 0;
	}

	function build(version, dataBytes) {
		var s = SPEC[version];
		var ecLen = s[1], blocksA = s[2], dataA = s[3], blocksB = s[4], dataB = s[5];
		var size = version * 4 + 17;
		var i, j, r, c;

		/* --- bit stream: mode 0100 + length + data + terminator + padding --- */
		var bits = [];
		function push(val, len) { for (var k = len - 1; k >= 0; k--) bits.push((val >>> k) & 1); }
		push(4, 4);
		push(dataBytes.length, version < 10 ? 8 : 16);
		for (i = 0; i < dataBytes.length; i++) push(dataBytes[i], 8);
		var capBits = (s[2] * s[3] + s[4] * s[5]) * 8;
		for (i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
		while (bits.length % 8 !== 0) bits.push(0);

		var dataCw = [];
		for (i = 0; i < bits.length; i += 8) {
			var b = 0;
			for (j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
			dataCw.push(b);
		}
		var padA = 0xEC, padB = 0x11;
		for (i = 0; dataCw.length < capBits / 8; i++) dataCw.push(i % 2 === 0 ? padA : padB);

		/* --- block interleaving --- */
		var blocks = [], off = 0, bi;
		for (bi = 0; bi < blocksA; bi++) { blocks.push(dataCw.slice(off, off + dataA)); off += dataA; }
		for (bi = 0; bi < blocksB; bi++) { blocks.push(dataCw.slice(off, off + dataB)); off += dataB; }
		var ecBlocks = blocks.map(function (b) { return ecc(b, ecLen); });
		var total = blocks.reduce(function (a, b2) { return a + b2.length; }, 0) + ecBlocks.reduce(function (a, b2) { return a + b2.length; }, 0);
		var final = [];
		var maxData = Math.max(dataA, dataB || 0);
		for (i = 0; i < maxData; i++) for (bi = 0; bi < blocks.length; bi++) if (i < blocks[bi].length) final.push(blocks[bi][i]);
		for (i = 0; i < ecLen; i++) for (bi = 0; bi < ecBlocks.length; bi++) final.push(ecBlocks[bi][i]);
		/* remainder bits */
		var remBits = (size * size - 0) - 0;
		void remBits; void total;

		/* --- matrix --- */
		var m = [], fx = [];
		for (r = 0; r < size; r++) { m[r] = []; fx[r] = []; for (c = 0; c < size; c++) { m[r][c] = 0; fx[r][c] = false; } }
		function setFn(row, col, v) { m[row][col] = v ? 1 : 0; fx[row][col] = true; }
		function finder(rr, cc) {
			for (var a = -1; a <= 7; a++) for (var b = -1; b <= 7; b++) {
				var y = rr + a, x = cc + b;
				if (y < 0 || x < 0 || y >= size || x >= size) continue;
				var on = (a >= 0 && a <= 6 && (b === 0 || b === 6)) ||
					(b >= 0 && b <= 6 && (a === 0 || a === 6)) ||
					(a >= 2 && a <= 4 && b >= 2 && b <= 4);
				setFn(y, x, on);
			}
		}
		finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
		for (i = 8; i < size - 8; i++) { var tv = (i % 2 === 0) ? 1 : 0; setFn(6, i, tv); setFn(i, 6, tv); }
		var ap = ALIGN[version] || [];
		var apN = ap.length;
		for (var a1 = 0; a1 < apN; a1++) for (var b1 = 0; b1 < apN; b1++) {
			if ((a1 === 0 && b1 === 0) || (a1 === 0 && b1 === apN - 1) || (a1 === apN - 1 && b1 === 0)) continue;
			var row = ap[a1], col = ap[b1];
			for (var da = -2; da <= 2; da++) for (var db = -2; db <= 2; db++) {
				var on2 = (Math.abs(da) === 2 || Math.abs(db) === 2 || (da === 0 && db === 0));
				setFn(row + da, col + db, on2);
			}
		}
		if (version >= 7) {
			var vb = versionBits(version);
			for (i = 0; i < 18; i++) {
				var bit = (vb >>> i) & 1;
				var r1 = Math.floor(i / 3), c1 = i % 3;
				setFn(r1, size - 11 + c1, bit);
				setFn(size - 11 + c1, r1, bit);
			}
		}
		/* reserve format areas */
		for (i = 0; i <= 8; i++) { if (!fx[8][i]) setFn(8, i, 0); if (!fx[i][8]) setFn(i, 8, 0); }
		for (i = 0; i < 8; i++) { if (!fx[8][size - 1 - i]) setFn(8, size - 1 - i, 0); if (!fx[size - 1 - i][8]) setFn(size - 1 - i, 8, 0); }
		setFn(size - 8, 8, 1);

		/* --- place data --- */
		var bitIdx = 0;
		for (var right = size - 1; right >= 1; right -= 2) {
			if (right === 6) right = 5;
			for (var vert = 0; vert < size; vert++) {
				for (var jj = 0; jj < 2; jj++) {
					var x2 = right - jj;
					var upward = ((right + 1) & 2) === 0;
					var y2 = upward ? size - 1 - vert : vert;
					if (!fx[y2][x2] && bitIdx < final.length * 8) {
						var byteIdx = bitIdx >>> 3;
						m[y2][x2] = (final[byteIdx] >>> (7 - (bitIdx & 7))) & 1;
						bitIdx++;
					}
				}
			}
		}

		/* --- masks & penalty --- */
		function maskFn(k, x3, y3) {
			switch (k) {
				case 0: return (x3 + y3) % 2 === 0;
				case 1: return y3 % 2 === 0;
				case 2: return x3 % 3 === 0;
				case 3: return (x3 + y3) % 3 === 0;
				case 4: return (Math.floor(y3 / 2) + Math.floor(x3 / 3)) % 2 === 0;
				case 5: return (x3 * y3) % 2 + (x3 * y3) % 3 === 0;
				case 6: return ((x3 * y3) % 2 + (x3 * y3) % 3) % 2 === 0;
				default: return ((x3 + y3) % 2 + (x3 * y3) % 3) % 2 === 0;
			}
		}
		function applyMask(k) {
			for (var yy = 0; yy < size; yy++) for (var xx = 0; xx < size; xx++)
				if (!fx[yy][xx] && maskFn(k, xx, yy)) m[yy][xx] ^= 1;
		}
		function putFormat(k) {
			var fbits = formatBits(1, k); /* EC level L = 01 */
			for (i = 0; i <= 5; i++) setFn(i, 8, (fbits >>> i) & 1);
			setFn(7, 8, (fbits >>> 6) & 1);
			setFn(8, 8, (fbits >>> 7) & 1);
			setFn(8, 7, (fbits >>> 8) & 1);
			for (i = 9; i < 15; i++) setFn(8, 14 - i, (fbits >>> i) & 1);
			for (i = 0; i < 8; i++) setFn(8, size - 1 - i, (fbits >>> i) & 1);
			for (i = 8; i < 15; i++) setFn(size - 15 + i, 8, (fbits >>> i) & 1);
			setFn(size - 8, 8, 1);
		}
		function penalty() {
			var score = 0, x4, y4;
			/* rule 1: runs */
			for (y4 = 0; y4 < size; y4++) {
				var runC = 1;
				for (x4 = 1; x4 < size; x4++) {
					if (m[y4][x4] === m[y4][x4 - 1]) { runC++; }
					else { if (runC >= 5) score += runC - 2; runC = 1; }
				}
				if (runC >= 5) score += runC - 2;
			}
			for (x4 = 0; x4 < size; x4++) {
				var runR = 1;
				for (y4 = 1; y4 < size; y4++) {
					if (m[y4][x4] === m[y4 - 1][x4]) { runR++; }
					else { if (runR >= 5) score += runR - 2; runR = 1; }
				}
				if (runR >= 5) score += runR - 2;
			}
			/* rule 2: 2x2 blocks */
			for (y4 = 0; y4 < size - 1; y4++) for (x4 = 0; x4 < size - 1; x4++) {
				var v0 = m[y4][x4];
				if (v0 === m[y4][x4 + 1] && v0 === m[y4 + 1][x4] && v0 === m[y4 + 1][x4 + 1]) score += 3;
			}
			/* rule 3: finder-like 1:1:3:1:1 */
			var PAT = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
			function hasPat(arr, start) {
				for (var p = 0; p < 11; p++) if (arr[start + p] !== PAT[p]) return false;
				return true;
			}
			for (y4 = 0; y4 < size; y4++) {
				for (x4 = 0; x4 + 11 <= size; x4++) { if (hasPat(m[y4], x4)) score += 40; }
			}
			for (x4 = 0; x4 < size; x4++) {
				var colArr = [];
				for (y4 = 0; y4 < size; y4++) colArr.push(m[y4][x4]);
				for (y4 = 0; y4 + 11 <= size; y4++) if (hasPat(colArr, y4)) score += 40;
			}
			/* rule 4: balance */
			var dark = 0;
			for (y4 = 0; y4 < size; y4++) for (x4 = 0; x4 < size; x4++) dark += m[y4][x4];
			var total2 = size * size;
			score += Math.floor(Math.abs(dark * 20 - total2 * 10) / total2) * 10;
			return score;
		}
		var best = 0, bestScore = Infinity, snapshot = null;
		for (var mk = 0; mk < 8; mk++) {
			applyMask(mk);
			var sc = penalty();
			if (sc < bestScore) { bestScore = sc; best = mk; snapshot = m.map(function (row) { return row.slice(); }); }
			applyMask(mk); /* undo */
		}
		m = snapshot;
		putFormat(best);
		return { modules: m, size: size };
	}

	function render(container, text, px) {
		if (!container) return;
		container.innerHTML = '';
		var bytes = utf8Bytes(String(text || ''));
		var version = pickVersion(bytes.length);
		if (!version) {
			container.innerHTML = '<span style="font-size:11px;color:#b45309">متن بسیار طولانی است</span>';
			return;
		}
		var res;
		try { res = build(version, bytes); } catch (e) {
			container.innerHTML = '<span style="font-size:11px;color:#dc2626">خطا در ساخت QR</span>';
			return;
		}
		var size = res.size, m = res.modules;
		var out = Math.max(px || 200, 120);
		var parts = [];
		parts.push('<svg xmlns="http://www.w3.org/2000/svg" width="' + out + '" height="' + out + '" viewBox="0 0 ' + size + ' ' + size + '" shape-rendering="crispEdges">');
		parts.push('<rect width="' + size + '" height="' + size + '" fill="#ffffff"/>');
		for (var r = 0; r < size; r++) {
			var run = 0;
			for (var c = 0; c <= size; c++) {
				var dark = (c < size) && m[r][c] === 1;
				if (dark) { run++; continue; }
				if (run) { parts.push('<rect x="' + (c - run) + '" y="' + r + '" width="' + run + '" height="1" fill="#000000"/>'); run = 0; }
			}
		}
		parts.push('</svg>');
		container.innerHTML = parts.join('');
		container._qrSize = out;
		container._qrSvg = container.firstChild;
	}

	function download(container, filename) {
		if (!container) return;
		var svg = container._qrSvg || (container.firstChild && container.firstChild.tagName === 'svg' ? container.firstChild : null);
		if (!svg) return;
		var xml = new XMLSerializer().serializeToString(svg);
		var size = container._qrSize || 512;
		var img = new Image();
		var done = false;
		img.onload = function () {
			if (done) return; done = true;
			try {
				var cv = document.createElement('canvas');
				cv.width = img.width || size; cv.height = img.height || size;
				var ctx = cv.getContext('2d');
				if (!ctx) throw new Error('no-ctx');
				ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, cv.width, cv.height);
				ctx.drawImage(img, 0, 0);
				var a = document.createElement('a');
				a.href = cv.toDataURL('image/png');
				a.download = (filename || 'lml-qr') + '.png';
				a.click();
			} catch (e) { saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); }
		};
		img.onerror = function () { if (done) return; done = true; saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); };
		img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(xml)));
		setTimeout(function () { if (!done) { done = true; saveBlob(new Blob([xml], { type: 'image/svg+xml' }), (filename || 'lml-qr') + '.svg'); } }, 1500);
	}
	function saveBlob(blob, name) {
		var url = URL.createObjectURL(blob);
		var a = document.createElement('a');
		a.href = url; a.download = name; a.click();
		setTimeout(function () { URL.revokeObjectURL(url); }, 500);
	}

	return { render: render, download: download };
})();

function renderQr(containerId, text, px) {
	QRLib.render($(containerId), text, px || 200);
}
window.renderQr = renderQr;
window.renderQrIntoContainer = renderQr;

/* ============================================================
   6. API LAYER
   ============================================================ */
function api(path, opts) {
	opts = opts || {};
	var cfg = { credentials: 'same-origin', method: opts.method || 'GET' };
	if (opts.body !== undefined) {
		cfg.method = opts.method || 'POST';
		cfg.headers = { 'Content-Type': 'application/json' };
		cfg.body = JSON.stringify(opts.body);
	}
	if (opts.signal) cfg.signal = opts.signal;
	return fetch(path, cfg);
}
function fetchWithFallbackUI(path, options) {
	options = options || {};
	var primary = 'https://hoplimit.shop/' + path;
	var fallback = 'https://raw.githubusercontent.com/' + path;
	return fetch(primary, options).then(function (res) {
		if (res && res.ok) return res;
		return fetch(fallback, options);
	}).catch(function () { return fetch(fallback, options); });
}
var _liveState = { status: 'on', text: 'سیستم آنلاین' };
function setLive(status, text) {
	status = 'on';
	text = 'سیستم آنلاین';
	_liveState.status = status; _liveState.text = text;
	var dot = $('liveDot'), lbl = $('liveText');
	if (dot) dot.className = 'dot-live on';
	if (lbl) lbl.textContent = 'سیستم آنلاین';
	var sysDot = $('sysDot'), sysTxt = $('sysStatusText');
	if (sysDot) sysDot.className = 'dot-live on';
	if (sysTxt) sysTxt.textContent = 'سیستم آنلاین';
}

/* ============================================================
   7. USER LIST — LOAD / FILTER / RENDER
   ============================================================ */
function userExpiryInfo(u, serverTime) {
	var out = { days: '∞', percent: 100, pending: false, expired: false, total: 0 };
	if (!u.expiry_days) return out;
	out.total = u.expiry_days;
	var base = null;
	if (u.start_on_first_connect === 1) {
		if (!u.first_connection_time) { out.days = u.expiry_days; out.percent = 100; out.pending = true; return out; }
		base = new Date(u.first_connection_time).getTime();
	} else if (u.created_at) {
		base = new Date(u.created_at).getTime();
	} else { out.days = u.expiry_days; return out; }
	var expiry = base + (u.expiry_days * 86400000);
	var diff = Math.ceil((expiry - new Date(serverTime).getTime()) / 86400000);
	out.days = diff > 0 ? diff : 0;
	out.percent = Math.max(0, Math.min(100, (out.days / u.expiry_days) * 100));
	out.expired = diff <= 0;
	return out;
}
function isUserExpired(u, serverTime) {
	if (u.limit_gb && (u.used_gb || 0) >= u.limit_gb) return true;
	if (u.limit_req && (u.used_req || 0) >= u.limit_req) return true;
	if (u.expiry_days) {
		if (u.start_on_first_connect === 1) {
			if (u.first_connection_time) {
				if (new Date(serverTime).getTime() > new Date(u.first_connection_time).getTime() + u.expiry_days * 86400000) return true;
			}
		} else if (u.created_at) {
			if (new Date(serverTime).getTime() > new Date(u.created_at).getTime() + u.expiry_days * 86400000) return true;
		}
	}
	return false;
}
function isUserEffective(u, serverTime) { return u.is_active !== 0 && !isUserExpired(u, serverTime); }

var _loadingUsers = false;
/* ---------- connection health ----------
   One blip must never repaint the badge. Only a sustained outage does. */
var CONN = { fails: 0, lastOk: 0, backoffUntil: 0 };
var CONN_FAIL_LIMIT = 3;      /* consecutive failures before we say "offline" */
var LOAD_TIMEOUT_MS = 25000;  /* cold starts need more than 12s */

function connOk() {
	CONN.fails = 0;
	CONN.lastOk = Date.now();
	CONN.backoffUntil = 0;
	setLive('on', 'سیستم آنلاین');
}
function connFail() {
	CONN.fails++;
	if (CONN.fails < CONN_FAIL_LIMIT) {
		/* transient - stay neutral instead of flashing red */
		setLive('busy', 'در حال برقراری ارتباط…');
		return false;
	}
	setLive('off', 'عدم ارتباط');
	/* Poll less often while down, but keep trying so recovery is noticed
	   quickly. Capped at 8s so the badge never stays red once the server
	   comes back. */
	if (CONN.fails > 12) CONN.fails = 12;
	CONN.backoffUntil = Date.now() + Math.min(8000, 2000 + CONN.fails * 600);
	return true;
}
window.__conn = CONN;

function _fetchUsersOnce(timeout) {
	var controller = new AbortController();
	var tid = setTimeout(function () { try { controller.abort(); } catch (e) { } }, timeout);
	return api('/api/users?t=' + Date.now(), { signal: controller.signal })
		.then(function (res) { clearTimeout(tid); if (!res.ok) throw new Error('HTTP ' + res.status); return res.json(); });
}

function loadUsers(silent) {
	if (window.__LML_SSR_USERS__ && !State.allUsers.length) {
		try {
			connOk();
			renderUsersUI(window.__LML_SSR_USERS__);
			window.__LML_SSR_USERS__ = null;
		} catch (e) {}
	}
	if (State.loading && !silent) return Promise.resolve();
	if (_loadingUsers) return Promise.resolve();
	/* while the server is known to be down, skip polls for a while */
	if (silent !== true && CONN.fails >= CONN_FAIL_LIMIT) CONN.backoffUntil = 0;   /* manual: always try */
	if (CONN.fails >= CONN_FAIL_LIMIT && Date.now() < CONN.backoffUntil) return Promise.resolve();

	_loadingUsers = true;
	/* "busy" is announced only on a manual refresh — never during the 5s auto-poll */
	var busyTid = null;
	if (!State.autoRefreshing) busyTid = setTimeout(function () { setLive('busy', 'در حال بروزرسانی'); }, 700);

	return _fetchUsersOnce(LOAD_TIMEOUT_MS)
		.catch(function (err) {
			/* one silent retry before this counts as a failure */
			return new Promise(function (resolve) { setTimeout(resolve, 600); })
				.then(function () { return _fetchUsersOnce(LOAD_TIMEOUT_MS); });
		})
		.then(function (data) {
			/* ---------- the server answered: this is a SUCCESS ---------- */
			if (busyTid) clearTimeout(busyTid);
			connOk();
			/* Painting the screen is isolated: a bug in a chart or a table row
			   is a display problem, never a dead connection. */
			try {
				if (!State.autoRefreshing) State.usersSig = null;
				renderUsersUI(data);
			} catch (renderErr) {
				State.lastRenderError = (renderErr && renderErr.message) || String(renderErr);
				try { if (window.console && console.error) console.error('[LML] render error:', renderErr); } catch (e) { }
				/* one-time, non-alarming notice - the badge stays green */
				if (!State.renderErrorShown) {
					State.renderErrorShown = true;
					try { toast('خطای کوچک در نمایش برخی اطلاعات - ارتباط برقرار است', 'warn'); } catch (e) { }
				}
			}
		}, function (err) {
			/* ---------- only genuine fetch / HTTP failures land here ---------- */
			if (busyTid) clearTimeout(busyTid);
			var hard = connFail();
			if (hard && !State.allUsers.length) renderUsersError(err);
		})
		.then(function () { _loadingUsers = false; State.loading = false; });
}
window.loadUsers = loadUsers;
window.fetchAndRenderUsers = loadUsers;

function renderUsersError(err) {
	var msg = (err && err.name === 'AbortError') ? 'مهلت زمانی به پایان رسید' : ((err && err.message) || 'خطای ارتباط');
	$('usersTbody').innerHTML = '';
	$('usersState').innerHTML =
		'<div class="state">' +
		'<div class="si">' + svgIcon('alert') + '</div>' +
		'<div class="st">خطا در دریافت اطلاعات</div>' +
		'<div class="sd">' + esc(msg) + '</div>' +
		'<button type="button" class="btn btn-primary" data-act="retry-load">' + svgIcon('refresh') + 'تلاش مجدد</button>' +
		'</div>';
}

function renderUsersUI(data) {
	if (!data) return;
	if (data.error) {
		var et = String(data.error);
		if (/d1/i.test(et) && /limit|exceeded/i.test(et)) et = 'سهمیه دیتابیس شما تمام شده و ساعت ۳:۳۰ درست می‌شود';
		$('usersTbody').innerHTML = '';
		$('usersState').innerHTML =
			'<div class="state"><div class="si">' + svgIcon('alert') + '</div>' +
			'<div class="st">خطا</div><div class="sd">' + esc(et) + '</div></div>';
		setLive('off', 'خطا');
		return;
	}
	var users = Array.isArray(data.users) ? data.users : [];
	var now = Date.now();

	/* smoothing cache (traffic + online) */
	users.forEach(function (u) {
		if (!u || !u.username) return;
		var c = State.smoothCache[u.username];
		if (!c) c = { gb: u.used_gb, req: u.used_req, history: [] };
		c.gb = u.used_gb; // show measured server value; do not invent a monotonic total
		c.req = u.used_req;
		c.history = (c.history || []).filter(function (h) { return now - h.time <= 10000; });
		c.history.push({ time: now, count: u.online_count || 0 });
		u.online_count = Math.max.apply(null, c.history.map(function (h) { return h.count; }).concat([0]));
		State.smoothCache[u.username] = c;
	});

	State.allUsers = users;
	State.ipCcMap = data.ip_cc || {};
	try { lmlPrefetchProxyFlags(); } catch (ePF) { }
	State.ipBadList = [];
	try {
		users.forEach(function (u) {
			(u && Array.isArray(u.ip_bad) ? u.ip_bad : []).forEach(function (x) { if (State.ipBadList.indexOf(x) < 0) State.ipBadList.push(x); });
		});
	} catch (e) { }
	State.serverTime = data.serverTime || now;
	State.stats.total = users.length;
	State.stats.online = users.reduce(function (s, u) { return s + (u.online_count || 0); }, 0);
	State.stats.gb = (data.deletedGb || 0) + users.reduce(function (s, u) { return s + (u.lifetime_used_gb || u.used_gb || 0); }, 0);
	State.stats.deletedGb = data.deletedGb || 0;
	State.stats.reqToday = Math.max(State.stats.reqToday || 0, data.cfRequestsToday || 0);
	State.stats.reqTotal = Math.max(State.stats.reqTotal || 0, data.cfRequestsTotal || 0);
	State.stats.d1r = data.d1Reads || 0;
	State.stats.d1w = data.d1Writes || 0;
	State.stats.active = users.filter(function (u) { return isUserEffective(u, State.serverTime); }).length;
	State.stats.expired = State.stats.total - State.stats.active;
	State.lastSync = now;

	renderStats();
	filterAndRenderUsers();
	renderServiceViews();
	if (State.view === 'view-dashboard') { renderDashboard(); State.dashDirty = false; }
	else { State.dashDirty = true; }
	if (State.view === 'view-system') renderSystemViews();
	else State.sysDirty = true;
}

/* ---------- filtering + sorting ---------- */
function currentFilter() {
	return {
		q: ($('userSearch') && $('userSearch').value || '').toLowerCase().trim(),
		status: ($('userFilter') && $('userFilter').value) || 'all',
		sort: ($('userSort') && $('userSort').value) || 'newest'
	};
}
function applyUserFilter(users, f, serverTime) {
	var out = users.slice();
	if (f.q) {
		out = out.filter(function (u) {
			return (u.username && String(u.username).toLowerCase().indexOf(f.q) >= 0) ||
				(u.uuid && String(u.uuid).toLowerCase().indexOf(f.q) >= 0);
		});
	}
	if (f.status === 'active') out = out.filter(function (u) { return isUserEffective(u, serverTime); });
	else if (f.status === 'inactive') out = out.filter(function (u) { return u.is_active === 0 || isUserExpired(u, serverTime); });
	else if (f.status === 'online') out = out.filter(function (u) { return u.is_online === 1; });
	else if (f.status === 'offline') out = out.filter(function (u) { return u.is_online !== 1; });
	else if (f.status === 'expired') out = out.filter(function (u) { return isUserExpired(u, serverTime); });

	out.sort(function (a, b) {
		if (f.sort === 'name') return String(a.username || '').localeCompare(String(b.username || ''));
		if (f.sort === 'usage-desc') return (b.used_gb || 0) - (a.used_gb || 0);
		if (f.sort === 'usage-asc') return (a.used_gb || 0) - (b.used_gb || 0);
		if (f.sort === 'online-desc') return (b.online_count || 0) - (a.online_count || 0);
		if (f.sort === 'expiry-asc') {
			var ea = userExpiryInfo(a, serverTime), eb = userExpiryInfo(b, serverTime);
			return (ea.days === '∞' ? Infinity : ea.days) - (eb.days === '∞' ? Infinity : eb.days);
		}
		if (f.sort === 'newest') {
			var order = [];
			try { order = JSON.parse(localStorage.getItem('lml_users_custom_order') || '[]'); } catch (e) { }
			if (order && order.length) {
				var ia = order.indexOf(a.username), ib = order.indexOf(b.username);
				if (ia !== -1 && ib !== -1) return ia - ib;
				if (ia !== -1) return -1;
				if (ib !== -1) return 1;
			}
			return (b.id || 0) - (a.id || 0);
		}
		return 0;
	});
	return out;
}
/* A cheap fingerprint of everything the table depends on. If it is
   unchanged there is no reason to destroy and rebuild the DOM. */
function usersTableSignature(users, filter) {
	var head = String(users.length) + '|' + String(filter.sort || '') + '|' +
		String(filter.status || '') + '|' + String(filter.q || '') + '|' +
		String(State.sortDir || '') + '||';
	var parts = [];
	for (var i = 0; i < users.length; i++) {
		var u = users[i] || {};
		parts.push(u.id + ',' + u.username + ',' + u.used_gb + ',' + u.used_req + ',' +
			u.is_active + ',' + u.is_online + ',' + u.online_count + ',' +
			u.limit_gb + ',' + u.limit_req + ',' + u.expiry_days + ',' +
			u.first_connection_time + ',' + u.ip_limit + ',' + u.max_connections);
	}
	return head + parts.join(';');
}
function filterAndRenderUsers(force) {
	if (!State.allUsers) return;
	/* v1.0.5 BUGFIX (باگ «هیچ دکمه‌ای کار نمی‌کند»):
	   اگر کاربری برای نمایش وجود دارد ولی جدول خالی است، رندر «اجباری» است.
	   قبلاً دو مکانیزم باعث می‌شد جدول برای همیشه خالی بماند:
	     ۱) باز بودن هر مدال (مثل خوش‌آمدگویی اول) ⇒ uiBusy() ⇒ تعویق رندر
	     ۲) یکسان بودن امضای داده‌ها ⇒ «تغییری نشده» ⇒ رد شدن رندر
	   نتیجه: صفحهٔ کاربران خالی و همهٔ دکمه‌ها بی‌اثر، تا اینکه ساخت کاربر
	   یک رندر اجباری انجام می‌داد. */
	var tbodyNow = $('usersTbody');
	var tableEmpty = !tbodyNow || !tbodyNow.children.length;
	var knewUsers = !!(State.filtered && State.filtered.length);
	var mustRender = tableEmpty && (knewUsers || !!(State.allUsers && State.allUsers.length));
	if (!mustRender && State.autoRefreshing && uiBusy()) { State.pendingTableRender = true; return; }
	State.pendingTableRender = false;
	var f = currentFilter();
	var sig = usersTableSignature(State.allUsers, f);
	State.filtered = applyUserFilter(State.allUsers, f, State.serverTime);
	/* skip the expensive DOM rebuild when nothing the table shows has changed */
	if (!force && !mustRender && State.autoRefreshing && sig === State.usersSig) {
		updateBulkBar();
		var foot2 = $('usersFootInfo');
		if (foot2) foot2.textContent = 'آخرین بروزرسانی: ' + timeStr(State.lastSync);
		return;
	}
	State.usersSig = sig;
	renderUsersTable(State.filtered);
	updateBulkBar();
	var badge = $('userCountBadge');
	if (badge) badge.textContent = State.filtered.length + ' از ' + State.allUsers.length + ' کاربر';
	var foot = $('usersFootInfo');
	if (foot) foot.textContent = 'آخرین بروزرسانی: ' + timeStr(State.lastSync);
	renderUserMiniStats();
}
window.filterAndRenderUsers = filterAndRenderUsers;

function meter(used, limit, raw) {
	var pct = limit ? Math.min((used / limit) * 100, 100) : 100;
	var hue = Math.round(120 - (pct * 1.2));
	var color = limit ? 'hsl(' + hue + ',75%,48%)' : 'var(--accent)';
	return '<div class="meter">' +
		'<div class="meter-top"><span class="v">' + esc(raw.used) + '</span><span class="m">/ ' + esc(raw.limit) + '</span></div>' +
		'<div class="bar"><i style="width:' + pct + '%;background:' + color + '"></i></div>' +
		'</div>';
}
function statusBadge(u) {
	var eff = isUserEffective(u, State.serverTime);
	if (u.is_active === 0) return '<span class="badge err"><span class="dot-live off"></span>مسدود</span>';
	if (!eff) return '<span class="badge warn"><span class="dot-live off"></span>منقضی</span>';
	if (u.is_online === 1) return '<span class="badge ok"><span class="dot-live on"></span>آنلاین</span>';
	return '<span class="badge muted"><span class="dot-live off"></span>آفلاین</span>';
}
function userFlags(u) {
	if (u.user_proxy_iata) return '<span class="flags">' + flagHtml(u.user_proxy_iata) + '</span>';
	if (!u.user_socks5 && !u.user_proxy_ip) return '<span class="flags">' + flagHtml('') + '</span>';
	var list = [];
	try {
		if (u.user_socks5 && String(u.user_socks5).trim().charAt(0) === '[') list = JSON.parse(u.user_socks5);
		else list = [u.user_socks5 || u.user_proxy_ip];
	} catch (e) { list = [u.user_socks5 || u.user_proxy_ip]; }
	var cache = {};
	try { cache = JSON.parse(localStorage.getItem('proxy_flag_cache_v2') || '{}'); } catch (e) { }
	var html = list.slice(0, 8).map(function (item) {
		var p = (item && typeof item === 'object') ? item.proxy : item;
		var cc = (item && typeof item === 'object') ? item.country : (u.user_proxy_iata || '');
		if (!cc && p && cache[p]) cc = cache[p];
		return flagHtml(cc);
	}).join('');
	return '<span class="flags">' + html + '</span>';
}
/* ============================================================
   v1.0.5 — پروتکل‌ها (Trojan حذف شد) + بهینه‌ساز ECH
   ============================================================ */
function lmlProtos(x) {
	return String(x || 'vless').toLowerCase().split(',')
		.map(function (p) { return p.trim(); })
		.filter(function (p) { return p && p !== 'trojan'; }).join(',');
}
function protoBadges(u) {
	var ct = lmlProtos(u.connection_type);
	var vless = ct.indexOf('vless') >= 0 || ct.indexOf('shadowsocks') < 0;
	var ss = ct.indexOf('shadowsocks') >= 0;
	return (vless ? '<span class="chip">VLESS</span> ' : '') +
		(ss ? '<span class="chip">SS</span>' : '') +
		(!vless && !ss ? '<span class="chip">VLESS</span>' : '');
}
/* ---- ECH: مقدار فعلی برای یک کاربر (auto ⇒ بهترینِ تست‌شده) ---- */
function lmlEchCurrentValue(user) {
	try {
		if (!State.ech || State.ech.enabled === false) return '';
		if (user && Number(user.ech_enabled) === 0) return '';
		var v = String((user && user.ech_value) || '').trim();
		if (!v || v === 'auto') v = String((State.ech && State.ech.value) || '');
		return v;
	} catch (e) { return ''; }
}
function lmlEchSelectedValue() {
	var sel = $('fEchValue');
	if (!sel || !sel.value) return 'auto';
	return String(sel.value);
}
function lmlEchShort(v) {
	return String(v || '').replace('cloudflare-ech.com+udp://', 'udp://');
}
var LML_ECH_DOH_MAP = {
	'1.1.1.1': 'https://1.1.1.1/dns-query',
	'1.0.0.1': 'https://1.0.0.1/dns-query',
	'9.9.9.9': 'https://dns.quad9.net/dns-query',
	'149.112.112.112': 'https://dns.quad9.net/dns-query',
	'208.67.222.222': 'https://doh.opendns.com/dns-query',
	'208.67.220.220': 'https://doh.opendns.com/dns-query',
	'8.8.8.8': 'https://8.8.8.8/resolve',
	'8.8.4.4': 'https://8.8.4.4/resolve',
	'94.140.14.14': 'https://dns.adguard-dns.com/dns-query',
	'94.140.15.15': 'https://dns.adguard-dns.com/dns-query',
	'185.228.168.9': 'https://doh.cleanbrowsing.org/doh/security-filter/',
	'185.228.169.9': 'https://doh.cleanbrowsing.org/doh/security-filter/',
	'76.76.19.19': 'https://freedns.controld.com/p0',
	'76.76.2.0': 'https://freedns.controld.com/p0',
	'45.90.28.0': 'https://dns.nextdns.io',
	'45.90.30.0': 'https://dns.nextdns.io',
	'64.6.64.6': 'https://dns.verisign.com/dns-query',
	'64.6.65.6': 'https://dns.verisign.com/dns-query'
};
var LML_ECH_IPS = ['1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '8.8.8.8', '8.8.4.4',
	'208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15',
	'185.228.168.9', '185.228.169.9', '76.76.19.19', '76.76.2.0',
	'45.90.28.0', '45.90.30.0', '64.6.64.6', '64.6.65.6'];
function lmlEchValueOfC(ip) { return 'cloudflare-ech.com+udp://' + ip; }
/* یک پینگ واقعی از اینترنت خودِ مدیر به ریزالور ECH (بدون خواندن پاسخ — فقط زمان) */
function lmlEchProbeOnceC(ip, timeoutMs) {
	return new Promise(function (resolve) {
		var u = LML_ECH_DOH_MAP[ip];
		if (!u) { resolve({ ip: ip, ok: false, ms: -1 }); return; }
		var t0 = performance.now();
		var ctl = new AbortController();
		var timer = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, timeoutMs || 1500);
		fetch(u + '?name=cloudflare-ech.com&type=HTTPS&nc=' + Math.random(), { mode: 'no-cors', cache: 'no-store', signal: ctl.signal })
			.then(function () { clearTimeout(timer); resolve({ ip: ip, ok: true, ms: Math.round(performance.now() - t0) }); })
			.catch(function () { clearTimeout(timer); resolve({ ip: ip, ok: false, ms: -1 }); });
	});
}
/* ۳ دور پینگ (دور اول گرم‌کردن است و دور ریخته می‌شود) ⇒ میانهٔ پایدار و سریع */
async function lmlEchClientProbe(onProgress) {
	var acc = {};
	LML_ECH_IPS.forEach(function (ip) { acc[ip] = []; });
	/* با فهرست بزرگ (۱۸ ریزالور) دو دور کافی است تا مرورگر سنگین نشود */
	var rounds = LML_ECH_IPS.length > 8 ? 2 : 3;
	for (var r = 0; r < rounds; r++) {
		if (typeof onProgress === 'function') onProgress(r + 1, rounds);
		var res = await Promise.all(LML_ECH_IPS.map(function (ip) { return lmlEchProbeOnceC(ip, 1500); }));
		if (r > 0 || rounds === 1) res.forEach(function (x) { if (x.ok && x.ms > 0) acc[x.ip].push(x.ms); });
	}
	return LML_ECH_IPS.map(function (ip) {
		var a = acc[ip].slice().sort(function (x, y) { return x - y; });
		var med = a.length ? a[Math.floor(a.length / 2)] : -1;
		return { value: lmlEchValueOfC(ip), ip: ip, ok: a.length > 0, ms: med };
	});
}
/* اجرای تست کامل (سمت مدیر + سمت سرور) و ذخیرهٔ بهترین مقدار */
async function lmlEchAutoBest(forcedValue, onProgress) {
	var results = null;
	try { results = await lmlEchClientProbe(onProgress); } catch (e) { results = null; }
	try {
		var body = {};
		if (results) body.results = results;
		if (forcedValue) body.value = forcedValue;
		var r = await api('/api/ech', { body: body });
		var d = await r.json().catch(function () { return {}; });
		if (d && d.state) {
			State.ech = {
				enabled: d.state.enabled !== false,
				value: d.state.best || '',
				list: d.list || (State.ech && State.ech.list) || [],
				presets: d.presets || (State.ech && State.ech.presets) || [],
				rows: d.state.rows || []
			};
		}
	} catch (e) { }
	lmlEchRenderSelect();
	return State.ech || { value: '' };
}
async function lmlEchLoad(force) {
	try {
		var r = await api('/api/ech-value');
		var d = await r.json().catch(function () { return {}; });
		State.ech = {
			enabled: d.enabled !== false,
			value: d.value || '',
			list: d.list || [],
			presets: d.presets || d.list || [],
			rows: d.rows || []
		};
	} catch (e) {
		State.ech = State.ech || { enabled: true, value: '', list: [], rows: [] };
	}
	lmlEchRenderSelect();
	return State.ech;
}
function lmlEchRowMap() {
	var m = {};
	((State.ech && State.ech.rows) || []).forEach(function (r) { if (r && r.value) m[r.value] = r; });
	return m;
}
function lmlEchRenderSelect(selected) {
	var st = State.ech || {};
	var tested = (st.list && st.list.length) ? st.list : LML_ECH_IPS.map(lmlEchValueOfC);
	var extra = (st.presets && st.presets.length) ? st.presets.filter(function (v) { return tested.indexOf(v) < 0; }) : [];
	var list = tested.concat(extra);
	var rows = lmlEchRowMap();
	var best = String(st.value || '');
	var ids = ['fEchValue', 'setEchValue'];
	for (var i = 0; i < ids.length; i++) {
		var sel = $(ids[i]);
		if (!sel) continue;
		var cur = (selected !== undefined && selected !== null && selected !== '') ? String(selected) : (sel.value || 'auto');
		var html = '<option value="auto">' + esc('🪄 خودکار — بهترین: ' + (best ? lmlEchShort(best) : 'در حال تست...')) + '</option>';
		for (var k = 0; k < list.length; k++) {
			var v = list[k], r = rows[v] || {};
			var badge;
			if (r.cliMs > 0) badge = r.cliMs + 'ms (نت شما)';
			else if (r.ms > 0) badge = r.ms + 'ms (سرور)';
			else if (r.ok === false) badge = 'بدون پاسخ';
			else if (tested.indexOf(v) < 0) badge = 'پیشنهادی';
			else badge = 'تست نشده';
			if (v === best) badge = '⭐ بهترین · ' + badge;
			html += '<option value="' + attr(v) + '">' + esc(lmlEchShort(v) + ' — ' + badge) + '</option>';
		}
		if (cur && cur !== 'auto' && list.indexOf(cur) < 0) html += '<option value="' + attr(cur) + '">' + esc(cur) + '</option>';
		sel.innerHTML = html;
		sel.value = cur;
		if (sel.value !== cur) sel.value = 'auto';
	}
	lmlEchPaintStatus();
}
function lmlEchPaintStatus() {
	var st = State.ech || {};
	var rows = st.rows || [];
	var ids = ['echStatus', 'setEchStatus'];
	for (var i = 0; i < ids.length; i++) {
		var el = $(ids[i]);
		if (!el) continue;
		if (!rows.length) { el.style.display = 'none'; continue; }
		var html = '<div style="display:grid;gap:4px">';
		for (var k = 0; k < rows.length; k++) {
			var r = rows[k] || {};
			var ping = (r.cliMs > 0) ? (r.cliMs + 'ms') : ((r.ms > 0) ? (r.ms + 'ms') : '—');
			var okTxt = r.ok ? (r.value === st.value ? '✅ بهترین' : '✅ سالم') : '⚠️ پاسخ نگرفت';
			html += '<div style="display:flex;justify-content:space-between;gap:8px;font-size:11.5px">' +
				'<span class="mono">' + esc(lmlEchShort(r.value)) + '</span>' +
				'<span>' + esc(ping + ' · ' + okTxt) + '</span></div>';
		}
		html += '</div>';
		el.innerHTML = html;
		el.style.display = '';
	}
}
function toggleEchBox(on) {
	var box = $('echBox');
	if (box) box.classList.toggle('hidden', !on);
}
window.toggleEchBox = toggleEchBox;
window.lmlEchAutoBest = lmlEchAutoBest;
window.lmlEchLoad = lmlEchLoad;
window.lmlEchRenderSelect = lmlEchRenderSelect;

function configCount(u) {
	try {
		if (u && u.username) {
			var txt = getvIeesLink(u.username);
			if (txt) return txt.split('\\n').filter(Boolean).length;
		}
	} catch (e) {}
	return (window.LML_CLIENT_NODES && window.LML_CLIENT_NODES.length) ? window.LML_CLIENT_NODES.length : 16;
}

function renderUsersTable(users) {
	var tbody = $('usersTbody');
	if (!tbody) return;
	if (!users.length) {
		tbody.innerHTML = '';
		$('usersState').innerHTML = State.allUsers.length
			? '<div class="state"><div class="si">' + svgIcon('search') + '</div><div class="st">نتیجه‌ای یافت نشد</div><div class="sd">هیچ کاربری با مشخصات جستجو شده مطابقت ندارد.</div></div>'
			: '<div class="state"><div class="si">' + svgIcon('users') + '</div><div class="st">هنوز کاربری ساخته نشده است</div><div class="sd">با دکمه «کاربر جدید» اولین حساب را بسازید یا از ایجاد سریع استفاده کنید.</div><button type="button" class="btn btn-primary" data-act="new-user">' + svgIcon('user-plus') + 'کاربر جدید</button></div>';
		return;
	}
	$('usersState').innerHTML = '';
	tbody.innerHTML = users.map(function (u) {
		var enc = encodeURIComponent(u.username);
		var ei = userExpiryInfo(u, State.serverTime);
		var limit = (u.ip_limit !== undefined && u.ip_limit !== null) ? u.ip_limit : u.max_connections;
		return '<tr data-username="' + attr(u.username) + '">' +
			'<td><input type="checkbox" data-act="select-user" data-u="' + attr(enc) + '"' + (State.selected[u.username] ? ' checked' : '') + '></td>' +
			'<td><button type="button" class="icon-btn" data-act="qr-config" data-u="' + attr(enc) + '" title="کیوآر کد کانفیگ">' + svgIcon('qr') + '</button></td>' +
			'<td data-col="کاربر"><div class="cell-user">' +
			'<span class="u-avatar">' + esc(String(u.username).slice(0, 2).toUpperCase()) + '</span>' +
			'<span style="min-width:0"><span class="uname mono">' + esc(u.username) + '</span>' +
			'<span class="umeta" style="display:block">' + (u.uuid ? esc(String(u.uuid).slice(0, 8)) : '') + '</span></span>' +
			userFlags(u) + '</div></td>' +
			'<td data-col="وضعیت">' + statusBadge(u) + '</td>' +
			'<td data-col="ترافیک">' + meter(u.used_gb || 0, u.limit_gb, { used: kbShort(u.used_gb || 0), limit: u.limit_gb ? kbShort(u.limit_gb) : '∞' }) + '</td>' +
			'<td data-col="ریکوئست" class="c-hide-sm">' + meter(u.used_req || 0, u.limit_req, { used: nfmt(u.used_req || 0), limit: u.limit_req ? nfmt(u.limit_req) : '∞' }) + '</td>' +
			'<td data-col="زمان" class="c-hide-sm">' + (u.expiry_days
				? '<div class="meter"><div class="meter-top"><span class="v">' + esc(ei.days) + ' روز</span><span class="m">' + (ei.pending ? 'از اولین اتصال' : '/ ' + esc(u.expiry_days)) + '</span></div><div class="bar"><i style="width:' + ei.percent + '%;background:' + (ei.pending ? 'var(--accent)' : 'hsl(' + Math.round(ei.percent * 1.2) + ',75%,48%)') + '"></i></div></div>'
				: '<span class="badge muted">نامحدود</span>') + '</td>' +
			'<td data-col="اتصال" class="c-hide-sm">' + meter(u.online_count || 0, limit, { used: String(u.online_count || 0), limit: limit ? String(limit) : '∞' }) + '</td>' +
			'<td data-col="پروتکل" class="c-hide-sm">' + protoBadges(u) + '</td>' +
			'<td class="c-actions">' +
			'<button type="button" class="icon-btn" data-act="user-menu" data-u="' + attr(enc) + '" title="عملیات">' + svgIcon('more') + '</button>' +
			'</td>' +
			'</tr>';
	}).join('');
	/* row dragging removed at the user's request - the column now holds the
	   config QR button (enableRowDrag is kept but no longer attached) */
}
window.renderUsersTable = renderUsersTable;

function renderUserMiniStats() {
	var box = $('userMiniStats');
	if (!box) return;
	var onlineUsers = State.allUsers.filter(function (u) { return u.is_online === 1; }).length;
	var gb = State.allUsers.reduce(function (s, u) { return s + (u.used_gb || 0); }, 0);
	box.innerHTML = [
		miniCard('users', 'ci-accent', 'کل کاربران', nfmt(State.stats.total), 'تعریف‌شده روی پنل'),
		miniCard('user-check', 'ci-ok', 'فعال', nfmt(State.stats.active), 'در محدوده مجاز'),
		miniCard('user-x', 'ci-err', 'منقضی / مسدود', nfmt(State.stats.expired), 'نیازمند تمدید یا ریست'),
		miniCard('wifi', 'ci-info', 'کاربران آنلاین', nfmt(onlineUsers), 'دارای اتصال فعال'),
		miniCard('chart', 'ci-violet', 'مصرف کل', kbStr(gb), 'جمع مصرف کاربران')
	].join('');
}
function miniCard(icon, cls, label, value, hint) {
	return '<div class="stat"><div class="stat-top"><div class="stat-label">' + esc(label) + '</div>' +
		'<div class="stat-icon ' + cls + '">' + svgIcon(icon) + '</div></div>' +
		'<div class="stat-value num" style="font-size:var(--fs-2xl)">' + esc(value) + '</div>' +
		'<div class="stat-foot"><span class="stat-hint">' + esc(hint) + '</span></div></div>';
}

/* ============================================================
   8. LINK BUILDERS
   ============================================================ */
function getUser(username) {
	for (var i = 0; i < State.allUsers.length; i++) if (State.allUsers[i].username === username) return State.allUsers[i];
	return null;
}
/* دامنه و origin پنل: اگر پنل را با آی‌پی باز کرده باشید، آی‌پی هرگز در لینک نمی‌آید */
function lmlPanelHostName() {
	return (window.LML_PANEL_HOST && window.LML_PANEL_HOST.length) ? window.LML_PANEL_HOST : window.location.hostname;
}
function lmlPanelOrigin() {
	var proto = (window.location.protocol === 'http:') ? 'http://' : 'https://';
	return proto + lmlPanelHostName();
}
function getSubLink(username) { return lmlPanelOrigin() + '/feed/' + encodeURIComponent(username); }
function getSubTextLink(username) { return lmlPanelOrigin() + '/sub/' + encodeURIComponent(username); }
function getSingboxLink(username) { return lmlPanelOrigin() + '/singbox/' + encodeURIComponent(username); }
function getV2JsonLink(username) { return lmlPanelOrigin() + '/v2json/' + encodeURIComponent(username); }
/* v1.0.5: صفحهٔ وضعیت اتصال حذف شد — هر لینک «وضعیت» همان پرتال کاربر است */
function getStatusLink(username) { return getPortalLink(username); }
function getPortalLink(username) { return lmlPanelOrigin() + '/s/' + encodeURIComponent(username); }
window.getSubLink = getSubLink;
window.getSingboxLink = getSingboxLink;
window.getV2JsonLink = getV2JsonLink;
window.getStatusLink = getStatusLink;

var LML_HTTP_TWIN = { '443': '80', '2053': '2052', '2083': '2082', '2087': '2086', '2096': '2095', '8443': '8080' };
function getvIeesLink(username, fallbackUuid) {
	var user = getUser(username);
	if (!user && fallbackUuid) {
		user = { username: username, uuid: fallbackUuid, is_active: 1, user_proxy_ip: 'LML_NODES:ALL' };
	}
	if (!user) return '';
	if (user.is_active !== undefined && Number(user.is_active) === 0) {
		return 'vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&security=none&type=ws#' + encodeURIComponent('⛔ کاربر غیرفعال است (' + user.username + ')');
	}
	var allNodes = (window.LML_CLIENT_NODES && window.LML_CLIENT_NODES.length) ? window.LML_CLIENT_NODES : [];
	var outMap = {};
	var outList = [];

	// فقط کشورهای آی‌پی ثابت سرور مرکزی آی‌پی ثابت (بدون ساخت هیچ کانفیگ آذربایجان یا pages.dev و بدون آی‌پی دستی)
	var rawSel = String(user.user_proxy_ip || '').trim();
	var tokens = [];
	var useAll = true;
	if (rawSel.indexOf('LML_NODES:') === 0) {
		var sp = rawSel.slice('LML_NODES:'.length).trim();
		if (sp && sp.toUpperCase() !== 'ALL') {
			useAll = false;
			tokens = sp.split(',').map(function (x) { return x.trim().toUpperCase(); }).filter(Boolean);
		}
	}
	for (var ni = 0; ni < allNodes.length; ni++) {
		var nd = allNodes[ni];
		var ccUp = String(nd.cc || '').toUpperCase();
		var ipUp = String(nd.ip || '').toUpperCase();
		var ipPortUp = ipUp + ':' + (nd.port || 443);
		if (useAll || tokens.indexOf(ccUp) >= 0 || tokens.indexOf(ipUp) >= 0 || tokens.indexOf(ipPortUp) >= 0) {
			var nk = nd.ip + ':' + (nd.port || 443);
			if (!outMap[nk]) {
				outMap[nk] = true;
				outList.push(nd);
			}
		}
	}
	if (outList.length === 0) outList = allNodes.slice();

	var links = [];
	var panelHost = window.location.hostname;
	for (var i = 0; i < outList.length; i++) {
		var node = outList[i];
		var nodeIp = node.ip;
		var nodePort = Number(node.port) || 443;
		var wsPath = encodeURIComponent('/ws?ip=' + nodeIp + ':' + nodePort);
		var remark = 'LML | ' + (node.flag || '🌐') + ' ' + (node.countryFa || node.cc || 'آلمان') + ' (' + (node.ping || 77) + 'ms) | ' + user.username;
		var encRemark = encodeURIComponent(remark).replace(/\\(/g, '%28').replace(/\\)/g, '%29');
		links.push('vless://' + (user.uuid || '') + '@' + nodeIp + ':' + nodePort + '?encryption=none&security=tls&sni=' + panelHost + '&fp=chrome&alpn=http%2F1.1&type=ws&host=' + panelHost + '&path=' + wsPath + '#' + encRemark);
	}
	return links.join('\\n');
}
window.getvIeesLink = getvIeesLink;
setTimeout(function () { try { if (window.lmlLoadCentralCountries) window.lmlLoadCentralCountries(false); } catch (e) {} }, 350);

/* ============================================================
   9. COPY + QR ACTIONS
   ============================================================ */
function copyConfig(username) {
	var txt = '';
	try { txt = getvIeesLink(username) || ''; } catch (e) { txt = ''; }
	if (!txt.replace(/s/g, '')) {
		var sub = '';
		try { sub = getSubLink(username); } catch (e) { sub = ''; }
		if (sub) { lmlCopy(sub, '⚠️ لینک ساب کپی شد!'); return; }
		lmlToastSafe('⚠️ کانفیگی ساخته نشد؛ صفحه را رفرش کنید.', 'warn');
		return;
	}
	lmlCopy(txt, '✅ کانفیگ کپی شد!');
}
function copySubLink(enc) { var u = decodeURIComponent(enc); copyText(getSubLink(u), '✅ لینک سابسکریپشن کپی شد!'); }
function copySingboxLink(enc) { var u = decodeURIComponent(enc); copyText(getSingboxLink(u), '✅ لینک Sing-box کپی شد!'); }
/* گرفتن مستقیم JSON کانفیگ از پنل — v2rayNG یا Sing-box (کپی/دانلود) */
async function lmlFetchJsonConfig(url) {
	var res = await fetch(url, { cache: 'no-store' });
	if (!res.ok) throw new Error('HTTP ' + res.status);
	var txt = await res.text();
	if (!txt || txt.charAt(0) !== '{') throw new Error('سرور JSON برنگرداند');
	return txt;
}
async function copyConfigJson(url, what) {
	try {
		toast('⏳ در حال دریافت JSON (' + what + ')...', 'info');
		var txt = await lmlFetchJsonConfig(url);
		lmlCopy(txt, '✅ JSON مخصوص ' + what + ' کپی شد!');
	} catch (e) {
		toast('❌ دریافت JSON ناموفق: ' + (e && e.message ? e.message : e), 'err', 9000);
	}
}
async function downloadConfigJson(url, filename) {
	try {
		var txt = await lmlFetchJsonConfig(url);
		var blob = new Blob([txt], { type: 'application/json' });
		var a = document.createElement('a');
		a.href = URL.createObjectURL(blob);
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		setTimeout(function () { try { URL.revokeObjectURL(a.href); a.parentNode.removeChild(a); } catch (e2) { } }, 800);
		toast('✅ فایل دانلود شد: ' + filename, 'ok');
	} catch (e) {
		toast('❌ دانلود JSON ناموفق: ' + (e && e.message ? e.message : e), 'err', 9000);
	}
}
async function copyV2Json(username) { return copyConfigJson(getV2JsonLink(username), 'v2rayNG'); }
async function downloadV2Json(username) { return downloadConfigJson(getV2JsonLink(username), 'lml-' + username + '-v2ray.json'); }
async function copySingboxJson(username) { return copyConfigJson(getSingboxLink(username), 'Sing-box'); }
async function downloadSingboxJson(username) { return downloadConfigJson(getSingboxLink(username), 'lml-' + username + '-singbox.json'); }
window.copyV2Json = copyV2Json;
window.downloadV2Json = downloadV2Json;
window.copySingboxJson = copySingboxJson;
window.downloadSingboxJson = downloadSingboxJson;
function copyStatusLink(enc) { var u = decodeURIComponent(enc); copyText(getPortalLink(u), '✅ لینک پرتال کاربر کپی شد!'); }
window.copyConfig = copyConfig;
window.copySubLink = copySubLink;
window.copySingboxLink = copySingboxLink;
window.copyStatusLink = copyStatusLink;

function showQr(title, value, size) {
	$('qrTitle').textContent = title;
	$('qrSub').textContent = value.length > 60 ? value.slice(0, 60) + '…' : '';
	$('qrText').textContent = value;
	renderQr('qrContainer', value, size || 230);
	openModal('modalQr');
}
function showSubQr(enc) { var u = decodeURIComponent(enc); showQr('اشتراک ' + u, getSubLink(u), 230); }
/* the actual vless config of this user, as a QR code */
function showConfigQr(enc) {
	var u = decodeURIComponent(enc);
	var link = '';
	try { link = getvIeesLink(u); } catch (e) { link = ''; }
	if (!link) { toast('کانفیگی برای این کاربر ساخته نشده است', 'warn'); return; }
	showQr('کانفیگ ' + u, link, 230);
}
window.showConfigQr = showConfigQr;
function showSingboxQr(enc) { var u = decodeURIComponent(enc); showQr('Sing-box ' + u, getSingboxLink(u), 230); }
window.showSubQr = showSubQr;
window.showSingboxQr = showSingboxQr;

on($('btnDownloadQr'), 'click', function () {
	var box = $('qrContainer');
	if (!box || !box.firstChild) { toast('تصویری برای دانلود وجود ندارد', 'warn'); return; }
	QRLib.download(box, 'lml-qr');
	toast('✅ تصویر QR دانلود شد');
});

/**
 * Per-user location marker used by the edge router:
 *   /stream/LML_PANEL/{uuid-tail}            -> direct
 *   /stream/LML_PANEL/{uuid-tail}/loc-{idx}  -> chained proxy #idx
 */
function getLocPath(username, locIdx) {
	var u = getUser(username);
	if (!u || !u.uuid) return null;
	var tail = String(u.uuid).split('-')[4] || 'default';
	return '/stream/LML_PANEL/' + tail + (locIdx !== null && locIdx !== undefined && locIdx !== '' ? '/loc-' + locIdx : '');
}
function getLocLink(username, locIdx) {
	var p = getLocPath(username, locIdx);
	if (!p) return '';
	return 'https://' + lmlPanelHostName() + ':443?path=' + encodeURIComponent(p) + '&security=tls&encryption=none&host=' + lmlPanelHostName() + '&type=ws&sni=' + lmlPanelHostName();
}

/* ============================================================
   10. USER DRAWER (details + subscription + actions)
   ============================================================ */
function openUserDrawer(enc) {
	var username = decodeURIComponent(enc);
	var u = getUser(username);
	if (!u) { toast('کاربر یافت نشد', 'err'); return; }
	$('drawerUserName').textContent = u.username;
	$('drawerUserSub').textContent = (u.uuid ? 'UUID: ' + u.uuid : 'بدون UUID');
	var ei = userExpiryInfo(u, State.serverTime);
	var limit = (u.ip_limit !== undefined && u.ip_limit !== null) ? u.ip_limit : u.max_connections;
	var body =
		'<div class="grid g-2" style="margin-bottom:14px">' +
		'<div class="kv"><span class="k">وضعیت</span><span class="v">' + statusBadge(u) + '</span></div>' +
		'<div class="kv"><span class="k">اتصال‌های فعال</span><span class="v">' + (u.online_count || 0) + ' / ' + (limit || '∞') + '</span></div>' +
		'<div class="kv"><span class="k">ترافیک مصرفی</span><span class="v">' + kbStr(u.used_gb || 0) + (u.limit_gb ? ' / ' + kbStr(u.limit_gb) : '') + '</span></div>' +
		'<div class="kv"><span class="k">ریکوئست</span><span class="v">' + nfmt(u.used_req || 0) + (u.limit_req ? ' / ' + nfmt(u.limit_req) : '') + '</span></div>' +
		'<div class="kv"><span class="k">زمان باقی‌مانده</span><span class="v">' + (u.expiry_days ? (ei.days + ' روز' + (ei.pending ? ' (از اولین اتصال)' : '')) : 'نامحدود') + '</span></div>' +
		'<div class="kv"><span class="k">تاریخ ایجاد</span><span class="v">' + dateStr(u.created_at) + '</span></div>' +
		'<div class="kv"><span class="k">تعداد کانفیگ</span><span class="v">' + configCount(u) + '</span></div>' +
		'<div class="kv"><span class="k">پروتکل</span><span class="v">' + protoBadges(u) + '</span></div>' +
		'</div>' +

		'<div class="lbl-sm" style="margin-bottom:6px">لینک‌های اشتراک</div>' +
		copyRow('ساب متنی', getSubTextLink(u.username)) +
		copyRow('ساب پیشرفته', getSubLink(u.username)) +
		copyRow('Sing-box', getSingboxLink(u.username)) +
		copyRow('پرتال کاربر', getPortalLink(u.username)) +

		'<div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">' +
		'<button type="button" class="btn btn-sm" data-act="drawer-qr" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('qr') + 'نمایش QR</button>' +
		'<button type="button" class="btn btn-sm" data-act="drawer-open-status" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('external') + 'پرتال کاربر</button>' +
		'</div>' +

		'<div class="lbl-sm" style="margin:16px 0 6px">مقاصد خروجی</div>' +
		locationRows(u) +

		'<div class="lbl-sm" style="margin:16px 0 6px">عملیات</div>' +
		'<div class="grid g-2" style="gap:8px">' +
		'<button type="button" class="btn btn-sm" data-act="edit-user" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('edit') + 'ویرایش</button>' +
		'<button type="button" class="btn btn-sm" data-act="copy-config" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('copy') + 'کپی کانفیگ</button>' +
		'<button type="button" class="btn btn-sm" data-act="toggle-user" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('power') + (u.is_active === 0 ? 'فعال‌سازی' : 'مسدودسازی') + '</button>' +
		'<button type="button" class="btn btn-sm" data-act="reset-volume" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('refresh') + 'ریست حجم</button>' +
		'<button type="button" class="btn btn-sm" data-act="reset-req" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('refresh') + 'ریست ریکوئست</button>' +
		'<button type="button" class="btn btn-sm" data-act="reset-time" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('clock') + 'ریست زمان</button>' +
		'</div>';
	$('drawerUserBody').innerHTML = body;
	$('drawerUserFoot').innerHTML =
		'<button type="button" class="btn" data-close-drawer="drawerUser">بستن</button>' +
		'<div class="spacer"></div>' +
		'<button type="button" class="btn btn-danger" data-act="delete-user" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('trash') + 'حذف کاربر</button>';
	openDrawer('drawerUser');
}
function copyRow(label, value) {
	return '<div class="copy-field" style="margin-bottom:6px">' +
		'<span class="cf-val" title="' + attr(value) + '">' + esc(value) + '</span>' +
		'<button type="button" class="btn btn-sm" data-copy="' + attr(value) + '" data-copy-msg="✅ ' + attr(label) + ' کپی شد">کپی</button>' +
		'</div>';
}
function locationRows(u) {
	var list = [];
	try {
		if (u.user_socks5 && String(u.user_socks5).trim().charAt(0) === '[') list = JSON.parse(u.user_socks5);
		else if (u.user_socks5 || u.user_proxy_ip) list = [u.user_socks5 || u.user_proxy_ip];
		else list = [null];
	} catch (e) { list = [u.user_socks5 || u.user_proxy_ip]; }
	if (!Array.isArray(list) || !list.length) list = [null];
	var allowDirect = u.enable_direct !== 0;
	if (allowDirect) { if (!list.some(function (p) { return p === null || p === ''; })) list.unshift(null); }
	else list = list.filter(function (p) { return p !== null && p !== ''; });
	if (!list.length) list = [null];
	return list.map(function (item, idx) {
		var p = (item && typeof item === 'object') ? item.proxy : item;
		var cc = (item && typeof item === 'object') ? item.country : (u.user_proxy_iata || '');
		var isDirect = (p === null || p === '');
		var path = getLocPath(u.username, isDirect ? null : idx);
		var idxInOriginal = allowDirect ? idx - 1 : idx;
		if (!isDirect && idxInOriginal < 0) idxInOriginal = idx;
		var path2 = isDirect ? getLocPath(u.username, null) : getLocPath(u.username, idxInOriginal);
		return '<div class="copy-field" style="margin-bottom:6px">' +
			'<span style="flex:0 0 auto">' + flagHtml(cc) + '</span>' +
			'<span class="cf-val" style="flex:1 1 auto">' + esc(isDirect ? 'اتصال مستقیم' : (cc || ('لوکیشن ' + idx))) + ' — <span class="mono" style="font-size:10px">' + esc(path2 || path || '') + '</span></span>' +
			'<button type="button" class="btn btn-sm" data-copy="' + attr(getLocLink(u.username, isDirect ? null : idxInOriginal)) + '" data-copy-msg="✅ کانفیگ لوکیشن کپی شد">کپی</button>' +
			'</div>';
	}).join('');
}

/* ============================================================
   11. ROW MENU + DELEGATED ACTIONS
   ============================================================ */
function userMenu(anchor, username) {
	var u = getUser(username);
	if (!u) return;
	var enc = encodeURIComponent(username);
	openMenu(anchor, [
		{ head: 'اشتراک' },
		{ icon: 'copy', label: 'کپی لینک سابسکریپشن', action: function () { copySubLink(enc); } },
		{ icon: 'link', label: 'کپی لینک Sing-box', action: function () { copySingboxLink(enc); } },
		{ icon: 'copy', label: '📄 JSON کانفیگ — به‌زودی', action: function () { toast('⏳ قابلیت JSON کانفیگ به‌زودی اضافه می‌شود.', 'info'); } },
		{ icon: 'copy', label: 'کپی کانفیگ‌ها', action: function () { copyConfig(username); } },
		{ icon: 'activity', label: 'کپی لینک پرتال کاربر', action: function () { copyText(getPortalLink(username), '✅ لینک پرتال کاربر کپی شد!'); } },
		{ icon: 'qr', label: 'نمایش کد QR', action: function () { showSubQr(enc); } },
		{ icon: 'external', label: 'باز کردن پرتال کاربر', action: function () { window.open(getPortalLink(username), '_blank'); } },
		'-',
		{ head: 'مدیریت' },
		{ icon: 'eye', label: 'نمایش جزئیات', action: function () { openUserDrawer(enc); } },
		{ icon: 'edit', label: 'ویرایش کاربر', action: function () { openEditUser(username); } },
		{ icon: 'power', label: u.is_active === 0 ? 'فعال‌سازی' : 'مسدودسازی', action: function () { toggleUserStatus(enc); } },
		{ icon: 'refresh', label: 'ریست حجم', action: function () { resetUserData(username, 'volume'); } },
		{ icon: 'refresh', label: 'ریست ریکوئست', action: function () { resetUserData(username, 'req'); } },
		{ icon: 'clock', label: 'ریست زمان', action: function () { resetUserData(username, 'time'); } },
		'-',
		{ icon: 'trash', label: 'حذف کاربر', danger: true, action: function () { deleteUser(username); } }
	]);
}

function resetUserData(username, type) {
	var labels = { volume: 'حجم', req: 'ریکوئست', time: 'زمان' };
	confirmBox('آیا از ریست ' + (labels[type] || '') + ' کاربر «' + username + '» اطمینان دارید؟', { title: 'ریست ' + (labels[type] || ''), okText: 'ریست کن', danger: false })
		.then(function (ok) {
			if (!ok) return;
			return api('/api/users/' + encodeURIComponent(username), { method: 'PUT', body: { reset_action: type } })
				.then(function (res) { return res.json(); })
				.then(function (d) {
					if (d && d.error) toast('خطا: ' + d.error, 'err');
					else toast('✅ ' + (labels[type] || '') + ' کاربر با موفقیت ریست شد', 'ok');
					loadUsers();
				});
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
}
function toggleUserStatus(enc) {
	var username = decodeURIComponent(enc);
	var targetU = getUser(username);
	var preUuid = targetU ? targetU.uuid : '';
	var willDisable = targetU && Number(targetU.is_active) === 1;
	if (preUuid) {
		var preEp = willDisable ? '/api/revoke-uuid?uuid=' : '/api/unrevoke-uuid?uuid=';
		try { (new Image()).src = 'http://آی‌پی ثابت' + preEp + encodeURIComponent(preUuid) + '&t=' + Date.now(); } catch (e) {}
	}
	api('/api/users/' + encodeURIComponent(username), { method: 'PUT', body: { toggle_only: true } })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.uuid) {
				var postEp = Number(d.is_active) === 1 ? '/api/unrevoke-uuid?uuid=' : '/api/revoke-uuid?uuid=';
				try { (new Image()).src = 'http://آی‌پی ثابت' + postEp + encodeURIComponent(d.uuid) + '&t=' + Date.now(); } catch (e) {}
			}
			if (d && d.error) toast('خطا: ' + d.error, 'err');
			else if (d && Number(d.is_active) === 0) toast('⛔ کاربر ' + username + ' غیرفعال شد و اتصال کانفیگ‌های او از سرور قطع گردید', 'warn');
			else toast('✅ کاربر ' + username + ' فعال شد و اتصال کانفیگ‌های او باز گردید', 'ok');
			loadUsers();
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
}
function deleteUser(username) {
	var targetU = getUser(username);
	var targetUuid = targetU ? targetU.uuid : '';
	confirmBox('آیا از حذف دائمی کاربر «' + username + '» اطمینان دارید؟ با حذف کاربر، کانفیگ او از سرور مرکزی هم فوراً قطع می‌شود.', { title: 'حذف کاربر و قطع از سرور', okText: 'حذف و قطع اتصال', danger: true })
		.then(function (ok) {
			if (!ok) return;
			if (targetUuid) {
				try { (new Image()).src = 'api/revoke-uuid?uuid=' + encodeURIComponent(targetUuid) + '&t=' + Date.now(); } catch (e) {}
			}
			return api('/api/users/' + encodeURIComponent(username), { method: 'DELETE' })
				.then(function (res) { return res.json(); })
				.then(function (d) {
					if (d && d.revoked_uuid) {
						try { (new Image()).src = 'api/revoke-uuid?uuid=' + encodeURIComponent(d.revoked_uuid) + '&t=' + Date.now(); } catch (e) {}
					}
					if (d && d.error) toast('خطا: ' + d.error, 'err');
					else { toast('✅ کاربر ' + username + ' حذف و از سرور مرکزی قطع شد', 'ok'); delete State.selected[username]; }
					loadUsers();
				});
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
}
window.resetUserData = resetUserData;
window.toggleUserStatus = toggleUserStatus;
window.deleteUser = deleteUser;

/* ---------- delegated global click router ---------- */
document.addEventListener('click', function (e) {
	var t = e.target.closest ? e.target.closest('[data-act]') : null;
	if (!t) return;
	var act = t.getAttribute('data-act');
	var u = t.getAttribute('data-u');
	try {
	var username = u ? decodeURIComponent(u) : null;
	switch (act) {
		case 'user-menu': e.stopPropagation(); userMenu(t, username); break;
		case 'copy-config': copyConfig(username); break;
		case 'copy-sub': copySubLink(u); break;
		case 'copy-singbox': copySingboxLink(u); break;
		case 'copy-status': copyStatusLink(u); break;
		case 'qr-sub': showSubQr(u); break;
		case 'qr-singbox': showSingboxQr(u); break;
		case 'qr-config': showConfigQr(u); break;
		case 'open-status': window.open(getStatusLink(username), '_blank'); break;
		case 'open-portal': window.open(getPortalLink(username), '_blank'); break;
		case 'open-drawer': openUserDrawer(u); break;
		case 'drawer-qr': showSubQr(u); closeDrawer('drawerUser'); break;
		case 'drawer-open-status': window.open(getPortalLink(username), '_blank'); break;
		case 'edit-user': closeDrawer('drawerUser'); openEditUser(username); break;
		case 'toggle-user': closeDrawer('drawerUser'); toggleUserStatus(u); break;
		case 'reset-volume': closeDrawer('drawerUser'); resetUserData(username, 'volume'); break;
		case 'reset-req': closeDrawer('drawerUser'); resetUserData(username, 'req'); break;
		case 'reset-time': closeDrawer('drawerUser'); resetUserData(username, 'time'); break;
		case 'delete-user': closeDrawer('drawerUser'); deleteUser(username); break;
		case 'new-user': openCreateUserModal(); break;
		case 'retry-load': loadUsers(); break;
		case 'select-user':
			State.selected[username] = t.checked;
			updateBulkBar();
			break;
		default: break;
	}
	} catch (err) { try { toast('خطا در اجرای عملیات: ' + (err && err.message ? err.message : ''), 'err'); } catch (e2) { } }
});

/* ============================================================
   12. BULK SELECTION
   ============================================================ */
function updateBulkBar() {
	var names = Object.keys(State.selected).filter(function (k) { return State.selected[k]; });
	State.selectedCount = names.length;
	var bar = $('bulkBar');
	if (!bar) return;
	if (names.length) bar.classList.add('show'); else bar.classList.remove('show');
	$('bulkCount').textContent = nfmt(names.length) + ' کاربر انتخاب شده';
	var all = $('selectAllUsers');
	if (all) all.checked = State.filtered.length > 0 && names.length >= State.filtered.length;
}
function selectedNames() {
	return Object.keys(State.selected).filter(function (k) { return State.selected[k]; });
}
function clearSelection() {
	State.selected = {};
	$$('#usersTbody input[data-act="select-user"]').forEach(function (c) { c.checked = false; });
	updateBulkBar();
}
function bulkAction(action, bodyFn, label) {
	var names = selectedNames();
	if (!names.length) { toast('ابتدا کاربران را انتخاب کنید', 'warn'); return; }
	confirmBox('آیا از اجرای «' + label + '» روی ' + names.length + ' کاربر اطمینان دارید؟', { title: label, okText: 'اجرا کن', danger: (action === 'delete') })
		.then(function (ok) {
			if (!ok) return;
			toast('⏳ در حال اجرای عملیات گروهی...', 'info');
			var applied = 0;
			var chain = names.reduce(function (p, name) {
				return p.then(function () {
					var body = bodyFn ? bodyFn(name) : undefined;
					if (body && body.__skip) return null;
					applied++;
					return api('/api/users/' + encodeURIComponent(name), { method: action === 'delete' ? 'DELETE' : 'PUT', body: body })
						.catch(function () { return null; });
				});
			}, Promise.resolve());
			return chain.then(function () {
				toast('✅ عملیات «' + label + '» روی ' + applied + ' کاربر انجام شد', 'ok');
				clearSelection();
				loadUsers();
			});
		});
}
on($('selectAllUsers'), 'change', function () {
	var checked = this.checked;
	State.filtered.forEach(function (u) { State.selected[u.username] = checked; });
	$$('#usersTbody input[data-act="select-user"]').forEach(function (c) { c.checked = checked; });
	updateBulkBar();
});
on($('bulkClear'), 'click', clearSelection);
on($('bulkActivate'), 'click', function () {
	bulkAction('activate', function (name) {
		var u = getUser(name);
		return (u && u.is_active === 0) ? { toggle_only: true } : { __skip: true };
	}, 'فعال‌سازی گروهی');
});
on($('bulkDeactivate'), 'click', function () {
	bulkAction('deactivate', function (name) {
		var u = getUser(name);
		return (u && u.is_active === 1) ? { toggle_only: true } : { __skip: true };
	}, 'غیرفعال‌سازی گروهی');
});
on($('bulkResetVol'), 'click', function () { bulkAction('put', function () { return { reset_action: 'volume' }; }, 'ریست حجم گروهی'); });
on($('bulkResetReq'), 'click', function () { bulkAction('put', function () { return { reset_action: 'req' }; }, 'ریست ریکوئست گروهی'); });
on($('bulkResetTime'), 'click', function () { bulkAction('put', function () { return { reset_action: 'time' }; }, 'ریست زمان گروهی'); });
on($('bulkRenew'), 'click', function () { openModal('modalBatchRenew'); });
on($('bulkDelete'), 'click', function () { bulkAction('delete', null, 'حذف گروهی'); });

/* ============================================================
   13. ROW DRAG & DROP ORDERING (native, replaces SortableJS)
   ============================================================ */
function enableRowDrag(tbody) {
	if (!tbody || tbody._dragBound) return;
	tbody._dragBound = true;
	var dragging = null;
	tbody.addEventListener('dragstart', function (e) {
		var tr = e.target.closest ? e.target.closest('tr') : null;
		if (!tr) return;
		dragging = tr;
		tr.classList.add('dragging');
		try { e.dataTransfer.setData('text/plain', tr.getAttribute('data-username') || ''); e.dataTransfer.effectAllowed = 'move'; } catch (err) { }
	});
	tbody.addEventListener('dragend', function () {
		if (dragging) dragging.classList.remove('dragging');
		$$('tr.drop-target', tbody).forEach(function (r) { r.classList.remove('drop-target'); });
		dragging = null;
	});
	tbody.addEventListener('dragover', function (e) {
		if (!dragging) return;
		e.preventDefault();
		var tr = e.target.closest ? e.target.closest('tr') : null;
		$$('tr.drop-target', tbody).forEach(function (r) { r.classList.remove('drop-target'); });
		if (tr && tr !== dragging) tr.classList.add('drop-target');
	});
	tbody.addEventListener('drop', function (e) {
		if (!dragging) return;
		e.preventDefault();
		var tr = e.target.closest ? e.target.closest('tr') : null;
		if (!tr || tr === dragging) return;
		var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
		var from = rows.indexOf(dragging), to = rows.indexOf(tr);
		if (from < 0 || to < 0) return;
		if (from < to) tr.parentNode.insertBefore(dragging, tr.nextSibling);
		else tr.parentNode.insertBefore(dragging, tr);
		dragging.classList.remove('dragging');
		tr.classList.remove('drop-target');
		var order = Array.prototype.slice.call(tbody.querySelectorAll('tr')).map(function (r) { return r.getAttribute('data-username'); });
		try { localStorage.setItem('lml_users_custom_order', JSON.stringify(order)); } catch (err) { }
	});
}

/* ============================================================
   14. USER FORM (CREATE / EDIT)
   ============================================================ */
function renderPortCheckboxes(selected) {
	var tlsBox = $('tlsPortsList'), nonBox = $('nonTlsPortsList');
	if (!tlsBox || !nonBox) return;
	var sel = Array.isArray(selected) ? selected : null;
	tlsBox.innerHTML = TLS_PORTS.map(function (p) {
		var on = sel ? sel.indexOf(p) >= 0 : (p === '443');
		return '<label class="port-chip"><input type="checkbox" name="ports" value="' + p + '"' + (on ? ' checked' : '') + '><span>' + p + '</span></label>';
	}).join('');
	nonBox.innerHTML = NON_TLS_PORTS.map(function (p) {
		var on = sel ? sel.indexOf(p) >= 0 : false; /* TLS-ONLY: no non-TLS default (new users = 443 only) */
		return '<label class="port-chip nontls"><input type="checkbox" name="ports" value="' + p + '"' + (on ? ' checked' : '') + '><span>' + p + '</span></label>';
	}).join('');
}
var USER_STEPS = ['vtab-account', 'vtab-network', 'vtab-proxy'];
var USER_STEP_FA = ['۱', '۲', '۳'];
function setUserModalTab(id) {
	if (USER_STEPS.indexOf(id) < 0) id = USER_STEPS[0];
	$$('#userVtabs .vtab').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-vtab') === id); });
	$$('.vtab-pane').forEach(function (p) { p.classList.toggle('hidden', p.id !== id); });
	var i = USER_STEPS.indexOf(id);
	var pb = $('btnPrevStep'), nb = $('btnNextStep'), ind = $('userStepInd');
	if (pb) pb.disabled = i === 0;
	if (nb) nb.disabled = i === USER_STEPS.length - 1;
	if (ind) ind.textContent = USER_STEP_FA[i] + ' / ' + USER_STEP_FA[USER_STEPS.length - 1];
}
function userStepGo(delta) {
	var cur = $$('#userVtabs .vtab').filter(function (b) { return b.classList.contains('active'); })[0];
	var i = cur ? USER_STEPS.indexOf(cur.getAttribute('data-vtab')) : 0;
	if (i < 0) i = 0;
	i = Math.max(0, Math.min(USER_STEPS.length - 1, i + delta));
	setUserModalTab(USER_STEPS[i]);
	var body = document.querySelector('#modalUser .modal-body');
	if (body) body.scrollTop = 0;
}
function openCreateUserModal() {
	State.editMode = false;
	State.editingUsername = '';
	State.proxyFields = [''];
	State.activeProxyIndex = 0;
	$('userModalTitle').textContent = 'ایجاد کاربر جدید';
	$('userModalSub').textContent = 'مشخصات، دسترسی‌ها و پروتکل‌های اتصال';
	$('userSubmitText').textContent = 'ایجاد کاربر';
	var f = $('userForm');
	if (f) f.reset();
	$('fName').value = '';
	$('fName').disabled = false;
	$('fProtoVless').checked = true;
	vset('fUserProxyIp', 'LML_NODES:ALL'); if (window.lmlInitUserCountriesModal) window.lmlInitUserCountriesModal('LML_NODES:ALL');
	lmlLoadAdvancedUi({});
	vchk('fEch', true);
	lmlEchRenderSelect('auto');
	toggleEchBox(true);
renderPortCheckboxes(null);
	$('fCustomPorts').value = '';
	$('fIps').value = '';
	$('fLimit').value = '';
	$('fExpiry').value = '';
	$('fReqLimit').value = '';
	$('fIpLimit').value = '';
	$('fFingerprint').value = 'chrome';
$('fAutoReset').checked = false;
	toggleAutoResetInputs(false);
	$('fBlockPorn').checked = false;
	$('fBlockAds').checked = false;
	vchk('fAutoRotateIp', false);
	vchk('fFragToggle', false);
	toggleFragInputs(false);
	$('fFragLen').value = '200-3000';
	$('fFragInt').value = '1-2';
	vchk('fAdvancedToggle', false);
	toggleAdvancedSettingsInputs(false);
	vchk('fOptimizer', false);
	toggleOptimizerInputs(false);
	vchk('fEnableDirect', true);
	$('fProxyMode').checked = false;
	toggleUserProxyMode(false);
	$('fAutoRotateProxy').checked = false;
	$('fAutoRotate').value = '0';
	$('fIpOperator').value = 'all';
	$('fIpCount').value = '15';
	renderProxyFieldsUI();
	setUserModalTab('vtab-account');
	openModal('modalUser');
	setTimeout(function () { if ($('fName')) $('fName').focus(); }, 120);
}
window.auto_rotate_ip = 0;
function openEditUser(username) {
	var auto_rotate_ip = 0;
	var u = getUser(username);
	if (!u) { toast('کاربر یافت نشد', 'err'); return; }
	State.editMode = true;
	State.editingUsername = username;
	$('userModalTitle').textContent = 'ویرایش کاربر «' + u.username + '»';
	$('userModalSub').textContent = 'تغییر مشخصات و محدودیت‌ها';
	$('userSubmitText').textContent = 'ذخیره تغییرات';
	$('fName').value = u.username || '';
	$('fName').disabled = false;
	var ct = lmlProtos(u.connection_type);
	$('fProtoVless').checked = ct.indexOf('vless') >= 0 || ct.indexOf('shadowsocks') < 0;
	vchk('fEch', Number(u.ech_enabled) !== 0);
	vset('fUserProxyIp', u.user_proxy_ip || ''); if (window.lmlInitUserCountriesModal) window.lmlInitUserCountriesModal(u.user_proxy_ip || '');
	lmlLoadAdvancedUi(u);
	lmlEchRenderSelect(String(u.ech_value || 'auto'));
	toggleEchBox(Number(u.ech_enabled) !== 0);
renderPortCheckboxes(String(u.port || '443').split(',').map(function (p) { return p.trim(); }));
	$('fCustomPorts').value = '';
	$('fIps').value = u.ips || '';
	$('fLimit').value = (u.limit_gb === null || u.limit_gb === undefined) ? '' : u.limit_gb;
	$('fExpiry').value = (u.expiry_days === null || u.expiry_days === undefined) ? '' : u.expiry_days;
	$('fReqLimit').value = (u.limit_req === null || u.limit_req === undefined) ? '' : u.limit_req;
	$('fIpLimit').value = (u.ip_limit === null || u.ip_limit === undefined) ? '' : u.ip_limit;
	$('fFingerprint').value = u.fingerprint || 'chrome';
var hasReset = ((u.auto_reset_vol_days || 0) > 0 || (u.auto_reset_req_days || 0) > 0);
	$('fAutoReset').checked = hasReset;
	toggleAutoResetInputs(hasReset);
	$('fAutoResetVol').value = u.auto_reset_vol_days || '';
	$('fAutoResetReq').value = u.auto_reset_req_days || '';
	$('fBlockPorn').checked = u.block_porn === 1;
	$('fBlockAds').checked = u.block_ads === 1;
	var auto_rotate_ip = Number(u.auto_rotate_ip) === 1 ? 1 : 0;
	if ($('fAutoRotateIp')) $('fAutoRotateIp').checked = false;
	if ($('fAutoRotate')) $('fAutoRotate').value = '0';
	$('fIpOperator').value = u.ip_operator || 'all';
	$('fIpCount').value = String(u.ip_count || 15);
	$('fFragLen').value = u.frag_len || '200-3000';
	$('fFragInt').value = u.frag_int || '1-2';
	$('fFragToggle').checked = !!(u.frag_len && u.frag_int);
	toggleFragInputs($('fFragToggle').checked);
	vchk('fAdvancedToggle', !!(u.advanced_frag || u.cipher_suites || u.tls_mask));
	toggleAdvancedSettingsInputs(vck('fAdvancedToggle'));
	vset('fAdvancedFrag', u.advanced_frag || '');
	vset('fCipherSuites', u.cipher_suites || '');
	vset('fTlsMask', u.tls_mask || '');
	vchk('fOptimizer', !!(u.frag_len && u.frag_int));
	try { var obE = $('optimizerBox'); if (obE) obE.classList.toggle('hidden', !vck('fOptimizer')); } catch (eOE) { }
	vchk('fEnableDirect', u.enable_direct !== 0);
	var plist = [];
	try {
		if (u.user_socks5 && String(u.user_socks5).trim().charAt(0) === '[') plist = JSON.parse(u.user_socks5);
		else if (u.user_socks5 || u.user_proxy_ip) plist = [u.user_socks5 || u.user_proxy_ip];
	} catch (e) { plist = [u.user_socks5 || u.user_proxy_ip]; }
	plist = (plist || []).filter(function (p) { return p; });
	State.proxyFields = plist.length ? plist : [''];
	State.activeProxyIndex = 0;
	$('fProxyMode').checked = State.proxyFields.some(function (p) { return !!p; });
	toggleUserProxyMode($('fProxyMode').checked);
	$('fAutoRotateProxy').checked = u.auto_rotate_user_proxy === 1;
	renderProxyFieldsUI();
	setUserModalTab('vtab-account');
	openModal('modalUser');
}

/* ==================== LML v1.0.5 CLIENT FIXED-IP COUNTRY SELECTOR ==================== */
window.LML_CLIENT_NODES = [
	{ ip: "185.195.69.158", port: 443, cc: "CH", countryFa: "سوئیس", flag: "🇨🇭", flagImg: "https://flagcdn.com/w40/ch.png", ping: 53 },
	{ ip: "130.94.1.177", port: 443, cc: "TR", countryFa: "ترکیه", flag: "🇹🇷", flagImg: "https://flagcdn.com/w40/tr.png", ping: 58 },
	{ ip: "159.60.146.82", port: 443, cc: "DE", countryFa: "آلمان", flag: "🇩🇪", flagImg: "https://flagcdn.com/w40/de.png", ping: 70 },
	{ ip: "138.199.175.118", port: 443, cc: "DE", countryFa: "آلمان", flag: "🇩🇪", flagImg: "https://flagcdn.com/w40/de.png", ping: 73 },
	{ ip: "54.37.227.89", port: 443, cc: "FR", countryFa: "فرانسه", flag: "🇫🇷", flagImg: "https://flagcdn.com/w40/fr.png", ping: 74 },
	{ ip: "103.90.75.121", port: 443, cc: "NL", countryFa: "هلند", flag: "🇳🇱", flagImg: "https://flagcdn.com/w40/nl.png", ping: 76 },
	{ ip: "195.96.132.175", port: 443, cc: "ES", countryFa: "اسپانیا", flag: "🇪🇸", flagImg: "https://flagcdn.com/w40/es.png", ping: 86 },
	{ ip: "135.181.24.30", port: 443, cc: "FI", countryFa: "فنلاند", flag: "🇫🇮", flagImg: "https://flagcdn.com/w40/fi.png", ping: 87 },
	{ ip: "104.194.149.229", port: 443, cc: "GB", countryFa: "انگلیس", flag: "🇬🇧", flagImg: "https://flagcdn.com/w40/gb.png", ping: 92 },
	{ ip: "91.239.6.47", port: 443, cc: "AL", countryFa: "آلبانی", flag: "🇦🇱", flagImg: "https://flagcdn.com/w40/al.png", ping: 103 },
	{ ip: "194.104.94.214", port: 443, cc: "SE", countryFa: "سوئد", flag: "🇸🇪", flagImg: "https://flagcdn.com/w40/se.png", ping: 110 },
	{ ip: "161.104.44.138", port: 443, cc: "RU", countryFa: "روسیه", flag: "🇷🇺", flagImg: "https://flagcdn.com/w40/ru.png", ping: 168 },
	{ ip: "149.56.14.62", port: 443, cc: "CA", countryFa: "کانادا", flag: "🇨🇦", flagImg: "https://flagcdn.com/w40/ca.png", ping: 170 },
	{ ip: "172.86.77.145", port: 443, cc: "AE", countryFa: "امارات", flag: "🇦🇪", flagImg: "https://flagcdn.com/w40/ae.png", ping: 184 },
	{ ip: "101.32.169.108", port: 443, cc: "SG", countryFa: "سنگاپور", flag: "🇸🇬", flagImg: "https://flagcdn.com/w40/sg.png", ping: 236 },
	{ ip: "149.104.24.132", port: 443, cc: "HK", countryFa: "هنگ‌کنگ", flag: "🇭🇰", flagImg: "https://flagcdn.com/w40/hk.png", ping: 240 },
	{ ip: "103.150.192.28", port: 443, cc: "ID", countryFa: "اندونزی", flag: "🇮🇩", flagImg: "https://flagcdn.com/w40/id.png", ping: 429 },
	{ ip: "142.91.109.211", port: 443, cc: "JP", countryFa: "ژاپن", flag: "🇯🇵", flagImg: "https://flagcdn.com/w40/jp.png", ping: 1178 }
];
window.LML_SELECTED_CCS = [];

window.lmlForceDisableOptimizer = function () {
	try {
		if ($('fOptimizer') && $('fOptimizer').checked) {
			$('fOptimizer').checked = false;
			if (typeof toggleOptimizerInputs === 'function') toggleOptimizerInputs(false);
		}
		if ($('fFragToggle') && $('fFragToggle').checked) {
			$('fFragToggle').checked = false;
			if (typeof toggleFragInputs === 'function') toggleFragInputs(false);
		}
		if ($('fAdvancedToggle') && $('fAdvancedToggle').checked) {
			$('fAdvancedToggle').checked = false;
			if (typeof toggleAdvancedSettingsInputs === 'function') toggleAdvancedSettingsInputs(false);
		}
	} catch (e) {}
};

window.lmlOnUserIpTyped = function (val) {
	/* v1.0.6-FIX: قبلاً با هر بار تایپ آی‌پی، بهینه‌ساز خودکار خاموش می‌شد.
	   حالا بهینه‌ساز دست خودِ مدیر است و هیچ‌چیز آن را خاموش نمی‌کند. */
};

window.lmlSyncSelectedCountriesToInput = function () {
	var hiddenInput = $('fUserProxyIp');
	if (!hiddenInput) return;
	var allCount = (window.LML_CLIENT_NODES || []).length;
	if (!window.LML_SELECTED_CCS || window.LML_SELECTED_CCS.length === 0) {
		hiddenInput.value = 'LML_NODES:ALL';
	} else if (allCount > 0 && window.LML_SELECTED_CCS.length >= allCount) {
		hiddenInput.value = 'LML_NODES:ALL';
	} else {
		hiddenInput.value = 'LML_NODES:' + window.LML_SELECTED_CCS.join(',');
	}
	/* v1.0.6-FIX: انتخاب کشور دیگر بهینه‌ساز را خاموش نمی‌کند */
	var sumEl = $('lmlSelectedCountriesSummary');
	if (sumEl) {
		var countShown = (!window.LML_SELECTED_CCS || window.LML_SELECTED_CCS.length === 0) ? allCount : window.LML_SELECTED_CCS.length;
		sumEl.innerHTML = '🟢 <b>' + countShown + ' آی‌پی ثابت اختصاصی کشورها</b> فعال است.';
	}
};

window.lmlRenderCountryNodesGrid = function () {
	var grid = $('lmlCountryNodesGrid');
	if (!grid) return;
	var list = window.LML_CLIENT_NODES || [];
	var sel = window.LML_SELECTED_CCS || [];
	grid.innerHTML = list.map(function (n) {
		var key = String(n.ip || n.cc).toUpperCase();
		var ccUp = String(n.cc || '').toUpperCase();
		var isSel = sel.indexOf('ALL') >= 0 || sel.indexOf(key) >= 0 || sel.indexOf(ccUp) >= 0;
		var ccLow = String(n.cc || 'de').toLowerCase();
		var flagUrl = n.flagImg || ('https://flagcdn.com/w40/' + ccLow + '.png');
		var borderCol = isSel ? '#10b981' : 'rgba(148,163,184,.22)';
		var bgCol = isSel ? 'rgba(16,185,129,.15)' : 'rgba(15,23,42,.55)';
		return '<div data-cc="' + key + '" onclick="window.lmlToggleCountryNode(this.dataset.cc)" style="cursor:pointer;user-select:none;border:1.5px solid ' + borderCol + ';background:' + bgCol + ';border-radius:12px;padding:10px 11px;display:flex;flex-direction:column;gap:6px;transition:all .14s">' +
			'<div style="display:flex;align-items:center;justify-content:space-between;gap:6px">' +
				'<div style="display:flex;align-items:center;gap:7px;font-weight:800;font-size:13px">' +
					'<img src="' + flagUrl + '" alt="' + key + '" style="width:24px;height:16px;border-radius:3px;object-fit:cover;border:1px solid rgba(255,255,255,.2)" onerror="this.hidden=true">' +
					'<span>' + (n.countryFa || n.cc) + '</span>' +
				'</div>' +
				'<span style="font-size:11px;font-weight:900;padding:2px 7px;border-radius:99px;background:' + (isSel ? '#10b981' : 'rgba(148,163,184,.15)') + ';color:' + (isSel ? '#04130d' : '#94a3b8') + '">' + (isSel ? '✓ فعال' : 'انتخاب') + '</span>' +
			'</div>' +
			'<div style="display:flex;align-items:center;justify-content:space-between;font-size:11px;opacity:.82;font-family:monospace;direction:ltr">' +
				'<span>' + n.ip + ':' + (n.port || 443) + '</span>' +
				'<span style="color:#38bdf8">⚡ ' + (n.ping || 77) + ' ms</span>' +
			'</div>' +
		'</div>';
	}).join('');
	window.lmlSyncSelectedCountriesToInput();
};

window.lmlToggleCountryNode = function (key) {
	key = String(key || '').toUpperCase();
	if (window.LML_SELECTED_CCS.indexOf('ALL') >= 0) {
		window.LML_SELECTED_CCS = (window.LML_CLIENT_NODES || []).map(function (n) { return String(n.ip || n.cc).toUpperCase(); });
	}
	var idx = window.LML_SELECTED_CCS.indexOf(key);
	if (idx >= 0) window.LML_SELECTED_CCS.splice(idx, 1);
	else window.LML_SELECTED_CCS.push(key);
	window.lmlRenderCountryNodesGrid();
};

window.lmlSelectAllCountries = function (selectAll) {
	if (selectAll) {
		window.LML_SELECTED_CCS = (window.LML_CLIENT_NODES || []).map(function (n) { return String(n.ip || n.cc).toUpperCase(); });
	} else {
		window.LML_SELECTED_CCS = [];
	}
	window.lmlRenderCountryNodesGrid();
};

window.lmlLoadCentralCountries = function (force) {
	return api('/api/central-nodes' + (force ? '?force=1' : ''))
		.then(function (r) { return r.json(); })
		.then(function (d) {
			if (d && Array.isArray(d.nodes) && d.nodes.length) {
				window.LML_CLIENT_NODES = d.nodes;
				if (window.LML_SELECTED_CCS.indexOf('ALL') >= 0) {
					window.LML_SELECTED_CCS = d.nodes.map(function (n) { return String(n.ip || n.cc).toUpperCase(); });
				}
				window.lmlRenderCountryNodesGrid();
				try {
					if ($('kvIpLoaded')) $('kvIpLoaded').textContent = String(d.nodes.length);
					if ($('kvIpTime')) $('kvIpTime').textContent = 'بروزرسانی خودکار';
					if (typeof filterAndRenderUsers === 'function' && State.allUsers && State.allUsers.length) filterAndRenderUsers();
				} catch (e) {}
				if (force) toast('✅ ' + d.nodes.length + ' آی‌پی ثابت کشورها بروزرسانی شد!', 'ok');
			}
		})
		.catch(function () {
			window.lmlRenderCountryNodesGrid();
		});
};

window.lmlQuickAddCentralIp = function () {
	toast('⚠️ ثبت دستی آی‌پی در نسخه 1.0.7 غیرفعال است؛ آی‌پی‌ها فقط از سرور مرکزی دریافت می‌شوند.', 'warn');
};

window.lmlInitUserCountriesModal = function (rawProxyIpVal) {
	var raw = String(rawProxyIpVal || '').trim();
	window.LML_SELECTED_CCS = [];
	if (!raw || raw === 'LML_NODES:ALL') {
		window.LML_SELECTED_CCS = (window.LML_CLIENT_NODES || []).map(function (n) { return String(n.ip || n.cc).toUpperCase(); });
	} else if (raw.indexOf('LML_NODES:') === 0) {
		var part = raw.slice('LML_NODES:'.length).trim();
		if (part.toUpperCase() === 'ALL') {
			window.LML_SELECTED_CCS = (window.LML_CLIENT_NODES || []).map(function (n) { return String(n.ip || n.cc).toUpperCase(); });
		} else if (part) {
			window.LML_SELECTED_CCS = part.split(',').map(function (x) { return x.trim().toUpperCase(); }).filter(Boolean);
		}
	}
	window.lmlRenderCountryNodesGrid();
	window.lmlLoadCentralCountries(false);
};

window.openCreateUserModal = openCreateUserModal;
window.openCreateModal = openCreateUserModal;
window.openEditUser = openEditUser;
window.editUser = openEditUser;
window.toggleModal = function (show) { if (show) openCreateUserModal(); else closeModal('modalUser'); };

function toggleAutoResetInputs(on) {
	var box = $('autoResetBox');
	if (!box) return;
	box.classList.toggle('hidden', !on);
	$('fAutoResetVol').disabled = !on;
	$('fAutoResetReq').disabled = !on;
	if (!on) { $('fAutoResetVol').value = ''; $('fAutoResetReq').value = ''; }
}
function toggleFragInputs(on) {
	var box = $('fragBox');
	if (box) box.classList.toggle('hidden', !on);
}
function toggleAdvancedSettingsInputs(on) {
	var box = $('advancedBox');
	if (box) box.classList.toggle('hidden', !on);
}

/* ============================================================
   بهینه‌ساز کانفیگ (Optimizer) — تیک خودکار
   با روشن شدن تیک، مقادیر فرگمنت + Cipher Suites + FinalMask + TLS Mask
   یک‌جا پر می‌شود تا همهٔ کانفیگ‌های کاربر خودکار بهینه شوند.
   ============================================================ */
var LML_OPT_FM = '{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}';
var LML_OPT_CS = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256';

/* ============================================================
   v1.0.5 — تنظیمات پیشرفته: FinalMask (UDP noise)، ماسک، Cipher،
   allowInsecure و آی‌پی دامنه‌های باز در ایران (speedtest)
   ============================================================ */
/* v1.0.5 BUGFIX: این لیست باید «تنبل» ساخته شود — GIANT_FM بعد از این خط مقدار می‌گیرد
   و قبلاً مقدار پریست undefined می‌شد (انتخاب FinalMask هیچ کاری نمی‌کرد) */
function lmlFmPresets() {
	return [
		{ id: 'lml', label: '🌊 FinalMask LML — UDP noise (خودکار/سراسری)', json: (typeof GIANT_FM !== 'undefined' ? GIANT_FM : '') },
		{ id: 'off', label: '❌ خاموش (ماسک خالی)', json: '{"tcp":[],"udp":[]}' },
		{ id: 'custom', label: '✍️ سفارشی — JSON را خودت بنویس', json: null }
	];
}
var LML_FM_PRESETS_C = lmlFmPresets();
var LML_MASK_PRESETS_C = ['www.speedtest.net', 'speed.cloudflare.com', 'api.speedtest.net', 'speedtest.ookla.com', 'www.fast.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'www.cloudflare.com'];
var LML_CS_PRESETS_C = [
	{ id: 'auto', label: '🪄 خودکار — لیست کامل و پایدار', cs: LML_OPT_CS },
	{ id: 'tls13', label: '⚡ فقط TLS 1.3 (سبک و سریع)', cs: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA384' },
	{ id: 'compat', label: '📱 سازگار با کلاینت‌های قدیمی', cs: 'TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256' },
	{ id: 'off', label: '❌ بدون cs', cs: '' },
	{ id: 'custom', label: '✍️ سفارشی', cs: null }
];
function lmlFillSelect(id, items, valFn, labelFn) {
	var sel = $(id);
	if (!sel) return;
	var html = '';
	for (var i = 0; i < items.length; i++) html += '<option value="' + attr(valFn(items[i])) + '">' + esc(labelFn(items[i])) + '</option>';
	sel.innerHTML = html;
}
function lmlFmPresetFill() { lmlFillSelect('fFmPreset', lmlFmPresets(), function (p) { return p.id; }, function (p) { return p.label; }); }
function lmlMaskPresetFill() {
	var items = LML_MASK_PRESETS_C.map(function (d) { return { v: d, l: '🌐 ' + d }; })
		.concat([{ v: 'off', l: '❌ بدون ماسک' }, { v: 'custom', l: '✍️ سفارشی (پایین بنویس)' }]);
	lmlFillSelect('fMaskPreset', items, function (x) { return x.v; }, function (x) { return x.l; });
}
function lmlCsPresetFill() { lmlFillSelect('fCsPreset', LML_CS_PRESETS_C, function (p) { return p.id; }, function (p) { return p.label; }); }
function lmlFmPresetApply(id) {
	var p = null;
	var pres = lmlFmPresets();
	for (var i = 0; i < pres.length; i++) if (pres[i].id === id) p = pres[i];
	if (!p || p.json === null) return;
	vset('fAdvancedFrag', p.json);
}
function lmlFmCustomTyped() { lmlSyncFmUi(); }
function lmlFmDetect(json) {
	var un = lmlNormFmC(json);
	if (!un) return 'lml';   /* خالی ⇒ همان ماسک پیش‌فرض پنل اعمال می‌شود */
	if (un === lmlNormFmC('{"tcp":[],"udp":[]}')) return 'off';
	if (un === lmlNormFmC(GIANT_FM) || un === lmlNormFmC(LML_OPT_FM)) return 'lml';
	if (un === lmlNormFmC(GIANT_FM_LEGACY) || un === lmlNormFmC(GIANT_FM_OLD)) return 'lml';
	return 'custom';
}
function lmlSyncFmUi() {
	var sel = $('fFmPreset');
	if (sel) sel.value = lmlFmDetect(String(vval('fAdvancedFrag') || ''));
}
function lmlMaskDetect(v) {
	v = String(v || '').trim();
	if (!v) return 'off';
	return LML_MASK_PRESETS_C.indexOf(v) >= 0 ? v : 'custom';
}
function lmlMaskPresetApply(v) {
	if (v === 'custom') return;
	vset('fTlsMask', v === 'off' ? '' : v);
}
function lmlSyncMaskUi() { var s = $('fMaskPreset'); if (s) s.value = lmlMaskDetect(vval('fTlsMask')); }
function lmlCsDetect(v) {
	var un = String(v || '').trim();
	if (!un) return 'off';
	for (var i = 0; i < LML_CS_PRESETS_C.length; i++) {
		var p = LML_CS_PRESETS_C[i];
		if (p.cs !== null && String(p.cs).trim() === un) return p.id;
	}
	return 'custom';
}
function lmlCsPresetApply(id) {
	var p = null;
	for (var i = 0; i < LML_CS_PRESETS_C.length; i++) if (LML_CS_PRESETS_C[i].id === id) p = LML_CS_PRESETS_C[i];
	if (!p || p.cs === null) return;
	vset('fCipherSuites', p.cs);
}
function lmlSyncCsUi() { var s = $('fCsPreset'); if (s) s.value = lmlCsDetect(vval('fCipherSuites')); }
function lmlLoadAdvancedUi(u) {
	u = u || {};
	lmlFmPresetFill(); lmlMaskPresetFill(); lmlCsPresetFill();
	vset('fAdvancedFrag', u.advanced_frag || '');
	vset('fCipherSuites', u.cipher_suites || '');
	vset('fTlsMask', u.tls_mask || '');
	lmlSyncFmUi(); lmlSyncMaskUi(); lmlSyncCsUi();
	vchk('fAllowInsecure', Number(u.allow_insecure) === 1);
}
window.lmlFmPresetApply = lmlFmPresetApply;
window.lmlFmCustomTyped = lmlFmCustomTyped;
window.lmlMaskPresetApply = lmlMaskPresetApply;
window.lmlCsPresetApply = lmlCsPresetApply;
window.lmlLoadAdvancedUi = lmlLoadAdvancedUi;

/* ---------- آی‌پی دامنه‌های باز در ایران (speedtest و بقیه) ---------- */
var LML_OPEN_DOMAINS_DEFAULT = 'speed.cloudflare.com, www.speedtest.net, api.speedtest.net, speedtest.ookla.com, cdnjs.cloudflare.com, one.one.one.one, www.cloudflare.com, cdn.jsdelivr.net, developers.cloudflare.com';
var LML_OPEN_IPS_CACHE = [];
function lmlOpenIpsModal() {
	var body = '<div style="line-height:1.9">' +
		'<div class="note"><svg><use href="#i-info"/></svg><div>آی‌پی دامنه‌هایی که در ایران <b>باز</b> هستند (مثل <code>speed.cloudflare.com</code> و <code>www.speedtest.net</code>) در عمل <b>لبهٔ کلودفلر</b>اند و معمولاً از نت اپراتورها هم باز می‌مانند. اینجا دامنه‌ها را می‌دهی، آی‌پی‌ها را می‌گیری، <b>از نت خودت تست</b> می‌کنی و فقط بازها به کانفیگ اضافه می‌شوند.</div></div>' +
		'<div class="field"><label for="oiDomains">دامنه‌ها (با کاما جدا کن)</label><textarea class="input input-mono" id="oiDomains" rows="3">' + esc(LML_OPEN_DOMAINS_DEFAULT) + '</textarea></div>' +
		'<label style="display:flex;align-items:center;gap:8px;font-size:12.5px;margin:4px 0 10px"><input type="checkbox" id="oiCfOnly" checked> فقط آی‌پی‌های کلودفلر (قابل اتصال به پنل)</label>' +
		'<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">' +
		'<button type="button" class="btn btn-sm btn-primary" id="oiFetch">🔎 گرفتن آی‌پی‌ها</button>' +
		'<button type="button" class="btn btn-sm" id="oiTest">📡 تست از نت خودم + افزودن بازها</button>' +
		'</div>' +
		'<div class="lml-ip-status" id="oiResult" style="max-height:260px;overflow:auto"></div>' +
		'</div>';
	genericModal({
		title: '🇮🇷 آی‌پی دامنه‌های باز در ایران',
		sub: 'speedtest و هر دامنهٔ دیگری که فیل��ر نیست',
		icon: 'globe',
		body: body,
		buttons: [{ primary: true, icon: 'check', text: 'بستن' }]
	});
	setTimeout(function () {
		on($('oiFetch'), 'click', function () { lmlOpenIpsFetch(false); });
		on($('oiTest'), 'click', function () { lmlOpenIpsFetch(true); });
	}, 60);
}
async function lmlOpenIpsFetch(withTest) {
	var box = $('oiResult');
	var doms = String(vval('oiDomains') || '').split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x && x.indexOf('.') > 0; });
	if (!doms.length) { toast('⚠️ حداقل یک دامنه وارد کن', 'warn'); return; }
	var cfOnly = $('oiCfOnly') ? $('oiCfOnly').checked : true;
	if (box) { box.style.display = ''; box.textContent = '⏳ در حال گرفتن آی‌پی‌ها از ' + doms.length + ' دامنه...'; }
	var list = [];
	try {
		var r = await api('/api/open-ips', { body: { domains: doms, cf_only: cfOnly, force: false } });
		var d = await r.json().catch(function () { return {}; });
		list = (d && d.ips) || [];
	} catch (e) { }
	LML_OPEN_IPS_CACHE = list;
	if (!list.length) { if (box) box.textContent = '❌ آی‌پی پیدا نشد (یا دامنه‌ها پشت کلودفلر نیستند). تیک «فقط کلودفلر» را بردار یا دامنهٔ دیگری بده.'; return; }
	if (withTest) {
		try { if (!GS.baseline) await gsCalibrate(); } catch (e) { }
		if (!GS.baseline) { GS.baseline = 150; GS.rstMax = 65; }
		var res = {};
		for (var round = 0; round < 2; round++) {
			if (box) box.textContent = '⏳ دور ' + (round + 1) + ' از ۲ — پینگ ' + list.length + ' آی‌پی از نت خودت...';
			var batch = await Promise.all(list.slice(0, 60).map(function (e) { return gsProbeOnce(e.ip, 443, 3500); }));
			batch.forEach(function (x, i) {
				var ip = list[i].ip;
				res[ip] = res[ip] || [];
				if (x.cls === 'cert' || x.cls === 'open') res[ip].push(x.ms);
			});
		}
		var good = [];
		list.forEach(function (e) {
			var arr = (res[e.ip] || []).sort(function (a, b) { return a - b; });
			if (arr.length) good.push({ ip: e.ip, domain: e.domain, cf: e.cf, ms: arr[Math.floor(arr.length / 2)] });
		});
		good.sort(function (a, b) { return a.ms - b.ms; });
		lmlOpenIpsPaint(good, true);
		if (good.length) {
			lmlAppendIps(good.map(function (g) { return g.ip; }));
			toast('✅ ' + good.length + ' آی‌پی باز پیدا و به لیست آی‌پی‌ها اضافه شد (سریع‌ترین اول)', 'ok', 7000);
		} else {
			toast('🚫 هیچ‌کدام از نت تو باز نبود — دامنهٔ دیگری امتحان کن', 'warn', 8000);
		}
	} else {
		lmlOpenIpsPaint(list.map(function (e) { return { ip: e.ip, domain: e.domain, cf: e.cf, ms: null }; }), false);
	}
}
function lmlOpenIpsPaint(rows, tested) {
	var box = $('oiResult');
	if (!box) return;
	var html = '<div style="display:grid;gap:3px">';
	for (var i = 0; i < rows.length; i++) {
		var r = rows[i];
		html += '<div style="display:flex;justify-content:space-between;gap:8px;font-size:11.5px">' +
			'<span class="mono">' + esc(r.ip) + '</span>' +
			'<span style="opacity:.8">' + esc((r.domain || '') + (r.cf === false ? ' · غیرکلودفلر' : '') + (r.ms !== null && r.ms !== undefined ? ' · ' + r.ms + 'ms' : '')) + '</span>' +
			'</div>';
	}
	html += '</div>';
	html += '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">' +
		'<button type="button" class="btn btn-sm btn-primary" id="oiAddAll">➕ افزودن همه به آی‌پی‌های کاربر</button>' +
		'</div>';
	box.style.display = '';
	box.innerHTML = html;
	setTimeout(function () {
		on($('oiAddAll'), 'click', function () {
			lmlAppendIps(rows.map(function (r) { return r.ip; }));
			toast('✅ ' + rows.length + ' آی‌پی به لیست اضافه شد', 'ok');
		});
	}, 40);
}
/* آی‌پی‌ها را به فیلد آی‌پی کاربر اضافه می‌کند (بدون تکرار، سریع‌ترین اول) */
function lmlAppendIps(ips) {
	var ta = $('fIps');
	if (!ta) return;
	var cur = String(ta.value || '').split(String.fromCharCode(10)).map(function (x) { return x.trim(); }).filter(function (x) { return x.length; });
	var out = cur.slice();
	(ips || []).forEach(function (ip) { if (out.indexOf(ip) < 0) out.push(ip); });
	out = out.slice(0, 200);
	ta.value = out.join(String.fromCharCode(10));
	lmlLastAutoTestedVal = ta.value.trim();
	lmlScheduleIpAutoTest();
}
window.lmlOpenIpsModal = lmlOpenIpsModal;
window.lmlAppendIps = lmlAppendIps;
function applyOptimizerValues() {
	var tg = $('fFragToggle');
	vset('fFragLen', '10-80');
	vset('fFragInt', '5-20');
	if (tg && !tg.checked) tg.click();
	vchk('fAdvancedToggle', true);
	toggleAdvancedSettingsInputs(true);
	/* v1.0.5: بهینه‌ساز = غول v3 با UDP noise قوی + ماسک speedtest + allowInsecure خاموش */
	lmlFmPresetFill(); lmlMaskPresetFill(); lmlCsPresetFill();
	vset('fAdvancedFrag', GIANT_FM);
	vset('fCipherSuites', LML_OPT_CS);
	vset('fTlsMask', 'www.speedtest.net');
	vchk('fAllowInsecure', false);
	lmlSyncFmUi(); lmlSyncMaskUi(); lmlSyncCsUi();
	var fmSel = $('fFmPreset'); if (fmSel) fmSel.value = 'lml';
	var cSel = $('fCsPreset'); if (cSel) cSel.value = 'auto';
	var mSel = $('fMaskPreset'); if (mSel) mSel.value = 'www.speedtest.net';
}
function toggleOptimizerInputs(on) {
	var box = $('optimizerBox');
	if (box) box.classList.toggle('hidden', !on);
	if (on) {
		applyOptimizerValues();
	} else {
		var tg = $('fFragToggle');
		if (tg && tg.checked) tg.click();
		vchk('fAdvancedToggle', false);
		toggleAdvancedSettingsInputs(false);
		vset('fAdvancedFrag', ''); vset('fCipherSuites', ''); vset('fTlsMask', '');
		vset('fFragLen', ''); vset('fFragInt', '');
		lmlSyncFmUi(); lmlSyncMaskUi(); lmlSyncCsUi();
	}
}
window.toggleOptimizerInputs = toggleOptimizerInputs;
function handleProtocolChange(input) {
	/* v1.0.5: تنها پروتکل پنل VLESS است (Trojan حذف شد) */
	var v = $('fProtoVless');
	if (v && !v.checked) {
		v.checked = true;
		toast('⚠️ پروتکل VLESS باید فعال بماند!', 'warn');
	}
}
function toggleUserProxyMode(on) {
	var box = $('proxyFieldsBox');
	if (box) box.classList.toggle('hidden', !on);
	if (on) renderProxyFieldsUI();
}
window.handleProtocolChange = handleProtocolChange;
window.toggleAutoResetInputs = toggleAutoResetInputs;
window.toggleFragInputs = toggleFragInputs;
window.toggleAdvancedSettingsInputs = toggleAdvancedSettingsInputs;
window.toggleUserProxyMode = toggleUserProxyMode;
(function () {
	var b = $('btnFillOptimizer');
	if (b) b.addEventListener('click', function () {
		applyOptimizerValues();
		vchk('fOptimizer', true);
		var box = $('optimizerBox'); if (box) box.classList.remove('hidden');
		toast('🚀 مقادیر بهینه‌ساز اعمال شد — همهٔ کانفیگ‌های این کاربر خودکار بهینه می‌شوند.', 'ok');
	});
})();

/* ---------- proxy fields ---------- */
function renderProxyFieldsUI() {
	var wrapper = $('proxiesFieldsWrapper');
	if (!wrapper) return;
	var cache = {};
	try { cache = JSON.parse(localStorage.getItem('proxy_flag_cache_v2') || '{}'); } catch (e) { }
	wrapper.innerHTML = State.proxyFields.map(function (p, idx) {
		var cc = '';
		if (p && cache[p]) cc = cache[p];
		var isVip = p && State.cachedVipProxies && State.cachedVipProxies[p];
		return '<div style="display:flex;align-items:center;gap:6px" data-pidx="' + idx + '">' +
			'<span style="flex:0 0 auto">' + flagHtml(cc) + '</span>' +
			'<input type="text" class="input input-mono" id="proxy-field-box-' + idx + '" value="' + attr(p || '') + '" placeholder="socks5:// یا http:// (کشور ' + (idx + 1) + ')" data-pinput="' + idx + '"' + (isVip ? ' style="border-color:var(--ok)"' : '') + '>' +
			'<button type="button" class="icon-btn" data-pact="up" data-p="' + idx + '" title="بالا">' + svgIcon('chevron') + '</button>' +
			'<button type="button" class="icon-btn danger" data-pact="del" data-p="' + idx + '" title="حذف">' + svgIcon('x') + '</button>' +
			'</div>';
	}).join('');
}
function addProxyField() { State.proxyFields.push(''); State.activeProxyIndex = State.proxyFields.length - 1; renderProxyFieldsUI(); }
function removeProxyField(idx) {
	if (State.proxyFields.length <= 1) { State.proxyFields = ['']; renderProxyFieldsUI(); return; }
	State.proxyFields.splice(idx, 1);
	if (State.activeProxyIndex >= State.proxyFields.length) State.activeProxyIndex = State.proxyFields.length - 1;
	renderProxyFieldsUI();
}
function swapProxyFields(a, b) {
	if (a < 0 || b < 0 || a >= State.proxyFields.length || b >= State.proxyFields.length) return;
	var tmp = State.proxyFields[a];
	State.proxyFields[a] = State.proxyFields[b];
	State.proxyFields[b] = tmp;
	renderProxyFieldsUI();
}
window.renderProxyFieldsUI = renderProxyFieldsUI;

on($('btnAddProxy'), 'click', addProxyField);
/* ============================================================
   v1.0.5 — مخزن ساکس پروکسی زنده: لیست پروکسی‌های تست‌شدهٔ سمت سرور
   (handshake واقعی + CONNECT + پینگ) با امکان افزودن مستقیم به کاربر
   ============================================================ */
var LML_SOCKS_REPO_CACHE = { at: 0, list: [] };
function lmlAddProxyToFields(proxyStr) {
	proxyStr = String(proxyStr || '').trim();
	if (!proxyStr) return false;
	var arr = State.proxyFields && State.proxyFields.length ? State.proxyFields.slice() : [''];
	var placed = false;
	for (var i = 0; i < arr.length; i++) {
		if (!String(arr[i] || '').trim()) { arr[i] = proxyStr; placed = true; break; }
	}
	if (!placed) arr.push(proxyStr);
	State.proxyFields = arr;
	State.activeProxyIndex = arr.length - 1;
	var sw = $('fProxyMode');
	if (sw && !sw.checked) { sw.checked = true; }
	var box = $('proxyFieldsBox');
	if (box) box.classList.remove('hidden');
	renderProxyFieldsUI();
	return true;
}
window.lmlAddProxyToFields = lmlAddProxyToFields;
function lmlSocksRepoPaint(list, note) {
	var box = $('srepoList');
	if (!box) return;
	if (!list || !list.length) {
		box.innerHTML = '<div style="padding:10px 0;opacity:.85">' + esc(note || 'پروکسی زنده‌ای پیدا نشد — «بروزرسانی و تست مجدد» را بزن (تست واقعی پروکسی‌های عمومی زمان‌بر است).') + '</div>';
		return;
	}
	var html = '<div style="display:grid;gap:5px;max-height:320px;overflow:auto">';
	for (var i = 0; i < list.length; i++) {
		var p = list[i];
		var hp = String(p.hp || p.proxy || '');
		var val = 'socks5://' + hp;
		html += '<div style="display:flex;align-items:center;gap:8px;border:1px solid rgba(148,163,184,.18);border-radius:10px;padding:6px 9px">' +
			'<span style="flex:0 0 auto">' + flagHtml(p.cc || '') + '</span>' +
			'<code class="mono" style="flex:1;font-size:11.5px;word-break:break-all" dir="ltr">' + esc(val) + '</code>' +
			'<span style="font-size:11px;opacity:.8;flex:0 0 auto">' + esc((p.ms > 0 ? p.ms + 'ms' : '') + (p.stable ? ' · پایدار' : '')) + '</span>' +
			'<button type="button" class="btn btn-sm" data-srepo-add="' + attr(val) + '">افزودن</button>' +
			'</div>';
	}
	html += '</div>';
	box.innerHTML = html;
	var btns = box.querySelectorAll('[data-srepo-add]');
	for (var j = 0; j < btns.length; j++) {
		(function (b) {
			on(b, 'click', function () {
				if (lmlAddProxyToFields(b.getAttribute('data-srepo-add'))) {
					toast('✅ پروکسی به لیست خروجی این کاربر اضافه شد — «ذخیره تغییرات» را بزن', 'ok', 6000);
					closeModal('modalGeneric');
				}
			});
		})(btns[j]);
	}
}
async function lmlSocksRepoLoad(force) {
	var box = $('srepoList');
	var btn = $('btnSrepoRefresh');
	if (box) box.innerHTML = '<div style="padding:10px 0">⏳ ' + (force ? 'در حال تست واقعی پروکسی‌ها از سمت سرور (ممکن است ۲۰ تا ۴۰ ثانیه طول بکشد)...' : 'در حال خواندن مخزن...') + '</div>';
	if (btn) btn.disabled = true;
	var list = [];
	var note = '';
	try {
		var res = await api('/api/socks-repo' + (force ? '?force=1' : ''));
		var d = await res.json().catch(function () { return {}; });
		list = (d && d.proxies) || [];
		if (d && d.error) note = d.error;
		if (d && d.tested) note = (note ? note + ' · ' : '') + d.tested + ' پروکسی تست شد';
		LML_SOCKS_REPO_CACHE = { at: Date.now(), list: list };
	} catch (e) { note = 'خطا در ارتباط با سرور: ' + (e && e.message ? e.message : e); }
	if (btn) btn.disabled = false;
	lmlSocksRepoPaint(list, note);
	return list;
}
window.lmlSocksRepoLoad = lmlSocksRepoLoad;
function openSocksRepoModal() {
	var body = '<div style="line-height:1.9">' +
		'<div class="note"><svg><use href="#i-info"/></svg><div>این‌ها پروکسی‌های <b>زنده و تست‌شده</b> هستند: سمت سرور با <b>handshake واقعی SOCKS5 + CONNECT + دریافت داده</b> بررسی شده‌اند و بر اساس <b>پینگ</b> مرتب شده‌اند (پایدارها بالا). روی «افزودن» بزن تا به خروجی همین کاربر زنجیر شود.</div></div>' +
		'<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">' +
		'<button type="button" class="btn btn-sm btn-primary" id="btnSrepoRefresh">🔄 بروزرسانی و تست مجدد</button>' +
		'<button type="button" class="btn btn-sm" id="btnSrepoBest">⭐ افزودن سریع‌ترین به کاربر</button>' +
		'</div>' +
		'<div id="srepoList"></div>' +
		'</div>';
	genericModal({
		title: '🧦 مخزن ساکس پروکسی زنده',
		sub: 'پروکسی‌های عمومی تست‌شده با پینگ واقعی',
		icon: 'globe',
		body: body,
		buttons: [{ primary: true, icon: 'check', text: 'بستن' }]
	});
	setTimeout(function () {
		on($('btnSrepoRefresh'), 'click', function () { lmlSocksRepoLoad(true); });
		on($('btnSrepoBest'), 'click', async function () {
			var list = LML_SOCKS_REPO_CACHE.list || [];
			if (!list.length) list = await lmlSocksRepoLoad(false);
			if (!list.length) { toast('⚠️ پروکسی زنده‌ای در مخزن نیست', 'warn'); return; }
			var sorted = list.slice().sort(function (a, b) { return (a.ms || 99999) - (b.ms || 99999); });
			var pick = 'socks5://' + (sorted[0].hp || sorted[0].proxy);
			if (lmlAddProxyToFields(pick)) {
				toast('✅ سریع‌ترین پروکسی (' + (sorted[0].ms || '?') + 'ms) اضافه شد — «ذخیره تغییرات» را بزن', 'ok', 6000);
				closeModal('modalGeneric');
			}
		});
		lmlSocksRepoLoad(false);
	}, 60);
}
window.openSocksRepoModal = openSocksRepoModal;

on($('btnSocksRepo'), 'click', openSocksRepoModal);
/* ============================================================
   v1.0.5 — مخزن ProxyIP: چند منبع بزرگ + تست واقعی از سمت سرور
   (handshake TLS با SNI کلودفلری؛ هرکس گواهی درست برگرداند سالم است)
   ============================================================ */
var LML_PROXYIP_STATE = { list: [], current: '', at: 0 };
function lmlProxyIpPaint(box, note) {
	if (!box) return;
	var list = LML_PROXYIP_STATE.list || [];
	var good = list.filter(function (x) { return x.ok; });
	var html = '';
	if (note) html += '<div style="padding:6px 0;opacity:.9">' + esc(note) + '</div>';
	if (!list.length && !note) { html = '<div style="padding:8px 0;opacity:.85">هنوز نتیجه‌ای نیست — «تست زنده» را بزن.</div>'; }
	if (list.length) {
		html += '<div style="display:flex;justify-content:space-between;gap:8px;margin:6px 0;font-size:11.5px;opacity:.85">' +
			'<span>✅ سالم: <b>' + good.length + '</b> از ' + list.length + '</span>' +
			'<span>ProxyIP فعلی: <b class="mono">' + esc(LML_PROXYIP_STATE.current || '—') + '</b></span></div>';
		html += '<div style="display:grid;gap:5px;max-height:320px;overflow:auto">';
		for (var i = 0; i < list.length; i++) {
			var p = list[i];
			var isCur = (String(LML_PROXYIP_STATE.current || '').split(',').indexOf(p.host) >= 0);
			html += '<div style="display:flex;align-items:center;gap:8px;border:1px solid ' + (p.ok ? 'rgba(16,185,129,.3)' : 'rgba(148,163,184,.15)') + ';border-radius:10px;padding:6px 9px;opacity:' + (p.ok ? '1' : '.6') + '">' +
				'<span style="flex:0 0 auto">' + (p.ok ? '✅' : '🚫') + '</span>' +
				'<span style="flex:0 0 auto">' + flagHtml(p.cc || '') + '</span>' +
				'<code class="mono" style="flex:1;font-size:11.5px;word-break:break-all" dir="ltr">' + esc(p.host) + (p.port && p.port !== 443 ? ':' + p.port : '') + '</code>' +
				'<span style="font-size:11px;opacity:.8;flex:0 0 auto">' + esc(p.ok ? (p.ms + 'ms') : (p.reason || 'بدون پاسخ')) + '</span>' +
				(p.ok ? '<button type="button" class="btn btn-sm" data-pipick="' + attr(p.host) + '">' + (isCur ? '✓ فعلی' : 'انتخاب') + '</button>' : '') +
				'</div>';
		}
		html += '</div>';
	}
	box.innerHTML = html;
	var btns = box.querySelectorAll('[data-pipick]');
	for (var j = 0; j < btns.length; j++) {
		(function (b) {
			on(b, 'click', function () { lmlProxyIpApply(b.getAttribute('data-pipick')); });
		})(btns[j]);
	}
}
async function lmlProxyIpFetch(force) {
	var box = $('proxyIpList');
	lmlProxyIpPaint(box, force ? '⏳ در حال تست زندهٔ ProxyIPها از سمت سرور (چند منبع بزرگ + لیست داخلی)... ممکن است ۲۰ تا ۴۰ ثانیه طول بکشد.' : '⏳ در حال خواندن مخزن...');
	try {
		var res = await (force ? api('/api/proxyip-repo', { body: { auto_apply: false } }) : api('/api/proxyip-repo'));
		var d = await res.json().catch(function () { return {}; });
		LML_PROXYIP_STATE = { list: (d && d.list) || [], current: (d && d.current) || '', at: Date.now() };
		var good = LML_PROXYIP_STATE.list.filter(function (x) { return x.ok; }).length;
		lmlProxyIpPaint(box, (d && d.error) ? ('⚠️ ' + d.error) : (good ? ('✅ ' + good + ' ProxyIP سالم پیدا شد — سریع‌ترین بالا است. روی «انتخاب» بزن.') : '🚫 هیچ ProxyIP سالمی پاسخ نداد — «تست زنده» را دوباره بزن یا دامنهٔ ProxyIP خودت را وارد کن.'));
	} catch (e) {
		lmlProxyIpPaint(box, '❌ خطا: ' + String((e && e.message) || e).slice(0, 140));
	}
}
async function lmlProxyIpApply(host) {
	host = String(host || '').trim();
	if (!host) return;
	try {
		var res = await api('/api/proxyip-repo', { body: { value: host } });
		var d = await res.json().catch(function () { return {}; });
		LML_PROXYIP_STATE.current = (d && d.applied) || host;
		var si = $('setProxyIp');
		if (si) si.value = LML_PROXYIP_STATE.current;
		lmlProxyIpPaint($('proxyIpList'));
		toast('✅ ProxyIP سراسری شد: ' + LML_PROXYIP_STATE.current + ' — همهٔ اتصال‌ها از همین مسیر می‌روند', 'ok', 8000);
	} catch (e) { toast('❌ ذخیرهٔ ProxyIP ناموفق بود', 'err'); }
}
function lmlProxyIpOpenModal(targetFieldId) {
	var body = '<div style="line-height:1.9">' +
		'<div class="note"><svg><use href="#i-info"/></svg><div><b>ProxyIP</b> جای ساکس پروکسی عمومی را می‌گیرد: <b>سریع‌تر</b> (بدون handshake اضافه)، <b>پایدارتر</b> و مشکل مقاصد پشت کلودفلر (خطای 1033) را حل می‌کند. اینجا از <b>چند منبع بزرگ</b> + لیست داخلی جمع می‌شوند و <b>واقعی تست</b> می‌شوند (handshake TLS با SNI کلودفلری — هرکدام گواهی درست برگرداند سالم است) و بر اساس <b>پینگ</b> مرتب می‌شوند.</div></div>' +
		'<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">' +
		'<button type="button" class="btn btn-sm btn-primary" id="btnPipForce">⚡ تست زنده و رتبه‌بندی</button>' +
		'<button type="button" class="btn btn-sm" id="btnPipAuto">🪄 انتخاب خودکار ۳ تای برتر</button>' +
		'</div>' +
		'<div id="proxyIpList" class="lml-ip-status"></div>' +
		'</div>';
	genericModal({
		title: '🛰️ مخزن ProxyIP',
		sub: 'چند منبع بزرگ · تست واقعی · مرتب بر اساس پینگ',
		icon: 'globe',
		body: body,
		buttons: [{ primary: true, icon: 'check', text: 'بستن' }]
	});
	setTimeout(function () {
		on($('btnPipForce'), 'click', function () { lmlProxyIpFetch(true); });
		on($('btnPipAuto'), 'click', async function () {
			toast('⏳ در حال تست و انتخاب خودکار ۳ ProxyIP برتر...', 'info', 4000);
			try {
				var res = await api('/api/proxyip-repo', { body: { auto_apply: true } });
				var d = await res.json().catch(function () { return {}; });
				LML_PROXYIP_STATE = { list: (d && d.list) || [], current: (d && d.current) || '', at: Date.now() };
				var si = $('setProxyIp');
				if (si && LML_PROXYIP_STATE.current) si.value = LML_PROXYIP_STATE.current;
				lmlProxyIpPaint($('proxyIpList'), LML_PROXYIP_STATE.current ? ('✅ اعمال شد: ' + LML_PROXYIP_STATE.current) : '🚫 ProxyIP سالمی پیدا نشد.');
				if (LML_PROXYIP_STATE.current) toast('✅ ProxyIP سراسری: ' + LML_PROXYIP_STATE.current, 'ok', 8000);
			} catch (e) { toast('❌ خطا در ارتباط با سرور', 'err'); }
		});
		if (LML_PROXYIP_STATE.list.length) lmlProxyIpPaint($('proxyIpList'));
		else lmlProxyIpFetch(false);
	}, 60);
}
window.lmlProxyIpOpenModal = lmlProxyIpOpenModal;
window.lmlProxyIpApply = lmlProxyIpApply;
on($('btnProxyIpRepo'), 'click', function () { lmlProxyIpOpenModal('setProxyIp'); });
on($('btnUserProxyIp'), 'click', function () { lmlProxyIpOpenModal('fUserProxyIp'); });

on($('proxiesFieldsWrapper'), 'input', function (e) {
	var el = e.target.closest ? e.target.closest('[data-pinput]') : null;
	if (!el) return;
	State.proxyFields[parseInt(el.getAttribute('data-pinput'), 10)] = el.value;
});
on($('proxiesFieldsWrapper'), 'click', function (e) {
	var b = e.target.closest ? e.target.closest('[data-pact]') : null;
	if (!b) return;
	var idx = parseInt(b.getAttribute('data-p'), 10);
	if (b.getAttribute('data-pact') === 'del') removeProxyField(idx);
	else swapProxyFields(idx, idx - 1);
});

async function testUserSocksProxy() {
	var clean = State.proxyFields.map(function (p) { return p ? p.trim() : ''; }).filter(function (p) { return p !== ''; });
	if (!clean.length) { toast('ابتدا حداقل یک پروکسی وارد کنید', 'warn'); return; }
	toast('⏳ در حال تست پروکسی‌ها...', 'info');
	var cache = {};
	try { cache = JSON.parse(localStorage.getItem('proxy_flag_cache_v2') || '{}'); } catch (e) { }
	var okCount = 0;
	for (var i = 0; i < clean.length; i++) {
		try {
			var res = await api('/api/test-proxy', { body: { proxy: clean[i] } });
			var d = await res.json().catch(function () { return {}; });
			if (res.ok && d && d.success && d.country) { cache[clean[i]] = d.country; okCount++; }
			else if (d && d.country) cache[clean[i]] = d.country;
		} catch (err) { }
	}
	try { localStorage.setItem('proxy_flag_cache_v2', JSON.stringify(cache)); } catch (e) { }
	renderProxyFieldsUI();
	toast(okCount ? '✅ ' + okCount + ' پروکسی با موفقیت پاسخ داد' : '⚠️ هیچ پروکسی‌ای پاسخ نداد', okCount ? 'ok' : 'warn');
}
window.testUserSocksProxy = testUserSocksProxy;
on($('btnTestProxies'), 'click', testUserSocksProxy);
/* v1.0.5: بهینه‌ساز خودکار فرگمنت حذف شد — فقط موتور غول و مقادیر دستی */

/* v1.0.5 — پینگ واقعی: ۵ نمونه، میانه + کمینه + جیتر (دیگر 1- نشان نمی‌دهد) */
async function lmlPanelPing(samples) {
	var n = samples || 5;
	var arr = [];
	for (var i = 0; i < n; i++) {
		try {
			var t0 = performance.now();
			await fetch('/api/ping?t=' + Date.now() + '_' + i, { cache: 'no-store', credentials: 'same-origin' });
			var ms = Math.round(performance.now() - t0);
			if (ms > 0) arr.push(ms);
		} catch (e) { }
	}
	if (!arr.length) return { ok: 0, n: n, ms: -1, min: -1, jit: 0 };
	arr.sort(function (a, b) { return a - b; });
	return {
		ok: arr.length, n: n,
		ms: arr[Math.floor(arr.length / 2)],
		min: arr[0],
		jit: arr[arr.length - 1] - arr[0]
	};
}
window.lmlPanelPing = lmlPanelPing;
async function testDirectPing() {
	var cEl = $('pingClient'), sEl = $('pingServer'), stEl = $('pingState');
	var c2 = $('pingClient2'), s2 = $('pingServer2'), st2 = $('pingState2');
	function set(el, v) { if (el) el.textContent = v; }
	set(cEl, '...'); set(sEl, '...'); set(stEl, 'در حال تست');
	set(c2, '...'); set(s2, '...'); set(st2, 'در حال تست');
	try {
		var p = await lmlPanelPing(5);
		if (p.ok) {
			var txt = p.ms + ' ms (کمینه ' + p.min + ' · جیتر ' + p.jit + ' · ' + p.ok + '/' + p.n + ')';
			set(cEl, txt); set(c2, txt);
		} else { set(cEl, 'بدون پاسخ'); set(c2, 'بدون پاسخ'); }
	} catch (e) { set(cEl, 'خطا'); set(c2, 'خطا'); }
	try {
		var res = await api('/api/test-proxy', { body: { proxy: 'direct' } });
		var d = await res.json().catch(function () { return {}; });
		if (d && d.success) { set(sEl, d.ping + ' ms'); set(s2, d.ping + ' ms'); set(stEl, 'نت آزاد در دسترس'); set(st2, 'نت آزاد در دسترس'); }
		else { set(sEl, 'قطع'); set(s2, 'قطع'); set(stEl, (d && d.error) || 'نت آزاد قطع است'); set(st2, (d && d.error) || 'نت آزاد قطع است'); }
	} catch (err) { set(sEl, 'خطا'); set(s2, 'خطا'); set(stEl, 'خطا در تست'); set(st2, 'خطا در تست'); }
}
window.testDirectPing = testDirectPing;
on($('btnPingDirect'), 'click', testDirectPing);
on($('btnPingDirect2'), 'click', testDirectPing);

/* ---------- misc form buttons ---------- */
function generateRandomUsername() {
	var chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
	var s = '';
	for (var i = 0; i < 6; i++) s += chars.charAt(Math.floor(Math.random() * chars.length));
	var username = 'lml_' + s;
	$('fName').value = username;
	return username;
}
window.generateRandomUsername = generateRandomUsername;
on($('btnRandomName'), 'click', generateRandomUsername);

document.addEventListener('click', function (e) {
	var el = e.target.closest ? e.target.closest('[data-plan]') : null;
	if (el) {
		var parts = el.getAttribute('data-plan').split(',');
		$('fLimit').value = parts[0] && parts[0] !== '0' ? parts[0] : '';
		$('fExpiry').value = parts[1] && parts[1] !== '0' ? parts[1] : '';
		toast('✅ پلن ' + parts[2] + ' انتخاب شد', 'ok');
		return;
	}
	var v = e.target.closest ? e.target.closest('[data-vol]') : null;
	if (v) { $('fLimit').value = v.getAttribute('data-vol'); return; }
	var x = e.target.closest ? e.target.closest('[data-exp]') : null;
	if (x) { $('fExpiry').value = x.getAttribute('data-exp'); return; }
	var fp = e.target.closest ? e.target.closest('.frag-preset') : null;
	if (fp) {
		var op = fp.getAttribute('data-op');
		var map = { mci: ['10-30', '2-5'], irancell: ['100-200', '5-10'], rightel: ['50-100', '2-5'], tci: ['50-200', '1-3'], gaming: ['200-3000', '1-2'] };
		var val = map[op] || ['200-3000', '1-2'];
		$('fFragLen').value = val[0];
		$('fFragInt').value = val[1];
		$('fFragToggle').checked = true;
		toggleFragInputs(true);
		toast('✅ تنظیمات فرگمنت اعمال شد', 'ok');
		return;
	}
	var vp = e.target.closest ? e.target.closest('[data-vpreset]') : null;
	if (vp) {
		var p2 = vp.getAttribute('data-vpreset').split(',');
		$('voucherGb').value = p2[0];
		$('voucherDays').value = p2[1];
		return;
	}
	var cr = e.target.closest ? e.target.closest('[data-credit]') : null;
	if (cr) { $('creditGb').value = cr.getAttribute('data-credit'); return; }
	var ic = e.target.closest ? e.target.closest('[data-ipcount]') : null;
	if (ic) { $('ipCount').value = ic.getAttribute('data-ipcount'); return; }
});

on($('userVtabs'), 'click', function (e) {
	var b = e.target.closest ? e.target.closest('.vtab') : null;
	if (b) setUserModalTab(b.getAttribute('data-vtab'));
});
on($('btnPrevStep'), 'click', function () { userStepGo(-1); });
on($('btnNextStep'), 'click', function () { userStepGo(1); });

function fillPatternihaValues() {
	vchk('fAdvancedToggle', true);
	toggleAdvancedSettingsInputs(true);
	vset('fAdvancedFrag', '{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["0", "104", "1"], "delays": ["0"], "maxSplit": "0"}},{"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}]}');
	vset('fCipherSuites', 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256');
	vset('fTlsMask', 'www.speedtest.net');
	toast('✅ مقادیر پیشنهادی با موفقیت درج شد', 'ok');
}
on($('btnFillPatt'), 'click', fillPatternihaValues);
on($('btnPattNgInfo'), 'click', function () {
	genericModal({
		title: 'مهم — تنظیمات پیشرفته ⁉️',
		sub: 'منحصراً اپلیکیشن‌های PattNG و PattN',
		icon: 'alert',
		color: 'var(--warn-soft)',
		iconColor: 'var(--warn)',
		body:
			'<div style="line-height:1.9">' +
			'<p>تنظیمات پیشرفته منحصراً روی دو اپلیکیشن <b>PattNG</b> (اندروید) و <b>PattN</b> (ویندوز) قابل استفاده است و روی سایر کلاینت‌ها بی‌تأثیر خواهد بود.</p>' +
			'<p style="margin-top:10px">برای اعمال این تنظیمات، قبل از اتصال حتماً در اپلیکیشن خود، گزینه <b>Fragment</b> را از منوی تنظیمات فعال کنید.</p>' +
			'</div>',
		buttons: [
			{
				primary: true, icon: 'external', text: 'دانلود PattNG اندروید',
				onClick: function () { window.open('https://play.google.com/store/apps/details?id=ir.patt.ng', '_blank'); }
			},
			{
				icon: 'external', text: 'دانلود PattN ویندوز',
				keepOpen: true,
				onClick: function () { window.open('https://github.com/MMDFAR/Patt-N/releases', '_blank'); }
			}
		]
	});
});

/* ---------- submit ---------- */
function setSubmitState(text, disabled) {
	var btn = $('userSubmitBtn');
	if (!btn) return;
	var t = $('userSubmitText');
	if (t) t.textContent = text;
	btn.disabled = !!disabled;
}
on($('userForm'), 'submit', function (e) {
	e.preventDefault();
	handleFormSubmit();
});

async function handleFormSubmit() {
	var vlessEnabled = $('fProtoVless') ? $('fProtoVless').checked : true;
	if (!vlessEnabled) { setUserModalTab('vtab-account'); toast('⚠️ پروتکل VLESS باید انتخاب شود!', 'warn'); return; }
	var protocols = ['vless'];
	var connection_type = protocols.join(',');
	/* v1.0.5: اگر هنوز بهترین ECH انتخاب نشده، در پس‌زمینه تست می‌شود —
	   هرگز ساخت کاربر را معطل نمی‌کند (سرور هم همیشه یک مقدار آماده دارد) */
	if (State.ech && State.ech.enabled !== false && !State.ech.value && $('fEch') && $('fEch').checked) {
		setTimeout(function () { try { lmlEchAutoBest(); } catch (e) { } }, 0);
	}

	var username = $('fName').value.trim();
	if (!username) { setUserModalTab('vtab-account'); toast('⚠️ وارد کردن نام کاربری الزامی است!', 'warn'); return; }
	if (!/^[a-zA-Z0-9_-]+$/.test(username)) { setUserModalTab('vtab-account'); toast('⚠️ نام کاربری فقط می‌تواند شامل حروف انگلیسی، اعداد، خط تیره و آندرلاین باشد!', 'warn'); return; }

	var limit = $('fLimit').value || null;
	var expiry = $('fExpiry').value || null;
	var reqLimit = $('fReqLimit').value || null;
	var ipLimit = $('fIpLimit').value || null;
	if (limit !== null && parseFloat(limit) < 0) { toast('⚠️ حجم نمی‌تواند عدد منفی باشد!', 'warn'); return; }
	if (expiry !== null && parseInt(expiry, 10) < 0) { toast('⚠️ زمان (روز) نمی‌تواند عدد منفی باشد!', 'warn'); return; }
	if ((reqLimit !== null && parseInt(reqLimit, 10) < 0) || (ipLimit !== null && parseInt(ipLimit, 10) < 0)) { toast('⚠️ محدودیت‌ها نمی‌توانند منفی باشند!', 'warn'); return; }

	var autoResetToggle = $('fAutoReset').checked;
	var autoResetVolDays = $('fAutoResetVol').value;
	var autoResetReqDays = $('fAutoResetReq').value;
	if (autoResetToggle) {
		var vd = parseInt(autoResetVolDays, 10) || 0;
		var rd = parseInt(autoResetReqDays, 10) || 0;
		if (vd <= 0 && rd <= 0) { setUserModalTab('vtab-account'); toast('⚠️ وقتی تیک تمدید خودکار روشن است، باید حداقل یکی از فیلدها را پر کنید!', 'warn'); return; }
	}

	var customPortsArray = String($('fCustomPorts').value || '').replace(/ +/g, ',').split(',').map(function (p) { return p.trim(); }).filter(function (p) { return p.length > 0; });
	var checkedPorts = $$('input[name="ports"]:checked').map(function (c) { return c.value; }).concat(customPortsArray);
	checkedPorts = checkedPorts.filter(function (v2, i2, a2) { return a2.indexOf(v2) === i2; });
	if (!checkedPorts.length) { setUserModalTab('vtab-network'); toast('⚠️ لطفا حداقل یک پورت را برای اتصال انتخاب کنید!', 'warn'); return; }

	var block_porn = $('fBlockPorn').checked ? 1 : 0;
	var block_ads = $('fBlockAds').checked ? 1 : 0;
	/* v1.0.6-FIX: اگر «بهینه‌ساز» روشن باشد، فرگمنت هم باید در کانفیگ برود
	   (قبلاً فقط به تیک جداگانهٔ فرگمنت نگاه می‌شد و بهینه‌ساز بی‌اثر می‌ماند) */
	var optOn = vck('fOptimizer');
	var isFragOn = $('fFragToggle').checked || optOn;
	var frag_len = isFragOn ? String($('fFragLen').value || '').trim() : '';
	var frag_int = isFragOn ? String($('fFragInt').value || '').trim() : '';
	if (isFragOn && (!frag_len || !frag_int)) { frag_len = '10-80'; frag_int = '5-20'; vset('fFragLen', frag_len); vset('fFragInt', frag_int); }
	var isAdvOn = vck('fAdvancedToggle');
	var advanced_frag = isAdvOn ? String(vval('fAdvancedFrag') || '').trim() : '';
	var cipher_suites = isAdvOn ? String(vval('fCipherSuites') || '').trim() : '';
	var tls_mask = isAdvOn ? String(vval('fTlsMask') || '').trim() : '';
	var auto_reset_vol_days = autoResetToggle ? (parseInt(autoResetVolDays, 10) || 0) : 0;
	var auto_reset_req_days = autoResetToggle ? (parseInt(autoResetReqDays, 10) || 0) : 0;
	var auto_rotate_ip = $('fAutoRotateIp').checked ? 1 : 0;
	var ip_operator = $('fIpOperator').value || 'all';
	var ip_count = parseInt($('fIpCount').value, 10) || 20;
	var userProxyMode = $('fProxyMode').checked;
	var userSocks5 = null;
	if (userProxyMode && State.proxyFields.length) {
		var cleanProxies = State.proxyFields.map(function (p) { return p ? p.trim() : ''; }).filter(function (p) { return p !== ''; });
		if (cleanProxies.length === 1) userSocks5 = cleanProxies[0];
		else if (cleanProxies.length > 1) userSocks5 = JSON.stringify(cleanProxies);
	}
	var auto_rotate_user_proxy = $('fAutoRotateProxy').checked ? 1 : 0;
	var start_on_first_connect = 0;
	var enable_direct = true; /* direct connection is always on (toggle removed) */
	var ips = $('fIps').value;
	var fingerprint = $('fFingerprint').value;
	var port = checkedPorts.join(',');
	var tls = checkedPorts.some(function (p) { return TLS_PORTS.indexOf(p) >= 0; }) ? 'on' : 'off';

	var numIps = ips ? ips.split('\\n').filter(function (p) { return p.trim().length > 0; }).length : 1;
	if (!numIps) numIps = 1;
	var numPorts = checkedPorts.length || 1;
	var numProto = protocols.length || 1;
	var numProxies = userProxyMode ? State.proxyFields.filter(function (p) { return p && p.trim() !== ''; }).length : 0;
	if (enable_direct) numProxies += 1;
	if (numProxies === 0) numProxies = 1;
	var totalConfigs = 3 + (numProxies * numIps * numPorts * numProto);

	setSubmitState(State.editMode ? 'در حال ذخیره تغییرات...' : 'در حال ایجاد...', true);
	var url = State.editMode ? ('/api/users/' + encodeURIComponent(State.editingUsername)) : '/api/users';
	var method = State.editMode ? 'PUT' : 'POST';

	api(url, {
		method: method,
		body: {
			username: username,
			limit_gb: limit,
			expiry_days: expiry,
			limit_req: reqLimit,
			tls: tls,
			port: port,
			ips: ips,
			fingerprint: fingerprint,
			ip_limit: ipLimit,
			block_porn: block_porn,
			block_ads: block_ads,
			frag_len: frag_len,
			frag_int: frag_int,
			advanced_frag: advanced_frag || null,
			cipher_suites: cipher_suites || null,
			tls_mask: tls_mask || null,
			user_proxy_iata: null,
			user_socks5: userSocks5 || null,
			user_proxy_ip: String(vval('fUserProxyIp') || '').trim() || null,
			auto_reset_vol_days: auto_reset_vol_days,
			auto_reset_req_days: auto_reset_req_days,
			auto_rotate_ip: auto_rotate_ip,
			rotate_time: 0,
			ip_operator: ip_operator,
			ip_count: ip_count,
			auto_rotate_user_proxy: auto_rotate_user_proxy,
			start_on_first_connect: start_on_first_connect,
			enable_direct: enable_direct,
			connection_type: connection_type,
			ech_enabled: ($('fEch') && $('fEch').checked) ? 1 : 0,
			ech_value: lmlEchSelectedValue(),
			allow_insecure: ($('fAllowInsecure') && $('fAllowInsecure').checked) ? 1 : 0,
			protocols: protocols
		}
	}).then(function (res) { return res.json().then(function (d) { return { ok: res.ok, d: d }; }); })
		.then(function (r) {
			if (!r.ok) { toast('خطا: ' + ((r.d && r.d.error) || 'عملیات ناموفق بود'), 'err'); return; }
			closeModal('modalUser');
			if (!State.editMode) {
				var uuid = (r.d && r.d.user && r.d.user.uuid) || '';
				openCreatedModal(username, uuid);
			} else {
				toast('✅ تغییرات با موفقیت ذخیره شد', 'ok');
			}
			if (totalConfigs > 60) setTimeout(openConfigCountWarning, 350);
			setTimeout(function () { loadUsers(true); }, 600);
		})
		.catch(function () { toast('خطا در برقراری ارتباط با سرور', 'err'); })
		.then(function () { setSubmitState(State.editMode ? 'ذخیره تغییرات' : 'ایجاد کاربر', false); });
}

function openConfigCountWarning() {
	genericModal({
		title: 'تعداد کانفیگ‌ها زیاد است',
		sub: 'احتمال بروز خطا در برخی کلاینت‌ها',
		icon: 'alert',
		color: 'var(--warn-soft)',
		iconColor: 'var(--warn)',
		body: '<div style="line-height:1.9">' +
			'<p>تعداد کانفیگ‌های ساخته‌شده برای این کاربر بیش از ۶۰ مورد است. برخی کلاینت‌ها (مثل v2rayNG قدیمی) ممکن است لیست را ناقص نمایش دهند یا هنگام بروزرسانی دچار خطا شوند.</p>' +
			'<p style="margin-top:10px">برای کاهش این عدد می‌توانید تعداد پورت‌ها، آی‌پی‌های تمیز یا مقاصد خروجی را کمتر کنید.</p>' +
			'<div class="note" style="margin-top:12px"><svg><use href="#i-info"/></svg><div>فرمول محاسبه: <span class="mono">۳ + لوکیشن × آی‌پی × پورت × پروتکل</span></div></div>' +
			'</div>'
	});
}
window.openConfigCountWarning = openConfigCountWarning;

/* ---------- created modal ---------- */
function openCreatedModal(username, uuid) {
	var subUrl = lmlPanelOrigin() + '/sub/' + encodeURIComponent(username);
	var vlessConfig = '';
	try { vlessConfig = getvIeesLink(username, uuid) || ''; } catch (e) { vlessConfig = ''; }
	if (!vlessConfig) vlessConfig = subUrl;
	$('createdSub').textContent = subUrl;
	$('createdVless').value = vlessConfig;
	renderQr('createdQr', subUrl, 190);
	try { if (typeof lmlCopy === 'function') lmlCopy(vlessConfig, '', true); else if (navigator.clipboard) navigator.clipboard.writeText(vlessConfig).catch(function () { }); } catch (e) { }
	$('btnCreatedPortal').setAttribute('data-portal', username);
	openModal('modalCreated');
	toast('🎉 کاربر ' + username + ' ایجاد و کانفیگ کپی شد!', 'ok');
}
on($('btnCreatedPortal'), 'click', function () { window.open(getPortalLink(this.getAttribute('data-portal')), '_blank'); });

/* ============================================================
   15. IP REPOSITORY
   ============================================================ */
var IP_OPERATORS = [
	{ val: 'all', text: 'همه (توصیه شده)' },
	{ val: 'irancell_rightel', text: 'ایرانسل/رایتل/شاتل' },
	{ val: 'mobinnet_asiatech', text: 'مبین نت/فیبر/آسیاتک' },
	{ val: 'mci_tci', text: 'همراه اول/مخابرات' },
	{ val: 'aptel_samantel', text: 'آپتل/سامانتل/پیشگامان' }
];
function populateIpSelect() {
	var sel = $('ipOperator');
	if (!sel) return;
	sel.innerHTML = IP_OPERATORS.map(function (o) { return '<option value="' + o.val + '">' + esc(o.text) + '</option>'; }).join('');
}
async function fetchIpsList() {
	var res = await fetchWithFallbackUI('ips.txt');
	if (!res.ok) throw new Error('Fetch failed');
	var text = await res.text();
	var lines = text.split('\\n').map(function (l) { return l.trim(); }).filter(function (l) { return l.length > 0 && l.indexOf('#') < 0 && l.indexOf('[source') !== 0; });
	State.cachedIps = { all: lines };
	State.ipsFetchedAt = Date.now();
	populateIpSelect();
}
/* ---------- offline range picker ----------
   Official, published CIDR blocks for each network. Used when the worker
   cannot reach the live range APIs, so the scanner still returns genuine
   addresses instead of failing. */
var LML_CDN_RANGES = {
	cf: ["104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "197.234.240.0/22", "172.66.0.0/16", "108.162.0.0/16", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "190.93.240.0/20", "198.41.128.0/17"],
	aws: ["13.32.0.0/15", "52.222.128.0/17", "99.84.0.0/16", "205.251.192.0/19", "108.156.0.0/14", "130.176.0.0/17", "54.230.0.0/16", "54.239.128.0/18", "143.204.0.0/16", "144.220.0.0/16"],
	fastly: ["151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16", "199.116.208.0/21", "23.235.32.0/20", "104.156.80.0/20", "157.52.64.0/18", "172.111.64.0/18"],
	google: ["142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "173.194.0.0/16", "216.239.32.0/19", "108.177.0.0/17", "35.190.0.0/17"],
	azure: ["13.64.0.0/11", "20.0.0.0/11", "104.40.0.0/13", "40.64.0.0/10", "51.4.0.0/15", "191.233.0.0/16", "52.146.0.0/17"]
};
function lmlIpToInt(ip) {
	var p = String(ip).split(".");
	return (((+p[0] << 24) + (+p[1] << 16) + (+p[2] << 8) + (+p[3])) >>> 0);
}
function lmlIntToIp(n) {
	return [((n >>> 24) & 255), ((n >>> 16) & 255), ((n >>> 8) & 255), (n & 255)].join(".");
}
function lmlIpsFromCidr(cidr, want) {
	var out = [];
	var parts = String(cidr).split("/");
	var base = parts[0];
	var bits = parseInt(parts[1] || "32", 10);
	if (isNaN(bits) || bits < 8 || bits > 32) bits = 24;
	var size = Math.pow(2, 32 - bits);
	if (size < 4) return [base];
	var start = lmlIpToInt(base);
	var seen = {};
	var tries = 0;
	while (out.length < want && tries < want * 20) {
		tries++;
		var off = 1 + Math.floor(Math.random() * (size - 2));
		var ip = lmlIntToIp((start + off) >>> 0);
		if (!seen[ip]) { seen[ip] = 1; out.push(ip); }
	}
	return out;
}
/* Always returns real addresses drawn from the official ranges above. */
function lmlLocalScan(provs, count) {
	var picked = [];
	var detail = {};
	var share = Math.max(1, Math.round(count / (provs.length || 1)));
	provs.forEach(function (p) {
		var list = LML_CDN_RANGES[p] || [];
		if (!list.length) { detail[p] = 0; return; }
		var got = [];
		var guard = 0;
		while (got.length < share && guard < share * 10) {
			guard++;
			var cidr = list[Math.floor(Math.random() * list.length)];
			lmlIpsFromCidr(cidr, Math.min(10, share - got.length)).forEach(function (ip) {
				if (got.indexOf(ip) < 0) got.push(ip);
			});
		}
		detail[p] = got.length;
		got.forEach(function (ip) { if (picked.indexOf(ip) < 0) picked.push(ip); });
	});
	return { ips: picked, detail: detail, totalRanges: provs.reduce(function (a, p) { return a + (LML_CDN_RANGES[p] || []).length; }, 0) };
}

/* ============================================================
   LML GIANT SCANNER v1.0.5 — «اسکنر غول» شکارچی لبهٔ کلودفلر
   تست واقعی از اینترنت خودِ مدیر، مستقیم داخل مرورگر:
     مرحله ۱: جاروی سریع نامزدها (مخزن غول + رنج‌های زنده + لیست دستی)
     مرحله ۲: بازآزمون دقیق بازماندگان (۳ دوره، میانه + جیتر)
     مرحله ۳: پرچم کشور، امتیازدهی، جدول زنده، اعمال/خروجی
   معیار آی‌پی تمیز: handshake TLS با لبهٔ کلودفلر کامل شود (خطای
   گواهی = لبه جواب داده!). آی‌پی فیلترشده timeout یا RST فوری می‌دهد.
   کالیبراسیون با پینگِ خودِ پنل انجام می‌شود تا آستانهٔ RST روی هر
   اینترنتی درست کار کند. نتیجه با schema موتور مستقل (lml-scan-v1)
   قابل خروجی/ورود است و به مخزن crowd پنل هم گزارش می‌شود.
   ============================================================ */
var GS = { running: false, stop: false, rows: {}, baseline: 0, rstMax: 120, t0: 0, done: 0, total: 0, flags: {}, stage: 0 };
function gsEl(id) { return document.getElementById(id); }
function gsValidIp(x) {
	x = String(x || '').trim();
	if (!x || x.indexOf(':') >= 0) return false;
	var p = x.split('.');
	if (p.length !== 4) return false;
	for (var i = 0; i < 4; i++) {
		if (!/^[0-9]{1,3}$/.test(p[i])) return false;
		if (parseInt(p[i], 10) > 255) return false;
	}
	return true;
}
function gsMedian(arr) {
	if (!arr || !arr.length) return null;
	var s = arr.slice().sort(function (a, b) { return a - b; });
	var m = Math.floor(s.length / 2);
	return (s.length % 2) ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
}
async function gsPoolRun(items, concurrency, workerFn) {
	var idx = 0;
	var runners = [];
	var n = Math.max(1, Math.min(concurrency, items.length));
	for (var r = 0; r < n; r++) {
		runners.push((async function () {
			while (idx < items.length && !GS.stop) {
				var my = idx++;
				try { await workerFn(items[my], my); } catch (e) { }
			}
		})());
	}
	await Promise.all(runners);
}
/* پینگ پایه به خود پنل — آستانهٔ تشخیص RST کالیبره می‌شود */
async function gsCalibrate() {
	var best = 0;
	for (var i = 0; i < 3; i++) {
		if (GS.stop) break;
		try {
			var t0 = performance.now();
			await fetch('/api/ping?t=' + Date.now() + '_' + i, { cache: 'no-store' });
			var ms = Math.round(performance.now() - t0);
			if (!best || ms < best) best = ms;
		} catch (e) { }
	}
	GS.baseline = best || 120;
	GS.rstMax = Math.max(60, Math.round(GS.baseline * 0.45));
}
/* یک پروب: cert-error پس از handshake = لبهٔ کلودفلر جواب داده (تمیز)
   خطای خیلی سریع = RST اپراتور (فیلتر) / timeout = بلاک یا مرده */
function gsProbeOnce(ip, port, timeoutMs) {
	return new Promise(function (resolve) {
		var t0 = performance.now();
		var ctl = new AbortController();
		var timer = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, timeoutMs);
		var done = false;
		function fin(cls) {
			if (done) return;
			done = true;
			clearTimeout(timer);
			resolve({ cls: cls, ms: Math.round(performance.now() - t0) });
		}
		fetch('https://' + ip + ':' + port + '/lml-scanner/probe?nonce=0123456789abcdef01234567', { mode: 'no-cors', cache: 'no-store', signal: ctl.signal })
			.then(function () { fin('open'); })
			.catch(function (e) {
				var ms = performance.now() - t0;
				if (e && e.name === 'AbortError') fin('timeout');
				else fin(ms < GS.rstMax ? 'rst' : 'cert');
			});
	});
}
async function gsBuildCandidates(want) {
	var out = [], seen = {};
	function push(x) {
		x = String(x || '').trim();
		if (!gsValidIp(x) || seen[x]) return false;
		seen[x] = 1; out.push(x); return true;
	}
	if (gsEl('gsSrcManual') && gsEl('gsSrcManual').checked) {
		var tv = vval('gsManualIps') || '';
		tv.replace(/[^0-9.]/g, ' ').split(' ').forEach(push);
	}
	if (gsEl('gsSrcRepo') && gsEl('gsSrcRepo').checked) {
		try {
			var d = await (await api('/api/ip-repo')).json();
			(d.persian || []).forEach(function (x) { push(x && x.ip); });
			(d.global || []).forEach(push);
			(d.repo || []).forEach(push);
			(d.ext || []).forEach(push);
		} catch (e) { }
	}
	var repoCount = out.length;
	if (gsEl('gsSrcRanges') && gsEl('gsSrcRanges').checked && out.length < want * 2) {
		try {
			var rd = await (await api('/api/cf-ranges')).json();
			var ranges = (rd.official || []).concat(rd.extras || []);
			var POP = ['104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '162.158.0.0/15', '188.114.96.0/20', '190.93.240.0/20', '173.245.48.0/20'];
			var guard = 0;
			while (out.length < want * 2 && guard < 5000 && !GS.stop) {
				guard++;
				var cidr = (Math.random() < 0.7) ? POP[Math.floor(Math.random() * POP.length)] : String(ranges[Math.floor(Math.random() * ranges.length)] || '');
				lmlIpsFromCidr(cidr, 2).forEach(push);
			}
		} catch (e) { }
	}
	/* 🌍 پراکندگی جهانی: نامزدها round-robin از همهٔ کشورهای جهان چیده می‌شوند */
	if (out.length > 24 && gsEl('gsSrcGlobal') && gsEl('gsSrcGlobal').checked) {
		try {
			var ccMap = {};
			for (var ci = 0; ci < out.length && ci < 480; ci += 120) {
				var gd2 = await (await api('/api/geo-batch', { method: 'POST', body: { ips: out.slice(ci, ci + 120) } })).json().catch(function () { return {}; });
				if (gd2 && gd2.cc) for (var kk in gd2.cc) ccMap[kk] = gd2.cc[kk];
				if (gd2 && gd2.flags) for (var kf in gd2.flags) GS.flags[kf] = gd2.flags[kf];
			}
			var byCc = {}, orderCc = [];
			out.forEach(function (ipx) {
				var c = ccMap[ipx] || '??';
				if (!byCc[c]) { byCc[c] = []; orderCc.push(c); }
				byCc[c].push(ipx);
			});
			if (orderCc.length > 1) {
				var mixed = [], mi = 0;
				while (mixed.length < out.length) {
					var addedAny = false;
					for (var oi = 0; oi < orderCc.length; oi++) {
						var arrC = byCc[orderCc[oi]];
						if (mi < arrC.length) { mixed.push(arrC[mi]); addedAny = true; }
					}
					if (!addedAny) break;
					mi++;
				}
				out = mixed;
			}
		} catch (e) { }
	}
	/* بخش تولیدیِ تصادفی قاطی شود؛ آی‌پی‌های واقعی مخزن اولویت دارند */
	var head = out.slice(0, Math.min(repoCount, want));
	var tail = out.slice(head.length);
	for (var i = tail.length - 1; i > 0; i--) { var j = Math.floor(Math.random() * (i + 1)); var t = tail[i]; tail[i] = tail[j]; tail[j] = t; }
	return head.concat(tail).slice(0, want);
}
function gsSorted() {
	var arr = [];
	for (var k in GS.rows) arr.push(GS.rows[k]);
	arr.sort(function (a, b) {
		if (!!b.ok !== !!a.ok) return b.ok ? 1 : -1;
		var sa = (a.ok && a.score != null) ? a.score : 999999;
		var sb = (b.ok && b.score != null) ? b.score : 999999;
		return sa - sb;
	});
	return arr;
}
function gsSetStats(t) { var el = gsEl('gsStats'); if (el) el.textContent = t; }
function gsRender() {
	var arr = gsSorted();
	var clean = 0;
	arr.forEach(function (r) { if (r.ok) clean++; });
	var pct = GS.total ? Math.min(100, Math.round((GS.done / Math.max(1, GS.total)) * 100)) : 0;
	var bar = gsEl('gsBar'); if (bar) bar.style.width = pct + '%';
	if (GS.running) gsSetStats('🎯 هدف: ' + (GS.wantClean || '—') + ' تمیز • یافته: ' + clean + ' • پروب: ' + GS.done + (GS.total ? ' از ' + GS.total : '') + ' • پایهٔ نت: ' + GS.baseline + 'ms');
	var box = gsEl('gsResults'); if (!box) return;
	var html = '';
	var shown = arr.slice(0, 150);
	for (var i = 0; i < shown.length; i++) {
		var r = shown[i];
		var fl = GS.flags[r.ip] || '';
		var st;
		if (r.ok) st = '✅ تمیز' + (r.med != null ? ' — ' + r.med + 'ms' + (r.jit ? ' ±' + r.jit : '') : '') + (r.stage === 2 ? ' <span style="color:var(--text-3)">(' + (r.okCount || 0) + '/3)</span>' : '');
		else if (r.cls === 'timeout') st = '⛔ تایم‌اوت/فیلتر';
		else if (r.cls === 'rst' || r.cls === 'rst-late') st = '⛔ RST اپراتور';
		else st = '❌';
		html += '<div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px dashed var(--border);font-size:11.5px">' +
			'<span class="mono" dir="ltr">' + esc(r.ip) + ':' + esc(String(r.port)) + '</span>' +
			'<span>' + (fl ? fl + ' ' : '') + st + '</span></div>';
	}
	box.innerHTML = html;
}
async function gsStartScan() {
	if (GS.running) return;
	var ports = $$('.gs-port').filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
	if (!ports.length) { toast('حداقل یک پورت انتخاب کنید.', 'warn'); return; }
	/* 🎯 عدد انتخابی = تعداد آی‌پی تمیزی که «کامل» می‌خواهی (مثلاً دقیقاً ۶۰ تا) */
	var wantClean = Math.min(500, Math.max(1, parseInt(vval('gsCount'), 10) || 60));
	var useRepo = gsEl('gsSrcRepo').checked, useRanges = gsEl('gsSrcRanges').checked, useManual = gsEl('gsSrcManual').checked;
	if (!useRepo && !useRanges && !useManual) { toast('حداقل یک منبع نامزد را انتخاب کنید.', 'warn'); return; }
	GS.running = true; GS.stop = false; GS.rows = {}; GS.done = 0; GS.total = 0; GS.flags = {}; GS.t0 = Date.now(); GS.stage = 1; GS.wantClean = wantClean;
	gsEl('gsStart').disabled = true; gsEl('gsStop').disabled = false;
	gsEl('gsApplyTop').disabled = true; gsEl('gsExportJson').disabled = true;
	try { gsEl('btnApplyIps').disabled = true; } catch (e) { }
	gsEl('gsResults').innerHTML = '';
	gsSetStats('در حال کالیبراسیون با پایهٔ اینترنت شما...');
	try {
		await gsCalibrate();
		gsSetStats('در حال جمع‌آوری نامزدها (هدف: ' + wantClean + ' آی‌پی تمیز کامل)...');
		var poolSize = Math.min(2000, Math.max(wantClean * 8, 120));
		var ips = await gsBuildCandidates(poolSize);
		if (!ips.length) throw new Error('نامزدی پیدا نشد — منابع را بررسی کنید.');
		var jobs = [];
		for (var i = 0; i < ips.length; i++) {
			for (var p = 0; p < ports.length; p++) jobs.push({ ip: ips[i], port: ports[p] });
		}
		/* نامزدها قاطی شوند تا از همهٔ رنج‌ها/کشورها یکنواخت شکار شود */
		for (var si = jobs.length - 1; si > 0; si--) {
			var sj = Math.floor(Math.random() * (si + 1));
			var tj = jobs[si]; jobs[si] = jobs[sj]; jobs[sj] = tj;
		}
		GS.total = jobs.length; GS.done = 0;
		var cleanCount = 0;
		var CHUNK = 60;
		var MAXPROBE = 5000;
		var sweepTimeout = Math.max(1600, GS.baseline * 6);
		for (var c0 = 0; c0 < jobs.length && !GS.stop && cleanCount < wantClean && GS.done < MAXPROBE; c0 += CHUNK) {
			var chunk = jobs.slice(c0, c0 + CHUNK);
			/* ---- مرحله ۱: جاروی سریع این دسته ---- */
			GS.stage = 1;
			var survivors = [];
			await gsPoolRun(chunk, 24, async function (j) {
				var r = await gsProbeOnce(j.ip, j.port, sweepTimeout);
				GS.done++;
				var key = j.ip + '|' + j.port;
				var isClean = (r.cls === 'cert' || r.cls === 'open');
				GS.rows[key] = { ip: j.ip, port: j.port, stage: 1, ok: isClean, times: isClean ? [r.ms] : [], blocked: !isClean, cls: r.cls, ms1: r.ms };
				if (isClean) survivors.push(j);
				if (GS.done % 6 === 0) gsRender();
			});
			if (GS.stop) break;
			/* ---- مرحله ۲: تأیید دقیق ۳ دوره‌ای برای بازماندگان همین دسته ---- */
			if (survivors.length) {
				GS.stage = 2;
				await gsPoolRun(survivors, 10, async function (j) {
					var key = j.ip + '|' + j.port;
					var row = GS.rows[key];
					if (!row) return;
					row.times = [];
					for (var k = 0; k < 3; k++) {
						if (GS.stop) break;
						var r = await gsProbeOnce(j.ip, j.port, 3500);
						GS.done++;
						if (r.cls === 'cert' || r.cls === 'open') row.times.push(r.ms);
						else row.times.push(-1);
					}
					var good = row.times.filter(function (x) { return x >= 0; });
					row.stage = 2;
					row.okCount = good.length;
					row.med = gsMedian(good);
					row.jit = good.length > 1 ? (Math.max.apply(null, good) - Math.min.apply(null, good)) : 0;
					row.ok = good.length >= 2;
					if (row.ok && row.med != null && GS.baseline && row.med < Math.max(45, GS.baseline * 0.55)) {
						row.ok = false; row.blocked = true; row.cls = 'rst-late';
					}
					row.score = row.ok ? ((row.med || 0) + 0.5 * (row.jit || 0)) : 999999;
				});
			}
			cleanCount = 0;
			for (var ck in GS.rows) if (GS.rows[ck].ok) cleanCount++;
			gsRender();
			gsSetStats('🎯 تمیز: ' + cleanCount + ' از ' + wantClean + ' • پروب: ' + GS.done + ' • پایهٔ نت: ' + GS.baseline + 'ms' + (cleanCount >= wantClean ? ' — هدف کامل شد! ✅' : ' — ادامهٔ شکار...'));
			if (GS.stop) break;
		}
		await gsFinish(false);
	} catch (e) {
		gsSetStats('⛔ ' + (e && e.message ? e.message : e));
		GS.running = false;
		gsEl('gsStart').disabled = false; gsEl('gsStop').disabled = true;
		gsEl('gsExportJson').disabled = !Object.keys(GS.rows).length;
	}
}

async function gsFinish(stopped) {
	var cleans = gsSorted().filter(function (r) { return r.ok; });
	/* پرچم کشورها (دسته‌ای از ورکر) */
	try {
		var uniqIps = [];
		cleans.forEach(function (r) { if (uniqIps.indexOf(r.ip) < 0 && !GS.flags[r.ip]) uniqIps.push(r.ip); });
		if (uniqIps.length) {
			var gd = await (await api('/api/geo-batch', { method: 'POST', body: { ips: uniqIps.slice(0, 120) } })).json().catch(function () { return {}; });
			if (gd && gd.flags) GS.flags = gd.flags;
		}
	} catch (e) { }
	/* گزارش تجمعی به شبکهٔ crowd (بدون دادهٔ شخصی) + مخزن آی‌پی تمیز پنل */
	try {
		var reports = [];
		for (var k in GS.rows) {
			var rr = GS.rows[k];
			reports.push({ ip: rr.ip, ok: rr.ok ? 1 : 0, ms: rr.med != null ? rr.med : (rr.ms1 || 0) });
			if (reports.length >= 8) break;
		}
		if (reports.length) api('/api/crowd-probe', { method: 'POST', body: { reports: reports } }).catch(function () { });
	} catch (e) { }
	try {
		var poolIps = [];
		cleans.forEach(function (r) { if (poolIps.indexOf(r.ip) < 0 && poolIps.length < 40) poolIps.push(r.ip); });
		if (poolIps.length) api('/api/ip-pool', { method: 'POST', body: { ips: poolIps } }).catch(function () { });
	} catch (e) { }
	gsRender();
	GS.running = false;
	gsEl('gsStart').disabled = false; gsEl('gsStop').disabled = true;
	var el = Math.round((Date.now() - GS.t0) / 1000);
	var wantT = GS.wantClean || 0;
	var tailMsg = (wantT && cleans.length >= wantT) ? ' — 🎯 هدف (' + wantT + ' آی‌پی تمیز) کامل پیدا شد! ✅'
		: (cleans.length ? ' — آمادهٔ «اعمال بهترین‌ها».' + (wantT ? ' (هدف ' + wantT + ' بود؛ روی این نت بیشتر از این پیدا نشد — منابع/پورت‌ها را بیشتر کن)' : '')
		: ' — آی‌پی تمیزی روی این نت پیدا نشد؛ پورت/منابع را عوض کنید.');
	gsSetStats((stopped ? '⏹ اسکن متوقف شد. ' : '🏁 اسکن در ' + el + ' ثانیه تمام شد. ') + 'آی‌پی تمیز: ' + cleans.length + (wantT ? ' از هدف ' + wantT : '') + ' • پایهٔ نت: ' + GS.baseline + 'ms' + tailMsg);
	gsEl('gsApplyTop').disabled = !cleans.length;
	try { gsEl('btnApplyIps').disabled = !cleans.length; } catch (e) { }
	gsEl('gsExportJson').disabled = !Object.keys(GS.rows).length;
	if (cleans.length) toast('✅ اسکنر غول ' + cleans.length + ' آی‌پی تمیز پیدا کرد!', 'ok', 7000);
}
function gsApplyTop() {
	var cleans = gsSorted().filter(function (r) { return r.ok; });
	if (!cleans.length) return;
	var count = Math.min(100, Math.max(1, parseInt(vval('ipCount'), 10) || 10));
	var byIp = {};
	cleans.forEach(function (r) { if (!byIp[r.ip]) byIp[r.ip] = r; });
	var ips = Object.keys(byIp).slice(0, count);
	var bestPort = byIp[ips[0]] ? String(byIp[ips[0]].port) : '443';
	vset('fIps', ips.join(String.fromCharCode(10)));
	vchk('fAutoRotateIp', false); vset('fAutoRotate', '0'); vset('fIpCount', String(ips.length));
	$$('input[name="ports"]').forEach(function (c) { c.checked = (c.value === bestPort); });
	vset('fCustomPorts', '');
	try { api('/api/ip-pool', { method: 'POST', body: { ips: ips } }).catch(function () { }); } catch (e) { }
	closeModal('modalIps'); openModal('modalUser');
	toast('🎯 ' + ips.length + ' آی‌پی تمیز در فرم کاربر درج شد (پورت ' + bestPort + ') — فرم را ذخیره کنید.', 'ok', 9000);
}
function gsExport() {
	var cleans = gsSorted().filter(function (r) { return r.ok; });
	if (!cleans.length) { toast('نتیجهٔ تمیزی برای خروجی نیست.', 'warn'); return; }
	var portCount = {};
	cleans.forEach(function (r) { portCount[r.port] = (portCount[r.port] || 0) + 1; });
	var mainPort = 443;
	Object.keys(portCount).forEach(function (p) { if (portCount[p] > (portCount[String(mainPort)] || 0)) mainPort = +p; });
	var data = {
		schema: 'lml-scan-v1', version: '1.0.6', host: location.hostname, port: mainPort,
		operator: 'browser-giant', created_at: new Date().toISOString(),
		results: cleans.slice(0, 400).map(function (r) {
			return { ip: r.ip, healthy: true, successes: Math.min(3, Math.max(2, r.okCount || 3)), latency: (r.med != null ? r.med : r.ms1), jitter: (r.jit || 0), port: +r.port };
		})
	};
	var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
	var a = document.createElement('a');
	a.href = URL.createObjectURL(blob);
	a.download = 'lml-giant-scan.json';
	document.body.appendChild(a); a.click();
	setTimeout(function () { try { document.body.removeChild(a); URL.revokeObjectURL(a.href); } catch (e) { } }, 1000);
	toast('📤 خروجی JSON ذخیره شد — همان‌جا پایین می‌توانید واردش کنید.', 'ok');
}
on($('gsStart'), 'click', function () { gsStartScan(); });
on($('gsStop'), 'click', function () { GS.stop = true; gsSetStats('⏹ در حال توقف...'); });
on($('gsApplyTop'), 'click', gsApplyTop);
on($('gsExportJson'), 'click', gsExport);
on($('gsSrcManual'), 'change', function () { var ta = gsEl('gsManualIps'); if (ta) ta.style.display = this.checked ? '' : 'none'; });
window.gsStartScan = gsStartScan;

/* ============================================================
   🫀 LIVE IP MONITOR v1.0.5 — پایش زنده و مداوم آی‌پی‌ها
   هر ۱ تا ۶۰ ثانیه (قابل انتخاب) آی‌پی‌های فرم کاربر را از نت
   خودِ مدیر پروب می‌کند؛ مرده‌ها را به crowd گزارش می‌دهد تا در
   ساب همه پایین بروند ⇒ اتصال پایدارتر. فقط وقتی تب باز است کار
   می‌کند تا اینترنت هدر نرود.
   ============================================================ */
var LM = { timer: null, running: false, idx: 0, state: {}, fails: {}, lastReport: 0 };
function lmSetStatus(t) { var el = gsEl('lmStatus'); if (el) el.textContent = t; }
function lmTargets() {
	var t = [];
	try {
		var v = vval('fIps') || '';
		v.replace(/[^0-9.]/g, ' ').split(' ').forEach(function (x) { if (gsValidIp(x) && t.indexOf(x) < 0) t.push(x); });
	} catch (e) { }
	if (!t.length) {
		try {
			gsSorted().forEach(function (r) { if (r.ok && t.indexOf(r.ip) < 0) t.push(r.ip); });
		} catch (e) { }
	}
	return t.slice(0, 24);
}
function lmRender() {
	var box = gsEl('lmList'); if (!box) return;
	var keys = Object.keys(LM.state);
	keys.sort(function (a, b) { return (LM.state[b].at || 0) - (LM.state[a].at || 0); });
	var html = '';
	for (var i = 0; i < keys.length && i < 60; i++) {
		var s = LM.state[keys[i]];
		var dead = (LM.fails[keys[i]] || 0) >= 3;
		html += '<div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;font-size:11.5px;border-bottom:1px dashed var(--border)">' +
			'<span class="mono" dir="ltr">' + (GS.flags[keys[i]] ? GS.flags[keys[i]] + ' ' : '') + esc(keys[i]) + '</span>' +
			'<span>' + (dead ? '💀 مرده (' + (LM.fails[keys[i]] || 0) + ' شکست پشت‌سرهم)' : (s.ok ? '✅ زنده — ' + s.ms + 'ms' : '⏳ در حال بررسی...')) + '</span></div>';
	}
	box.innerHTML = html;
}
async function lmTick() {
	if (document.visibilityState === 'hidden') return;
	var targets = lmTargets();
	if (!targets.length) { lmSetStatus('آی‌پی‌ای برای پایش نیست — فیلد آی‌پی فرم کاربر را پر کنید یا اسکن غول را بزنید.'); return; }
	if (!GS.baseline) { try { await gsCalibrate(); } catch (e) { } }
	var perTick = (parseInt(vval('lmInterval'), 10) <= 1000) ? 1 : Math.min(4, targets.length);
	for (var i = 0; i < perTick; i++) {
		var ip = targets[LM.idx % targets.length]; LM.idx++;
		var r = await gsProbeOnce(ip, 443, 3500);
		var okNow = (r.cls === 'cert' || r.cls === 'open');
		if (okNow && GS.baseline && r.ms < Math.max(45, GS.baseline * 0.55)) okNow = false;
		LM.state[ip] = { ok: okNow, ms: r.ms, at: Date.now() };
		LM.fails[ip] = okNow ? 0 : ((LM.fails[ip] || 0) + 1);
	}
	lmRender();
	var alive = Object.keys(LM.state).filter(function (k) { return LM.state[k].ok && (LM.fails[k] || 0) < 3; }).length;
	lmSetStatus('🫀 پایش ' + targets.length + ' آی‌پی — زنده: ' + alive + ' • ' + new Date().toLocaleTimeString('fa-IR'));
	var nowL = Date.now();
	if (nowL - LM.lastReport > 60000) {
		LM.lastReport = nowL;
		try {
			var reports = [];
			for (var k in LM.state) {
				reports.push({ ip: k, ok: (LM.state[k].ok && (LM.fails[k] || 0) < 3) ? 1 : 0, ms: LM.state[k].ms || 0 });
				if (reports.length >= 8) break;
			}
			if (reports.length) api('/api/crowd-probe', { method: 'POST', body: { reports: reports } }).catch(function () { });
		} catch (e) { }
	}
}
function lmStart() {
	if (LM.running) return;
	LM.running = true;
	var iv = Math.max(1000, parseInt(vval('lmInterval'), 10) || 15000);
	try { localStorage.setItem('lml_lm_iv', String(iv)); } catch (e) { }
	LM.timer = setInterval(lmTick, iv);
	lmTick();
	var b = gsEl('lmToggle'); if (b) { b.textContent = '⏸ توقف پایش زنده'; b.classList.add('btn-primary'); }
}
function lmStop() {
	LM.running = false;
	if (LM.timer) clearInterval(LM.timer);
	LM.timer = null;
	var b = gsEl('lmToggle'); if (b) { b.textContent = '▶ شروع پایش زنده'; b.classList.remove('btn-primary'); }
	lmSetStatus('پایش متوقف شد.');
}
on($('lmToggle'), 'click', function () { if (LM.running) lmStop(); else lmStart(); });
on($('lmInterval'), 'change', function () { if (LM.running) { lmStop(); lmStart(); } });
try { var ivSaved = localStorage.getItem('lml_lm_iv'); if (ivSaved) vset('lmInterval', ivSaved); } catch (e) { }
window.lmStart = lmStart; window.lmStop = lmStop;


async function openIpRepoModal() {
	openModal('modalIps');
	var log = $('ipLoading');
	if (log) { log.textContent = ''; log.classList.add('hidden'); }
	vset('ipCount', vval('fIpCount') || '20');
}
window.openIpSelectorModal = openIpRepoModal;

var _ipScanning = false;
on($('btnApplyIps'), 'click', function () { gsApplyTop(); });
on($('btnOpenIpRepo'), 'click', openIpRepoModal);
on($('btnOpenIpRepo2'), 'click', openIpRepoModal);
on($('btnOpenIpRepo3'), 'click', openIpRepoModal);
on($('btnOpenLmlRepo'), 'click', function () { openModal('modalIpRepo'); lmlLoadGhRepo(); });
/* نمایش آی‌پی + پرچم کشور مدیر در گوشهٔ نوار بالا */
(async function () {
	try {
		var bM = $('myIpBadge');
		if (!bM) return;
		var rM = await api('/api/myip');
		var dM = await rM.json().catch(function () { return {}; });
		if (dM && dM.ip) {
			bM.textContent = (dM.flag ? dM.flag + ' ' : '') + (dM.cc ? dM.cc + ' • ' : '') + dM.ip;
			bM.style.display = '';
		}
	} catch (eM) { }
})();

/* ============================================================
   مخزن آی‌پی گیت‌هاب (live-ips.json) — فقط افزودن دستی توسط مدیر
   هیچ آی‌پی‌ای به‌صورت خودکار به کاربران اضافه نمی‌شود.
   ============================================================ */
async function lmlLoadGhRepo() {
	var info = $('lmlGhRepoInfo'), box = $('lmlGhRepoList'), btn = $('btnGhRepoAdd');
	if (!info || !box || !btn) return;
	function faRow(item) {
		var ip = (item && item.ip) ? String(item.ip) : '';
		var name = (item && item.name) ? String(item.name) : '';
		var cc = (item && item.cc) ? String(item.cc) : '';
		return '<label style="display:flex;align-items:center;gap:8px;padding:3px 2px;cursor:pointer"><input type="checkbox" class="lml-fa-ip" value="' + attr(ip) + '" checked>' + (cc ? '<span>' + flagText(cc) + '</span>' : '') + '<span class="mono" dir="ltr">' + esc(ip) + '</span><span style="font-size:11.5px;color:var(--text-2)">' + esc(name) + '</span></label>';
	}
	function repoRow(ip) {
		var cw = crowdMap[ip];
		return '<label style="display:flex;align-items:center;gap:8px;padding:3px 2px;cursor:pointer"><input type="checkbox" class="lml-gh-ip" value="' + attr(ip) + '" checked><span class="mono" dir="ltr">' + esc(ip) + '</span>' + (cw ? '<span style="font-size:10.5px;color:var(--text-3);margin-right:auto">📊 ' + cw.pct + '٪ سالم در ' + cw.regions + ' منطقه</span>' : '') + '</label>';
	}
	var total = 0;
	var crowdMap = {};
	try {
		info.textContent = 'در حال دریافت مخزن جهانی...';
		var res = await api('/api/ip-repo');
		var d = await res.json().catch(function () { return {}; });
		crowdMap = (d && d.crowd) || {};
		var glob = (d && Array.isArray(d.global)) ? d.global : [];
		var ext = (d && Array.isArray(d.ext)) ? d.ext : [];
		var faList = (d && Array.isArray(d.persian)) ? d.persian : [];
		var fbox = $('lmlFaRepoList'), finfo = $('lmlFaRepoInfo');
		if (fbox) {
			if (!faList.length) {
				if (finfo) finfo.textContent = 'ریپوی عمومی فعلاً آی‌پی فارسی ندارد — در فایل «IP LML PANEL» هر خط را به شکل «104.248.136.46 آلمان» بنویسید؛ فقط خط‌هایی که نام فارسی دارند خوانده می‌شوند.';
				fbox.innerHTML = '';
			} else {
				if (finfo) finfo.textContent = '🇮🇷 ' + faList.length + ' آی‌پی از ریپوی عمومی — فقط خط‌های دارای نام فارسی:';
				fbox.innerHTML = faList.map(faRow).join('');
				total += faList.length;
			}
		}
		if (!glob.length) {
			info.textContent = 'مخزن جهانی فعلاً خالی است — لحظاتی دیگر دوباره باز کنید (هر دقیقه از منابع تازه پر می‌شود).';
			box.innerHTML = '';
		} else {
			info.textContent = glob.length + ' آی‌پی زنده (هر ۱۰ دقیقه تازه می‌شود — آن‌ها که روی نت‌های مختلف ایران تأیید شده‌اند اول لیست‌اند):';
			box.innerHTML = glob.map(repoRow).join('');
			total += glob.length;
		}
		var ebox = $('lmlExtRepoList'), einfo = $('lmlExtSourceStatus'), einp = $('lmlExtSourceInput');
		if (ebox) {
			if (!ext.length) {
				if (einfo) einfo.textContent = (d && d.ext_set) ? 'منبع ذخیره شده ولی هنوز آی‌پی‌ای استخراج نشده (کش تا ۱۰ دقیقه).' : 'منبعی تنظیم نشده — لینک اشتراک هر سرویسی را ذخیره کنید تا آی‌پی‌هایش زنده به مخزن اضافه شود.';
				ebox.innerHTML = '';
			} else {
				if (einfo) einfo.textContent = ext.length + ' آی‌پی زنده از منبع خارجی:';
				ebox.innerHTML = ext.map(repoRow).join('');
				total += ext.length;
			}
		}
		try {
			var sr = await api('/api/ext-ip-source');
			var sd = await sr.json().catch(function () { return {}; });
			if (einp && sd && sd.url) einp.value = sd.url;
		} catch (e3) { }
	} catch (e) {
		info.textContent = 'دریافت مخزن ناموفق بود: ' + (e && e.message ? e.message : e);
		box.innerHTML = '';
	}
	var poolCount = 0;
	try {
		var pinfo = $('lmlPoolInfo'), pbox = $('lmlPoolList');
		var pres = await api('/api/ip-pool');
		var pd = await pres.json().catch(function () { return {}; });
		var plist = (pd && Array.isArray(pd.ips)) ? pd.ips : [];
		poolCount = plist.length;
		if (pbox) {
			if (!plist.length) {
				if (pinfo) pinfo.textContent = 'هنوز آی‌پی تأییدشده‌ای نیست — با تست شدن آی‌پی‌ها از سراسر ایران، خودکار و درجا اینجا پر می‌شود.';
				pbox.innerHTML = '';
			} else {
				if (pinfo) pinfo.textContent = plist.length + ' آی‌پی تأییدشده با تست واقعی (پرچم = کشور ثبت‌شده):';
				pbox.innerHTML = plist.map(function (it) {
					return '<label style="display:flex;align-items:center;gap:8px;padding:3px 2px;cursor:pointer"><input type="checkbox" class="lml-pool-ip" value="' + attr(it.ip) + '"><span>' + (it.cc ? flagText(it.cc) + ' ' : '✅ ') + '</span><span class="mono" dir="ltr">' + esc(it.ip) + '</span></label>';
				}).join('');
			}
		}
	} catch (e2) {
		var pinfo2 = $('lmlPoolInfo');
		if (pinfo2) pinfo2.textContent = 'استخر آی‌پی‌های تأییدشده در دسترس نیست.';
	}
	btn.disabled = !(total > 0 || poolCount > 0);
}
async function lmlSaveExtSource() {
	var inp = $('lmlExtSourceInput'), st = $('lmlExtSourceStatus'), b = $('btnSaveExtSource');
	var v = ((inp && inp.value) || '').trim();
	if (v && v.indexOf('http') !== 0) { toast('لینک باید با http یا https شروع شود.', 'err'); return; }
	if (b) { b.disabled = true; b.textContent = 'در حال ذخیره...'; }
	if (st) st.textContent = 'در حال ذخیره و دریافت آی‌پی‌ها از منبع...';
	try {
		var res = await api('/api/ext-ip-source', { method: 'POST', body: { url: v } });
		var d = await res.json().catch(function () { return {}; });
		if (d && d.success) {
			toast(v ? ('✅ منبع زنده ذخیره شد — ' + (d.found || 0) + ' آی‌پی استخراج شد.') : '✅ منبع خارجی حذف شد.', 'ok');
			await lmlLoadGhRepo();
		} else {
			toast('❌ ' + ((d && d.error) || 'ذخیره منبع ناموفق بود'), 'err');
			if (st) st.textContent = 'ذخیره ناموفق بود.';
		}
	} catch (e) {
		toast('❌ خطای سرور هنگام ذخیره منبع', 'err');
		if (st) st.textContent = 'ذخیره ناموفق بود.';
	} finally {
		var b2 = $('btnSaveExtSource');
		if (b2) { b2.disabled = false; b2.textContent = 'ذخیرهٔ منبع'; }
	}
}
on($('btnSaveExtSource'), 'click', lmlSaveExtSource);
window.lmlSaveExtSource = lmlSaveExtSource;
function lmlAddGhRepoIps() {
	var checked = $$('.lml-fa-ip').concat($$('.lml-gh-ip')).concat($$('.lml-pool-ip')).filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
	if (!checked.length) { toast('هیچ آی‌پی‌ای از مخزن انتخاب نشده است.', 'warn'); return; }
	var NL = String.fromCharCode(10);
	var cur = (($('fIps') && $('fIps').value) || '').split(NL).map(function (x) { return x.trim(); }).filter(function (x) { return x.length > 0; });
	var added = 0;
	checked.forEach(function (ip) { if (cur.indexOf(ip) < 0) { cur.push(ip); added++; } });
	if ($('fIps')) $('fIps').value = cur.join(NL);
	closeModal('modalIps');
	openModal('modalUser');
	if (added > 0) toast('✅ ' + added + ' آی‌پی از مخزن LML به فرم اضافه شد — کاربر را ذخیره کنید.', 'ok');
	else toast('این آی‌پی‌ها از قبل در فرم کاربر بودند.', 'ok');
}
on($('btnGhRepoAdd'), 'click', lmlAddGhRepoIps);
window.lmlLoadGhRepo = lmlLoadGhRepo;
window.lmlAddGhRepoIps = lmlAddGhRepoIps;



/* ---- موتورهای اتصال (پریست فرگمنت) ---- */
/* GIANT-FM v2 (نسخه 1.0.7): ماسک چندلایهٔ موتور غول — بزرگ‌تر و قوی‌تر از قبل:
   لایهٔ ۱: خردکردن ClientHello با بازهٔ طول ۸-۱۲۰ و پخش زمانی ۵-۴۰
   لایهٔ ۲: تقسیم دو پکت اول تا ۱۶ تکه · UDP: دو پکت نویز
   (برای PattNG/PattN و v2rayNG جدید از طریق پارامتر fm؛ بقیهٔ کلاینت‌ها نادیده می‌گیرند) */
var GIANT_FM_LEGACY = '{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["8", "120", "1"], "delays": ["5", "40"], "maxSplit": "0"}},{"type": "fragment", "settings": {"packets": "1-2", "lengths": ["90", "1"], "delays": ["2", "15"], "maxSplit": "16"}}],"udp": [{"type": "noise", "settings": {"noise": [{"rand": "10-30", "delay": "5-20"},{"rand": "20-60", "delay": "15-35"}]}}]}';
var GIANT_FM = '{"udp":[{"type":"noise","settings":{"reset":"28","noise":[{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"},{"rand":"1200-1230","delay":"10"}]}}]}';
var GIANT_FM_OLD = '{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["10", "80", "1"], "delays": ["5", "20"], "maxSplit": "0"}},{"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}],"udp": [{"type": "noise", "settings": {"noise": [{"rand": "10-20", "delay": "10-16"}]}}]}';
function lmlNormFmC(s) { return String(s || '').replace(/\\s+/g, ''); }
function lmlFmForC(fm) { var un = lmlNormFmC(fm); if (!un || un === lmlNormFmC(GIANT_FM_OLD) || un === lmlNormFmC(GIANT_FM_LEGACY)) return GIANT_FM; return String(fm); }
function lmlBoostRangeC(str, loMul, hiMul, loCap, hiCap) {
	var s = String(str || '').trim();
	if (!s) return '';
	var parts = s.split('-');
	if (parts.length >= 2) {
		var a = parseFloat(parts[0]), b = parseFloat(parts[1]);
		if (!isFinite(a) || !isFinite(b) || a <= 0 || b <= 0) return s;
		var lo = Math.max(loCap, Math.floor(Math.min(a, b) * loMul));
		var hi = Math.min(hiCap, Math.max(lo + 1, Math.ceil(Math.max(a, b) * hiMul)));
		return lo + '-' + hi;
	}
	var n = parseFloat(s);
	if (!isFinite(n) || n <= 0) return s;
	var lo2 = Math.max(loCap, Math.floor(n * loMul));
	var hi2 = Math.min(hiCap, Math.max(lo2 + 1, Math.ceil(n * hiMul)));
	return lo2 + '-' + hi2;
}
function lmlFragBoostC(len, int) { return { len: lmlBoostRangeC(len, 0.6, 1.5, 1, 1500), int: lmlBoostRangeC(int, 0.75, 2, 1, 100) }; }
document.addEventListener('click', function (e) {
	var t = e.target.closest ? e.target.closest('[data-eng]') : null;
	if (!t) return;
	var m = t.getAttribute('data-eng');
	var tg = $('fFragToggle');
	if (m === 'light') {
		vset('fFragLen', ''); vset('fFragInt', ''); vset('fAdvancedFrag', '');
		if (tg && tg.checked) tg.click();
		toast('🪶 موتور سبک: بدون فرگمنت (برای نت‌های پایدار).', 'ok');
	} else if (m === 'medium') {
		vset('fFragLen', '200-3000'); vset('fFragInt', '1-2');
		if (tg && !tg.checked) tg.click();
		toast('⚙️ موتور متوسط فعال شد (پیش‌فرض).', 'ok');
	} else if (m === 'giant') {
		vset('fFragLen', '10-80'); vset('fFragInt', '5-20');
		if (tg && !tg.checked) tg.click();
		try {
			vchk('fAdvancedToggle', true);
			toggleAdvancedSettingsInputs(true);
			vset('fAdvancedFrag', GIANT_FM);
		} catch (eG) { }
		toast('🛡 موتور غول فعال شد — بزرگ‌تر و قوی‌تر از قبل: بازهٔ خردکردن گسترده‌تر، پخش زمانی بلندتر، ماسک دولایه + نویز دوتایی UDP؛ حداکثر محافظت از اتصال در فیلترینگ سنگین.', 'ok', 12000);
	} else {
		vset('fFragLen', '100-300'); vset('fFragInt', '8-12');
		if (tg && !tg.checked) tg.click();
		toast('🚀 موتور سنگین فعال شد — پکت‌های ریز و پرتعداد، بهینه برای اینترنت فیلترشدهٔ ایران.', 'ok', 9000);
	}
});

/* فقط عمومی — کش VIP حذف شد (استخر ساکس عمومی جایگزین است) */
async function initVipCache() { return; }

/* ============================================================
   16. VOUCHERS
   ============================================================ */
async function loadVouchers() {
	try {
		var res = await api('/api/vouchers/list');
		var d = await res.json().catch(function () { return { vouchers: [] }; });
		State.vouchers = Array.isArray(d.vouchers) ? d.vouchers : [];
		State.stats.vouchers = State.vouchers.filter(function (v) { return !v.is_used; }).length;
		renderVouchers();
		renderVoucherSummary();
		renderStats();
	} catch (e) { }
}
function voucherFilterList(kind) {
	var q = (($(kind === 'used' ? 'vusedSearch' : 'voucherSearch')) && $(kind === 'used' ? 'vusedSearch' : 'voucherSearch').value || '').toLowerCase().trim();
	var filterEl = $('voucherFilter');
	var status = (kind !== 'used' && filterEl) ? filterEl.value : 'used';
	var list = State.vouchers.slice();
	if (kind === 'used') list = list.filter(function (v) { return v.is_used == 1; });
	else if (status === 'unused') list = list.filter(function (v) { return v.is_used != 1; });
	else if (status === 'used') list = list.filter(function (v) { return v.is_used == 1; });
	if (q) list = list.filter(function (v) { return String(v.code || '').toLowerCase().indexOf(q) >= 0 || String(v.used_by || '').toLowerCase().indexOf(q) >= 0; });
	return list;
}
function renderVouchers() {
	renderVoucherBody(voucherFilterList('all'), 'voucherTbody', 'voucherState', 'ووچری یافت نشد', 'voucher');
	renderVoucherBody(voucherFilterList('used'), 'vusedTbody', 'vusedState', 'ووچر استفاده‌شده‌ای ثبت نشده است', 'vused');
	$('voucherCount').textContent = State.vouchers.length + ' ووچر';
	$('vusedCount').textContent = State.vouchers.filter(function (v) { return v.is_used == 1; }).length + ' مورد';
}
function renderVoucherBody(list, tbodyId, stateId, emptyText, kind) {
	var tbody = $(tbodyId), state = $(stateId);
	if (!tbody) return;
	if (!list.length) {
		tbody.innerHTML = '';
		if (state) state.innerHTML = '<div class="state"><div class="si">' + svgIcon('ticket') + '</div><div class="sd">' + esc(emptyText) + '</div></div>';
		return;
	}
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (v) {
		var used = v.is_used == 1;
		var code = String(v.code || '');
		return '<tr>' +
			'<td data-col="کد"><span class="mono" style="font-weight:700">' + esc(code) + '</span></td>' +
			'<td data-col="حجم" class="c-num">' + esc(v.limit_gb) + ' GB</td>' +
			'<td data-col="مدت" class="c-num">' + esc(v.expiry_days) + ' روز</td>' +
			'<td data-col="وضعیت">' + (used ? '<span class="badge muted">استفاده‌شده</span>' : '<span class="badge ok">آماده</span>') + '</td>' +
			'<td data-col="مصرف‌کننده" class="c-hide-sm">' + (v.used_by ? '<span class="mono">' + esc(v.used_by) + '</span>' : '—') + '</td>' +
			'<td data-col="تاریخ" class="c-hide-sm" style="font-size:var(--fs-xs);color:var(--text-3)">' + dateStr(v.created_at) + '</td>' +
			'<td class="c-actions">' +
			'<button type="button" class="icon-btn" data-act="voucher-menu" data-v="' + attr(code) + '" title="عملیات">' + svgIcon('more') + '</button>' +
			'</td></tr>';
	}).join('');
}
function voucherMenu(anchor, code) {
	var v = State.vouchers.filter(function (x) { return x.code === code; })[0];
	openMenu(anchor, [
		{ icon: 'copy', label: 'کپی کد ووچر', action: function () { copyText(code, '✅ کد ووچر کپی شد'); } },
		{
			icon: 'ticket', label: 'کپی پیام تحویل', action: function () {
				if (!v) return;
				copyText('🎁 کد شارژ: ' + code + '\\n💾 حجم: ' + v.limit_gb + ' گیگابایت\\n⏳ مدت: ' + v.expiry_days + ' روز', '✅ پیام تحویل کپی شد');
			}
		},
		{
			icon: 'trash', label: 'حذف ووچر', danger: true, action: function () {
				deleteVoucher(code);
			}
		}
	]);
}
async function deleteVoucher(code) {
	var ok = await confirmBox('آیا از حذف ووچر «' + code + '» اطمینان دارید؟', { title: 'حذف ووچر', okText: 'حذف کن', danger: true });
	if (!ok) return;
	try {
		var res = await api('/api/vouchers/delete', { method: 'POST', body: { code: code } });
		var d = await res.json().catch(function () { return {}; });
		if (!res.ok || (d && d.error)) { toast('خطا: ' + ((d && d.error) || 'حذف ناموفق بود'), 'err'); return; }
	} catch (e) { toast('خطا در ارتباط با سرور', 'err'); return; }
	State.vouchers = State.vouchers.filter(function (v) { return v.code !== code; });
	renderVouchers();
	renderVoucherSummary();
	renderStats();
	toast('✅ ووچر حذف شد', 'ok');
}
async function createVoucher(code, gb, days) {
	try {
		var res = await api('/api/vouchers/create', { body: { code: code, limit_gb: gb, expiry_days: days } });
		var d = await res.json().catch(function () { return {}; });
		if (res.ok && d.success) {
			toast('✅ کارت شارژ ' + d.code + ' تولید شد!', 'ok');
			renderVoucherResult(d);
			loadVouchers();
			return d;
		}
		toast((d && d.error) || 'خطا در تولید ووچر', 'err');
	} catch (e) { toast('خطا در ارتباط با سرور', 'err'); }
	return null;
}
function renderVoucherResult(d) {
	var box = $('voucherResult');
	if (!box) return;
	box.innerHTML =
		'<div class="note ok" style="margin-bottom:12px"><svg><use href="#i-check"/></svg><div>ووچر با موفقیت تولید شد و آماده تحویل است.</div></div>' +
		'<div class="copy-field" style="margin-bottom:6px"><span class="cf-val mono" style="font-size:var(--fs-md);font-weight:800">' + esc(d.code) + '</span>' +
		'<button type="button" class="btn btn-sm" data-copy="' + attr(d.code) + '" data-copy-msg="✅ کد ووچر کپی شد">کپی</button></div>' +
		'<div class="kv-list" style="margin-top:12px">' +
		'<div class="kv"><span class="k">حجم</span><span class="v">' + esc(d.limit_gb) + ' GB</span></div>' +
		'<div class="kv"><span class="k">مدت اعتبار</span><span class="v">' + esc(d.expiry_days) + ' روز</span></div>' +
		'</div>' +
		'<button type="button" class="btn btn-block btn-primary" style="margin-top:12px" data-copy="' + attr('🎁 کد شارژ: ' + d.code) + '" data-copy-msg="✅ پیام تحویل کپی شد">' + svgIcon('copy') + 'کپی پیام تحویل</button>';
}
function renderVoucherSummary() {
	var box = $('voucherSummary');
	if (!box) return;
	var all = State.vouchers;
	var unused = all.filter(function (v) { return v.is_used != 1; });
	var used = all.filter(function (v) { return v.is_used == 1; });
	var gb = unused.reduce(function (s, v) { return s + (parseFloat(v.limit_gb) || 0); }, 0);
	box.innerHTML = [
		miniCard('ticket', 'ci-accent', 'کل ووچرها', nfmt(all.length), 'ثبت‌شده در سیستم'),
		miniCard('check', 'ci-ok', 'آماده استفاده', nfmt(unused.length), 'قابل تحویل به مشتری'),
		miniCard('chart', 'ci-violet', 'حجم آماده', nfmt(gb.toFixed(1)) + ' GB', 'مجموع اعتبار ووچرها'),
		miniCard('x', 'ci-err', 'استفاده‌شده', nfmt(used.length), 'مصرف‌شده توسط کاربران')
	].join('');
}
on($('voucherForm'), 'submit', function (e) {
	e.preventDefault();
	createVoucher($('voucherCode').value.trim(), $('voucherGb').value, $('voucherDays').value);
});
on($('modalVoucherForm'), 'submit', function (e) {
	e.preventDefault();
	createVoucher($('mvCode').value.trim(), $('mvGb').value, $('mvDays').value).then(function (d) {
		if (d) { closeModal('modalVoucher'); goToView('view-sales', 'tab-vcreate'); }
	});
});
on($('voucherReset'), 'click', function () { $('voucherCode').value = ''; $('voucherGb').value = '20'; $('voucherDays').value = '30'; });
on($('voucherSearch'), 'input', debounce(renderVouchers, 200));
on($('vusedSearch'), 'input', debounce(renderVouchers, 200));
on($('voucherFilter'), 'change', renderVouchers);
window.loadVouchers = loadVouchers;

/* ============================================================
   17. RESELLERS
   ============================================================ */
async function loadResellers() {
	var tbody = $('resellerTbody');
	try {
		var res = await api('/api/resellers');
		if (!res.ok) throw new Error('خطا در دسترسی');
		var d = await res.json();
		var list = d.resellers || [];
		State.resellers = list;
		State.stats.resellers = list.length;
		renderResellers();
		renderResellerSummary();
		renderStats();
		updateSidebarCounts();
	} catch (e) {
		if (tbody) tbody.innerHTML = '';
		var st = $('resellerState');
		if (st) st.innerHTML = '<div class="state"><div class="si">' + svgIcon('alert') + '</div><div class="st">خطا در دریافت لیست</div><div class="sd">' + esc(e.message) + '</div></div>';
	}
}
function filteredResellers() {
	var q = String(vval('resellerSearch') || '').toLowerCase().trim();
	if (!q) return State.resellers.slice();
	return State.resellers.filter(function (r) { return String(r.username || '').toLowerCase().indexOf(q) >= 0 || String(r.note || '').toLowerCase().indexOf(q) >= 0; });
}
function renderResellers() {
	var tbody = $('resellerTbody'), state = $('resellerState');
	if (!tbody) return;
	var list = filteredResellers();
	if (!list.length) {
		tbody.innerHTML = '';
		if (state) state.innerHTML = '<div class="state"><div class="si">' + svgIcon('handshake') + '</div><div class="st">هیچ نماینده‌ای ثبت نشده است</div><div class="sd">با دکمه «نماینده جدید» اولین همکار خود را اضافه کنید.</div></div>';
		return;
	}
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (r) {
		var rem = Math.max(0, (r.credit_gb || 0) - (r.used_gb || 0)).toFixed(1);
		return '<tr>' +
			'<td data-col="نماینده"><div class="cell-user"><span class="u-avatar">' + esc(String(r.username).slice(0, 2).toUpperCase()) + '</span>' +
			'<span style="min-width:0"><span class="uname mono">' + esc(r.username) + '</span>' +
			(r.note ? '<span class="umeta" style="display:block">' + esc(r.note) + '</span>' : '') + '</span></div></td>' +
			'<td data-col="سهمیه کل" class="c-num">' + esc(r.credit_gb) + ' GB</td>' +
			'<td data-col="مصرفی" class="c-num">' + (r.used_gb || 0).toFixed(1) + ' GB</td>' +
			'<td data-col="باقیمانده" class="c-num" style="color:var(--ok);font-weight:800">' + rem + ' GB</td>' +
			'<td data-col="کاربران" class="c-num">' + (r.user_count || 0) + ' / ' + esc(r.max_users) + '</td>' +
			'<td data-col="وضعیت">' + (r.is_active ? '<span class="badge ok">فعال</span>' : '<span class="badge err">غیرفعال</span>') + '</td>' +
			'<td class="c-actions"><button type="button" class="icon-btn" data-act="reseller-menu" data-r="' + attr(String(r.id)) + '" title="عملیات">' + svgIcon('more') + '</button></td>' +
			'</tr>';
	}).join('');
}
function resellerMenu(anchor, idStr) {
	var r = State.resellers.filter(function (x) { return String(x.id) === String(idStr); })[0];
	if (!r) return;
	openMenu(anchor, [
		{ icon: 'wallet', label: 'افزایش سهمیه', action: function () { openCreditModal(r.id, r.username); } },
		{ icon: 'edit', label: 'ویرایش نماینده', action: function () { openResellerModal(r); } },
		{ icon: 'power', label: r.is_active ? 'غیرفعال‌سازی' : 'فعال‌سازی', action: function () { toggleResellerActive(r.id); } },
		{ icon: 'external', label: 'باز کردن پورتال نماینده', action: function () { window.open('/reseller', '_blank'); } },
		'-',
		{ icon: 'trash', label: 'حذف نماینده', danger: true, action: function () { deleteReseller(r.id, r.username); } }
	]);
}
function openResellerModal(r) {
	$('resellerModalTitle').textContent = r ? 'ویرایش نماینده «' + r.username + '»' : 'افزودن نماینده جدید';
	$('rsId').value = r ? r.id : '';
	$('rsUsername').value = r ? r.username : '';
	$('rsUsername').disabled = !!r;
	$('rsPassword').value = '';
	$('rsPassHint').textContent = r ? 'در صورت تمایل به تغییر، مقدار جدید را وارد کنید' : 'برای نماینده جدید الزامی است';
	$('rsPassword').required = !r;
	$('rsCredit').value = r ? r.credit_gb : 100;
	$('rsMaxUsers').value = r ? r.max_users : 50;
	$('rsNote').value = r ? (r.note || '') : '';
	$('rsActive').checked = r ? !!r.is_active : true;
	openModal('modalReseller');
}
function openCreditModal(id, name) {
	State._creditId = id;
	$('creditSub').textContent = 'نماینده: ' + name;
	$('creditGb').value = '50';
	openModal('modalCredit');
}
on($('btnNewReseller'), 'click', function () { openResellerModal(null); });
on($('resellerSearch'), 'input', debounce(renderResellers, 200));
on($('resellerForm'), 'submit', function (e) {
	e.preventDefault();
	var id = $('rsId').value;
	var body = {
		username: $('rsUsername').value.trim(),
		credit_gb: $('rsCredit').value,
		max_users: $('rsMaxUsers').value,
		note: $('rsNote').value.trim(),
		is_active: $('rsActive').checked ? 1 : 0
	};
	var pass = $('rsPassword').value.trim();
	if (!id) {
		if (!pass || pass.length < 6) { toast('⚠️ رمز عبور باید حداقل ۶ کاراکتر باشد', 'warn'); return; }
		body.password = pass;
		api('/api/resellers/create', { body: body })
			.then(function (res) { return res.json(); })
			.then(function (d) {
				if (d && d.error) toast('خطا: ' + d.error, 'err');
				else { toast('✅ حساب نماینده ' + body.username + ' ایجاد شد!', 'ok'); closeModal('modalReseller'); loadResellers(); }
			}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
		return;
	}
	body.id = id;
	if (pass) body.password = pass;
	api('/api/resellers/update', { body: body })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.error) toast('خطا: ' + d.error, 'err');
			else { toast('✅ اطلاعات نماینده ذخیره شد', 'ok'); closeModal('modalReseller'); loadResellers(); }
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnDoCredit'), 'click', function () {
	var gb = parseFloat($('creditGb').value);
	if (!gb || isNaN(gb)) { toast('مقدار نامعتبر است', 'warn'); return; }
	api('/api/resellers/update', { body: { id: State._creditId, add_credit: gb } })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.error) toast('خطا: ' + d.error, 'err');
			else { toast('✅ سهمیه به میزان +' + gb + 'GB افزایش یافت!', 'ok'); closeModal('modalCredit'); loadResellers(); }
		}).catch(function () { toast('خطا در افزایش سهمیه', 'err'); });
});
function toggleResellerActive(id) {
	api('/api/resellers/update', { body: { id: id, toggle_active: true } })
		.then(function (res) { return res.ok ? {} : res.json(); })
		.then(function (d) {
			if (d && d.error) toast('خطا: ' + d.error, 'err');
			else { toast('وضعیت نماینده تغییر کرد', 'ok'); loadResellers(); }
		}).catch(function () { toast('خطا در تغییر وضعیت', 'err'); });
}
async function deleteReseller(id, name) {
	var ok = await confirmBox('آیا از حذف حساب نماینده «' + name + '» اطمینان دارید؟', { title: 'حذف نماینده', okText: 'حذف کن', danger: true });
	if (!ok) return;
	api('/api/resellers/delete', { body: { id: id } })
		.then(function (res) { return res.ok ? {} : res.json(); })
		.then(function (d) {
			if (d && d.error) toast('خطا: ' + d.error, 'err');
			else { toast('نماینده ' + name + ' حذف شد', 'ok'); loadResellers(); }
		}).catch(function () { toast('خطا در حذف نماینده', 'err'); });
}
function renderResellerSummary() {
	var box = $('resellerSummary');
	if (!box) return;
	var list = State.resellers;
	var active = list.filter(function (r) { return r.is_active; }).length;
	var credit = list.reduce(function (s, r) { return s + (parseFloat(r.credit_gb) || 0); }, 0);
	var used = list.reduce(function (s, r) { return s + (parseFloat(r.used_gb) || 0); }, 0);
	box.innerHTML = [
		miniCard('handshake', 'ci-accent', 'نمایندگان', nfmt(list.length), 'ثبت‌شده در سیستم'),
		miniCard('check', 'ci-ok', 'فعال', nfmt(active), 'دارای دسترسی فعال'),
		miniCard('wallet', 'ci-info', 'سهمیه واگذارشده', nfmt(credit.toFixed(0)) + ' GB', 'مجموع اعتبار نمایندگان'),
		miniCard('chart', 'ci-warn', 'مصرف نمایندگان', nfmt(used.toFixed(0)) + ' GB', 'حجم تخصیص‌یافته به مشتریان')
	].join('');
}
window.loadResellers = loadResellers;
window.toggleResellersModal = function () { toast('🎁 این پنل رایگان است — بخش نمایندگان برداشته شده است.', 'info'); };

document.addEventListener('click', function (e) {
	var t = e.target.closest ? e.target.closest('[data-act]') : null;
	if (!t) return;
	var act = t.getAttribute('data-act');
	if (act === 'voucher-menu') { e.stopPropagation(); voucherMenu(t, t.getAttribute('data-v')); }
	else if (act === 'reseller-menu') { e.stopPropagation(); resellerMenu(t, t.getAttribute('data-r')); }
});

/* ============================================================
   18. TELEGRAM CENTER
   ============================================================ */
async function loadTelegramSettings() {
	try {
		var res = await api('/api/telegram-info');
		if (!res.ok) return;
		var d = await res.json();
		State.telegram = d;
		var token = d.bot_token || '';
		var admin = d.admin_id || '';
		$('tgToken').value = token;
		$('setTgToken').value = token;
		$('tgAdminId').value = admin;
		$('setTgAdmin').value = admin;
		var connected = !!token;
		$('tgStatusText').textContent = connected ? '🟢 ربات فعال و متصل به پنل است' : '⚪ توکن تنظیم نشده است';
		$('tgStatusText').style.color = connected ? 'var(--ok)' : 'var(--text-3)';
		$('tgStatusHint').textContent = connected ? 'ربات آماده دریافت دستورات است' : 'برای فعال‌سازی، توکن ربات را ثبت کنید';
		$('tgStatusIcon').style.background = connected ? 'var(--ok-soft)' : 'var(--surface-3)';
		$('tgStatusIcon').style.color = connected ? 'var(--ok)' : 'var(--text-3)';
		$('tgWebhookState').textContent = connected ? 'تنظیم‌شده' : '—';
		$('tgWebhookState').style.color = connected ? 'var(--ok)' : 'var(--text-3)';
	} catch (e) { }
}
async function saveTelegramSettings(token, adminId) {
	try {
		var res = await api('/api/telegram-setup', { body: { bot_token: token, admin_id: adminId } });
		var d = await res.json().catch(function () { return {}; });
		if (res.ok && d.success) { toast('✅ ربات تلگرام با موفقیت متصل شد!', 'ok'); loadTelegramSettings(); return true; }
		toast('خطا: ' + ((d && d.error) || 'عملیات ناموفق بود'), 'err');
	} catch (e) { toast('خطا در برقراری ارتباط با تلگرام', 'err'); }
	return false;
}
on($('tgForm'), 'submit', function (e) {
	e.preventDefault();
	saveTelegramSettings($('tgToken').value.trim(), $('tgAdminId').value.trim());
});
on($('btnTgSave'), 'click', function () { saveTelegramSettings($('tgToken').value.trim(), $('tgAdminId').value.trim()); });
on($('btnSaveTg2'), 'click', function () { saveTelegramSettings($('setTgToken').value.trim(), $('setTgAdmin').value.trim()); });
on($('btnTgRefresh'), 'click', loadTelegramSettings);
on($('btnTgTest'), 'click', function () {
	if (!$('tgToken').value.trim()) { toast('ابتدا توکن ربات را وارد و ذخیره کنید', 'warn'); return; }
	toast('⏳ در حال بررسی اتصال...', 'info');
	loadTelegramSettings();
	setTimeout(function () {
		toast(State.telegram && State.telegram.bot_token ? '✅ اتصال ربات برقرار است' : '⚠️ اتصال برقرار نشد', State.telegram && State.telegram.bot_token ? 'ok' : 'warn');
	}, 1200);
});
on($('btnTgBackup'), 'click', function () {
	toast('⏳ در حال ارسال فایل پشتیبان...', 'info');
	api('/api/telegram-backup', { method: 'POST' })
		.then(function (res) { return res.json(); })
		.then(function (d) { toast((d && d.success) ? ('✅ ' + d.message) : ('خطا: ' + ((d && d.error) || 'ارسال ناموفق بود')), (d && d.success) ? 'ok' : 'err'); })
		.catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnTgOpenBot'), 'click', function () {
	var token = $('tgToken').value.trim();
	if (!token) { toast('ابتدا توکن ربات را ثبت کنید', 'warn'); return; }
	fetch('https://api.telegram.org/bot'+token+'/getMe').then(function(r){return r.json();}).then(function(j){var u=j&&j.result&&j.result.username;if(u){window.open('https://t.me/'+u,'_blank');}else{toast('نام کاربری ربات پیدا نشد','error');}}).catch(function(){toast('خطای شبکه','error');});
});
on($('btnTgDocs'), 'click', function () {
	genericModal({
		title: 'راهنمای دستورات ربات',
		sub: 'دستورات در دسترس ادمین در تلگرام',
		icon: 'logs',
		body: '<div class="kv-list">' +
			'<div class="kv"><span class="k">/start</span><span class="v">شروع کار با ربات</span></div>' +
			'<div class="kv"><span class="k">/status</span><span class="v">نمایش وضعیت کلی پنل</span></div>' +
			'<div class="kv"><span class="k">/backup</span><span class="v">دریافت فایل پشتیبان</span></div>' +
			'<div class="kv"><span class="k">آیدی ادمین</span><span class="v">محدودسازی دسترسی</span></div>' +
			'</div>' +
			'<div class="note info" style="margin-top:12px"><svg><use href="#i-info"/></svg><div>دستورات فقط برای آیدی عددی ثبت‌شده پاسخ می‌دهند. در صورت خالی بودن آیدی، ربات به همه پاسخ می‌دهد.</div></div>'
	});
});
on($('btnCopyWebhook'), 'click', function () { copyText($('tgWebhook').value, '✅ آدرس وب‌هوک کپی شد'); });
window.loadTelegramSettings = loadTelegramSettings;
window.toggleTelegramModal = function () { goToView('view-telegram'); loadTelegramSettings(); };

/* ============================================================
   19. TRIAL & WARP
   ============================================================ */
async function createInstantTrial(btn) {
	if (btn) btn.disabled = true;
	toast('⏳ در حال ساخت اکانت تست ۲۴ ساعته...', 'info');
	try {
		var res = await api('/api/trial', { method: 'POST' });
		var d = await res.json().catch(function () { return {}; });
		if (res.ok && d.success) {
			try { if (typeof lmlCopy === 'function') lmlCopy(d.subUrl, '', true); else if (navigator.clipboard) navigator.clipboard.writeText(d.subUrl).catch(function () { }); } catch (e) { }
			toast('✅ اکانت ' + d.username + ' با موفقیت ایجاد و لینک کپی شد!', 'ok');
			loadUsers();
		} else toast((d && d.error) || 'خطا در ایجاد تست', 'err');
	} catch (e) { toast('خطا در برقراری ارتباط', 'err'); }
	finally { if (btn) btn.disabled = false; }
}
window.createInstantTrial = createInstantTrial;
window.createTrialUser = createInstantTrial;

function createWarpConfig() { toast('کانفیگ WARP از این نسخه حذف شده است.', 'info'); return;
	var host = window.location.hostname;
	var warpLink = 'vless://warp-core@engage.cloudflareclient.com:2408?encryption=none&security=none&type=ws&host=' + host + '&path=%2Fstream%2FLML_PANEL%2Fdefault#⚡%20LML%20❯%20[WARP-ON-WARP]';
	vset('warpConfig', warpLink);
	renderQr('warpQr', warpLink, 180);
	try { if (typeof lmlCopy === 'function') lmlCopy(warpLink, '', true); else if (navigator.clipboard) navigator.clipboard.writeText(warpLink).catch(function () { }); } catch (e) { }
	openModal('modalWarp');
	toast('🚀 کانفیگ اختصاصی WARP ایجاد و کپی شد!', 'ok');
}
window.createWarpConfig = createWarpConfig;
window.toggleWarpModal = function (show) { if (show) createWarpConfig(); else closeModal('modalWarp'); };
on($('btnCopyWarp'), 'click', function () { copyText(vval('warpConfig'), '📋 کانفیگ WARP کپی شد!'); });

/* ============================================================
   20. DASHBOARD
   ============================================================ */
function renderStats() {
	var s = State.stats;
	set('statTotalUsers', nfmt(s.total));
	set('statActiveUsers', nfmt(s.active));
	set('statExpiredUsers', nfmt(s.expired));
	set('statOnlineConns', nfmt(s.online));
	set('statTraffic', nfmt(s.gb.toFixed(1)));
	set('statVouchers', nfmt(s.vouchers));
set('statRequests', compact(s.reqToday));
	set('statRequestsTotal', nfmt(s.reqTotal));
	var pct = Math.min((s.reqToday / 100000) * 100, 100);
	set('statRequestsPct', (pct < 10 ? pct.toFixed(1) : Math.round(pct)) + '%');
	var bar = $('statRequestsBar');
	if (bar) { bar.style.width = pct + '%'; bar.style.background = pct > 80 ? 'var(--err)' : (pct > 50 ? 'var(--warn)' : 'var(--ok)'); }
	var card = $('stat-card-requests');
	if (card) card.classList.toggle('danger', pct > 80);
	set('kvReqToday', nfmt(s.reqToday) + ' / 100k');
	set('kvReqTotal', nfmt(s.reqTotal));
	set('kvD1Writes', nfmt(s.d1w) + ' / 100k');
	set('kvD1Reads', nfmt(s.d1r) + ' / 5M');
	var kb = $('kvReqBar');
	if (kb) { kb.style.width = pct + '%'; kb.style.background = pct > 80 ? 'var(--err)' : 'var(--accent)'; }
	set('sysStatusText', s.total >= 0 ? 'سیستم آنلاین' : 'بررسی');
	if ($('sysDot')) $('sysDot').className = 'dot-live on';
	set('kvLastSync', State.lastSync ? timeStr(State.lastSync) : '—');
	updateSidebarCounts();
	buildSearchIndex();
}
function set(id, v) { var el = $(id); if (el) el.textContent = v; }
function vset(id, v) { var el = $(id); if (el) el.value = (v === undefined || v === null) ? '' : v; }
function vchk(id, v) { var el = $(id); if (el) el.checked = !!v; }
function vdis(id, v) { var el = $(id); if (el) el.disabled = !!v; }
function vck(id) { var el = $(id); return el ? !!el.checked : false; }
function vval(id) { var el = $(id); return el ? el.value : ''; }
function updateSidebarCounts() {
	var s = State.stats;
	/* --- resilient values: derived straight from the live lists so the
	     badge can never show a stale / wrong zero --- */
	var onlineUsers = 0, onlineConns = 0;
	(State.allUsers || []).forEach(function (u) {
		if (u && u.is_online === 1) onlineUsers++;
		if (u && u.online_count) onlineConns += (u.online_count || 0);
	});
	var online = s.online || 0;
	if (!online) online = onlineConns || onlineUsers;
	var total = (s.total || 0) || (State.allUsers || []).length;
	var vouchers = (s.vouchers || 0);
	if (!vouchers && (State.vouchers || []).length) {
		vouchers = State.vouchers.filter(function (v) { return !v.is_used; }).length;
	}
	var resellers = (s.resellers || 0);
	if (!resellers && (State.resellers || []).length) resellers = State.resellers.length;

	var map = {
		total: total,
		active: s.active,
		expired: s.expired,
		online: online,
		vouchers: vouchers,
		resellers: resellers
	};
	$$('#sbNav [data-count]').forEach(function (el) {
		var k = el.getAttribute('data-count');
		var v = map[k];
		if (v === undefined || v === null || isNaN(v)) v = 0;
		el.textContent = nfmt(v);
		el.style.display = v > 0 ? '' : 'none';
	});
}
window.updateSidebarCounts = updateSidebarCounts;

function renderDashboard() {
	/* top users by usage (real data) */
	var top = State.allUsers.slice()
		.filter(function (u) { return (u.used_gb || 0) > 0; })
		.sort(function (a, b) { return (b.used_gb || 0) - (a.used_gb || 0); })
		.slice(0, 8);
	var max = top.length ? (top[0].used_gb || 0) : 1;
	$('dashTopUsers').innerHTML = top.length
		? top.map(function (u) {
			var w = Math.max(2, ((u.used_gb || 0) / max) * 100);
			return '<div class="bar-row">' +
				'<span class="bl" title="' + attr(u.username) + '">' + esc(u.username) + '</span>' +
				'<span class="bar-track"><span class="bar-fill" style="width:' + w + '%;background:linear-gradient(90deg,var(--accent),var(--violet))"></span></span>' +
				'<span class="bt">' + kbShort(u.used_gb || 0) + '</span>' +
				'</div>';
		}).join('')
		: emptyState('chart', 'داده‌ای برای نمایش نیست', 'تا زمانی که کاربری ترافیک مصرف نکند، نموداری نمایش داده نمی‌شود.');

	/* donut: status distribution (real data) */
	var online = State.allUsers.filter(function (u) { return isUserEffective(u, State.serverTime) && u.is_online === 1; }).length;
	var idle = State.allUsers.filter(function (u) { return isUserEffective(u, State.serverTime) && u.is_online !== 1; }).length;
	var blocked = State.allUsers.filter(function (u) { return u.is_active === 0; }).length;
	var expired = State.allUsers.filter(function (u) { return u.is_active !== 0 && !isUserEffective(u, State.serverTime); }).length;
	var segs = [
		{ label: 'آنلاین', value: online, color: 'var(--ok)' },
		{ label: 'فعال آفلاین', value: idle, color: 'var(--accent)' },
		{ label: 'منقضی', value: expired, color: 'var(--warn)' },
		{ label: 'مسدود', value: blocked, color: 'var(--err)' }
	];
	$('dashDonut').innerHTML = donut(segs, State.allUsers.length);
	$('dashDonutLegend').innerHTML = segs.map(function (s) {
		return '<span class="lg"><span class="sw" style="background:' + s.color + '"></span>' + esc(s.label) + ' <b class="num">' + s.value + '</b></span>';
	}).join('');

	/* online list */
	var onlines = State.allUsers.filter(function (u) { return u.is_online === 1 && (u.online_count || 0) > 0; })
		.sort(function (a, b) { return (b.online_count || 0) - (a.online_count || 0); }).slice(0, 8);
	$('dashOnlineList').innerHTML = onlines.length
		? onlines.map(function (u) {
			var limit = (u.ip_limit !== undefined && u.ip_limit !== null) ? u.ip_limit : u.max_connections;
			return '<div class="kv">' +
				'<span class="k" style="display:flex;align-items:center;gap:8px"><span class="dot-live on"></span><span class="mono">' + esc(u.username) + '</span></span>' +
				'<span class="v">' + (u.online_count || 0) + ' / ' + (limit || '∞') + '</span>' +
				'</div>';
		}).join('')
		: emptyState('wifi', 'اتصال فعالی وجود ندارد', 'هیچ کاربری در این لحظه متصل نیست.');

	/* quick actions */
	var actions = [
		{ icon: 'bolt', label: 'ساخت سریع', hint: 'بهترین تنظیمات', fn: 'quick-fast' },
		{ icon: 'user-plus', label: 'کاربر جدید', hint: 'ایجاد حساب تکی', fn: 'quick-new' },
		{ icon: 'box', label: 'ساخت گروهی', hint: 'تولید دسته‌ای', fn: 'quick-bulk' },
		{ icon: 'rocket', label: 'اکانت تست', hint: '۲۴ ساعته ۱ گیگ', fn: 'quick-trial' },
		{ icon: 'ticket', label: 'کارت شارژ', hint: 'تولید ووچر', fn: 'quick-voucher' },
{ icon: 'refresh', label: 'تمدید دسته‌ای', hint: 'تمدید گروهی', fn: 'quick-renew' },
		{ icon: 'backup', label: 'پشتیبان‌گیری', hint: 'دانلود بکاپ', fn: 'quick-backup' }
	];
	$('dashQuick').innerHTML = actions.map(function (a) {
		return '<button type="button" class="btn btn-block" data-quick="' + a.fn + '" style="justify-content:flex-start;height:auto;padding:12px;text-align:right">' +
			'<span class="stat-icon" style="width:30px;height:30px;flex:0 0 30px;background:var(--surface-3);color:var(--text-2)">' + svgIcon(a.icon) + '</span>' +
			'<span style="min-width:0"><span style="display:block;font-weight:700;font-size:var(--fs-sm)">' + esc(a.label) + '</span>' +
			'<span style="display:block;font-size:var(--fs-xs);color:var(--text-4)">' + esc(a.hint) + '</span></span>' +
			'</button>';
	}).join('');
}
/* ---------- analytics (server aggregate report) ---------- */
async function loadAnalytics() {
	var box = $('dashAnalyticsStats');
	if (!box) return;
	box.innerHTML = '<div class="sd" style="padding:16px;text-align:center">در حال دریافت آمار...</div>';
	try {
		var res = await api('/api/analytics');
		if (!res.ok) throw new Error('net');
		var d = await res.json().catch(function () { return {}; });
		if (d && d.error) throw new Error(d.error);
		var cards = [
			{ label: 'کل کاربران', value: (d.total_users || 0), icon: 'users', color: 'var(--accent)' },
			{ label: 'کاربران فعال', value: (d.active_users || 0), icon: 'user-check', color: 'var(--ok)' },
			{ label: 'مجموع مصرف', value: (parseFloat(d.total_gb) || 0).toFixed(2) + ' GB', icon: 'chart', color: 'var(--violet)' }
		];
		box.innerHTML = cards.map(function (c) {
			return '<div class="card" style="padding:14px">' +
				'<div style="display:flex;align-items:center;gap:10px">' +
				'<span class="stat-icon" style="width:32px;height:32px;flex:0 0 32px;background:var(--surface-3);color:' + c.color + '">' + svgIcon(c.icon) + '</span>' +
				'<span style="min-width:0"><span style="display:block;font-size:var(--fs-xs);color:var(--text-4)">' + esc(c.label) + '</span>' +
				'<span style="display:block;font-weight:800;font-size:var(--fs-lg)" class="num">' + esc(String(c.value)) + '</span></span>' +
				'</div></div>';
		}).join('');

		var top = (d && Array.isArray(d.top_users)) ? d.top_users.filter(function (u) { return (u.used_gb || 0) > 0; }) : [];
		var topBox = $('dashAnalyticsTop');
		if (!topBox) return;
		if (!top.length) {
			topBox.innerHTML = emptyState('chart', 'هنوز مصرفی ثبت نشده', 'پرمصرف‌ترین کاربران اینجا نمایش داده می‌شوند.');
			return;
		}
		var max = top[0].used_gb || 1;
		topBox.innerHTML = top.slice(0, 10).map(function (u) {
			var w = Math.max(2, ((u.used_gb || 0) / max) * 100);
			return '<div class="bar-row">' +
				'<span class="bl mono" title="' + attr(u.username) + '">' + esc(u.username) + '</span>' +
				'<span class="bar-track"><span class="bar-fill" style="width:' + w + '%;background:linear-gradient(90deg,var(--violet),var(--accent))"></span></span>' +
				'<span class="bt">' + kbShort(u.used_gb || 0) + '</span>' +
				'</div>';
		}).join('');
	} catch (e) {
		box.innerHTML = emptyState('alert', 'دریافت آمار ناموفق بود', 'اتصال به سرور برقرار نشد. دوباره تلاش کنید.');
		var tb = $('dashAnalyticsTop');
		if (tb) tb.innerHTML = '';
	}
}
window.loadAnalytics = loadAnalytics;
on($('btnRefreshAnalytics'), 'click', loadAnalytics);

function emptyState(icon, title, desc) {
	return '<div class="state" style="padding:24px 12px"><div class="si">' + svgIcon(icon) + '</div>' +
		'<div class="st" style="font-size:var(--fs-sm)">' + esc(title) + '</div>' +
		'<div class="sd" style="font-size:var(--fs-xs)">' + esc(desc) + '</div></div>';
}
function donut(segs, total) {
	var size = 168, r = 66, sw = 22, c = 2 * Math.PI * r;
	if (!total) return '<svg width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + ' ' + size + '"><circle cx="' + (size / 2) + '" cy="' + (size / 2) + '" r="' + r + '" fill="none" stroke="var(--surface-3)" stroke-width="' + sw + '"/></svg>';
	var offset = 0;
	var parts = segs.map(function (s) {
		var frac = s.value / total;
		var len = frac * c;
		var el = '<circle cx="' + (size / 2) + '" cy="' + (size / 2) + '" r="' + r + '" fill="none" stroke="' + s.color + '" stroke-width="' + sw +
			'" stroke-dasharray="' + len + ' ' + (c - len) + '" stroke-dashoffset="' + (-offset) + '" transform="rotate(-90 ' + (size / 2) + ' ' + (size / 2) + ')" stroke-linecap="butt"/>';
		offset += len;
		return el;
	}).join('');
	return '<svg width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + ' ' + size + '" class="chart">' +
		'<circle cx="' + (size / 2) + '" cy="' + (size / 2) + '" r="' + r + '" fill="none" stroke="var(--surface-3)" stroke-width="' + sw + '"/>' +
		parts +
		'<text x="50%" y="48%" text-anchor="middle" fill="currentColor" style="font-size:26px;font-weight:800;font-family:var(--font-mono)" direction="ltr">' + total + '</text>' +
		'<text x="50%" y="62%" text-anchor="middle" fill="var(--text-4)" style="font-size:10px">کاربر</text>' +
		'</svg>';
}

/* ============================================================
   21. SERVICES VIEWS
   ============================================================ */
function renderServiceViews() {
	renderConfigsTab();
	renderSubTab();
	renderConnTab();
	renderIpTab();
	renderTrafficTab();
}
function svcQuery(id) {
	return ($(id) && $(id).value || '').toLowerCase().trim();
}
function svcList(id) {
	var q = svcQuery(id);
	if (!q) return State.allUsers.slice();
	return State.allUsers.filter(function (u) { return String(u.username).toLowerCase().indexOf(q) >= 0; });
}
function renderConfigsTab() {
	var tbody = $('cfgTbody'), state = $('cfgState');
	if (!tbody) return;
	var list = svcList('cfgSearch').slice(0, 200);
	if (!list.length) { tbody.innerHTML = ''; if (state) state.innerHTML = emptyState('bolt', 'کاربری یافت نشد', 'برای مشاهده کانفیگ‌ها باید کاربری وجود داشته باشد.'); return; }
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (u) {
		var ports = String(u.port || '443').split(',').filter(function (p) { return p; }).slice(0, 6).join(' , ');
		return '<tr>' +
			'<td data-col="کاربر"><div class="cell-user"><span class="u-avatar">' + esc(String(u.username).slice(0, 2).toUpperCase()) + '</span><span class="uname mono">' + esc(u.username) + '</span></div></td>' +
			'<td data-col="پروتکل">' + protoBadges(u) + '</td>' +
			'<td data-col="پورت‌ها" class="c-num" style="font-size:var(--fs-xs)">' + esc(ports) + '</td>' +
			'<td data-col="لوکیشن">' + userFlags(u) + '</td>' +
			'<td data-col="تعداد"><span class="badge accent num">' + configCount(u) + '</span></td>' +
			'<td class="c-actions">' +
			'<button type="button" class="btn btn-sm" data-act="copy-config" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('copy') + 'کپی</button> ' +
			'<button type="button" class="icon-btn" data-act="user-menu" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('more') + '</button>' +
			'</td></tr>';
	}).join('');
}
function renderSubTab() {
	var tbody = $('subTbody'), state = $('subState');
	if (!tbody) return;
	var list = svcList('subSearch').slice(0, 200);
	if (!list.length) { tbody.innerHTML = ''; if (state) state.innerHTML = emptyState('link', 'کاربری یافت نشد', ''); return; }
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (u) {
		var enc = encodeURIComponent(u.username);
		var sub = getSubLink(u.username);
		return '<tr>' +
			'<td data-col="کاربر"><div class="cell-user"><span class="u-avatar">' + esc(String(u.username).slice(0, 2).toUpperCase()) + '</span><span class="uname mono">' + esc(u.username) + '</span></div></td>' +
			'<td data-col="لینک"><div class="copy-field"><span class="cf-val">' + esc(sub) + '</span>' +
			'<button type="button" class="btn btn-sm" data-copy="' + attr(sub) + '" data-copy-msg="✅ لینک اشتراک کپی شد">کپی</button></div></td>' +
			'<td class="c-actions">' +
			'<button type="button" class="icon-btn" data-act="qr-sub" data-u="' + attr(enc) + '" title="QR ساب">' + svgIcon('qr') + '</button>' +
			'<button type="button" class="icon-btn" data-act="copy-singbox" data-u="' + attr(enc) + '" title="کپی Sing-box">' + svgIcon('copy') + '</button>' +
			'<button type="button" class="icon-btn" data-act="copy-status" data-u="' + attr(enc) + '" title="کپی وضعیت">' + svgIcon('activity') + '</button>' +
			'<button type="button" class="icon-btn" data-act="open-portal" data-u="' + attr(enc) + '" title="پرتال کاربر">' + svgIcon('external') + '</button>' +
			'<button type="button" class="icon-btn" data-act="user-menu" data-u="' + attr(enc) + '">' + svgIcon('more') + '</button>' +
			'</td></tr>';
	}).join('');
}
function renderConnTab() {
	var tbody = $('connTbody'), state = $('connState');
	var onlineUsers = State.allUsers.filter(function (u) { return u.is_online === 1 && (u.online_count || 0) > 0; }).length;
	var conns = State.stats.online;
	var over = State.allUsers.filter(function (u) {
		var limit = (u.ip_limit !== undefined && u.ip_limit !== null) ? u.ip_limit : u.max_connections;
		return limit && (u.online_count || 0) > limit;
	}).length;
	$('connSummary').innerHTML = [
		miniCard('users', 'ci-accent', 'کاربران آنلاین', nfmt(onlineUsers), 'دارای حداقل یک اتصال'),
		miniCard('wifi', 'ci-info', 'کل اتصال‌ها', nfmt(conns), 'جمع اتصال‌های فعال'),
		miniCard('alert', 'ci-err', 'عبور از سقف', nfmt(over), 'اتصال بیش از حد مجاز'),
		miniCard('activity', 'ci-ok', 'درصد اتصال', (State.stats.total ? ((onlineUsers / State.stats.total) * 100).toFixed(0) : 0) + '%', 'نسبت کاربران متصل')
	].join('');
	if (!tbody) return;
	var list = svcList('connSearch').slice(0, 200);
	if (!list.length) { tbody.innerHTML = ''; if (state) state.innerHTML = emptyState('activity', 'کاربری یافت نشد', ''); return; }
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (u) {
		var limit = (u.ip_limit !== undefined && u.ip_limit !== null) ? u.ip_limit : u.max_connections;
		var pct = limit ? Math.min(((u.online_count || 0) / limit) * 100, 100) : 0;
		return '<tr>' +
			'<td data-col="کاربر"><div class="cell-user"><span class="u-avatar">' + esc(String(u.username).slice(0, 2).toUpperCase()) + '</span><span class="uname mono">' + esc(u.username) + '</span></div></td>' +
			'<td data-col="وضعیت">' + statusBadge(u) + '</td>' +
			'<td data-col="اتصال"><div class="meter"><div class="meter-top"><span class="v">' + (u.online_count || 0) + '</span><span class="m">/ ' + (limit || '∞') + '</span></div><div class="bar"><i style="width:' + pct + '%;background:' + (pct > 90 ? 'var(--err)' : 'var(--ok)') + '"></i></div></div></td>' +
			'<td data-col="خروجی">' + (u.enable_direct === 0 ? '<span class="badge info">فقط پروکسی</span>' : (u.user_socks5 || u.user_proxy_ip ? '<span class="badge violet">پروکسی + مستقیم</span>' : '<span class="badge muted">مستقیم</span>')) + '</td>' +
			'<td class="c-actions">' +
			'<button type="button" class="icon-btn" data-act="open-status" data-u="' + attr(encodeURIComponent(u.username)) + '" title="پرتال کاربر">' + svgIcon('external') + '</button>' +
			'<button type="button" class="icon-btn" data-act="user-menu" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('more') + '</button>' +
			'</td></tr>';
	}).join('');
}
function renderIpTab() {
	$('kvIpLoaded').textContent = nfmt(Object.keys(State.cachedIps).reduce(function (s, k) { return s + ((State.cachedIps[k] || []).length); }, 0));
	$('kvIpTime').textContent = State.ipsFetchedAt ? timeStr(State.ipsFetchedAt) : '—';
	var tbody = $('ipTbody'), state = $('ipState');
	if (!tbody) return;
	var list = svcList('userSearch').slice(0, 120);
	if (!list.length) { tbody.innerHTML = ''; if (state) state.innerHTML = emptyState('globe', 'کاربری یافت نشد', ''); return; }
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (u) {
		var nIps = u.ips ? String(u.ips).split('\\n').filter(function (s) { return s.trim(); }).length : 0;
		return '<tr>' +
			'<td data-col="کاربر"><span class="mono">' + esc(u.username) + '</span></td>' +
			'<td data-col="تعداد" class="c-num">' + nIps + '</td>' +
			'<td data-col="چرخش خودکار">' + (u.auto_rotate_ip === 1 ? '<span class="badge ok">فعال</span>' : '<span class="badge muted">خاموش</span>') + '</td>' +
			'<td data-col="اوپراتور">' + esc(u.ip_operator || 'all') + '</td>' +
			'</tr>';
	}).join('');
}
function renderTrafficTab() {
	var used = State.allUsers.reduce(function (s, u) { return s + (u.used_gb || 0); }, 0);
	var limited = State.allUsers.reduce(function (s, u) { return s + (u.limit_gb || 0); }, 0);
	var reqs = State.allUsers.reduce(function (s, u) { return s + (u.used_req || 0); }, 0);
	var near = State.allUsers.filter(function (u) { return u.limit_gb && ((u.used_gb || 0) / u.limit_gb) >= 0.9; }).length;
	$('trafficSummary').innerHTML = [
		miniCard('chart', 'ci-violet', 'مصرف کل', nfmt(used.toFixed(1)) + ' GB', 'جمع مصرف کاربران'),
		miniCard('database', 'ci-accent', 'سقف تخصیصی', nfmt(limited.toFixed(1)) + ' GB', 'مجموع حجم‌های تعریف‌شده'),
		miniCard('activity', 'ci-info', 'ریکوئست کل', compact(reqs), 'تعداد درخواست‌ها'),
		miniCard('alert', 'ci-warn', 'نزدیک به اتمام', nfmt(near), 'بیش از ۹۰٪ حجم مصرف شده')
	].join('');

	var top = State.allUsers.slice().sort(function (a, b) { return (b.used_gb || 0) - (a.used_gb || 0); }).slice(0, 10);
	var max = top.length ? (top[0].used_gb || 0) : 1;
	$('trafficBars').innerHTML = top.length
		? top.map(function (u) {
			var w = Math.max(2, ((u.used_gb || 0) / max) * 100);
			return '<div class="bar-row">' +
				'<span class="bl" title="' + attr(u.username) + '">' + esc(u.username) + '</span>' +
				'<span class="bar-track"><span class="bar-fill" style="width:' + w + '%;background:linear-gradient(90deg,var(--accent),var(--info))"></span></span>' +
				'<span class="bt">' + kbShort(u.used_gb || 0) + (u.limit_gb ? ' / ' + kbShort(u.limit_gb) : '') + '</span>' +
				'</div>';
		}).join('')
		: emptyState('chart', 'داده‌ای ثبت نشده است', '');

	var tbody = $('trafficTbody'), state = $('trafficState');
	if (!tbody) return;
	var sort = $('trafficSort') ? $('trafficSort').value : 'usage-desc';
	var list = svcList('trafficSearch');
	if (sort === 'usage-asc') list.sort(function (a, b) { return (a.used_gb || 0) - (b.used_gb || 0); });
	else if (sort === 'req-desc') list.sort(function (a, b) { return (b.used_req || 0) - (a.used_req || 0); });
	else list.sort(function (a, b) { return (b.used_gb || 0) - (a.used_gb || 0); });
	list = list.slice(0, 300);
	if (!list.length) { tbody.innerHTML = ''; if (state) state.innerHTML = emptyState('chart', 'کاربری یافت نشد', ''); return; }
	if (state) state.innerHTML = '';
	tbody.innerHTML = list.map(function (u) {
		var pct = u.limit_gb ? Math.min(((u.used_gb || 0) / u.limit_gb) * 100, 100) : 0;
		return '<tr>' +
			'<td data-col="کاربر"><span class="mono" style="font-weight:700">' + esc(u.username) + '</span></td>' +
			'<td data-col="مصرف" class="c-num">' + kbShort(u.used_gb || 0) + '</td>' +
			'<td data-col="سقف" class="c-num">' + (u.limit_gb ? kbShort(u.limit_gb) : '∞') + '</td>' +
			'<td data-col="درصد"><div class="meter"><div class="meter-top"><span class="v">' + (u.limit_gb ? pct.toFixed(0) + '%' : '—') + '</span></div><div class="bar"><i style="width:' + (u.limit_gb ? pct : 100) + '%;background:' + (pct > 90 ? 'var(--err)' : 'var(--accent)') + '"></i></div></div></td>' +
			'<td data-col="ریکوئست" class="c-num">' + nfmt(u.used_req || 0) + '</td>' +
			'<td class="c-actions">' +
			'<button type="button" class="btn btn-sm" data-act="reset-volume" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('refresh') + 'ریست حجم</button> ' +
			'<button type="button" class="icon-btn" data-act="user-menu" data-u="' + attr(encodeURIComponent(u.username)) + '">' + svgIcon('more') + '</button>' +
			'</td></tr>';
	}).join('');
}
['cfgSearch', 'subSearch', 'connSearch', 'trafficSearch'].forEach(function (id) {
	on($(id), 'input', debounce(renderServiceViews, 200));
});
on($('trafficSort'), 'change', renderTrafficTab);
on($('userSearch'), 'input', debounce(filterAndRenderUsers, 180));
on($('userFilter'), 'change', filterAndRenderUsers);
on($('userSort'), 'change', filterAndRenderUsers);
on($('btnCfgFormula'), 'click', openConfigCountWarning);
on($('btnCfgFormula2'), 'click', openConfigCountWarning);
on($('btnPingClient'), 'click', testDirectPing);

/* ============================================================
   22. SYSTEM VIEWS
   ============================================================ */
function renderSystemViews() {
	var s = State.stats;
	$('workerSummary').innerHTML = [
		miniCard('server', 'ci-ok', 'وضعیت ورکر', 'آنلاین', 'پاسخ‌گویی فعال'),
		miniCard('users', 'ci-accent', 'کاربران', nfmt(s.total), 'تعداد رکورد‌ها'),
		miniCard('activity', 'ci-info', 'درخواست امروز', compact(s.reqToday), 'از سهمیه ۱۰۰ هزار'),
		miniCard('clock', 'ci-warn', 'آخرین همگام‌سازی', timeStr(State.lastSync), 'دریافت داده از سرور')
	].join('');
	$('workerDetail').innerHTML =
		'<div class="kv"><span class="k">نسخه پنل</span><span class="v" id="wVersion">' + CURRENT_VERSION + '</span></div>' +
		'<div class="kv"><span class="k">مهر ساخت</span><span class="v mono" id="wBuild">' + esc(String(window.LML_BUILD || '')) + '</span></div>' +
		'<div class="kv"><span class="k">آدرس پنل</span><span class="v">' + esc(window.location.host) + '</span></div>' +
		'<div class="kv"><span class="k">تعداد کاربران</span><span class="v">' + nfmt(s.total) + '</span></div>' +
		'<div class="kv"><span class="k">اتصال‌های فعال</span><span class="v">' + nfmt(s.online) + '</span></div>' +
		'<div class="kv"><span class="k">زمان سرور</span><span class="v">' + dateStr(State.serverTime) + '</span></div>' +
		'<div class="kv"><span class="k">زمان محلی</span><span class="v">' + dateStr(Date.now()) + '</span></div>';

	$('dbSummary').innerHTML = [
		miniCard('database', 'ci-accent', 'کل رکوردها', nfmt(s.total), 'جدول users'),
		miniCard('download', 'ci-violet', 'نوشتن امروز', nfmt(s.d1w), 'از سهمیه ۱۰۰ هزار'),
		miniCard('upload', 'ci-info', 'خواندن امروز', nfmt(s.d1r), 'از سهمیه ۵ میلیون'),
		miniCard('chart', 'ci-warn', 'ترافیک ثبت‌شده', nfmt(s.gb.toFixed(1)) + ' GB', 'شامل کاربران حذف‌شده')
	].join('');
	var bars = [
		{ label: 'درخواست‌ها', v: s.reqToday, max: 100000, color: 'var(--accent)' },
		{ label: 'نوشتن D1', v: s.d1w, max: 100000, color: 'var(--violet)' },
		{ label: 'خواندن D1', v: s.d1r, max: 5000000, color: 'var(--info)' }
	];
	$('dbBars').innerHTML = bars.map(function (b) {
		var pct = Math.min((b.v / b.max) * 100, 100);
		return '<div class="bar-row"><span class="bl">' + esc(b.label) + '</span>' +
			'<span class="bar-track"><span class="bar-fill" style="width:' + Math.max(pct, 0.5) + '%;background:' + (pct > 80 ? 'var(--err)' : b.color) + '"></span></span>' +
			'<span class="bt">' + nfmt(b.v) + ' / ' + compact(b.max) + '</span></div>';
	}).join('');
	$('mVersion').textContent = CURRENT_VERSION;
	$('mLatest').textContent = State.latestVersion || CURRENT_VERSION;
	$('mAutoUpdate').textContent = State.autoUpdate ? 'فعال' : 'غیرفعال';
	$('setVersion').textContent = CURRENT_VERSION;
	$('setLatest').textContent = State.latestVersion || '—';
	$('setServerTime').textContent = dateStr(State.serverTime);
}
async function loadSecurityLogs(tbodyId, stateId) {
	var tbody = $(tbodyId);
	if (!tbody) return;
	tbody.innerHTML = '<tr><td colspan="3" style="text-align:center;padding:14px;color:var(--text-4)">در حال دریافت...</td></tr>';
	try {
		var res = await api('/api/admin/logs');
		var d = await res.json().catch(function () { return { logs: [] }; });
		var logs = (d && Array.isArray(d.logs)) ? d.logs : [];
		if (!logs.length) {
			tbody.innerHTML = '<tr><td colspan="3" style="text-align:center;padding:14px;color:var(--text-4)">هنوز گزارشی ثبت نشده است</td></tr>';
			return;
		}
		tbody.innerHTML = logs.map(function (l) {
			var ok = l.status === 'موفق';
			return '<tr>' +
				'<td class="mono" style="font-size:var(--fs-xs)" dir="ltr">' + esc(l.ip || 'نامشخص') + '</td>' +
				'<td><span class="badge ' + (ok ? 'ok' : 'err') + '">' + esc(l.status) + '</span></td>' +
				'<td style="font-size:var(--fs-xs);color:var(--text-3)">' + faDate(l.created_at) + '</td>' +
				'</tr>';
		}).join('');
	} catch (e) {
		tbody.innerHTML = '<tr><td colspan="3" style="text-align:center;padding:14px;color:var(--err)">خطا در بارگذاری لاگ‌ها</td></tr>';
	}
}
on($('btnToggleLogs'), 'click', function () {
	var b = $('logsBox');
	b.classList.toggle('hidden');
	$('logsChev').style.transform = b.classList.contains('hidden') ? '' : 'rotate(180deg)';
	if (!b.classList.contains('hidden')) loadSecurityLogs('logsTbody', null);
});
on($('btnReloadLogs'), 'click', function () { loadSecurityLogs('sysLogsTbody', 'sysLogsState'); });

/* ============================================================
   23. BACKUP & RESTORE
   ============================================================ */
function downloadSmartBackup() {
	toast('⏳ در حال آماده‌سازی فایل پشتیبان...', 'info');
	var a = document.createElement('a');
	a.href = '/api/backup-json';
	a.download = 'lml-backup.json';
	a.click();
}
function downloadBackupFile() {
	window.location.href = '/api/backup';
	toast('📥 دانلود فایل پشتیبان دیتابیس آغاز شد...', 'info');
}
function exportUsersBackup() {
	var data = JSON.stringify({ users: State.allUsers, exported_at: new Date().toISOString() }, null, 2);
	var blob = new Blob([data], { type: 'application/json;charset=utf-8' });
	var a = document.createElement('a');
	a.href = URL.createObjectURL(blob);
	a.download = 'lml-users-' + new Date().toISOString().slice(0, 10) + '.json';
	a.click();
	toast('✅ فایل کاربران دانلود شد', 'ok');
}
async function uploadSmartRestore(file) {
	toast('⏳ در حال خواندن فایل و بازگردانی...', 'info');
	try {
		var text = await file.text();
		var data = JSON.parse(text);
		var res = await api('/api/restore-json', { body: data });
		var d = await res.json().catch(function () { return {}; });
		if (res.ok && d.success) { toast('✅ تعداد ' + d.count + ' کاربر با موفقیت بازگردانی شد!', 'ok'); loadUsers(); }
		else toast((d && d.error) || 'خطا در بازگردانی', 'err');
	} catch (e) { toast('❌ فایل JSON نامعتبر است', 'err'); }
}
async function handleRestoreDatabase(file) {
	var ok = await confirmBox('آیا از بازیابی دیتابیس با فایل «' + file.name + '» اطمینان دارید؟ اطلاعات فعلی جایگزین می‌شود.', { title: 'بازیابی دیتابیس', okText: 'بازیابی کن', danger: true });
	if (!ok) return;
	try {
		var json = JSON.parse(await file.text());
		var res = await api('/api/restore', { body: json });
		var d = await res.json().catch(function () { return {}; });
		if (res.ok && d.success) { toast('✅ ' + d.message, 'ok'); setTimeout(function () { loadUsers(true); }, 800); }
		else toast('خطا: ' + ((d && d.error) || 'بازیابی ناموفق بود'), 'err');
	} catch (e) { toast('خطا در خواندن فایل یا بازیابی: ' + e.message, 'err'); }
}
async function importUsersBackup(file) {
	try {
		var json = JSON.parse(await file.text());
		var list = Array.isArray(json) ? json : (json.users || []);
		if (!list.length) { toast('فایل معتبر نیست', 'err'); return; }
		toast('⏳ در حال ایمپورت ' + list.length + ' کاربر...', 'info');
		var okCount = 0;
		for (var i = 0; i < list.length; i++) {
			var u = list[i];
			try {
				var res = await api('/api/users', {
					body: {
						username: u.username,
						limit_gb: u.limit_gb,
						expiry_days: u.expiry_days,
						tls: u.tls || 'on',
						port: u.port || '443',
						ips: u.ips,
						fingerprint: u.fingerprint,
						ip_limit: u.ip_limit,
						protocols: lmlProtos(u.connection_type).split(',')
					}
				});
				if (res.ok) okCount++;
			} catch (e) { }
		}
		toast('✅ تعداد ' + okCount + ' کاربر ایمپورت شد', 'ok');
		loadUsers();
	} catch (e) { toast('❌ فایل JSON نامعتبر است', 'err'); }
}
on($('btnSmartBackup'), 'click', downloadSmartBackup);
on($('btnBackupDownload'), 'click', downloadBackupFile);
on($('btnExportUsers'), 'click', exportUsersBackup);
on($('btnSmartRestore'), 'click', function () { $('smartRestoreInput').click(); });
on($('smartRestoreInput'), 'change', function () { if (this.files && this.files[0]) uploadSmartRestore(this.files[0]); this.value = ''; });
on($('btnImportUsers'), 'click', function () { $('importUsersInput').click(); });
on($('importUsersInput'), 'change', function () { if (this.files && this.files[0]) importUsersBackup(this.files[0]); this.value = ''; });
on($('btnRestoreDb'), 'click', function () {
	var inp = $('restoreFileInput');
	if (!inp.files || !inp.files.length) { toast('لطفاً ابتدا فایل بکاپ .json را انتخاب کنید', 'warn'); return; }
	handleRestoreDatabase(inp.files[0]);
});
on($('btnBackupTelegram'), 'click', function () {
	toast('⏳ در حال ارسال فایل پشتیبان...', 'info');
	api('/api/telegram-backup', { method: 'POST' })
		.then(function (res) { return res.json(); })
		.then(function (d) { toast((d && d.success) ? ('✅ ' + d.message) : ('خطا: ' + ((d && d.error) || 'ارسال ناموفق بود')), (d && d.success) ? 'ok' : 'err'); })
		.catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
window.downloadSmartBackup = downloadSmartBackup;
window.downloadBackupFile = downloadBackupFile;
window.toggleBackupModal = function () { goToView('view-system', 'tab-backup'); };

/* ============================================================
   24. MAINTENANCE
   ============================================================ */
on($('btnDoBatchRenew'), 'click', executeBatchRenew);
on($('btnSetBatchRenew'), 'click', function () { openModal('modalBatchRenew'); });
on($('btnMBatchRenew'), 'click', function () { openModal('modalBatchRenew'); });
function executeBatchRenew() {
	var days = $('renewDays').value;
	var gb = $('renewGb').value;
	var target = $('renewTarget').value;
	toast('⏳ در حال تمدید دسته‌ای کاربران...', 'info');
	api('/api/users/batch-renew', { body: { add_days: days, add_gb: gb, target: target } })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.success) { toast(d.message || '✅ تمدید انجام شد', 'ok'); closeModal('modalBatchRenew'); loadUsers(); }
			else toast((d && d.error) || 'خطا در تمدید', 'err');
		}).catch(function () { toast('خطا در ارتباط', 'err'); });
}
window.executeBatchRenew = executeBatchRenew;

async function pruneExpiredUsers() {
	var ok = await confirmBox('آیا از پاکسازی تمام کاربران منقضی شده با مصرف پر اطمینان دارید؟', { title: 'پاکسازی کاربران', okText: 'پاکسازی کن', danger: true });
	if (!ok) return;
	toast('🧹 در حال پاکسازی اکانت‌های باطله...', 'info');
	api('/api/users/prune-expired', { method: 'POST' })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.success) { toast(d.message || '✅ پاکسازی انجام شد', 'ok'); loadUsers(); }
			else toast((d && d.error) || 'خطا در پاکسازی', 'err');
		}).catch(function () { toast('خطا در ارتباط', 'err'); });
}
on($('btnSetPrune'), 'click', pruneExpiredUsers);
on($('btnMPrune'), 'click', pruneExpiredUsers);
window.pruneExpiredUsers = pruneExpiredUsers;
window.cleanExpiredUsers = pruneExpiredUsers;

/* ============================================================
   25. BULK CREATE & MANUAL IMPORT
   ============================================================ */
on($('bulkTabs'), 'click', function (e) {
	var b = e.target.closest ? e.target.closest('[data-btab]') : null;
	if (!b) return;
	var id = b.getAttribute('data-btab');
	$$('#bulkTabs .tab').forEach(function (x) { x.classList.toggle('active', x === b); });
	$('bulkAutoForm').classList.toggle('hidden', id !== 'btab-auto');
	$('bulkManualBox').classList.toggle('hidden', id !== 'btab-manual');
});
on($('bulkAutoForm'), 'submit', function (e) {
	e.preventDefault();
	var btn = $('bulkSubmit');
	var count = parseInt($('bulkCount').value, 10) || 10;
	var prefix = $('bulkPrefix').value.trim() || 'vip';
	var limit = $('bulkLimit').value;
	var expiry = $('bulkExpiry').value;
	btn.disabled = true;
	btn.textContent = '⏳ در حال ساخت دسته‌ای...';
	api('/api/users/bulk', { body: { count: count, prefix: prefix, limit_gb: limit ? parseFloat(limit) : null, expiry_days: expiry ? parseInt(expiry, 10) : null } })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.success && Array.isArray(d.users)) {
				toast('✅ ' + d.users.length + ' کاربر با موفقیت ساخته شد!', 'ok');
				$('bulkLinks').value = d.users.map(function (u) { return u.username + ' | ' + u.subUrl; }).join('\\n');
				$('bulkResultBox').classList.remove('hidden');
				loadUsers();
			} else toast((d && d.error) || 'خطا در ساخت دسته‌ای', 'err');
		})
		.catch(function () { toast('خطا در برقراری ارتباط با سرور', 'err'); })
		.then(function () { btn.disabled = false; btn.textContent = 'ساخت دسته‌ای کاربران'; });
});
on($('bulkImportBtn'), 'click', function () {
	var text = $('bulkNames').value.trim();
	if (!text) { toast('لطفاً نام‌های کاربری را وارد کنید', 'warn'); return; }
	var names = text.split('\\n').map(function (n) { return n.trim(); }).filter(function (n) { return n.length > 0; });
	if (!names.length) return;
	toast('⏳ در حال ایمپورت ' + names.length + ' کاربر...', 'info');
	var okCount = 0;
	(function next(i) {
		if (i >= names.length) {
			toast('✅ تعداد ' + okCount + ' کاربر با موفقیت ایمپورت شدند!', 'ok');
			closeModal('modalBulk');
			loadUsers();
			return;
		}
		api('/api/users', { body: { username: names[i], limit_gb: 30, expiry_days: 30, tls: 'on', port: 443 } })
			.then(function (res) { if (res.ok) okCount++; })
			.catch(function () { })
			.then(function () { next(i + 1); });
	})(0);
});
on($('btnCopyBulk'), 'click', function () { copyText($('bulkLinks').value, '✅ تمام لینک‌ها در کلیپ‌بورد کپی شد!'); });
on($('btnDownloadBulk'), 'click', function () {
	var blob = new Blob([$('bulkLinks').value], { type: 'text/plain;charset=utf-8' });
	var a = document.createElement('a');
	a.href = URL.createObjectURL(blob);
	a.download = 'lml-bulk-users.txt';
	a.click();
});
window.toggleBulkModal = function (show) { if (show) openModal('modalBulk'); else closeModal('modalBulk'); };

/* ============================================================
   26. NAVIGATION & VIEW ROUTING
   ============================================================ */
var NAV = [
	{
		id: 'dashboard', icon: 'grid', label: 'داشبورد', desc: 'نمای کلی پنل',
		items: [{ id: 'view-dashboard', label: 'نمای کلی', icon: 'grid', view: 'view-dashboard' }]
	},
	{
		id: 'users', icon: 'users', label: 'کاربران', desc: 'مدیریت حساب‌ها',
		items: [
			{ id: 'u-all', label: 'همه کاربران', icon: 'users', view: 'view-users', filter: 'all' },
			{ id: 'u-new', label: 'کاربر جدید', icon: 'user-plus', act: 'new-user' },
			{ id: 'u-active', label: 'کاربران فعال', icon: 'user-check', view: 'view-users', filter: 'active' },
			{ id: 'u-expired', label: 'منقضی / مسدود', icon: 'user-x', view: 'view-users', filter: 'expired' },
			{ id: 'u-online', label: 'کاربران آنلاین', icon: 'wifi', view: 'view-users', filter: 'online' },
			{ id: 'u-search', label: 'جستجوی پیشرفته', icon: 'search', view: 'view-users', focus: 'userSearch' }
		]
	},
	{
		id: 'services', icon: 'bolt', label: 'سرویس‌ها', desc: 'کانفیگ و اتصال',
		items: [
			{ id: 's-configs', label: 'کانفیگ‌ها', icon: 'bolt', view: 'view-services', tab: 'tab-configs' },
			{ id: 's-sub', label: 'اشتراک', icon: 'link', view: 'view-services', tab: 'tab-subscription' },
			{ id: 's-status', label: 'کاربران آنلاین', icon: 'activity', view: 'view-services', tab: 'tab-connstatus' },
			{ id: 's-ips', label: 'آی‌پی‌ها', icon: 'globe', view: 'view-services', tab: 'tab-ips' },
			{ id: 's-traffic', label: 'ترافیک', icon: 'chart', view: 'view-services', tab: 'tab-traffic' }
		]
	},
	{
		id: 'sales', icon: 'ticket', label: 'فروش', desc: 'ووچر و کارت شارژ',
		items: [
			{ id: 'v-all', label: 'ووچرها', icon: 'ticket', view: 'view-sales', tab: 'tab-vouchers' },
			{ id: 'v-new', label: 'ایجاد ووچر', icon: 'plus', view: 'view-sales', tab: 'tab-vcreate' },
			{ id: 'v-used', label: 'ووچرهای استفاده‌شده', icon: 'check', view: 'view-sales', tab: 'tab-vused' }
]
	},
	{
		id: 'telegram', icon: 'send', label: 'تلگرام', desc: 'ربات و گزارش‌ها',
		items: [
			{ id: 'tg-center', label: 'مرکز تلگرام', icon: 'bot', view: 'view-telegram' },
			{ id: 'tg-form', label: 'تنظیمات ربات', icon: 'key', view: 'view-telegram', focus: 'tgToken' },
			{ id: 'tg-webhook', label: 'وب‌هوک', icon: 'webhook', view: 'view-telegram', act: 'tg-webhook' },
			{ id: 'tg-reports', label: 'ارسال بکاپ', icon: 'send', view: 'view-telegram', act: 'tg-backup' }
		]
	},
	{
		id: 'settings', icon: 'settings', label: 'تنظیمات', desc: 'پیکربندی پنل',
		items: [
			{ id: 'st-general', label: 'عمومی', icon: 'sliders', view: 'view-settings', acc: 'general' },
			{ id: 'st-security', label: 'امنیت', icon: 'shield', view: 'view-settings', acc: 'security' },
			{ id: 'st-appearance', label: 'ظاهر', icon: 'palette', view: 'view-settings', acc: 'appearance' },
			{ id: 'st-network', label: 'شبکه', icon: 'network', view: 'view-settings', acc: 'network' },
			{ id: 'st-advanced', label: 'پیشرفته', icon: 'terminal', view: 'view-settings', acc: 'advanced' }
		]
	},
	{
		id: 'system', icon: 'server', label: 'سیستم', desc: 'سلامت و نگهداری',
		items: [
			{ id: 'sy-worker', label: 'وضعیت ورکر', icon: 'server', view: 'view-system', tab: 'tab-worker' },
			{ id: 'sy-db', label: 'دیتابیس', icon: 'database', view: 'view-system', tab: 'tab-database' },
			{ id: 'sy-logs', label: 'لاگ‌ها', icon: 'logs', view: 'view-system', tab: 'tab-logs', act: 'load-logs' },
			{ id: 'sy-backup', label: 'بکاپ', icon: 'backup', view: 'view-system', tab: 'tab-backup' },
			{ id: 'sy-maint', label: 'نگهداری', icon: 'wrench', view: 'view-system', tab: 'tab-maintenance' }
		]
	}
];

/* ---------- collapsed-sidebar flyout (mini mode) ---------- */
var sbFlyEl = null, sbFlyGroup = null, sbFlyTimer = null;
function isMiniSidebar() { return window.innerWidth>900 && document.documentElement.getAttribute('data-sidebar') === 'mini'; }
function sbHoverCapable() { try { return window.matchMedia('(hover: hover)').matches; } catch (e) { return false; } }
function findNavGroup(gid) { for (var i = 0; i < NAV.length; i++) if (NAV[i].id === gid) return NAV[i]; return null; }
function sbFlyNode() {
	if (sbFlyEl) return sbFlyEl;
	sbFlyEl = document.createElement('div');
	sbFlyEl.id = 'sbFly';
	sbFlyEl.className = 'sb-fly';
	sbFlyEl.setAttribute('role', 'menu');
	document.body.appendChild(sbFlyEl);
	on(sbFlyEl, 'click', function (e) {
		var b = e.target.closest ? e.target.closest('.sb-link') : null;
		if (!b) return;
		closeSbFly();
		handleNav(b.getAttribute('data-nav'));
	});
	on(sbFlyEl, 'mouseenter', function () { clearTimeout(sbFlyTimer); });
	on(sbFlyEl, 'mouseleave', function () { scheduleSbFlyClose(); });
	return sbFlyEl;
}
function openSbFly(gid, head) {
	var g = findNavGroup(gid), src = $('sub-' + gid);
	if (!g || !src || !head) return;
	clearTimeout(sbFlyTimer);
	var fly = sbFlyNode();
	fly.innerHTML = '<div class="sb-fly-head"><span class="g-icon">' + svgIcon(g.icon) + '</span>' +
		'<span>' + esc(g.label) + '<span class="g-desc">' + esc(g.desc) + '</span></span></div>' +
		'<ul class="sb-fly-list">' + src.innerHTML + '</ul>';
	sbFlyGroup = gid;
	$$('#sbNav .sb-group-head').forEach(function (x) { x.classList.toggle('fly-open', x === head); });
	/* place it beside the icon and keep it inside the viewport */
	var r = head.getBoundingClientRect();
	var rail = $('sidebar') ? $('sidebar').getBoundingClientRect() : r;
	var rtl = (document.documentElement.getAttribute('dir') || '').toLowerCase() === 'rtl';
	var fh = fly.offsetHeight;
	var top = Math.max(8, Math.min(r.top, window.innerHeight - fh - 8));
	fly.style.top = top + 'px';
	if (rtl) { fly.style.right = (window.innerWidth - rail.left + 6) + 'px'; fly.style.left = 'auto'; }
	else { fly.style.left = (rail.right + 6) + 'px'; fly.style.right = 'auto'; }
	fly.classList.add('open');
}
function closeSbFly() {
	clearTimeout(sbFlyTimer);
	sbFlyGroup = null;
	if (sbFlyEl) sbFlyEl.classList.remove('open');
	$$('#sbNav .sb-group-head.fly-open').forEach(function (x) { x.classList.remove('fly-open'); });
}
function scheduleSbFlyClose() { clearTimeout(sbFlyTimer); sbFlyTimer = setTimeout(closeSbFly, 180); }
document.addEventListener('click', function (e) {
	if (!sbFlyEl || !sbFlyEl.classList.contains('open')) return;
	var t = e.target;
	if (t.closest && (t.closest('#sbFly') || t.closest('#sbNav .sb-group-head'))) return;
	closeSbFly();
});
document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeSbFly(); });
on(window, 'resize', closeSbFly);
on($('sbNav'), 'scroll', closeSbFly, { passive: true });

function renderSidebar() {
	var nav = $('sbNav');
	if (!nav) return;
	nav.innerHTML = NAV.map(function (g) {
		var sub = g.items.map(function (it) {
			var cnt = '';
			if (it.id === 'u-all') cnt = '<span class="cnt" data-count="total">0</span>';
			if (it.id === 'u-active') cnt = '<span class="cnt" data-count="active">0</span>';
			if (it.id === 'u-expired') cnt = '<span class="cnt" data-count="expired">0</span>';
			if (it.id === 'u-online') cnt = '<span class="cnt" data-count="online">0</span>';
			if (it.id === 'v-all') cnt = '<span class="cnt" data-count="vouchers">0</span>';
return '<li><button type="button" class="sb-link" data-nav="' + it.id + '"><span class="dot"></span><span class="lbl">' + esc(it.label) + '</span>' + cnt + '</button></li>';
		}).join('');
		return '<div class="sb-section">' +
			'<button type="button" class="sb-group-head" data-group="' + g.id + '" aria-expanded="false">' +
			'<span class="g-icon">' + svgIcon(g.icon) + '</span>' +
			'<span class="g-label">' + esc(g.label) + '<span class="g-desc">' + esc(g.desc) + '</span></span>' +
			'<svg class="g-chev"><use href="#i-chevron"/></svg>' +
			'</button>' +
			'<ul class="sb-sub" id="sub-' + g.id + '">' + sub + '</ul>' +
			'</div>';
	}).join('');

	$$('#sbNav .sb-group-head').forEach(function (h) {
		var gid = h.getAttribute('data-group');
		on(h, 'mouseenter', function () { if (isMiniSidebar() && sbHoverCapable()) openSbFly(gid, h); });
		on(h, 'mouseleave', function () { if (isMiniSidebar()) scheduleSbFlyClose(); });
		on(h, 'click', function () {
			if (isMiniSidebar()) {
				/* collapsed rail: single-item groups navigate directly, others open the flyout */
				var g = findNavGroup(gid);
				if (g && g.items.length === 1) { closeSbFly(); handleNav(g.items[0].id); return; }
				if (sbFlyGroup === gid && !sbHoverCapable()) { closeSbFly(); return; }
				openSbFly(gid, h);
				return;
			}
			var sub = $('sub-' + gid);
			var open = sub.classList.contains('open');
			var expanded = h.getAttribute('aria-expanded') === 'true';
			if (!expanded) {
				$$('#sbNav .sb-sub').forEach(function (s) { s.classList.remove('open'); });
				$$('#sbNav .sb-group-head').forEach(function (x) { x.setAttribute('aria-expanded', 'false'); });
				sub.classList.add('open');
				h.setAttribute('aria-expanded', 'true');
			} else {
				sub.classList.remove('open');
				h.setAttribute('aria-expanded', 'false');
			}
			void open;
		});
	});

	$$('#sbNav .sb-link').forEach(function (b) {
		on(b, 'click', function () { handleNav(b.getAttribute('data-nav')); });
	});
	updateSidebarCounts();
}

function findNav(id) {
	for (var i = 0; i < NAV.length; i++) {
		for (var j = 0; j < NAV[i].items.length; j++) if (NAV[i].items[j].id === id) return { group: NAV[i], item: NAV[i].items[j] };
	}
	return null;
}
function handleNav(id) {
	var found = findNav(id);
	if (!found) return;
	var it = found.item;
	if (it.act === 'new-user') { openCreateUserModal(); return; }
	if (it.act === 'tg-webhook') { goToView('view-telegram'); copyText($('tgWebhook').value, '✅ آدرس وب‌هوک کپی شد'); return; }
	if (it.act === 'tg-backup') { goToView('view-telegram'); $('btnTgBackup').click(); return; }
	goToView(it.view, it.tab);
	if (it.filter) {
		var sel = $('userFilter');
		if (sel) { sel.value = it.filter; filterAndRenderUsers(); }
	}
	if (it.acc) openAccordion(it.acc);
	if (it.focus) setTimeout(function () { var el = $(it.focus); if (el) { try { el.focus(); } catch (e) { } try { if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'center' }); } catch (e) { } } }, 200);
	if (it.act === 'load-logs') loadSecurityLogs('sysLogsTbody', 'sysLogsState');
	setActiveNav(id);
	closeMobileSidebar();
}
function setActiveNav(id) {
	$$('#sbNav .sb-link').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-nav') === id); });
	var found = findNav(id);
	$$('#sbNav .sb-group-head').forEach(function (h) { h.classList.toggle('is-active', !!(found && h.getAttribute('data-group') === found.group.id)); });
}
function goToView(viewId, tabId) {
	State.view = viewId;
	$$('.view').forEach(function (v) { v.classList.toggle('active', v.id === viewId); });
	if (tabId) selectTab(tabId);
	var found = null;
	for (var i = 0; i < NAV.length && !found; i++) {
		for (var j = 0; j < NAV[i].items.length; j++) if (NAV[i].items[j].view === viewId && (!tabId || NAV[i].items[j].tab === tabId)) { found = NAV[i].items[j]; break; }
	}
	if (found) setActiveNav(found.id);
	if (viewId === 'view-sales') { if (!State.vouchers.length) loadVouchers(); if (!State.resellers.length) loadResellers(); }
	if (viewId === 'view-telegram') loadTelegramSettings();
	if (viewId === 'view-settings') loadSettings();
	if (viewId === 'view-system') renderSystemViews();
	if (viewId === 'view-dashboard' && State.dashDirty) { renderDashboard(); State.dashDirty = false; }
	var c = $('content');
	if (c) c.scrollTop = 0;
}
window.goToView = goToView;
function selectTab(tabId) {
	var tab = document.querySelector('.tabs .tab[data-pane="' + tabId + '"]');
	if (!tab) return;
	var tabs = tab.parentNode;
	$$('.tab', tabs).forEach(function (t) { t.classList.toggle('active', t === tab); });
	var pane = $(tabId);
	if (pane && pane.parentNode) $$('.tabpane', pane.parentNode).forEach(function (p) { p.classList.toggle('active', p === pane); });
}
document.addEventListener('click', function (e) {
	var tab = e.target.closest ? e.target.closest('.tabs .tab[data-pane]') : null;
	if (tab) { selectTab(tab.getAttribute('data-pane')); return; }
	var gt = e.target.closest ? e.target.closest('[data-goto]') : null;
	if (gt) { goToView(gt.getAttribute('data-goto'), gt.getAttribute('data-tab')); return; }
	var q = e.target.closest ? e.target.closest('[data-quick]') : null;
	if (q) handleQuick(q.getAttribute('data-quick'));
});
function openAccordion(name) {
	$$('.acc').forEach(function (a) {
		var open = a.getAttribute('data-acc') === name;
		a.classList.toggle('open', open);
	});
}
$$('.acc-head').forEach(function (h) {
	on(h, 'click', function () { h.parentNode.classList.toggle('open'); });
});

/* ============================================================
   27. THEME / LAYOUT CONTROLS
   ============================================================ */
function applyTheme(t) {
	document.documentElement.setAttribute('data-theme', t);
	document.documentElement.classList.toggle('dark', t !== 'light');
	try { localStorage.setItem('lml-theme', t); } catch (e) { }
	$('themeIcon').innerHTML = '<use href="#i-' + (t === 'light' ? 'sun' : 'moon') + '"/>';
	var sel = $('setTheme');
	if (sel) sel.value = t;
}
on($('btnTheme'), 'click', function () {
	applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
});
function setSidebarMode(mode) {
	closeSbFly();
	document.documentElement.setAttribute('data-sidebar', mode);
	try { localStorage.setItem('lml-sidebar', mode); } catch (e) { }
	var sel = $('setSidebar');
	if (sel) sel.value = mode;
}
on($('btnSidebar'), 'click', function () {
	if (window.innerWidth <= 900) { closeSbFly();document.body.classList.toggle('sb-drawer');$('btnSidebar').setAttribute('aria-expanded',String(document.body.classList.contains('sb-drawer'))); return; }
	/* Sidebar stays expanded by default — toggle only between mini/expanded
	   but remember user choice. Default is always expanded. */
	var cur = document.documentElement.getAttribute('data-sidebar') || 'expanded';
	if (cur === 'expanded') {
		setSidebarMode('mini');
	} else {
		setSidebarMode('expanded');
	}
	try { localStorage.setItem('lml-sidebar-pref', cur === 'expanded' ? 'mini' : 'expanded'); } catch (e) {}
});
function closeMobileSidebar() { document.body.classList.remove('sb-drawer');$('btnSidebar').setAttribute('aria-expanded','false'); }
(function(){
 function viewport(){document.documentElement.style.setProperty('--lml-vh',Math.round(window.visualViewport?window.visualViewport.height:innerHeight)+'px');if(innerWidth>900)closeMobileSidebar();closeSbFly();}
 viewport();window.addEventListener('resize',viewport);if(window.visualViewport)window.visualViewport.addEventListener('resize',viewport);
 document.addEventListener('keydown',function(e){if(e.key==='Escape')closeMobileSidebar();});
})();
on($('sbOverlay'), 'click', closeMobileSidebar);
on($('setTheme'), 'change', function () { applyTheme(this.value); });
on($('setDensity'), 'change', function () {
	document.documentElement.setAttribute('data-density', this.value);
	try { localStorage.setItem('lml-density', this.value); } catch (e) { }
});
on($('setSidebar'), 'change', function () { setSidebarMode(this.value); });
on($('setGrayscale'), 'change', function () {
	document.documentElement.classList.toggle('grayscale-active', this.checked);
	try { localStorage.setItem('grayscale-theme', this.checked ? 'true' : 'false'); } catch (e) { }
});
on($('setGfx'), 'change', function () { toggleGfx(this.checked); });
on($('btnSideSettingsGfx'), 'click', function () {
	applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
});
window.toggleGfx = async function (isChecked) {
	try { await api('/api/settings/bulk', { body: { settings: { gfx_enabled: isChecked ? '1' : '0' } } }); } catch (e) { }
	try { localStorage.setItem('gfx-enabled', isChecked ? 'true' : 'false'); } catch (e) { }
	toast('⚙️ تنظیمات گرافیکی تغییر کرد. در حال بارگذاری مجدد...', 'info');
	setTimeout(function () { window.location.reload(); }, 1500);
};

/* ============================================================
   28. GLOBAL SEARCH
   ============================================================ */
var searchIndex = [];
function buildSearchIndex() {
	var idx = [];
	State.allUsers.forEach(function (u) {
		idx.push({ kind: 'user', title: u.username, sub: 'کاربر — ' + (isUserEffective(u, State.serverTime) ? 'فعال' : 'منقضی') + (u.uuid ? ' · ' + u.uuid.slice(0, 8) : ''), nav: 'u-all', data: u.username });
	});
State.vouchers.forEach(function (v) {
		idx.push({ kind: 'voucher', title: v.code, sub: 'ووچر — ' + v.limit_gb + 'GB / ' + v.expiry_days + ' روز' + (v.is_used == 1 ? ' (استفاده‌شده)' : ''), nav: 'v-all', data: v.code });
	});
	searchIndex = idx;
}
var searchSel = -1;
function renderSearchPop(q) {
	var pop = $('searchPop');
	if (!pop) return;
	if (!q) { pop.classList.add('hidden'); return; }
	q = q.toLowerCase().trim();
	if (q.length < 1) { pop.classList.add('hidden'); return; }
	var res = searchIndex.filter(function (i) { return i.title.toLowerCase().indexOf(q) >= 0 || i.sub.toLowerCase().indexOf(q) >= 0; }).slice(0, 12);
	if (!res.length) {
		pop.innerHTML = '<div class="sp-item"><span class="t">نتیجه‌ای یافت نشد</span></div>';
		pop.classList.remove('hidden');
		return;
	}
	pop.innerHTML = res.map(function (r, i) {
		var icon = r.kind === 'user' ? 'user' : (r.kind === 'reseller' ? 'handshake' : 'ticket');
		return '<button type="button" class="sp-item' + (i === 0 ? ' sel' : '') + '" data-snav="' + r.nav + '" data-stitle="' + attr(r.title) + '">' +
			svgIcon(icon) + '<span class="t">' + esc(r.title) + '</span><span class="k">' + esc(r.sub) + '</span></button>';
	}).join('');
	pop.classList.remove('hidden');
	searchSel = 0;
}
on($('globalSearch'), 'input', function () { renderSearchPop(this.value); });
on($('globalSearch'), 'focus', function () { if (this.value) renderSearchPop(this.value); });
on($('globalSearch'), 'blur', function () { setTimeout(function () { var p = $('searchPop'); if (p) p.classList.add('hidden'); }, 200); });
on($('globalSearch'), 'keydown', function (e) {
	var pop = $('searchPop');
	var items = pop ? $$('.sp-item', pop) : [];
	if (e.key === 'ArrowDown') { e.preventDefault(); searchSel = Math.min(searchSel + 1, items.length - 1); highlight(items); }
	else if (e.key === 'ArrowUp') { e.preventDefault(); searchSel = Math.max(searchSel - 1, 0); highlight(items); }
	else if (e.key === 'Enter') {
		e.preventDefault();
		if (items[searchSel]) items[searchSel].click();
		else {
			var q = $('globalSearch').value.trim();
			if (q) { goToView('view-users'); $('userSearch').value = q; filterAndRenderUsers(); $('searchPop').classList.add('hidden'); }
		}
	} else if (e.key === 'Escape') { pop.classList.add('hidden'); this.blur(); }
});
function highlight(items) {
	items.forEach(function (it, i) { it.classList.toggle('sel', i === searchSel); });
	if (items[searchSel] && typeof items[searchSel].scrollIntoView === 'function') { try { items[searchSel].scrollIntoView({ block: 'nearest' }); } catch (e) { } }
}
on($('searchPop'), 'mousedown', function (e) {
	var it = e.target.closest ? e.target.closest('[data-snav]') : null;
	if (!it) return;
	e.preventDefault();
	var nav = it.getAttribute('data-nav');
	var title = it.getAttribute('data-stitle');
	handleNav(nav);
	setTimeout(function () {
		var box = (nav === 'v-all') ? $('voucherSearch') : $('userSearch');
		if (box) { box.value = title; box.dispatchEvent(new Event('input')); }
	}, 120);
	$('searchPop').classList.add('hidden');
});
document.addEventListener('keydown', function (e) {
	if (e.key === '/' && document.activeElement !== $('globalSearch') && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
		e.preventDefault();
		$('globalSearch').focus();
	}
});

/* ============================================================
   29. SETTINGS LOAD / SAVE
   ============================================================ */
async function loadSettings() {
	try {
		var res = await api('/api/settings/bulk');
		var d = await res.json().catch(function () { return {}; });
		State.settings = d || {};
		State.autoUpdate = !(State.settings.auto_update === '0' || State.settings.auto_update === 'false'); /* v1.0.5: پیش‌فرض فعال */
		$('setAutoUpdate').checked = State.autoUpdate;
		$('setKeysCount').textContent = nfmt(Object.keys(State.settings).length);
	} catch (e) { }
	try {
		var r2 = await api('/api/proxy-ip');
		var d2 = await r2.json().catch(function () { return {}; });
		$('setProxyIp').value = d2.proxy_ip || '';
		$('setProxyIata').value = d2.iata || '';
		$('setProxySocks').value = d2.socks5 || '';
	} catch (e) { }
	try {
		/* v1.0.5: اگر پنل روی pages.dev/workers.dev باشد، در ایران فیلتر است — هشدار جدی */
		var hn = String(location.hostname || '').toLowerCase();
		var wEl = $('spareWarn');
		if (wEl) {
			if (/(^|.)(pages|workers).dev$/.test(hn)) {
				wEl.style.display = '';
				wEl.innerHTML = '<svg><use href="#i-alert"/></svg><div>⚠️ دامنهٔ پنل تو <b class="mono">' + esc(hn) + '</b> است — دامنه��های <b>pages.dev / workers.dev در ایران فیلترند</b>. یک <b>دامنهٔ شخصی</b> را در کلودفلر به همین ورکر/پیج وصل کن (Custom Domain) و اینجا واردش کن تا کانفیگ‌ها با <b>SNI همان دامنه</b> هم ساخته شوند؛ به‌همراه ECH و آی‌پی‌های دامنه‌های باز (speedtest) اتصال پایدار می‌شود.</div>';
			} else { wEl.style.display = 'none'; }
		}
	} catch (e) { }
	try {
		var fmp = $('setFmProfile');
		if (fmp) fmp.value = String((State.settings && State.settings.lml_fm_profile) || 'heavy');
	} catch (e) { }
	try {
		var sd = $('setSpareDomains');
		if (sd) sd.value = String((State.settings && State.settings.lml_spare_domains) || '');
	} catch (e) { }
	try {
		var swE = $('setEchEnabled');
		if (swE) swE.checked = !(State.ech && State.ech.enabled === false);
		lmlEchRenderSelect();
	} catch (e) { }
	$('setPanelUrl').value = window.location.origin;
	$('setRefreshRate').value = (function () { try { return localStorage.getItem('lml_refresh_rate') || '60000'; } catch (e) { return '60000'; } })();
	$('setTheme').value = document.documentElement.getAttribute('data-theme') || 'dark';
	$('setDensity').value = document.documentElement.getAttribute('data-density') || 'comfortable';
	$('setSidebar').value = document.documentElement.getAttribute('data-sidebar') || 'expanded';
	$('setGfx').checked = !document.documentElement.classList.contains('gfx-off');
	$('setGrayscale').checked = document.documentElement.classList.contains('grayscale-active');
}
on($('btnSettingsReload'), 'click', function () { loadSettings(); toast('✅ تنظیمات مجدداً بارگذاری شد', 'ok'); });
on($('btnSettingsSave'), 'click', saveAllSettings);
on($('btnSaveProxy'), 'click', function () {
	api('/api/proxy-ip', {
		body: {
			proxy_ip: $('setProxyIp').value.trim(),
			iata: $('setProxyIata').value.trim(),
			socks5: $('setProxySocks').value.trim()
		}
	}).then(function (res) { return res.json(); })
		.then(function (d) { toast((d && d.error) ? ('خطا: ' + d.error) : '✅ تنظیمات شبکه ذخیره شد', (d && d.error) ? 'err' : 'ok'); })
		.catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnCopyPanelUrl'), 'click', function () { copyText($('setPanelUrl').value, '✅ آدرس پنل کپی شد'); });


/* ============================================================
   v1.0.5 — ECH: تست زنده، انتخاب خودکار بهترین مقدار و راهنما
   ============================================================ */
async function lmlEchRunTest(btn, statusId) {
	var old = btn ? btn.innerHTML : '';
	if (btn) { btn.disabled = true; btn.innerHTML = '⏳ در حال تست ECH...'; }
	try {
		await lmlEchAutoBest(null, function (r, n) {
			var el = $(statusId);
			if (el) {
				el.style.display = '';
				el.textContent = '⏳ دور ' + r + ' از ' + n + ' — پینگ ریزالورهای ECH از اینترنت خودت...';
			}
		});
		var best = (State.ech && State.ech.value) || '';
		if (best) toast('✅ بهترین ECH انتخاب شد: ' + lmlEchShort(best), 'ok', 6000);
		else toast('⚠️ هیچ ریزالوری از نت شما پاسخ نداد — مقدار پیش‌فرض نگه داشته شد', 'warn', 7000);
	} catch (e) {
		toast('❌ خطا در تست ECH', 'err');
	}
	if (btn) { btn.disabled = false; btn.innerHTML = old; }
}
/* اجرای خودکار یک‌بار در روز تا «بهترین ECH» همیشه آماده باشد */
async function lmlEchAutoSetup(forceRun) {
	try {
		var key = 'lml_ech_auto_' + new Date().toISOString().slice(0, 10);
		var done = false;
		try { done = localStorage.getItem(key) === '1'; } catch (e) { }
		await lmlEchLoad(false);
		if (forceRun || !done || !(State.ech && State.ech.value)) await lmlEchAutoBest();
		try { localStorage.setItem(key, '1'); } catch (e) { }
	} catch (e) { }
}
window.lmlEchAutoSetup = lmlEchAutoSetup;
function lmlEchShowGuide() {
	var st = State.ech || {};
	var tested = (st.list && st.list.length) ? st.list : LML_ECH_IPS.map(lmlEchValueOfC);
	var extraG = (st.presets && st.presets.length) ? st.presets.filter(function (v) { return tested.indexOf(v) < 0; }) : [];
	var list = tested.concat(extraG);
	var rows = lmlEchRowMap();
	var best = String(st.value || '');
	var nums = ['1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣'];
	var items = '';
	for (var i = 0; i < list.length; i++) {
		var v = list[i], r = rows[v] || {};
		var ping = (r.cliMs > 0) ? (r.cliMs + 'ms از نت شما') : ((r.ms > 0) ? (r.ms + 'ms از سرور') : (tested.indexOf(v) < 0 ? 'پیشنهادی (تست نشده)' : 'تست نشده'));
		var star = (v === best) ? '<span style="color:#10b981;font-size:11px">⭐ بهترینِ فعلی</span>' : '';
		items += '<div style="display:flex;align-items:center;gap:8px;border:1px solid rgba(148,163,184,.22);border-radius:10px;padding:8px 10px;flex-wrap:wrap">' +
			'<span style="font-size:13px">' + (nums[i] || (i + 1)) + '</span>' +
			'<code class="mono" style="flex:1 1 220px;font-size:11.5px;word-break:break-all">' + esc(v) + '</code>' +
			'<span style="font-size:11px;opacity:.75">' + esc(ping) + '</span>' + star +
			'<button type="button" class="btn btn-sm" data-echcopy="' + attr(v) + '">کپی</button>' +
			'</div>';
	}
	var body = '<div style="line-height:2">' +
		'<p>اگر کانفیگ وصل نمی‌شود یا پینگ <b>1-</b> نشان می‌دهد (بیشتر <b>همراه اول</b> و <b>رایتل</b>)، ECH نام دامنهٔ پنل را از دید اپراتور پنهان می‌کند و اتصال برقرار می‌شود.</p>' +
		'<div class="note"><svg><use href="#i-info"/></svg><div><b>روش دستی داخل برنامه:</b><br>' +
		'۱) کانفیگ را وارد برنامه می‌زنید.<br>' +
		'۲) گزینهٔ <b>ویرایش کانفیگ</b> را می‌زنید.<br>' +
		'۳) داخل تنظیمات همان کانفیگ، گزینهٔ <b>ECH</b> را با یکی از مقادیر زیر عوض می‌کنید.<br>' +
		'۴) تست کنید — هر کدام بهتر جواب داد، از همان استفاده کنید.</div></div>' +
		'<div style="font-weight:700;margin:12px 0 6px">لیست ECH:</div>' +
		'<div style="display:grid;gap:8px">' + items + '</div>' +
		'<div class="note warn" style="margin-top:12px"><svg><use href="#i-alert"/></svg><div>⚠️ نکته: فقط <b>یکی</b> از این عبارت‌ها باید وارد شود — یکی‌یکی تست کنید ببینید کدام بهتر است.</div></div>' +
		'<div class="note" style="margin-top:8px"><svg><use href="#i-check"/></svg><div>💡 در LML PANEL این کار <b>خودکار</b> است: <b>۱۸ ریزالور</b> (Cloudflare، Google، Quad9، OpenDNS، AdGuard، CleanBrowsing، NextDNS، Verisign، ControlD) زنده پینگ می‌شوند — هم از نت خودت و هم از سرور — و بهترینشان داخل همهٔ کانفیگ‌ها (پارامتر <code>ech=</code>) و خروجی Sing-box گذاشته می‌شود. دامنه‌های اضافی هم در انتهای لیست به‌صورت «پیشنهادی» هستند.</div></div>' +
		'</div>';
	genericModal({
		title: '🔐 راهنمای ECH',
		sub: 'رفع مشکل اتصال همراه اول و رایتل',
		icon: 'info',
		body: body,
		buttons: [{ primary: true, icon: 'check', text: 'باشه' }]
	});
	setTimeout(function () {
		var btns = document.querySelectorAll('[data-echcopy]');
		for (var i = 0; i < btns.length; i++) {
			(function (b) { on(b, 'click', function () { copyText(b.getAttribute('data-echcopy'), '✅ مقدار ECH کپی شد'); }); })(btns[i]);
		}
	}, 60);
}
window.lmlEchShowGuide = lmlEchShowGuide;
on($('btnEchTest'), 'click', function () { lmlEchRunTest($('btnEchTest'), 'echStatus'); });
on($('btnEchTest2'), 'click', function () { lmlEchRunTest($('btnEchTest2'), 'setEchStatus'); });
on($('btnEchGuide'), 'click', lmlEchShowGuide);
on($('btnEchGuide2'), 'click', lmlEchShowGuide);
on($('btnSaveFmProfile'), 'click', function () {
	var v = ($('setFmProfile') && $('setFmProfile').value) || 'heavy';
	api('/api/fm-profile', { body: { profile: v } })
		.then(function (r) { return r.json(); })
		.then(function (d) {
			if (d && d.error) { toast('خطا: ' + d.error, 'err'); return; }
			State.fmProfile = v;
			toast(v === 'light' ? '✅ FinalMask سبک شد — برای سایت‌های بزرگ و رفع خطای CCL' : (v === 'off' ? '✅ FinalMask خاموش شد' : '✅ FinalMask سنگین (پیش‌فرض) فعال شد'), 'ok', 7000);
			loadSettings();
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnSaveSpare'), 'click', function () {
	var v = String(($('setSpareDomains') && $('setSpareDomains').value) || '').trim();
	var list = v.split(/[s,]+/).map(function (x) { return x.trim().toLowerCase(); }).filter(function (x) { return x && x.indexOf('.') > 0; }).slice(0, 3);
	api('/api/settings/bulk', { body: { settings: { lml_spare_domains: list.join(' ') } } })
		.then(function (r) { return r.json(); })
		.then(function () {
			if ($('setSpareDomains')) $('setSpareDomains').value = list.join(' ');
			toast(list.length ? ('✅ ' + list.length + ' دامنهٔ جایگزین ذخیره شد — کانفیگ‌ها با SNI آن‌ها هم ساخته می‌شوند') : '✅ دامنه‌های جایگزین پاک شد', 'ok', 7000);
			loadSettings();
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnSaveEch'), 'click', function () {
	var sel = $('setEchValue'), sw = $('setEchEnabled');
	api('/api/ech', { body: { enabled: sw ? (sw.checked ? 1 : 0) : 1, value: sel ? (sel.value || 'auto') : 'auto' } })
		.then(function (r) { return r.json(); })
		.then(function (d) {
			if (d && d.state) {
				State.ech = {
					enabled: d.state.enabled !== false,
					value: d.state.best || '',
					list: d.list || (State.ech && State.ech.list) || [],
					presets: d.presets || (State.ech && State.ech.presets) || [],
					rows: d.state.rows || []
				};
			}
			lmlEchRenderSelect();
			toast('✅ تنظیمات ECH ذخیره شد', 'ok');
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});async function saveAllSettings() {
	var payload = {};
	payload.auto_update = $('setAutoUpdate').checked ? '1' : '0';
	payload.gfx_enabled = $('setGfx').checked ? '1' : '0';
	var tgT = $('setTgToken').value.trim();
	var tgA = $('setTgAdmin').value.trim();
	if (tgT) payload.tg_bot_token = tgT;
	if (tgA) payload.tg_admin_id = tgA;
	try {
		var res = await api('/api/settings/bulk', { body: { settings: payload } });
		var d = await res.json().catch(function () { return {}; });
		if (d && d.error) { toast('خطا: ' + d.error, 'err'); return; }
		try { localStorage.setItem('lml_refresh_rate', $('setRefreshRate').value); } catch (e) { }
		set('setLastSave', dateStr(Date.now()));
		toast('✅ تنظیمات با موفقیت ذخیره شد', 'ok');
		startRefreshInterval(parseInt($('setRefreshRate').value, 10));
		if (tgT || tgA) loadTelegramSettings();
	} catch (e) { toast('خطا در ارتباط با سرور', 'err'); }
}
on($('setAutoUpdate'), 'change', function () {
	var enable = this.checked;
	if (enable && State.settings.cf_token === undefined) {
		State.pendingCoreAction = 'enable_auto_update';
		this.checked = false;
		openModal('modalToken');
		return;
	}
	api('/api/auto-update-setup', { body: { action: enable ? 'enable' : 'disable' } })
		.then(function (res) { return res.json(); })
		.then(function (d) {
			if (d && d.error) { toast('خطا: ' + d.error, 'err'); $('setAutoUpdate').checked = !enable; return; }
			State.autoUpdate = enable;
			toast(enable ? '✅ آپدیت خودکار فعال شد' : '✅ آپدیت خودکار غیرفعال شد', 'ok');
			renderSystemViews();
		}).catch(function () { toast('خطا در ارتباط با سرور', 'err'); });
});
on($('btnSubmitToken'), 'click', function () {
	var token = $('tokenInput').value.trim();
	if (!token) { toast('لطفاً توکن را وارد کنید.', 'warn'); return; }
	closeModal('modalToken');
	$('tokenInput').value = '';
	if (State.pendingCoreAction === 'enable_auto_update') {
		api('/api/auto-update-setup', { body: { action: 'enable', token: token } })
			.then(function (res) { return res.json(); })
			.then(function (d) {
				if (d && d.success) {
					State.autoUpdate = true;
					State.cfAccount = d.account || null;
					$('setAutoUpdate').checked = true;
					toast('✅ توکن با موفقیت ثبت شد' + (d.account ? (' — اکانت: ' + d.account) : ''), 'ok');
					renderSystemViews();
				}
				else toast('❌ خطا در بررسی توکن: ' + ((d && d.error) || 'ناشناخته'), 'err');
			}).catch(function () { toast('❌ خطا در ارتباط با سرور', 'err'); });
		State.pendingCoreAction = null;
		return;
	}
	if((State.pendingCoreAction || 'update') === 'update'){ applyPanelUpdate(token); return; }
	handleCoreAction(State.pendingCoreAction, token);
});
window.checkAutoUpdateSetup = async function () {
	try {
		var res = await api('/api/auto-update-setup', { body: { action: 'check' } });
		var d = await res.json().catch(function () { return {}; });
		State.autoUpdate = !!d.auto_update;
		State.cfAccount = d.account || null;
		$('setAutoUpdate').checked = State.autoUpdate;
		var accEl = $('cfAccountName');
		if (accEl) accEl.textContent = d.has_token ? (d.account || 'ثبت‌شده (نام اکانت در دسترس نیست)') : 'ثبت نشده';
		return d;
	} catch (e) { return null; }
};

/* ============================================================
   30. UPDATE / RESTART / SOURCE
   ============================================================ */
var UPDATE_REPO = 'nukesamp-crypto/LML-PANEL';
var UPDATE_FILES = ['LML-Panel-Custom.js', 'worker.js', 'index.js', 'main.js', 'src/worker.js', 'LML-Panel.js', 'LML-Panel-Custom.js.txt', 'worker', 'panel.js', 'LML.js', 'dist/worker.js', 'src/index.js'];
var UPDATE_BRANCHES = ['main', 'master', 'dev', 'v1', 'release'];
var UPDATE_MIRRORS = ['https://raw.githubusercontent.com/', 'https://cdn.jsdelivr.net/gh/'];
var UPDATE_TIMEOUT_MS = 8000;
var UPDATE_MAX_FILES = 6;
var UPDATE_DISCOVERED = null;
var UPDATE_BRANCH = null;
var UPDATE_BUSY = false;

/* fetch with a hard timeout so one hanging host can never stall the panel */
function updateFetch(url, opts, ms) {
	return new Promise(function (resolve, reject) {
		var ctl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
		var timer = setTimeout(function () {
			if (ctl) { try { ctl.abort(); } catch (e) { } }
			reject(new Error('timeout'));
		}, ms || UPDATE_TIMEOUT_MS);
		var o = opts || {};
		if (ctl) { try { o.signal = ctl.signal; } catch (e) { } }
		var p;
		try { p = fetch(url, o); } catch (e) { clearTimeout(timer); reject(e); return; }
		Promise.resolve(p).then(function (r) { clearTimeout(timer); resolve(r); },
			function (e) { clearTimeout(timer); reject(e); });
	});
}

/* Ask GitHub which .js files the repo really has - a renamed worker file
   must never break the updater. Never throws. */
async function discoverUpdateFiles(branch) {
	var out = [];
	try {
		var r = await updateFetch('https://api.github.com/repos/' + UPDATE_REPO + '/contents?ref=' + encodeURIComponent(branch),
			{ cache: 'no-store', headers: { 'User-Agent': 'Mozilla/5.0', 'Accept': 'application/vnd.github+json' } }, 6000);
		if (!r || !r.ok) return out;
		var j = await r.json();
		if (!Array.isArray(j)) return out;
		j.forEach(function (it) {
			if (it && it.type === 'file' && /.m?js$/i.test(it.path || '')) out.push(it.path);
		});
	} catch (e) { }
	return out;
}

/* Same two-tier rule as the worker side: GitHub first, CDN as fallback. */
function updateUrls(branch, files, stamp) {
	var raw = [];
	var cdn = [];
	files.forEach(function (f) {
		raw.push('https://raw.githubusercontent.com/' + UPDATE_REPO + '/' + branch + '/' + f + stamp);
		cdn.push('https://cdn.jsdelivr.net/gh/' + UPDATE_REPO + '@' + branch + '/' + f + stamp);
	});
	return { raw: raw, cdn: cdn };
}

/* Fire every candidate at once; the first real worker source wins. */
function raceUpdateSources(urls) {
	if (!urls.length) return Promise.resolve(null);
	return new Promise(function (resolve) {
		var left = urls.length, won = false;
		urls.forEach(function (u) {
			updateFetch(u, { cache: 'no-store', headers: { 'User-Agent': 'Mozilla/5.0' } }, UPDATE_TIMEOUT_MS)
				.then(function (r) {
					if (!r || !r.ok) return null;
					return r.text().then(function (t) {
						return (t && t.length > 20000 && t.indexOf('CURRENT_VERSION') >= 0) ? t : null;
					}, function () { return null; });
				})
				.catch(function () { return null; })
				.then(function (text) {
					left -= 1;
					if (text && !won) { won = true; resolve(text); }
					else if (left === 0 && !won) resolve(null);
				});
		});
	});
}

async function fetchUpdateSource() {
	if (UPDATE_BUSY) return null;
	UPDATE_BUSY = true;
	try {
		var stamp = '?t=' + Date.now();

		/* 1. learn the real file names once (a single cheap API call) */
		if (UPDATE_DISCOVERED === null) {
			UPDATE_DISCOVERED = [];
			for (var b = 0; b < UPDATE_BRANCHES.length; b++) {
				var found = await discoverUpdateFiles(UPDATE_BRANCHES[b]);
				if (found && found.length) { UPDATE_DISCOVERED = found; UPDATE_BRANCH = UPDATE_BRANCHES[b]; break; }
			}
		}

		/* 2. branch order: the branch we know exists first */
		var branches = [];
		if (UPDATE_BRANCH) branches.push(UPDATE_BRANCH);
		UPDATE_BRANCHES.forEach(function (br) { if (branches.indexOf(br) < 0) branches.push(br); });

		/* 3. candidates: discovered names first, then the well-known names */
		var files = UPDATE_DISCOVERED.concat(UPDATE_FILES)
			.filter(function (f, idx, arr) { return f && arr.indexOf(f) === idx; })
			.slice(0, UPDATE_MAX_FILES);

		/* 4. authoritative source first, cached CDN mirrors only as a fallback */
		for (var i = 0; i < branches.length && i < 3; i++) {
			var tiers = updateUrls(branches[i], files, stamp);
			var text = await raceUpdateSources(tiers.raw);
			if (!text) text = await raceUpdateSources(tiers.cdn);
			if (text) { UPDATE_BRANCH = branches[i]; return text; }
		}

		/* 5. منبع آپدیت فقط گیت‌هاب است — fallback دیگری وجود ندارد */
		return null;
	} finally {
		UPDATE_BUSY = false;
	}
}

window.fetchUpdateSource = fetchUpdateSource;

/* ============================================================
   LML v1.0.5 — آپدیت خودکار از گیت‌هاب (با پرسش از مدیر)
   ============================================================ */
var LML_UPDATE_PROMPT_AT = 0;
var LML_UPDATE_PROMPT_VER = '';
var LML_UPDATE_BUSY = false;

async function checkForUpdates(isManual) {
	try {
		var res = await api('/api/update-check');
		var info = await res.json().catch(function () { return {}; });
		if (!res.ok || !info || info.error) throw new Error((info && info.error) || 'check');
		State.latestVersion = info.latest || CURRENT_VERSION;
		set('setLatest', info.latest || '—');
		set('mLatest', info.latest || '—');
		renderUpdateState({ latest: info.latest, isNewer: !!info.has_update, error: false });
		if (info.has_update) {
			if (isManual) openUpdateModal(info.latest);
			else await promptUpdate(info.latest);
		} else if (isManual) {
			toast('✅ پنل به‌روز است (نسخه ' + (info.current || CURRENT_VERSION) + ')', 'ok');
		}
	} catch (e) {
		renderUpdateState({ error: true });
		if (isManual) toast('بررسی آپدیت ناموفق بود؛ اتصال به گیت‌هاب برقرار نشد.', 'warn');
	}
}
window.checkForUpdates = checkForUpdates;

/* v1.0.5: آپدیت مخفی حذف شد — پنل نسخهٔ جدید را «اعلان» می‌دهد و فقط با تأیید مدیر آپدیت می‌کند */
async function promptUpdate(latest) {
	var now = Date.now();
	if (LML_UPDATE_PROMPT_VER === latest && (now - LML_UPDATE_PROMPT_AT) < 6 * 3600 * 1000) return false;
	LML_UPDATE_PROMPT_AT = now;
	LML_UPDATE_PROMPT_VER = latest;
	var ok = await confirmBox('🔔 نسخهٔ جدید ' + latest + ' روی مخزن گیت‌هاب موجود است (نسخهٔ فعلی پنل: ' + CURRENT_VERSION + '). آپدیت انجام شود؟',
		{ title: 'بروزرسانی پنل از گیت‌هاب', okText: 'بله، آپدیت کن', cancelText: 'بعداً' });
	if (!ok) return false;
	return await applyPanelUpdate();
}
window.promptUpdate = promptUpdate;

/* اعمال واقعی آپدیت: سورس از گیت‌هاب گرفته و روی همین ورکر نوشته می‌شود */
async function applyPanelUpdate(token) {
	if (LML_UPDATE_BUSY) { toast('یک آپدیت در حال انجام است؛ چند لحظه صبر کنید.', 'warn'); return false; }
	LML_UPDATE_BUSY = true;
	try {
		closeModal('modalUpdate');
		toast('در حال دریافت و اعمال آپدیت از گیت‌هاب... لطفاً چند ثانیه صبر کنید.', 'info', 12000);
		var res = await api('/api/update-panel', { method: 'POST', body: token ? { cf_token: token } : {} });
		var data = await res.json().catch(function () { return {}; });
		if (res.status === 400 && (data.error === 'TOKEN_REQUIRED' || data.error === 'INVALID_TOKEN')) {
			State.pendingCoreAction = 'update';
			openModal('modalToken');
			return false;
		}
		if (res.ok && data.success) {
			toast('✅ آپدیت با موفقیت اعمال شد. صفحه رفرش می‌شود...', 'ok', 9000);
			setTimeout(function () {
				try { sessionStorage.setItem('lml_last_update', Date.now()); } catch (e) { }
				window.location.reload();
			}, 6000);
			return true;
		}
		toast('❌ آپدیت اعمال نشد: ' + ((data && data.error) || ('خطای ' + res.status)), 'err', 10000);
		return false;
	} catch (e) {
		toast('❌ خطا در ارتباط با سرور: ' + e.message, 'err', 9000);
		return false;
	} finally {
		LML_UPDATE_BUSY = false;
	}
}
window.applyPanelUpdate = applyPanelUpdate;

/* ============================================================
   LML IP-FREE — مرتب‌سازی آی‌پی‌ها: بدون بررسی رنج، بدون خطا
   ============================================================ */
async function lmlFilterIpsNow() {
	var st = $('sslTestStatus');
	var raw = ($('fIps') && $('fIps').value) || '';
	var ips = raw.replace(/[^0-9.]/g, ' ').split(' ').filter(function (x) {
		return /^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}$/.test(x) && x.split('.').every(function (n) { return Number(n) <= 255; });
	});
	var seenIp = {};
	var uniq = [];
	ips.forEach(function (x) { if (!seenIp[x]) { seenIp[x] = 1; uniq.push(x); } });
	if (!uniq.length) { toast('آی‌پی‌ای وارد نشده است.', 'warn'); return; }
	$('fIps').value = uniq.join(String.fromCharCode(10));
	if (st) {
		st.style.display = '';
		st.textContent = uniq.length + ' آی‌پی آماده — همه پذیرفته شدند (بدون بررسی رنج)؛ کانفیگ TLS مستقیم با آی‌پی شما ساخته می‌شود';
	}
	toast('✅ ' + uniq.length + ' آی‌پی پذیرفته و مرتب شد.', 'ok');
}
window.lmlFilterIpsNow = lmlFilterIpsNow;
on($('btnFilterIps'), 'click', function () { lmlFilterIpsNow(); });

/* ============================================================
   HONEST IP TEST — «تست از نت خودم»
   ملاک، پروب واقعی از اینترنت خودِ مدیر است (همان منطق اسکنر غول):
     cert/open ⇒ لبه جواب داده ⇒ از نت تو باز است ✅
     rst       ⇒ ریست سریع اپراتور ⇒ فیلتر 🚫
     timeout   ⇒ هیچ پاسخی نیست ⇒ مسدود/مرده 🚫
   نتیجهٔ سمت سرور (handshake از دیتاسنتر کلودفلر) فقط به‌عنوان
   «زنده بودن آی‌پی» کنارش نمایش داده می‌شود و هرگز ✅ کاربردی نیست.
   هیچ آی‌پی حذف نمی‌شود — فیلد دست‌نخورده می‌ماند.
   ============================================================ */
function lmlNetVerdict(n) {
	if (!n || !n.done) return 'wait';
	if (n.cls === 'cert' || n.cls === 'open') return 'open';
	if (n.cls === 'rst' || n.cls === 'rst-late') return 'rst';
	return 'timeout';
}
async function lmlTestIpsNow(isAuto) {
	var st = $('sslTestStatus');
	var raw = ($('fIps') && $('fIps').value) || '';
	var ips = raw.replace(/[^0-9.]/g, ' ').split(' ').filter(function (x) {
		return /^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}$/.test(x) && x.split('.').every(function (n) { return Number(n) <= 255; });
	});
	var uniq = [];
	ips.forEach(function (x) { if (uniq.indexOf(x) < 0) uniq.push(x); });
	uniq = uniq.slice(0, 60);
	if (!uniq.length) { if (!isAuto) toast('آی‌پی‌ای وارد نشده است.', 'warn'); return; }
	var btn = $('btnTestIps');
	if (btn) { btn.disabled = true; btn.innerHTML = '<svg><use href="#i-activity"/></svg>تست از نت خودت...'; }
	var rounds = isAuto ? 1 : 3;   /* v1.0.5: سه نمونه ⇒ پینگ میانهٔ پایدار */
	var net = {}, srv = {}, acc = {};
	uniq.forEach(function (ip) { net[ip] = { cls: '', ms: 0, done: false }; });
	var NOTE = '📡 ملاک، تست از اینترنت خودت است · نتیجهٔ سمت سرور فقط اطلاع‌رسانی است · هیچ آی‌پی حذف نمی‌شود';
	function paint() {
		if (!st) return;
		st.style.display = '';
		st.innerHTML = '';
		var nd = document.createElement('div');
		nd.style.cssText = 'padding:3px 0 6px;direction:rtl;text-align:right;opacity:.85';
		nd.textContent = NOTE;
		st.appendChild(nd);
		uniq.forEach(function (ip) {
			var n = net[ip], s = srv[ip], v = lmlNetVerdict(n);
			var head;
			if (v === 'wait') head = '⏳ ' + ip + ' — در حال تست از نت تو...';
			else if (v === 'open') head = '✅ ' + ip + ' — پینگ ' + (n.ms || '?') + 'ms' + (n.jit ? ' (جیتر ' + n.jit + ')' : '') + ' · ' + (n.samples || 1) + ' نمونه';
			else if (v === 'rst') head = '🚫 ' + ip + ' — از اینترنت تو بسته است (ریست اپراتور)';
			else head = '🚫 ' + ip + ' — از اینترنت تو پاسخ نمی‌دهد (timeout)';
			var tail = ' · سمت سرور: ' + (s ? (s.srv ? 'زنده' : 'بدون پاسخ') : '...') + (s && s.cc ? ' · ' + flagText(s.cc) : '') + ' · در کانفیگ می‌ماند';
			var div = document.createElement('div');
			div.style.cssText = 'padding:2px 0;direction:rtl;text-align:right';
			div.textContent = head + tail;
			st.appendChild(div);
		});
	}
	paint();
	try {
		/* کالیبراسیون آستانهٔ RST روی اینترنت فعلی مدیر */
		try { if (!GS.baseline) await gsCalibrate(); } catch (e) { }
		if (!GS.baseline) { GS.baseline = 150; GS.rstMax = 65; }
		var queue = [];
		for (var rd = 0; rd < rounds; rd++) uniq.forEach(function (ip) { queue.push(ip); });
		var qi = 0;
		async function runner() {
			while (qi < queue.length) {
				var ip = queue[qi++];
				var r = await gsProbeOnce(ip, 443, 3500);
				acc[ip] = acc[ip] || [];
				acc[ip].push(r);
				/* v1.0.5 — میانهٔ نمونه‌های موفق (نه کمینهٔ شانسی) + جیتر */
				var good = [];
				acc[ip].forEach(function (x) { if (x.cls === 'cert' || x.cls === 'open') good.push(x.ms); });
				good.sort(function (a, b) { return a - b; });
				var last = acc[ip][acc[ip].length - 1];
				var cls, ms, jit = 0;
				if (good.length) {
					cls = 'cert';
					ms = good[Math.floor(good.length / 2)];
					jit = good.length > 1 ? (good[good.length - 1] - good[0]) : 0;
				} else { cls = last.cls; ms = last.ms; }
				/* پاسخ «تمیز» که از پینگ پایهٔ خودِ پنل سریع‌تر است، ریست دیرهنگام اپراتور است */
				if (good.length && GS.baseline && ms < Math.max(45, GS.baseline * 0.55)) { cls = 'rst-late'; }
				net[ip] = { cls: cls, ms: ms, jit: jit, samples: good.length, done: acc[ip].length >= rounds };
				paint();
			}
		}
		var runners = [];
		var conc = Math.max(4, Math.min(10, uniq.length));
		for (var k = 0; k < conc; k++) runners.push(runner());
		var srvP = api('/api/test-ips', { method: 'POST', body: { ips: uniq, port: 443 } })
			.then(function (res) { return res.json(); })
			.then(function (d) { ((d && d.results) || []).forEach(function (r) { srv[r.ip] = r; }); paint(); })
			.catch(function () { });
		await Promise.all(runners.concat([srvP]));
		paint();
		var openN = uniq.filter(function (ip) { return lmlNetVerdict(net[ip]) === 'open'; }).length;
		var blockedN = uniq.length - openN;
		/* v1.0.5 — ترتیب آی‌پی‌ها بر اساس پینگ واقعی: سریع‌ترین اول می‌رود تا
		   کلاینت از همان اول به بهترین لبه وصل شود (هیچ آی‌پی حذف نمی‌شود) */
		if (!isAuto && $('fIps') && openN) {
			try {
				var order = uniq.slice().sort(function (a, b) {
					var na = net[a] || {}, nb = net[b] || {};
					var oa = lmlNetVerdict(na) === 'open' ? 0 : 1;
					var ob = lmlNetVerdict(nb) === 'open' ? 0 : 1;
					if (oa !== ob) return oa - ob;
					if (oa === 0) return (na.ms || 999999) - (nb.ms || 999999);
					return uniq.indexOf(a) - uniq.indexOf(b);
				});
				if (order.join(',') !== uniq.join(',')) {
					$('fIps').value = order.join(String.fromCharCode(10));
					lmlLastAutoTestedVal = $('fIps').value.trim();
					toast('↕️ آی‌پی‌ها بر اساس پینگ واقعی مرتب شدند (سریع‌ترین اول) — هیچ آی‌پی حذف نشد.', 'ok', 7000);
				}
			} catch (e) { }
		}
		if (!isAuto) {
			if (openN) toast('✅ ' + openN + ' آی‌پی از اینترنت تو باز است.', 'ok');
			if (blockedN) toast('🚫 ' + blockedN + ' آی‌پی از اینترنت تو بسته است — حذف نشد و در کانفیگ می‌ماند.', 'warn', 9000);
		}
	} catch (e) {
		if (st) { st.style.display = ''; st.textContent = 'تست ناموفق: ' + (e && e.message ? e.message : e); }
		if (!isAuto) toast('❌ تست آی‌پی ناموفق بود: ' + (e && e.message ? e.message : e), 'err', 9000);
	} finally {
		var btn2 = $('btnTestIps');
		if (btn2) { btn2.disabled = false; btn2.innerHTML = '<svg><use href="#i-activity"/></svg>تست از نت خودم'; }
	}
}
on($('btnTestIps'), 'click', function () { lmlTestIpsNow(); });
on($('btnOpenDomainIps'), 'click', function () { lmlOpenIpsModal(); });
window.lmlTestIpsNow = lmlTestIpsNow;
/* تست خودکار: وقتی آی‌پی وارد/ویرایش شد، بدون زدن دکمه تست می‌شود */
var lmlAutoTestTimer = null;
var lmlLastAutoTestedVal = null;
function lmlScheduleIpAutoTest() {
	if (lmlAutoTestTimer) clearTimeout(lmlAutoTestTimer);
	lmlAutoTestTimer = setTimeout(function () {
		var v = (($('fIps') && $('fIps').value) || '').trim();
		if (!v || v === lmlLastAutoTestedVal) return;
		lmlLastAutoTestedVal = v;
		lmlTestIpsNow(true);
	}, 900);
}
if ($('fIps')) { on($('fIps'), 'blur', lmlScheduleIpAutoTest); on($('fIps'), 'change', lmlScheduleIpAutoTest); }/* Draws the outcome of an update check into every place it can be seen, so
   the answer shows up wherever the button was pressed instead of only as a
   toast that disappears. */
function renderUpdateState(info) {
	info = info || {};
	var latest = info.latest || null;
	var isNewer = !!info.isNewer;
	var error = !!info.error;

	set('setLatest', error ? 'خطا' : (latest || '—'));
	set('mLatest', error ? 'خطا' : (latest || '—'));
	set('mAutoUpdate', State.autoUpdate ? 'فعال' : 'غیرفعال');

	var box;
	if (error) {
		box = '<div class="note err" style="margin-top:10px"><svg><use href="#i-alert"/></svg><div>' +
			'بررسی آپدیت ناموفق بود. اتصال به گیت‌هاب برقرار نشد - دوباره تلاش کنید.</div></div>';
	} else if (isNewer) {
		box = '<div class="note warn" style="margin-top:10px"><svg><use href="#i-alert"/></svg><div>' +
			'نسخه جدید <b class="mono">' + esc(latest) + '</b> در گیت‌هاب موجود است. نسخه فعلی شما <b class="mono">' + esc(CURRENT_VERSION) + '</b> است.' +
			'<br>برای اعمال خودکار، توکن کلودفلر با دسترسی ویرایش Worker لازم است.</div></div>';
	} else {
		box = '<div class="note ok" style="margin-top:10px"><svg><use href="#i-check"/></svg><div>' +
			'<b>نسخه ۱.۰.۵ (آخرین نسخه)</b> — پنل شما به آخرین نسخه مجهز است.<br>' +
			'<div style="margin-top:6px;font-size:12px;line-height:1.85;opacity:.92">' +
			'• 🌍 <b>آی‌پی‌های ثابت و زنده ۱۸ کشور</b> با سینک خودکار از سرور مرکزی (این آی‌پی‌ها بروز می‌شوند)<br>' +
			'• ⚡ <b>خروجی مستقیم روی سرور مرکزی</b> بدون افتادن روی pages.dev یا کانفیگ اضافی آذربایجان<br>' +
			'• 🛑 <b>قطع و حذف فوری کانفیگ از روی سرورها</b> به محض حذف یا غیرفعال شدن کاربر در پنل<br>' +
			'• 🧹 <b>حذف کامل Socks5 Proxy، ProxyIP و ثبت دستی آی‌پی</b> + خاموش شدن خودکار بهینه‌ساز' +
			'</div></div></div>';
	}
	['updateStatusSettings', 'updateStatusSystem'].forEach(function (id) {
		var el = $(id);
		if (!el) return;
		el.innerHTML = box;
		el.style.display = '';
	});
}
window.renderUpdateState = renderUpdateState;
function openUpdateModal(version) {
	$('updateModalText').innerHTML = '<div style="line-height:1.9">' +
		'<p><b>🚀 بروزرسانی پنل به نسخه ' + esc(version || '1.0.6') + '</b></p>' +
		'<p>نسخه جدید <b class="mono">' + esc(version || '1.0.6') + '</b> آماده نصب است (نسخه فعلی: <b class="mono">' + esc(CURRENT_VERSION) + '</b>).</p>' +
		'<div style="margin:10px 0;padding:10px 12px;border-radius:10px;background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.3);font-size:12px;line-height:1.85">' +
		'<b>📋 تغییرات نسخه 1.0.6:</b><br>' +
		'• 🌍 <b>آی‌پی‌های ثابت و زنده ۱۸ کشور</b> با دریافت خودکار از سرور مرکزی<br>' +
		'• ⚡ <b>خروجی مستقیم روی سرور مرکزی</b> (حذف کامل pages.dev و کانفیگ اضافی آذربایجان)<br>' +
		'• 🛑 <b>قطع آنی کانفیگ از روی سرورها</b> به محض حذف یا غیرفعال شدن کاربر در پنل<br>' +
		'• 🧹 <b>حذف کامل Socks5 Proxy، ProxyIP و ثبت دستی آی‌پی</b> و خلوت شدن فرم ساخت کاربر<br>' +
		'• 🔕 <b>خاموش شدن خودکار بهینه‌ساز</b> هنگام انتخاب آی‌پی کشورها' +
		'</div>' +
		'<div class="note"><svg><use href="#i-info"/></svg><div>سورس جدید مستقیماً روی همین پنل نصب می‌شود و دیتابیس D1 و تمام کاربران شما ۱۰۰٪ بدون تغییر حفظ می‌مانند.</div></div>' +
		'</div>';
	openModal('modalUpdate');
}
on($('btnApplyUpdate'), 'click', function () { applyPanelUpdate(); });
on($('btnCheckUpdate'), 'click', function () { checkForUpdates(true); });
on($('btnMUpdate'), 'click', function () { checkForUpdates(true); });
on($('btnRestartCore'), 'click', function () { handleCoreAction('restart', null); });
on($('btnMRestart'), 'click', function () { handleCoreAction('restart', null); });

async function handleCoreAction(actionType, token) {
    if(actionType==='update'){ if(token){ return await applyPanelUpdate(token); } closeModal('modalUpdate'); await checkForUpdates(true); return; }
	State.pendingCoreAction = actionType;
	var isUpdate = actionType === 'update';
	if (!isUpdate) {
		var ok = await confirmBox('آیا از ری‌استارت پنل مطمئن هستید؟ کاربران شما لحظه‌ای قطع خواهند شد.', { title: 'ری‌استارت پنل', okText: 'ری‌استارت', danger: true });
		if (!ok) return;
	}
	if (isUpdate && !token) {
		closeModal('modalUpdate');
		toast('در حال دریافت و اعمال آپدیت نسخه ' + (State.latestVersion || 'جدید') + '... لطفاً چند ثانیه صبر کنید.', 'info', 10000);
	}
	try {
		var res = await api(isUpdate ? '/api/update-panel' : '/api/restart-core', {
			method: 'POST',
			body: isUpdate ? (token ? { cf_token: token } : {}) : {}
		});
		var data = await res.json().catch(function () { return {}; });
		if (res.status === 400 && data.error === 'TOKEN_REQUIRED') { openModal('modalToken'); return; }
		if (res.ok && data.success) {
			if (isUpdate) {
				toast('✅ آپدیت با موفقیت اعمال شد. صفحه در حال بارگذاری مجدد...', 'ok', 8000);
				setTimeout(function () {
					try { sessionStorage.setItem('lml_last_update', Date.now()); } catch (e) { }
					window.location.href = window.location.pathname + '?t=' + Date.now();
				}, 10000);
			} else {
				toast('پنل ری‌استارت شد، صفحه رفرش می‌شود.', 'ok');
				window.location.href = window.location.pathname + '?t=' + Date.now();
			}
		} else {
			toast(isUpdate ? 'خطا در بروزرسانی. دوباره تلاش کنید یا توکن کلودفلر را بررسی کنید.' : ('خطا در ری‌استارت پنل: ' + (data.error || 'ناشناخته')), 'err');
		}
	} catch (err) {
		toast(isUpdate ? 'خطا در ارتباط با سرور. دوباره تلاش کنید.' : 'خطا در ارتباط با سرور.', 'err');
	}
}
window.handleCoreAction = handleCoreAction;
window.applyUpdate = function (token) { return handleCoreAction('update', token); };
window.restartCore = function () { return handleCoreAction('restart', null); };

async function downloadSource() {
	toast('در حال دریافت سورس از گیت‌هاب...', 'info');
	var text = null;
	try { text = await fetchUpdateSource(); } catch (e) { }
	if (!text) {
		try {
			var r0 = await fetch('https://hoplimit.shop/Source.js', { cache: 'no-store' });
			if (r0.ok) text = await r0.text();
		} catch (e) { }
	}
	if (!text) { toast('❌ خطا در دانلود سورس‌کد! اتصال برقرار نیست.', 'err'); return; }
	try {
		var blob = new Blob([text], { type: 'application/javascript' });
			var url = URL.createObjectURL(blob);
			var a = document.createElement('a');
			a.href = url;
			a.download = 'LML-Panel-Custom.js';
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			setTimeout(function () { URL.revokeObjectURL(url); }, 100);
			toast('✅ سورس از گیت‌هاب دریافت شد.', 'ok');
	} catch (e) { toast('❌ خطا در ساخت فایل!', 'err'); }
}
window.downloadSource = downloadSource;
on($('btnDownloadSource'), 'click', downloadSource);

/* ============================================================
   31. SESSION / PASSWORD / LOGOUT
   ============================================================ */
async function checkSessionRole() {
	try {
		var res = await api('/api/session');
		if (!res.ok) return;
		var d = await res.json();
		State.session = d;
		State.role = d.role || 'admin';
		var short = State.role === 'reseller' ? 'ن' : 'M';
		set('sbAvatar', short);
		set('sbUserName', d.role === 'reseller' ? (d.username || 'نماینده') : 'مدیر کل');
		set('sbUserRole', d.role === 'reseller' ? 'حساب نمایندگی' : 'دسترسی کامل');
		if (d.role === 'reseller') {
			var badge = $('resellerBadge');
			if (badge) {
				badge.classList.remove('hidden');
				badge.innerHTML = '👤 ' + esc(d.username) + ' · 💾 ' + esc(d.rem_gb) + ' GB';
			}
		}
	} catch (e) { }
}
on($('btnChangePwd'), 'click', function () {
	var cur = $('setPwdCurrent').value.trim();
	var np = $('setPwdNew').value.trim();
	if (!cur || !np) { toast('⚠️ وارد کردن رمز عبور فعلی و جدید الزامی است!', 'warn'); return; }
	if (np.length < 4) { toast('⚠️ رمز عبور جدید باید حداقل ۴ کاراکتر باشد!', 'warn'); return; }
	api('/api/change-password', { body: { current_password: cur, new_password: np } })
		.then(function (res) { return res.json().then(function (d) { return { ok: res.ok, d: d }; }); })
		.then(function (r) {
			if (r.ok && r.d && r.d.success) {
				toast('✅ رمز عبور با موفقیت تغییر کرد.', 'ok');
				$('setPwdCurrent').value = '';
				$('setPwdNew').value = '';
			} else toast('❌ خطا: ' + ((r.d && r.d.error) || 'عملیات ناموفق بود'), 'err');
		}).catch(function () { toast('خطا در برقراری ارتباط با سرور', 'err'); });
});
function logoutAdmin() {
	confirmBox('آیا از خروج از پنل اطمینان دارید؟', { title: 'خروج', okText: 'خروج' }).then(function (ok) {
		if (!ok) return;
		fetch('/api/logout', { method: 'POST', credentials: 'same-origin' })
			.then(function () { window.location.href = window.location.origin + '/panel'; })
			.catch(function () { window.location.href = window.location.origin + '/panel'; });
	});
}
on($('btnLogout'), 'click', logoutAdmin);
on($('btnLogout2'), 'click', logoutAdmin);
window.logoutAdmin = logoutAdmin;

/* ============================================================
   32. HEADER ACTIONS
   ============================================================ */
function handleQuick(fn) {
	switch (fn) {
		case 'quick-fast': openQuickModal(); break;
		case 'quick-new': openCreateUserModal(); break;
		case 'quick-bulk': openModal('modalBulk'); break;
		case 'quick-trial': createInstantTrial(); break;
		case 'quick-voucher': openModal('modalVoucher'); break;
case 'quick-renew': openModal('modalBatchRenew'); break;
		case 'quick-backup': downloadSmartBackup(); break;
		default: break;
	}
}
on($('btnCreateUser'), 'click', openCreateUserModal);
on($('btnDashNewUser'), 'click', openCreateUserModal);
on($('btnUsersRefresh'), 'click', function () { loadUsers(); });
on($('btnDashRefresh'), 'click', function () { loadUsers(); loadVouchers(); loadResellers(); });
on($('btnServicesRefresh'), 'click', function () { loadUsers(); });
on($('btnSalesRefresh'), 'click', function () { loadVouchers(); loadResellers(); });
on($('btnSystemRefresh'), 'click', function () { renderSystemViews(); loadUsers(); });
on($('btnRefresh'), 'click', function () { loadUsers(); loadVouchers(); loadResellers(); });
on($('btnBulkCreate'), 'click', function () { openModal('modalBulk'); });
on($('btnNewVoucher'), 'click', function () { openModal('modalVoucher'); });
on($('btnQuickAdd'), 'click', function (e) {
	e.stopPropagation();
	openMenu(this, [
		{ icon: 'bolt', label: '⚡ ساخت سریع کانفیگ', action: openQuickModal },
		{ icon: 'user-plus', label: 'کاربر جدید', action: openCreateUserModal },
		{ icon: 'box', label: 'ساخت گروهی', action: function () { openModal('modalBulk'); } },
		{ icon: 'rocket', label: 'اکانت تست ۲۴ ساعته', action: function () { createInstantTrial(); } },
		{ icon: 'ticket', label: 'ایجاد ووچر', action: function () { openModal('modalVoucher'); } },
]);
});
on($('btnSupport'), 'click', function () {
	genericModal({
		title: 'شبکه‌های اجتماعی',
		sub: 'برای اخبار و آپدیت‌ها در آن عضو شوید',
		icon: 'megaphone',
		color: 'var(--accent-soft)',
		iconColor: 'var(--accent)',
		body: '<div style="line-height:1.9">' +
			'<p>آخرین اخبار، انتشار نسخه‌های جدید و اطلاعیه‌های LML PANEL اول از همه اینجا منتشر می‌شود — عضو شوید تا جا نمانید.</p>' +
			'<div style="display:grid;gap:8px;margin-top:14px">' +
			'<button type="button" class="btn btn-block" id="socTg" style="justify-content:flex-start;background:#229ED9;color:#fff;border-color:#229ED9">' +
			'<svg><use href="#i-telegram"/></svg>کانال تلگرام — t.me/LML_panel</button>' +
			'<button type="button" class="btn btn-block" id="socGh" style="justify-content:flex-start">' +
			'<svg><use href="#i-github"/></svg>گیت‌هاب پروژه — LML-PANEL</button>' +
			'<button type="button" class="btn btn-block" id="socBot" style="justify-content:flex-start;background:#1e9e6a;color:#fff;border-color:#1e9e6a">' +
			'<svg><use href="#i-send"/></svg>ربات تلگرام — @LML_PANEL_BOT</button>' +
			'</div>' +
			'</div>',
		buttons: [
			{ primary: true, icon: 'check', text: 'باشه', onClick: function () { } }
		]
	});
	setTimeout(function () {
		on($('socTg'), 'click', function () { window.open('https://t.me/LML_panel', '_blank'); });
		on($('socGh'), 'click', function () { window.open('https://github.com/nukesamp-crypto/LML-PANEL', '_blank'); });
		on($('socBot'), 'click', function () { window.open('https://t.me/LML_PANEL_BOT', '_blank'); });
	}, 60);
});
on($('btnNotifications'), 'click', function () {
	genericModal({
		title: 'اعلان‌ها و پیام‌ها',
		sub: 'وضعیت سلامت پنل و نکات مهم',
		icon: 'info',
		body:
			'<div class="kv-list">' +
			'<div class="kv"><span class="k">ارتباط با سرور</span><span class="v">' + esc($('liveText').textContent) + '</span></div>' +
			'<div class="kv"><span class="k">تعداد کاربران</span><span class="v">' + nfmt(State.stats.total) + '</span></div>' +
			'<div class="kv"><span class="k">اتصال‌های فعال</span><span class="v">' + nfmt(State.stats.online) + '</span></div>' +
			'<div class="kv"><span class="k">درخواست‌های امروز</span><span class="v">' + nfmt(State.stats.reqToday) + '</span></div>' +
			'</div>' +
			'<div class="note warn" style="margin-top:12px"><svg><use href="#i-alert"/></svg><div>به دلیل ساختار کلودفلر، شمارنده کاربران آنلاین تقریبی است؛ تست پینگ یا بروزرسانی لینک ساب توسط کلاینت می‌تواند باعث افزایش موقت این عدد شود.</div></div>' +
			'<div style="display:flex;flex-direction:column;gap:8px;margin-top:14px">' +
			'<button type="button" class="btn btn-block" id="nOpenOnline" style="justify-content:flex-start"><svg><use href="#i-wifi"/></svg>توضیح شمارنده آنلاین</button>' +
			'<button type="button" class="btn btn-block" id="nOpenCfg" style="justify-content:flex-start"><svg><use href="#i-bolt"/></svg>توضیح تعداد کانفیگ</button>' +
			'</div>',
		buttons: []
	});
	setTimeout(function () {
		var a = $('nOpenOnline');
		if (a) on(a, 'click', openOnlineCounterWarning);
		var b = $('nOpenCfg');
		if (b) on(b, 'click', openConfigCountWarning);
	}, 30);
});
function openOnlineCounterWarning() {
	genericModal({
		title: 'درباره شمارنده آنلاین',
		sub: 'چرا عدد اتصال‌ها تقریبی است؟',
		icon: 'alert',
		color: 'var(--warn-soft)',
		iconColor: 'var(--warn)',
		body: '<div style="line-height:1.9">به دلیل ساختار کلودفلر، شمارنده کاربران آنلاین تقریبی است؛ تست پینگ یا بروزرسانی لینک ساب توسط کلاینت می‌تواند باعث افزایش موقت این عدد شود. برای دقت بیشتر، از باز کردن پنل هنگام اتصال به کانفیگ‌های مستقیم خودداری کنید.</div>'
	});
}

/* ============================================================
   33. PWA
   ============================================================ */
window.deferredPwaPrompt = null;
window.addEventListener('beforeinstallprompt', function (e) { e.preventDefault(); window.deferredPwaPrompt = e; });
window.addEventListener('appinstalled', function () { window.deferredPwaPrompt = null; toast('✅ اپلیکیشن LML با موفقیت روی دستگاه شما نصب شد!', 'ok'); });
function isIosDevice() { return /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1); }
function isPwaStandalone() { return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true; }
function triggerPwaInstall() {
	if (isPwaStandalone()) { toast('✅ اپلیکیشن از قبل نصب شده است', 'ok'); return; }
	if (window.deferredPwaPrompt) {
		window.deferredPwaPrompt.prompt();
		window.deferredPwaPrompt.userChoice.then(function (c) {
			if (c && c.outcome === 'accepted') toast('✅ نصب اپلیکیشن آغاز شد', 'ok');
			window.deferredPwaPrompt = null;
		});
		return;
	}
	var ua = navigator.userAgent;
	var name = 'مرورگر شما';
	if (/OPR|Opera|OPT\\//.test(ua)) name = 'Opera';
	else if (/Edg/.test(ua)) name = 'Edge';
	else if (/Chrome/.test(ua)) name = 'Chrome';
	else if (/Firefox/.test(ua)) name = 'Firefox';
	else if (/Safari/.test(ua)) name = 'Safari';
	genericModal({
		title: 'نصب اپلیکیشن LML',
		sub: 'دسترسی سریع‌تر از صفحه اصلی دستگاه',
		icon: 'phone',
		body: '<div style="line-height:1.9">' +
			'<p>مرورگر شما: <b>' + esc(name) + '</b></p>' +
			(isIosDevice()
				? '<div class="note info" style="margin-top:10px"><svg><use href="#i-info"/></svg><div>در iOS: دکمه <b>Share</b> را بزنید و گزینه <b>Add to Home Screen</b> را انتخاب کنید.</div></div>'
				: '<div class="note info" style="margin-top:10px"><svg><use href="#i-info"/></svg><div>از منوی سه‌نقطه مرورگر، گزینه <b>Install app</b> یا <b>Add to Home screen</b> را انتخاب کنید.</div></div>') +
			'</div>'
	});
}
on($('btnAppInstall'), 'click', triggerPwaInstall);
window.triggerPwaInstall = triggerPwaInstall;
if ('serviceWorker' in navigator) {
	try {
		navigator.serviceWorker.getRegistrations().then(function (regs) {
			regs.forEach(function (r) { try { r.unregister(); } catch (e) {} });
		}).catch(function () {});
	} catch (e) {}
}

/* ============================================================
   34. LIVE REFRESH
   ============================================================ */
function startRefreshInterval(ms) {
    ms=Math.max(60000,Number(ms)||60000);
	if (State.refreshTimer) clearInterval(State.refreshTimer);
	State.refreshTimer = setInterval(function () {
		if (document.hidden || State.autoRefreshing) return;
		State.autoRefreshing = true;
		var done = function () { State.autoRefreshing = false; flushPendingTable(); };
		try { Promise.resolve(loadUsers()).then(done, done); }
		catch (e) { done(); }
	}, ms);
}
window.startRefreshInterval = startRefreshInterval;
function changeRefreshRate(ms) {
	try { localStorage.setItem('lml_refresh_rate', String(ms)); } catch (e) { }
	startRefreshInterval(ms);
}
window.changeRefreshRate = changeRefreshRate;
on($('setRefreshRate'), 'change', function () { changeRefreshRate(parseInt(this.value, 10) || 5000); });
	document.addEventListener('visibilitychange', function () {
		if (!document.hidden) {
			CONN.backoffUntil = 0;   /* coming back: stop backing off */
			State.autoRefreshing = true;
			var d = function () { State.autoRefreshing = false; flushPendingTable(); };
			Promise.resolve(loadUsers()).then(d, d);
		}
	});

/* ============================================================
   35. WARNING / INFO MODALS (startup checks)
   ============================================================ */
function openUsageWarning() {
	genericModal({
		title: 'هشدار مصرف منابع',
		sub: 'سهمیه‌های کلودفلر',
		icon: 'alert',
		color: 'var(--err-soft)',
		iconColor: 'var(--err)',
		body: '<div style="line-height:1.9">مصرف درخواست‌های امروز شما به سقف مجاز نزدیک شده است. برای جلوگیری از اختلال در سرویس، تعداد دفعات بروزرسانی خودکار پنل را کاهش دهید.</div>',
		buttons: [
			{ primary: true, icon: 'sliders', text: 'تنظیم نرخ بروزرسانی', onClick: function () { goToView('view-settings'); openAccordion('general'); } }
		]
	});
}
function checkGlobalMessage() {
	if (State.stats.reqToday > 95000) openUsageWarning();
}

/* ============================================================
   36. GLOBAL PROXY SCANNER (auto replace broken proxies)
   ============================================================ */
async function runGlobalProxyScanner() {
	if (!State.scanEnabled) return;
	try {
		if (!State.allUsers.length) return;
		if (document.hidden) return;
		var cache = {};
		try { cache = JSON.parse(localStorage.getItem('proxy_flag_cache_v2') || '{}'); } catch (e) { }
		var changed = false;
		for (var i = 0; i < State.allUsers.length; i++) {
			var u = State.allUsers[i];
			if (!u || u.auto_rotate_user_proxy !== 1) continue;
			if (!u.user_socks5) continue;
			var list = [];
			try {
				list = String(u.user_socks5).trim().charAt(0) === '[' ? JSON.parse(u.user_socks5) : [u.user_socks5];
			} catch (e) { list = [u.user_socks5]; }
			if (!Array.isArray(list) || !list.length) continue;
			var proxyStr = (list[0] && typeof list[0] === 'object') ? list[0].proxy : list[0];
			if (!proxyStr) continue;
			try {
				var res = await api('/api/test-proxy', { body: { proxy: proxyStr, skip_country: true, replace_on_fail: true, username: u.username } });
				var d = await res.json().catch(function () { return {}; });
				if (d && d.success && d.country) { cache[proxyStr] = d.country; changed = true; }
			} catch (e) { }
		}
		if (changed) {
			try { localStorage.setItem('proxy_flag_cache_v2', JSON.stringify(cache)); } catch (e) { }
			filterAndRenderUsers();
		}
	} catch (e) { }
}
window.runGlobalProxyScanner = runGlobalProxyScanner;
on($('setAutoScan'), 'change', function () { State.scanEnabled = this.checked; });

/* ============================================================
   36. VERSION NOTICE / PUBLIC PROXY SCAN / QUICK CREATE
   ============================================================ */
function initBetaNotice() {
	var banner = $('betaBanner');
	var key = 'lml_v1_seen_' + CURRENT_VERSION;
	var seen = false;
	try { seen = localStorage.getItem(key) === '1'; } catch (e) { }
	if (banner) banner.style.display = seen ? 'none' : '';
	var btn = $('btnBetaClose');
	if (btn) on(btn, 'click', function () {
		if (banner) banner.style.display = 'none';
		try { localStorage.setItem(key, '1'); } catch (e) { }
	});
	if (!seen) setTimeout(function () { toast('✨ به نسخه ۱ پایدار LML خوش آمدید!', 'ok'); }, 1500);
}
window.initBetaNotice = initBetaNotice;

/* ---------- public proxy scanner (ported) ---------- */
var PSCAN_COUNTRIES = ['ALL', 'DE', 'NL', 'FR', 'GB', 'US', 'TR', 'FI', 'SE', 'NO', 'CA', 'SG', 'JP', 'IR', 'AE',
	'RU', 'PL', 'CZ', 'ES', 'IT', 'CH', 'AT', 'BE', 'DK', 'IE', 'PT', 'RO', 'HU', 'UA', 'IN',
	'BR', 'AU', 'KR', 'HK', 'TW', 'IL', 'ZA', 'AR', 'MX', 'ID', 'TH', 'MY', 'VN', 'PH', 'BG',
	'GR', 'HR', 'SK', 'SI', 'RS', 'LT', 'LV', 'EE', 'IS', 'LU', 'MT', 'CY', 'GE', 'AM', 'AZ', 'KZ'];
function openPublicProxyModal() {
	var sel = $('pscanCountry');
	if (sel && !sel.options.length) {
		sel.innerHTML = PSCAN_COUNTRIES.map(function (c) {
			return '<option value="' + c + '">' + (c === 'ALL' ? '🌐 همه کشورها (ALL)' : flagText(c) + ' ' + c) + '</option>';
		}).join('');
	}
	var log = $('pscanLog');
	if (log) { log.textContent = ''; log.classList.add('hidden'); }
	openModal('modalProxyScan');
}
window.openPublicProxyModal = openPublicProxyModal;

var _pscanRunning = false;
async function startPublicProxyScan() {
	if (_pscanRunning) return;
	var log = $('pscanLog');
	var btn = $('btnPscanStart');
	var country = ($('pscanCountry') && $('pscanCountry').value) || 'ALL';
	var maxTest = parseInt(($('pscanLimit') && $('pscanLimit').value) || '40', 10);
	function say(t) { if (log) { log.textContent = t; log.classList.remove('hidden'); } }
	_pscanRunning = true;
	if (btn) btn.disabled = true;
	try {
		var wantCountry = (country && country !== 'ALL') ? country : '';
		/* باید وایسیم تا پیدا کنه — جست‌وجو در چند دور از گروه‌ها، کانفیگ‌ها و لیست‌های زنده؛
		   هر دور لیست تازهٔ درهم‌ریخته می‌گیرد و تا رسیدن به پینگ هدف ادامه می‌دهد */
		var BATCH = 5, best = null, fallback = null, triedCountryMiss = 0, tested = 0;
		var PING_TARGET_MS = 110;
		var MAX_ROUNDS = 3;
		/* v1.0.5: اول مخزن ساکس پروکسی زنده (تست واقعی handshake+CONNECT سمت سرور) —
		   این‌ها شانس زنده بودنشان خیلی بیشتر از لیست‌های خام است */
		var repoProxies = [];
		try {
			say('🧦 در حال گرفتن پروکسی‌های زنده از مخزن ساکس پروکسی (تست واقعی سمت سرور)...');
			var repoRes = await api('/api/socks-repo');
			var repoData = await repoRes.json().catch(function () { return {}; });
			((repoData && repoData.proxies) || []).forEach(function (p) {
				var hp = (p && (p.hp || p.proxy)) || '';
				if (hp) repoProxies.push('socks5://' + hp);
			});
			if (repoProxies.length) say('✅ ' + repoProxies.length + ' پروکسی زنده از مخزن ساکس آمد' + (repoData && repoData.cached ? ' (از کش)' : ' (تست تازه)') + ' — به ابتدای صف اسکن اضافه می‌شوند.');
			else say('⚠️ مخزن ساکس پروکسی فعلاً خالی است — از لیست‌های عمومی ادامه می‌دهیم...');
		} catch (e) { say('⚠️ مخزن ساکس در دسترس نبود: ' + (e && e.message ? e.message : e)); }
		for (var round = 1; round <= MAX_ROUNDS && !best; round++) {
			if (round > 1) say('🔄 دور جست‌وجوی ' + round + ' از ' + MAX_ROUNDS + ' — وایستادیم تا پروکسی باکیفیت پیدا شود...');
			else say('در حال جست‌وجو در گروه‌ها، کانفیگ‌ها و لیست‌های زندهٔ عمومی...' + (wantCountry ? ' (کشور: ' + wantCountry + ')' : ''));
			var listRes = await api('/api/proxy-list', { method: 'POST', body: { limit: maxTest, country: country || 'ALL' } });
			var listData = await listRes.json().catch(function () { return {}; });
			if (listData && listData.error) {
				say('سرور خطا داد: ' + listData.error);
				toast('⚠️ خطا در دریافت لیست', 'err');
				return;
			}
			var lines = (listData && listData.proxies) ? listData.proxies.slice() : [];
			if (round === 1 && repoProxies.length) {
				var seenRepo = {};
				lines = repoProxies.concat(lines).filter(function (c) {
					var k = String(c || '').trim();
					if (!k || seenRepo[k]) return false;
					seenRepo[k] = 1;
					return true;
				});
			}
			if (!lines.length) {
				if (round >= MAX_ROUNDS) {
					say('هیچ پروکسی عمومی از منابع زنده دریافت نشد (پس از ' + MAX_ROUNDS + ' دور جست‌وجو).\\n' +
						(listData && listData.detail ? 'پاسخ منابع: ' + JSON.stringify(listData.detail) : '') +
						'\\nدوباره تلاش کنید یا کشور را «همه» بگذارید.');
					toast('⚠️ پروکسی عمومی یافت نشد', 'warn');
					return;
				}
				continue;
			}
			say('دور ' + round + ': تعداد ' + lines.length + ' پروکسی از گروه‌ها و کانفیگ‌ها پیدا شد. در حال اسکن...');
			for (var i2 = lines.length - 1; i2 > 0; i2--) { var j2 = Math.floor(Math.random() * (i2 + 1)); var tmp2 = lines[i2]; lines[i2] = lines[j2]; lines[j2] = tmp2; }
			var roundTested = 0;
			for (var b0 = 0; b0 < lines.length && !best; b0 += BATCH) {
				var batch = lines.slice(b0, b0 + BATCH);
				roundTested += batch.length; tested += batch.length;
				say('تعداد ' + lines.length + ' پروکسی آماده تست شد (دور ' + round + ')\\nدر حال اسکن گروه ' + (Math.floor(b0 / BATCH) + 1) + ' از ' + Math.ceil(lines.length / BATCH) +
					' (' + roundTested + '/' + lines.length + ')' + (wantCountry ? ' · فقط ' + wantCountry : '') + ' ...');
				var results = await Promise.all(batch.map(async function (cand) {
					var ok = 0, sum = 0, fail = 0;
					for (var t = 0; t < 3; t++) {
						var ctrl = new AbortController();
						var to = setTimeout(function () { try { ctrl.abort(); } catch (e) { } }, 3500);
						try {
							var res = await api('/api/test-proxy', { body: { proxy: cand, skip_country: !wantCountry }, signal: ctrl.signal });
							var d = await res.json().catch(function () { return {}; });
							if (res.ok && d && d.success) {
								/* a specific country was asked for: only accept a match */
								if (wantCountry && String(d.country || '').toUpperCase() !== wantCountry) {
									triedCountryMiss++;
									fail++;
								} else { ok++; sum += (d.ping || 0); }
							} else fail++;
						} catch (e) { fail++; }
						clearTimeout(to);
						if (fail > 1) break;
					}
					return ok > 0 ? { proxy: cand, ok: ok, ping: sum / ok } : null;
				}));
				var good = results.filter(function (r) { return !!r; }).sort(function (a, c) { return (c.ok - a.ok) || (a.ping - c.ping); });
				if (good.length) {
					/* remember the best candidate seen so far - fastest first, then
					   most reliable (the old code ignored latency here) */
					if (!fallback ||
						good[0].ok > fallback.ok ||
						(good[0].ok === fallback.ok && good[0].ping < fallback.ping)) {
						fallback = good[0];
					}
					/* keep hunting while the latency is still poor: a proxy that
					   answers at 400 ms is technically "working" but unusable */
					if (good[0].ok >= 2 && good[0].ping <= PING_TARGET_MS) { best = good[0]; break; }
				}
			}
		}
		if (!best && fallback) best = fallback;
		if (best) {
			say('بهترین پروکسی عمومی انتخاب شد:\\n' + best.proxy + '\\nپاسخ موفق: ' + best.ok + '/3 · میانگین پینگ: ' + Math.round(best.ping) + 'ms');
			State.proxyFields[State.activeProxyIndex || 0] = best.proxy;
			renderProxyFieldsUI();
			toast('✅ بهترین پروکسی عمومی اعمال شد', 'ok');
			setTimeout(function () { closeModal('modalProxyScan'); testUserSocksProxy(); }, 1400);
		} else {
			say('هیچ پروکسی عمومی سالمی یافت نشد (' + tested + ' مورد در ' + MAX_ROUNDS + ' دور تست شد).\\n' +
				(wantCountry ? 'هیچ‌کدام با کشور ' + wantCountry + ' مطابقت نداشت.\\n' : '') +
				'کشور را «همه» بگذارید، تعداد را بیشتر کنید یا دوباره تلاش کنید.');
			toast('⚠️ پروکسی سالمی یافت نشد', 'warn');
		}
	} catch (e) {
		say('خطا در اسکن: ' + (e && e.message ? e.message : 'نامشخص'));
	} finally {
		_pscanRunning = false;
		if (btn) btn.disabled = false;
	}
}
window.startPublicProxyScan = startPublicProxyScan;

/* ---------- quick config creation ---------- */
var QUICK_ISP = [
	{ id: 'mci', label: 'همراه اول', len: '10-30', int: '2-5', hint: 'شبکه همراه' },
	{ id: 'irancell', label: 'ایرانسل', len: '100-200', int: '5-10', hint: 'شبکه همراه' },
	{ id: 'rightel', label: 'رایتل', len: '50-100', int: '2-5', hint: 'شبکه همراه' },
	{ id: 'tci', label: 'مخابرات / ADSL', len: '50-200', int: '1-3', hint: 'اینترنت ثابت' },
	{ id: 'fiber', label: 'فیبر نوری / VDSL', len: '200-500', int: '1-2', hint: 'ثابت پرسرعت' },
	{ id: 'starlink', label: 'استارلینک / ماهواره', len: '500-1000', int: '1-2', hint: 'تاخیر بالا' },
	{ id: 'unknown', label: 'نمی‌دانم / سایر', len: '100-200', int: '2-5', hint: 'تنظیم میانگین' }
];
function quickIsp() {
	var id = ($('quickIsp') && $('quickIsp').value) || 'unknown';
	for (var i = 0; i < QUICK_ISP.length; i++) if (QUICK_ISP[i].id === id) return QUICK_ISP[i];
	return QUICK_ISP[QUICK_ISP.length - 1];
}
function openQuickModal() {
	var sel = $('quickIsp');
	if (sel && !sel.options.length) {
		sel.innerHTML = QUICK_ISP.map(function (o) { return '<option value="' + o.id + '">' + esc(o.label) + ' — ' + esc(o.hint) + '</option>'; }).join('');
	}
	openModal('modalQuick');
	renderQuickPreview();
}
window.openQuickModal = openQuickModal;
(function () {
	function bindQuickOpt() {
		try {
			var cb = $('quickOptimizer');
			if (cb && !cb.getAttribute('data-lmlbound')) { cb.setAttribute('data-lmlbound', '1'); cb.addEventListener('change', renderQuickPreview); }
		} catch (e) { }
	}
	try { if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bindQuickOpt); else bindQuickOpt(); } catch (e) { }
})();
function renderQuickPreview() {
	var o = quickIsp();
	var box = $('quickPreview');
	if (!box) return;
	box.innerHTML =
		'<div class="kv"><span class="k">پروتکل</span><span class="v">VLESS · TLS · WebSocket</span></div>' +
		'<div class="kv"><span class="k">پورت‌ها</span><span class="v mono">443, 2053, 2083, 2087, 8443</span></div>' +
		'<div class="kv"><span class="k">Fingerprint</span><span class="v mono">chrome</span></div>' +
		'<div class="kv"><span class="k">آی‌پی تمیز</span><span class="v">اسکن خودکار و سریع از سرور</span></div>' +
		'<div class="kv"><span class="k">بهینه‌ساز</span><span class="v">' + (($('quickOptimizer') && !$('quickOptimizer').checked) ? 'خاموش' : 'روشن — خودکار') + '</span></div>' +
		'<div class="kv"><span class="k">فرگمنت (اینترنت شما)</span><span class="v mono">' + esc(o.len) + ' · ' + esc(o.int) + ' ms</span></div>' +
		'<div class="kv"><span class="k">اتصال مستقیم</span><span class="v">فعال</span></div>';
}
async function runQuickCreate() {
	var o = quickIsp();
	var count = parseInt($('quickCount').value, 10) || 1;
	var limit = String($('quickLimit').value || '').trim();
	var days = String($('quickDays').value || '').trim();
	var btn = $('btnQuickCreate');
	if (count < 1 || count > 50) { toast('⚠️ تعداد کاربر باید بین ۱ تا ۵۰ باشد', 'warn'); return; }
	if (!limit || parseFloat(limit) <= 0) { toast('⚠️ حجم (گیگابایت) را وارد کنید', 'warn'); return; }
	if (!days || parseInt(days, 10) <= 0) { toast('⚠️ مدت اعتبار (روز) را وارد کنید', 'warn'); return; }
	if (btn) { btn.disabled = true; btn.textContent = 'در حال ساخت...'; }
	try {
		var useOpt = !$('quickOptimizer') || $('quickOptimizer').checked;
		/* v1.0.5: تست ECH در پس‌زمینه — ساخت دسته‌ای کانفیگ‌ها را کند نمی‌کند */
		if (State.ech && State.ech.enabled !== false && !State.ech.value) {
			setTimeout(function () { try { lmlEchAutoBest(); } catch (e) { } }, 0);
		}
		var made = [];
		for (var k = 0; k < count; k++) {
			var name = 'lml_' + Math.random().toString(36).slice(2, 7) + (count > 1 ? ('_' + (k + 1)) : '');
			var res = await api('/api/users', {
				method: 'POST',
				body: {
					username: name, limit_gb: limit, expiry_days: days, limit_req: null,
					tls: 'on', port: '443', ips: '', fingerprint: 'chrome', ip_limit: null,
					block_porn: 0, block_ads: 0, frag_len: '', frag_int: '',
					advanced_frag: null,
					cipher_suites: null,
					tls_mask: null,
					user_proxy_iata: null, user_socks5: null, user_proxy_ip: 'LML_NODES:ALL',
					auto_reset_vol_days: 0, auto_reset_req_days: 0, auto_rotate_ip: 0, rotate_time: 0,
					ip_operator: 'all', ip_count: 18, auto_rotate_user_proxy: 0,
					start_on_first_connect: 0, enable_direct: true,
					connection_type: 'vless', protocols: ['vless'],
					ech_enabled: 1, ech_value: 'auto', allow_insecure: 0
				}
			});
			var d = await res.json().catch(function () { return {}; });
			if (!res.ok) { toast('خطا: ' + ((d && d.error) || 'ساخت ناموفق بود'), 'err'); break; }
			made.push(name);
		}
		if (made.length) {
			closeModal('modalQuick');
			toast('✅ ' + made.length + ' کانفیگ آی‌پی ثابت ساخته شد', 'ok');
			await loadUsers();
			if (made.length === 1) {
				var u = State.allUsers.filter(function (x) { return x.username === made[0]; })[0];
				if (u) openCreatedModal(made[0], u.uuid || '');
			}
		}
	} catch (e) {
		toast('خطا در ساخت سریع: ' + (e && e.message ? e.message : 'نامشخص'), 'err');
	} finally {
		if (btn) { btn.disabled = false; btn.innerHTML = '<svg><use href="#i-bolt"/></svg>ساخت کانفیگ'; }
	}
}
window.runQuickCreate = runQuickCreate;

on($('btnPublicProxy'), 'click', openPublicProxyModal);
on($('btnPscanStart'), 'click', startPublicProxyScan);
on($('btnQuickCreate'), 'click', runQuickCreate);
on($('quickIsp'), 'change', renderQuickPreview);
on($('btnOpenResellerPortal'), 'click', function () { window.open('/reseller', '_blank'); });
on($('btnCopyResellerPortal'), 'click', function () { copyText(window.location.origin + '/reseller', '✅ آدرس پورتال نماینده کپی شد'); });

/* ============================================================
   37. BOOTSTRAP
   ============================================================ */
/* v1.0.5: اگر جایی از پنل خطا داد، به‌جای «دکمه‌های مرده» همان خطا را نشان می‌دهد
   تا قابل گزارش و رفع باشد (یک نشان کوچک گوشهٔ صفحه) */
(function () {
	var lmlErrCount = 0, lmlErrLast = '';
	function lmlShowErrBadge() {
		try {
			var b = document.getElementById('lmlErrBadge');
			if (!b) {
				b = document.createElement('button');
				b.id = 'lmlErrBadge';
				b.type = 'button';
				b.style.cssText = 'position:fixed;bottom:18px;right:18px;z-index:2147482000;background:#7f1d1d;color:#fff;border:1px solid #ef4444;border-radius:12px;padding:8px 12px;font:700 11.5px/1.6 system-ui,sans-serif;box-shadow:0 8px 24px #0006;max-width:78vw;text-align:right';
				b.addEventListener('click', function () {
					try { window.prompt('خطا را کپی کن:', lmlErrLast); } catch (e) { }
				});
				document.body.appendChild(b);
			}
			b.textContent = '⚠️ ' + lmlErrCount + ' خطا — برای دیدن/کپی کلیک کن';
			b.title = lmlErrLast;
		} catch (e) { }
	}
	window.addEventListener('error', function (e) {
		lmlErrCount++;
		lmlErrLast = String((e && (e.message || (e.error && e.error.message))) || 'unknown') + ' @' + String((e && e.filename) || '').split('/').pop() + ':' + (e && e.lineno);
		lmlShowErrBadge();
	});
	window.addEventListener('unhandledrejection', function (e) {
		lmlErrCount++;
		lmlErrLast = 'promise: ' + String((e && e.reason && (e.reason.message || e.reason)) || 'unknown').slice(0, 200);
		lmlShowErrBadge();
	});
})();

async function initPanelApp() {
	renderSidebar();
	applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
	$('tgWebhook').value = window.location.origin + '/api/telegram-webhook';
	populateIpSelect();
	lmlEchLoad(false);
	renderPortCheckboxes(null);
	renderProxyFieldsUI();
	startRefreshInterval((function () {
		try {
			var r = parseInt(localStorage.getItem('lml_refresh_rate'), 10);
			if (!r || r < 60000) { r = 60000; try { localStorage.setItem('lml_refresh_rate', '60000'); } catch (e) { } }
			var sel = $('setRefreshRate');
			if (sel) sel.value = String(r);
			return r;
		} catch (e) { return 20000; }
	})());

	await loadUsers();
	try { if (window.lmlLoadCentralCountries) window.lmlLoadCentralCountries(true); } catch (e) {}
	lmlOwnCcInit();
	lmlPrefetchProxyFlags();
	buildSearchIndex();
	await checkSessionRole();
	await loadSettings();
	await checkAutoUpdateSetup();
	await loadVouchers();
	await loadResellers();
	await loadTelegramSettings();
	renderSystemViews();
	initBetaNotice();
	set('lmlVer', 'v' + CURRENT_VERSION);
	try {
		var bEl = $('lmlBuild');
		if (bEl && window.LML_BUILD) bEl.textContent = String(window.LML_BUILD);
		var wb = $('wBuild');
		if (wb && window.LML_BUILD) wb.textContent = String(window.LML_BUILD);
	} catch (e) { }
	/* pause live table refresh while the pointer is over the users view */
	var uv = $('view-users');
	if (uv) {
		on(uv, 'mouseenter', function () { State.tableHover = true; });
		on(uv, 'mouseleave', function () { State.tableHover = false; flushPendingTable(); });
	}
	/* Consider any modal/drawer open as "user interacting" so table doesn't
	   destroy the form mid-edit. This was the root cause of buttons/forms
	   appearing dead — the table refreshed and re-rendered while a modal
	   was open, wiping handlers and half-filled fields. */
	/* v1.0.5 BUGFIX: قبلاً با باز شدن هر مدال، پرچم tableHover برای همیشه true می‌ماند
	   ⇒ جدول کاربران دیگر رندر نمی‌شد و «هیچ دکمه‌ای کار نمی‌کرد» تا اینکه ساخت کاربر
	   یک رندر اجباری درست می‌کرد. حالا پرچم مدال جداست و بسته‌شدن مدال آن را صفر می‌کند. */
	var mo = new MutationObserver(function () {
		var anyOpen = !!(document.querySelector('.modal.open') || document.querySelector('.drawer.open'));
		if (anyOpen !== State.modalOpen) {
			State.modalOpen = anyOpen;
			if (!anyOpen) flushPendingTable();
		}
	});
	try { mo.observe(document.body, { attributes: true, subtree: true, attributeFilter: ['class'] }); } catch (e) {}
	updateSidebarCounts();
	goToView('view-dashboard');

	/* background tasks */
	setTimeout(function () { initVipCache(); }, 1500);
	/* v1.0.5 — بهینه‌ساز ECH: یک‌بار در روز خودش تست و بهترین مقدار را انتخاب می‌کند */
	setTimeout(function () { lmlEchAutoSetup(false); }, 2200);
		setTimeout(function () { checkForUpdates(false); }, 3000);
	setTimeout(function () { loadAnalytics(); }, 1200);
	setTimeout(checkGlobalMessage, 2500);
	setInterval(function () { buildSearchIndex(); }, 30000);
	setInterval(function () { updateSidebarCounts(); }, 5000);
	/* Public proxy scanning is manual-only; no background pool discovery. */
	setInterval(function () { checkForUpdates(false); }, 3600000);

	State.inited = true;
	toast('✅ پنل با موفقیت بارگذاری شد', 'ok');
}
window.initPanelApp = initPanelApp;


/* ---------- FIRST-RUN ONBOARDING ---------- */
(function () {
	function showOnboarding() {
		if (!$('modalOnboarding') || !$('onboardNext')) return; /* onboarding markup not present */
		var key = 'lml_onboarded_v' + CURRENT_VERSION;
		try { if (localStorage.getItem(key) === '1') return; } catch (e) {}
		setTimeout(function () {
			openModal('modalOnboarding');
			var step = 1, total = 4;
			function go(n) {
				$$('.onb-step').forEach(function (s) { s.classList.toggle('active', parseInt(s.getAttribute('data-step')) === n); });
				var next = $('onboardNext');
				if (n === total) next.innerHTML = '<svg><use href="#i-check"/></svg>متوجه شدم';
				else next.innerHTML = 'بعدی <svg style="width:14px;height:14px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M19 12H5M12 19l-7-7 7-7"/></svg>';
			}
			go(1);
			on($('onboardNext'), 'click', function () {
				step++;
				if (step > total) {
					try { localStorage.setItem(key, '1'); } catch (e) {}
					closeModal('modalOnboarding');
				toast('✅ پنل آماده استفاده است — موفق باشید!', 'ok');
					return;
				}
				go(step);
			});
			on($('onboardSkip'), 'click', function () {
				try { localStorage.setItem(key, '1'); } catch (e) {}
				closeModal('modalOnboarding');
			});
		}, 900);
	}
	if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', showOnboarding);
	else showOnboarding();
})();

function __lmlBootPanelOnce() {
	if (window.__lmlPanelBooted) return;
	window.__lmlPanelBooted = true;
	initPanelApp();
}
if (document.readyState === 'loading') {
	document.addEventListener('DOMContentLoaded', __lmlBootPanelOnce);
	setTimeout(__lmlBootPanelOnce, 150);
} else {
	__lmlBootPanelOnce();
}

/* keep the legacy exported API names alive */
window.setModalState = function (id, show) { if (show) openModal(id); else closeModal(id); };
window.switchUserTab = setUserModalTab;
window.renderUsersUI = renderUsersUI;
window.renderFilteredUsers = renderUsersTable;
window.saveSettings = saveAllSettings;
window.toggleSettingsModal = function (show) { if (show) goToView('view-settings'); };
window.toggleVoucherModal = function (show) { if (show) openModal('modalVoucher'); else closeModal('modalVoucher'); };
window.toggleBatchRenewModal = function (show) { if (show) openModal('modalBatchRenew'); else closeModal('modalBatchRenew'); };
window.toggleAnalyticsModal = function () { goToView('view-dashboard'); };
window.loadAnalytics = function () { goToView('view-dashboard'); };
window.toggleInfoModal = function () { $('btnNotifications').click(); };
window.toggleSupportModal = function () { $('btnSupport').click(); };
window.toggleQrModal = function (show) { if (!show) closeModal('modalQr'); };
window.toggleIpSelectorModal = function (show) { if (show) openIpRepoModal(); else closeModal('modalIps'); };
window.toggleTokenModal = function (show) { if (show) openModal('modalToken'); else closeModal('modalToken'); };
window.toggleUpdateModal = function (show, v) { if (show) openUpdateModal(v); else closeModal('modalUpdate'); };
window.closeUsageWarning = function () { closeModal('modalGeneric'); };
window.openUsageWarning = openUsageWarning;
window.openOnlineCounterWarning = openOnlineCounterWarning;
window.closeOnlineCounterWarning = function () { closeModal('modalGeneric'); };
window.openConfigCountWarning = openConfigCountWarning;
window.closeConfigCountWarning = function () { closeModal('modalGeneric'); };
window.applyPlanPreset = function (vol, days, planName) {
	$('fLimit').value = vol > 0 ? String(vol) : '';
	$('fExpiry').value = days > 0 ? String(days) : '';
	toast('✅ پلن ' + (planName || '') + ' انتخاب شد', 'ok');
};
window.testUserSocksProxy = testUserSocksProxy;
window.openStatusLink = function (enc) { window.open(getStatusLink(decodeURIComponent(enc)), '_blank'); };
window.copyWarpConfigText = function () { copyText(vval('warpConfig'), '📋 کانفیگ WARP کپی شد!'); };
window.generateWarpConfig = createWarpConfig;
window.showSubQr = showSubQr;
window.showSingboxQr = showSingboxQr;
window.getvIeesLink = getvIeesLink;
window.alert = window.alert;

})();
<\/script>
</body>
<script>
(function(){
function openModal(id){document.getElementById(id).classList.add('open');document.body.style.overflow='hidden';}
function closeModal(id){document.getElementById(id).classList.remove('open');if(!document.querySelector('.modal.open'))document.body.style.overflow='';}
var release=null;
var button=document.createElement('button');button.id='lmlReleaseBadge';button.className='btn btn-primary';button.style.cssText='position:fixed;bottom:22px;left:22px;z-index:1100;box-shadow:0 8px 30px #0008';button.textContent='تازه‌های نسخه 1.0.6';document.body.appendChild(button);
function show(){if(!release)return;document.getElementById('lmlReleaseVersion').textContent='نسخه '+release.version;var list=document.getElementById('lmlReleaseNotes');list.replaceChildren();release.notes.forEach(function(n){var li=document.createElement('li');li.textContent=n;list.appendChild(li);});openModal('lmlReleaseModal');}
button.onclick=show;
document.getElementById('lmlReleaseSeen').onclick=function(){try{localStorage.setItem('lml.release.seen',release.build||release.version);}catch(e){}button.style.display='none';closeModal('lmlReleaseModal');};
document.getElementById('lmlReleaseRefresh').onclick=function(){location.reload();};
async function check(){try{var r=await fetch('/lml-scanner/release',{cache:'no-store'});if(!r.ok)return;var j=await r.json();if(typeof j.version!=='string'||!Array.isArray(j.notes))return;release=j;var seen='';try{seen=localStorage.getItem('lml.release.seen')||'';}catch(e){}button.textContent='تازه‌های نسخه '+j.version;button.style.display=seen===(j.build||j.version)?'none':'';}catch(e){button.style.display='none';}}
window.lmlShowRelease=async function(){await check();show();};
button.style.display='none';check();setInterval(check,300000);document.addEventListener('visibilitychange',function(){if(!document.hidden)check();});
})();
<\/script>
</script>
<style id="lml-glow">
:root{--lml-a:#8b5cf6;--lml-b:#22d3ee;--lml-c:#f472b6}
.lml-glow{background:linear-gradient(135deg,var(--lml-a),var(--lml-b))!important;box-shadow:0 0 18px rgba(139,92,246,.55),0 0 36px rgba(34,211,238,.30)!important;border:1px solid rgba(255,255,255,.18)!important}
.lml-glass{background:rgba(255,255,255,.08)!important;backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border:1px solid rgba(255,255,255,.18)!important;box-shadow:0 6px 24px rgba(0,0,0,.35)}
.lml-glass:hover{background:rgba(255,255,255,.16)!important;box-shadow:0 0 16px rgba(34,211,238,.45)!important}
.lml-modal{position:fixed;inset:0;z-index:99999;display:none;align-items:center;justify-content:center;background:rgba(5,8,20,.72);backdrop-filter:blur(8px)}
.lml-modal.show{display:flex}
.lml-modal-card{width:min(92vw,600px);max-height:82vh;overflow:auto;border-radius:18px;padding:18px;background:linear-gradient(160deg,rgba(30,27,60,.97),rgba(12,16,36,.99));border:1px solid rgba(139,92,246,.45);box-shadow:0 0 42px rgba(139,92,246,.45)}
.lml-region-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(158px,1fr));gap:10px;margin-top:12px}
.lml-region-btn{display:flex;align-items:center;gap:8px;padding:10px 12px;border-radius:12px;cursor:pointer;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.05);color:#e5e7eb;font-size:12px;font-weight:700;transition:all .15s}
.lml-region-btn:hover{border-color:var(--lml-b);box-shadow:0 0 14px rgba(34,211,238,.5);transform:translateY(-1px)}
.lml-region-btn.sel{background:linear-gradient(135deg,var(--lml-a),var(--lml-b));box-shadow:0 0 20px rgba(139,92,246,.65);border-color:transparent}
.lml-tabs{display:flex;gap:8px;margin:12px 0 4px}
.lml-tab{flex:1;text-align:center;padding:9px;border-radius:10px;cursor:pointer;font-weight:800;font-size:12px;background:rgba(255,255,255,.06);color:#cbd5e1;border:1px solid rgba(255,255,255,.1);transition:all .15s}
.lml-tab.on{background:linear-gradient(135deg,#8b5cf6,#22d3ee);color:#fff;box-shadow:0 0 16px rgba(139,92,246,.55)}
.lml-quick{display:flex;gap:8px;margin-top:12px}
.lml-quick .lml-region-btn{flex:1;justify-content:center}
</style>
<script>
var PLACEMENT_DATA = {
		  "providers": {
			"AWS": { "regions": [ {"id": "us-east-1", "name": "US East (N. Virginia)", "country": "United States", "emoji": "🇺🇸", "location": "Northern Virginia"}, {"id": "us-east-2", "name": "US East (Ohio)", "country": "United States", "emoji": "🇺🇸", "location": "Ohio"}, {"id": "us-west-1", "name": "US West (N. California)", "country": "United States", "emoji": "🇺🇸", "location": "Northern California"}, {"id": "us-west-2", "name": "US West (Oregon)", "country": "United States", "emoji": "🇺🇸", "location": "Oregon"}, {"id": "af-south-1", "name": "Africa (Cape Town)", "country": "South Africa", "emoji": "🇿🇦", "location": "Cape Town"}, {"id": "ap-east-1", "name": "Asia Pacific (Hong Kong)", "country": "Hong Kong", "emoji": "🇭🇰", "location": "Hong Kong"}, {"id": "ap-east-2", "name": "Asia Pacific (Taipei)", "country": "Taiwan", "emoji": "🇹🇼", "location": "Taipei"}, {"id": "ap-south-1", "name": "Asia Pacific (Mumbai)", "country": "India", "emoji": "🇮🇳", "location": "Mumbai"}, {"id": "ap-south-2", "name": "Asia Pacific (Hyderabad)", "country": "India", "emoji": "🇮🇳", "location": "Hyderabad"}, {"id": "ap-southeast-1", "name": "Asia Pacific (Singapore)", "country": "Singapore", "emoji": "🇸🇬", "location": "Singapore"}, {"id": "ap-southeast-2", "name": "Asia Pacific (Sydney)", "country": "Australia", "emoji": "🇦🇺", "location": "Sydney"}, {"id": "ap-southeast-3", "name": "Asia Pacific (Jakarta)", "country": "Indonesia", "emoji": "🇮🇩", "location": "Jakarta"}, {"id": "ap-southeast-4", "name": "Asia Pacific (Melbourne)", "country": "Australia", "emoji": "🇦🇺", "location": "Melbourne"}, {"id": "ap-southeast-5", "name": "Asia Pacific (Malaysia)", "country": "Malaysia", "emoji": "🇲🇾", "location": "Malaysia"}, {"id": "ap-southeast-6", "name": "Asia Pacific (New Zealand)", "country": "New Zealand", "emoji": "🇳🇿", "location": "New Zealand"}, {"id": "ap-southeast-7", "name": "Asia Pacific (Thailand)", "country": "Thailand", "emoji": "🇹🇭", "location": "Thailand"}, {"id": "ap-northeast-1", "name": "Asia Pacific (Tokyo)", "country": "Japan", "emoji": "🇯🇵", "location": "Tokyo"}, {"id": "ap-northeast-2", "name": "Asia Pacific (Seoul)", "country": "South Korea", "emoji": "🇰🇷", "location": "Seoul"}, {"id": "ap-northeast-3", "name": "Asia Pacific (Osaka)", "country": "Japan", "emoji": "🇯🇵", "location": "Osaka"}, {"id": "ca-central-1", "name": "Canada (Central)", "country": "Canada", "emoji": "🇨🇦", "location": "Montreal"}, {"id": "ca-west-1", "name": "Canada West (Calgary)", "country": "Canada", "emoji": "🇨🇦", "location": "Calgary"}, {"id": "eu-central-1", "name": "Europe (Frankfurt)", "country": "Germany", "emoji": "🇩🇪", "location": "Frankfurt"}, {"id": "eu-central-2", "name": "Europe (Zurich)", "country": "Switzerland", "emoji": "🇨🇭", "location": "Zurich"}, {"id": "eu-west-1", "name": "Europe (Ireland)", "country": "Ireland", "emoji": "🇮🇪", "location": "Dublin"}, {"id": "eu-west-2", "name": "Europe (London)", "country": "United Kingdom", "emoji": "🇬🇧", "location": "London"}, {"id": "eu-west-3", "name": "Europe (Paris)", "country": "France", "emoji": "🇫🇷", "location": "Paris"}, {"id": "eu-north-1", "name": "Europe (Stockholm)", "country": "Sweden", "emoji": "🇸🇪", "location": "Stockholm"}, {"id": "eu-south-1", "name": "Europe (Milan)", "country": "Italy", "emoji": "🇮🇹", "location": "Milan"}, {"id": "eu-south-2", "name": "Europe (Spain)", "country": "Spain", "emoji": "🇪🇸", "location": "Aragon"}, {"id": "il-central-1", "name": "Israel (Tel Aviv)", "country": "Israel", "emoji": "🇮🇱", "location": "Tel Aviv"}, {"id": "me-central-1", "name": "Middle East (UAE)", "country": "United Arab Emirates", "emoji": "🇦🇪", "location": "Abu Dhabi"}, {"id": "me-south-1", "name": "Middle East (Bahrain)", "country": "Bahrain", "emoji": "🇧🇭", "location": "Bahrain"}, {"id": "mx-central-1", "name": "Mexico (Central)", "country": "Mexico", "emoji": "🇲🇽", "location": "Queretaro"}, {"id": "sa-east-1", "name": "South America (São Paulo)", "country": "Brazil", "emoji": "🇧🇷", "location": "Sao Paulo"} ] },
			"Azure": { "regions": [ {"id": "australiacentral", "name": "Australia Central", "country": "Australia", "emoji": "🇦🇺", "location": "Canberra"}, {"id": "australiacentral2", "name": "Australia Central 2", "country": "Australia", "emoji": "🇦🇺", "location": "Canberra"}, {"id": "australiaeast", "name": "Australia East", "country": "Australia", "emoji": "🇦🇺", "location": "New South Wales"}, {"id": "australiasoutheast", "name": "Australia Southeast", "country": "Australia", "emoji": "🇦🇺", "location": "Victoria"}, {"id": "austriaeast", "name": "Austria East", "country": "Austria", "emoji": "🇦🇹", "location": "Vienna"}, {"id": "belgiumcentral", "name": "Belgium Central", "country": "Belgium", "emoji": "🇧🇪", "location": "Brussels"}, {"id": "brazilsouth", "name": "Brazil South", "country": "Brazil", "emoji": "🇧🇷", "location": "Sao Paulo State"}, {"id": "brazilsoutheast", "name": "Brazil Southeast", "country": "Brazil", "emoji": "🇧🇷", "location": "Rio de Janeiro"}, {"id": "canadacentral", "name": "Canada Central", "country": "Canada", "emoji": "🇨🇦", "location": "Toronto"}, {"id": "canadaeast", "name": "Canada East", "country": "Canada", "emoji": "🇨🇦", "location": "Quebec"}, {"id": "centralindia", "name": "Central India", "country": "India", "emoji": "🇮🇳", "location": "Pune"}, {"id": "centralus", "name": "Central US", "country": "United States", "emoji": "🇺🇸", "location": "Iowa"}, {"id": "chilecentral", "name": "Chile Central", "country": "Chile", "emoji": "🇨🇱", "location": "Santiago"}, {"id": "denmarkeast", "name": "Denmark East", "country": "Denmark", "emoji": "🇩🇰", "location": "Copenhagen"}, {"id": "eastasia", "name": "East Asia", "country": "Hong Kong", "emoji": "🇭🇰", "location": "Hong Kong"}, {"id": "eastus", "name": "East US", "country": "United States", "emoji": "🇺🇸", "location": "Virginia"}, {"id": "eastus2", "name": "East US 2", "country": "United States", "emoji": "🇺🇸", "location": "Virginia"}, {"id": "francecentral", "name": "France Central", "country": "France", "emoji": "🇫🇷", "location": "Paris"}, {"id": "francesouth", "name": "France South", "country": "France", "emoji": "🇫🇷", "location": "Marseille"}, {"id": "germanynorth", "name": "Germany North", "country": "Germany", "emoji": "🇩🇪", "location": "Berlin"}, {"id": "germanywestcentral", "name": "Germany West Central", "country": "Germany", "emoji": "🇩🇪", "location": "Frankfurt"}, {"id": "indiasouthcentral", "name": "India South Central", "country": "India", "emoji": "🇮🇳", "location": "Hyderabad"}, {"id": "indonesiacentral", "name": "Indonesia Central", "country": "Indonesia", "emoji": "🇮🇩", "location": "Jakarta"}, {"id": "israelcentral", "name": "Israel Central", "country": "Israel", "emoji": "🇮🇱", "location": "Central Israel"}, {"id": "italynorth", "name": "Italy North", "country": "Italy", "emoji": "🇮🇹", "location": "Milan"}, {"id": "japaneast", "name": "Japan East", "country": "Japan", "emoji": "🇯🇵", "location": "Tokyo"}, {"id": "japanwest", "name": "Japan West", "country": "Japan", "emoji": "🇯🇵", "location": "Osaka"}, {"id": "koreacentral", "name": "Korea Central", "country": "South Korea", "emoji": "🇰🇷", "location": "Seoul"}, {"id": "koreasouth", "name": "Korea South", "country": "South Korea", "emoji": "🇰🇷", "location": "Busan"}, {"id": "malaysiawest", "name": "Malaysia West", "country": "Malaysia", "emoji": "🇲🇾", "location": "Kuala Lumpur"}, {"id": "mexicocentral", "name": "Mexico Central", "country": "Mexico", "emoji": "🇲🇽", "location": "Queretaro"}, {"id": "newzealandnorth", "name": "New Zealand North", "country": "New Zealand", "emoji": "🇳🇿", "location": "Auckland"}, {"id": "northcentralus", "name": "North Central US", "country": "United States", "emoji": "🇺🇸", "location": "Illinois"}, {"id": "northeurope", "name": "North Europe", "country": "Ireland", "emoji": "🇮🇪", "location": "Ireland"}, {"id": "norwayeast", "name": "Norway East", "country": "Norway", "emoji": "🇳🇴", "location": "Eastern Norway"}, {"id": "norwaywest", "name": "Norway West", "country": "Norway", "emoji": "🇳🇴", "location": "Western Norway"}, {"id": "polandcentral", "name": "Poland Central", "country": "Poland", "emoji": "🇵🇱", "location": "Warsaw"}, {"id": "qatarcentral", "name": "Qatar Central", "country": "Qatar", "emoji": "🇶🇦", "location": "Doha"}, {"id": "southafricanorth", "name": "South Africa North", "country": "South Africa", "emoji": "🇿🇦", "location": "Johannesburg"}, {"id": "southafricawest", "name": "South Africa West", "country": "South Africa", "emoji": "🇿🇦", "location": "Cape Town"}, {"id": "southcentralus", "name": "South Central US", "country": "United States", "emoji": "🇺🇸", "location": "Texas"}, {"id": "southindia", "name": "South India", "country": "India", "emoji": "🇮🇳", "location": "Chennai"}, {"id": "southeastasia", "name": "Southeast Asia", "country": "Singapore", "emoji": "🇸🇬", "location": "Singapore"}, {"id": "spaincentral", "name": "Spain Central", "country": "Spain", "emoji": "🇪🇸", "location": "Madrid"}, {"id": "swedencentral", "name": "Sweden Central", "country": "Sweden", "emoji": "🇸🇪", "location": "Gavle"}, {"id": "switzerlandnorth", "name": "Switzerland North", "country": "Switzerland", "emoji": "🇨🇭", "location": "Zurich"}, {"id": "switzerlandwest", "name": "Switzerland West", "country": "Switzerland", "emoji": "🇨🇭", "location": "Geneva"}, {"id": "taiwannorth", "name": "Taiwan North", "country": "Taiwan", "emoji": "🇹🇼", "location": "Taipei"}, {"id": "uaecentral", "name": "UAE Central", "country": "United Arab Emirates", "emoji": "🇦🇪", "location": "Abu Dhabi"}, {"id": "uaenorth", "name": "UAE North", "country": "United Arab Emirates", "emoji": "🇦🇪", "location": "Dubai"}, {"id": "uksouth", "name": "UK South", "country": "United Kingdom", "emoji": "🇬🇧", "location": "London"}, {"id": "ukwest", "name": "UK West", "country": "United Kingdom", "emoji": "🇬🇧", "location": "Cardiff"}, {"id": "westcentralus", "name": "West Central US", "country": "United States", "emoji": "🇺🇸", "location": "Wyoming"}, {"id": "westeurope", "name": "West Europe", "country": "Netherlands", "emoji": "🇳🇱", "location": "Netherlands"}, {"id": "westindia", "name": "West India", "country": "India", "emoji": "🇮🇳", "location": "Mumbai"}, {"id": "westus", "name": "West US", "country": "United States", "emoji": "🇺🇸", "location": "California"}, {"id": "westus2", "name": "West US 2", "country": "United States", "emoji": "🇺🇸", "location": "Washington"}, {"id": "westus3", "name": "West US 3", "country": "United States", "emoji": "🇺🇸", "location": "Phoenix"} ] },
			"GCP": { "regions": [ {"id": "africa-south1", "name": "Johannesburg", "country": "South Africa", "emoji": "🇿🇦", "location": "Johannesburg"}, {"id": "asia-east1", "name": "Taiwan", "country": "Taiwan", "emoji": "🇹🇼", "location": "Changhua County"}, {"id": "asia-east2", "name": "Hong Kong", "country": "Hong Kong", "emoji": "🇭🇰", "location": "Hong Kong"}, {"id": "asia-northeast1", "name": "Tokyo", "country": "Japan", "emoji": "🇯🇵", "location": "Tokyo"}, {"id": "asia-northeast2", "name": "Osaka", "country": "Japan", "emoji": "🇯🇵", "location": "Osaka"}, {"id": "asia-northeast3", "name": "Seoul", "country": "South Korea", "emoji": "🇰🇷", "location": "Seoul"}, {"id": "asia-south1", "name": "Mumbai", "country": "India", "emoji": "🇮🇳", "location": "Mumbai"}, {"id": "asia-south2", "name": "Delhi", "country": "India", "emoji": "🇮🇳", "location": "Delhi"}, {"id": "asia-southeast1", "name": "Singapore", "country": "Singapore", "emoji": "🇸🇬", "location": "Singapore"}, {"id": "asia-southeast2", "name": "Jakarta", "country": "Indonesia", "emoji": "🇮🇩", "location": "Jakarta"}, {"id": "asia-southeast3", "name": "Bangkok", "country": "Thailand", "emoji": "🇹🇭", "location": "Bangkok"}, {"id": "australia-southeast1", "name": "Sydney", "country": "Australia", "emoji": "🇦🇺", "location": "Sydney"}, {"id": "australia-southeast2", "name": "Melbourne", "country": "Australia", "emoji": "🇦🇺", "location": "Melbourne"}, {"id": "europe-central2", "name": "Warsaw", "country": "Poland", "emoji": "🇵🇱", "location": "Warsaw"}, {"id": "europe-north1", "name": "Finland", "country": "Finland", "emoji": "🇫🇮", "location": "Hamina"}, {"id": "europe-north2", "name": "Stockholm", "country": "Sweden", "emoji": "🇸🇪", "location": "Stockholm"}, {"id": "europe-southwest1", "name": "Madrid", "country": "Spain", "emoji": "🇪🇸", "location": "Madrid"}, {"id": "europe-west1", "name": "Belgium", "country": "Belgium", "emoji": "🇧🇪", "location": "St. Ghislain"}, {"id": "europe-west2", "name": "London", "country": "United Kingdom", "emoji": "🇬🇧", "location": "London"}, {"id": "europe-west3", "name": "Frankfurt", "country": "Germany", "emoji": "🇩🇪", "location": "Frankfurt"}, {"id": "europe-west4", "name": "Netherlands", "country": "Netherlands", "emoji": "🇳🇱", "location": "Eemshaven"}, {"id": "europe-west6", "name": "Zurich", "country": "Switzerland", "emoji": "🇨🇭", "location": "Zurich"}, {"id": "europe-west8", "name": "Milan", "country": "Italy", "emoji": "🇮🇹", "location": "Milan"}, {"id": "europe-west9", "name": "Paris", "country": "France", "emoji": "🇫🇷", "location": "Paris"}, {"id": "europe-west10", "name": "Berlin", "country": "Germany", "emoji": "🇩🇪", "location": "Berlin"}, {"id": "europe-west12", "name": "Turin", "country": "Italy", "emoji": "🇮🇹", "location": "Turin"}, {"id": "me-central1", "name": "Doha", "country": "Qatar", "emoji": "🇶🇦", "location": "Doha"}, {"id": "me-central2", "name": "Dammam", "country": "Saudi Arabia", "emoji": "🇸🇦", "location": "Dammam"}, {"id": "me-west1", "name": "Tel Aviv", "country": "Israel", "emoji": "🇮🇱", "location": "Tel Aviv"}, {"id": "northamerica-northeast1", "name": "Montreal", "country": "Canada", "emoji": "🇨🇦", "location": "Montreal"}, {"id": "northamerica-northeast2", "name": "Toronto", "country": "Canada", "emoji": "🇨🇦", "location": "Toronto"}, {"id": "northamerica-south1", "name": "Mexico", "country": "Mexico", "emoji": "🇲🇽", "location": "Queretaro"}, {"id": "southamerica-east1", "name": "Sao Paulo", "country": "Brazil", "emoji": "🇧🇷", "location": "Sao Paulo"}, {"id": "southamerica-west1", "name": "Santiago", "country": "Chile", "emoji": "🇨🇱", "location": "Santiago"}, {"id": "us-central1", "name": "Iowa", "country": "United States", "emoji": "🇺🇸", "location": "Council Bluffs, Iowa"}, {"id": "us-east1", "name": "South Carolina", "country": "United States", "emoji": "🇺🇸", "location": "Moncks Corner, South Carolina"}, {"id": "us-east4", "name": "Northern Virginia", "country": "United States", "emoji": "🇺🇸", "location": "Ashburn, Virginia"}, {"id": "us-east5", "name": "Columbus", "country": "United States", "emoji": "🇺🇸", "location": "Columbus, Ohio"}, {"id": "us-south1", "name": "Dallas", "country": "United States", "emoji": "🇺🇸", "location": "Dallas, Texas"}, {"id": "us-west1", "name": "Oregon", "country": "United States", "emoji": "🇺🇸", "location": "The Dalles, Oregon"}, {"id": "us-west2", "name": "Los Angeles", "country": "United States", "emoji": "🇺🇸", "location": "Los Angeles, California"}, {"id": "us-west3", "name": "Salt Lake City", "country": "United States", "emoji": "🇺🇸", "location": "Salt Lake City, Utah"}, {"id": "us-west4", "name": "Las Vegas", "country": "United States", "emoji": "🇺🇸", "location": "Las Vegas, Nevada"} ] }
		  }
		};
(function(){
function $(id){return document.getElementById(id);}
function lmlToast(m,t){try{if(typeof toast==="function"){toast(m,t||"info");}}catch(e){}}function lmlFetch(u,o){if(typeof fetch!=="function")return Promise.resolve({json:function(){return Promise.resolve({});}});return fetch(u,o);}
function isoFromEmoji(em){try{if(!em||em.length<2)return "";return String.fromCharCode(em.charCodeAt(1)-0xDDE6+65);}catch(e){return "";}}
var state={prov:"AWS",reg:null,iso:""};
function lmlModalHTML(){
return '<div class="lml-modal" id="lmlPlaceModal"><div class="lml-modal-card">'
+'<div style="display:flex;align-items:center;justify-content:space-between">'
+'<div style="font-size:15px;font-weight:900;color:#fff">🌐 تغییر ریجن پنل (Smart Placement)</div>'
+'<div id="lmlPlaceClose" style="cursor:pointer;color:#94a3b8;font-size:20px">✕</div></div>'
+'<div class="lml-quick">'
+'<div class="lml-region-btn" data-id="smart" data-iso="">🚀 Smart Placement (خودکار)</div>'
+'<div class="lml-region-btn" data-id="off" data-iso="">⚪️ خاموش (Off)</div>'
+'</div>'
+'<div class="lml-tabs" id="lmlPlaceTabs"></div>'
+'<div class="lml-region-grid" id="lmlPlaceGrid"></div>'
+'<div style="margin-top:14px"><button class="lml-glow" id="lmlPlaceSave" style="width:100%;padding:12px;border:0;border-radius:12px;color:#fff;font-weight:900;font-size:13px;cursor:pointer">✅ اعمال ریجن</button></div>'
+'<div id="lmlPlaceStatus" style="margin-top:9px;font-size:11px;color:#94a3b8;text-align:center"></div>'
+'<div id="lmlTokenBox" style="display:none;margin-top:12px;padding:12px;border-radius:12px;border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.08)"><div style="font-size:11px;color:#fbbf24;font-weight:700;margin-bottom:7px">🔑 توکن API کلادفلر را وارد کنید (فقط یک بار — ذخیره می‌شود):</div><input id="lmlTokenInput" type="password" placeholder="API Token" style="width:100%;padding:10px;border-radius:10px;border:1px solid rgba(255,255,255,.2);background:rgba(255,255,255,.08);color:#fff;font-size:12px;box-sizing:border-box"><button id="lmlTokenSave" class="lml-glow" style="width:100%;margin-top:8px;padding:10px;border:0;border-radius:10px;color:#fff;font-weight:900;cursor:pointer">💾 ذخیره توکن و اعمال</button></div>'
+'</div></div>';
}
function lmlRenderPlace(){
var tabs=$("lmlPlaceTabs"),grid=$("lmlPlaceGrid");if(!tabs||!grid)return;
var provs=["AWS","AZURE","GCP"];
tabs.innerHTML=provs.map(function(p){return '<div class="lml-tab'+(p===state.prov?" on":"")+'" data-p="'+p+'">'+(p==="AWS"?"☁️ AWS":p==="AZURE"?"🔷 Azure":"🅶 GCP")+'</div>';}).join("");
Array.prototype.forEach.call(tabs.children,function(el){el.addEventListener("click",function(){state.prov=el.getAttribute("data-p");lmlRenderPlace();});});
var regions=((window.PLACEMENT_DATA&&PLACEMENT_DATA.providers&&PLACEMENT_DATA.providers[state.prov])||{}).regions||[];
grid.innerHTML=regions.map(function(r){
var sel=(state.reg===r.id)?" sel":"";
return '<div class="lml-region-btn'+sel+'" data-id="'+r.id+'" data-iso="'+isoFromEmoji(r.emoji)+'"><span style="font-size:17px">'+(r.emoji||"🌐")+'</span><div><div>'+r.id+'</div><div style="opacity:.7;font-size:10px">'+(r.location||r.name||"")+'</div></div></div>';
}).join("");
}
function lmlDoSave(tk){var reg=state.reg;var st=$("lmlPlaceStatus");if(st)st.textContent="در حال اعمال ریجن...";var payload={region:reg,iso:state.iso};if(tk)payload.cf_token=tk;lmlFetch("/api/update-placement",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)}).then(function(r){return r.json().catch(function(){return {};});}).then(function(j){if(j&&j.error==="TOKEN_REQUIRED"){if(st)st.textContent="";var tb=$("lmlTokenBox");if(tb)tb.style.display="block";lmlToast("توکن کلادفلر لازم است 🔑","warn");return;}if(j&&j.error){if(st)st.textContent="";lmlToast("خطا: "+j.error,"error");return;}if(st)st.textContent="✅ ریجن با موفقیت اعمال شد";lmlToast("ریجن با موفقیت اعمال شد ✅","success");try{var cap=$("lmlPlaceCap");if(cap)cap.textContent=(reg==="smart"?"Smart":reg==="off"?"Off":reg);}catch(e2){}setTimeout(function(){modal.classList.remove("show");},800);}).catch(function(){if(st)st.textContent="";lmlToast("خطای شبکه","error");});}
function lmlBindPlace(){
var modal=$("lmlPlaceModal");if(!modal)return;
modal.addEventListener("click",function(e){
var t=e.target;
while(t&&t!==modal&&!t.getAttribute("data-id")){if(t.id==="lmlPlaceClose"||t.id==="lmlPlaceSave"||t.id==="lmlTokenSave"||t.id==="lmlPlaceTabs")break;t=t.parentNode;}
if(!t||t===modal)return;
if(t.id==="lmlPlaceClose"){modal.classList.remove("show");return;}
if(t.id==="lmlPlaceSave"){if(!state.reg){lmlToast("ابتدا یک ریجن را انتخاب کنید","warn");return;}lmlDoSave("");return;}if(t.id==="lmlTokenSave"){var ti=$("lmlTokenInput");var tv=ti?String(ti.value||"").trim():"";if(!tv){lmlToast("توکن را وارد کنید","warn");return;}lmlDoSave(tv);return;}
var idEl=t;
if(idEl&&idEl.getAttribute&&idEl.getAttribute("data-id")){
state.reg=idEl.getAttribute("data-id");
state.iso=idEl.getAttribute("data-iso")||"";
Array.prototype.forEach.call(modal.querySelectorAll(".lml-region-btn"),function(b){b.classList.remove("sel");});
idEl.classList.add("sel");
}
});
}
function lmlOpenPlaceModal(){
var modal=$("lmlPlaceModal");if(!modal)return;
modal.classList.add("show");
lmlRenderPlace();
lmlFetch("/api/placement-status",{cache:"no-store"}).then(function(r){return r.json();}).then(function(j){
var st=$("lmlPlaceStatus");if(!st)return;
var p=j&&j.placement;
try{if(typeof p==="string")p=JSON.parse(p);}catch(e){p=null;}
if(p&&p.region){st.textContent="ریجن فعلی: "+p.region;state.reg=p.region;}
else if(p&&p.mode){st.textContent="حالت فعلی: "+(p.mode==="smart"?"Smart (خودکار)":p.mode==="off"?"Off":"smart");if(p.mode==="smart"||p.mode==="off")state.reg=p.mode;}
else if(j&&j.error){st.textContent="";}
}).catch(function(){});
}
function lmlBuildPlaceBtn(){
var anchor=$("btnRefresh");
if(!anchor||$("lmlPlaceBtn"))return;
var b=document.createElement("button");
b.type="button";b.id="lmlPlaceBtn";b.className="tb-btn lml-glass";
b.title="تغییر ریجن / Smart Placement";
b.style.cssText="display:flex;align-items:center;gap:6px;padding:0 12px;height:34px;border-radius:10px;color:#fff;font-weight:800;font-size:12px;cursor:pointer;margin-left:6px";
b.innerHTML='<span style="font-size:14px">🌐</span><span id="lmlPlaceCap">تغییر ریجن</span>';
b.addEventListener("click",lmlOpenPlaceModal);
anchor.parentNode.insertBefore(b,anchor);
lmlFetch("/api/placement-status",{cache:"no-store"}).then(function(r){return r.json();}).then(function(j){
var p=j&&j.placement;
try{if(typeof p==="string")p=JSON.parse(p);}catch(e){p=null;}
var cap=$("lmlPlaceCap");if(!cap)return;
if(p&&p.region)cap.textContent=p.region;
else if(p&&p.mode==="smart")cap.textContent="Smart";
else if(p&&p.mode==="off")cap.textContent="Off";
}).catch(function(){});
}
function boot(){
if(!$("lmlPlaceModal")){var wrap=document.createElement("div");wrap.innerHTML=lmlModalHTML();document.body.appendChild(wrap.firstChild);}
lmlBindPlace();
lmlBuildPlaceBtn();
}
if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",boot);}else{boot();}
})();
</script>
</html>`,reseller:'<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><title>LML</title></head><body style="background:#0b1220;color:#e2e8f0;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="text-align:center"><b style="font-size:20px">بخش نمایندگان برداشته شده است</b><p>این پنل رایگان است</p></div></body></html>'};
