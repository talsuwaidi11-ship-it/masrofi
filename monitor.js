/* Error monitoring (Sentry). Sends a short technical report when the app breaks, and nothing else.
   Privacy: every event is rebuilt from scratch in clean() from an allow-list, so nothing a person typed or saved can
   ride along. No breadcrumbs, no recordings, no request data, no user, no IP. Load sentry.min.js before this file. */
(function(){
  'use strict';
  var early=window.__early||[], S=window.SentrySDK;
  window.__early=null;                       // the small buffer in index.html stops here
  window.reportIssue=function(){};          // safe to call even when monitoring is off
  if(!S||!/^https:$/.test(location.protocol)&&!window.__monitorTest)return;
  var DSN='https://91ce5fe2f3aa2eb22d8e6cef7fbface5@o4512695624335360.ingest.de.sentry.io/4512695642292304', APP='masrofi', MAX=10, sent=0;
  var KEEP={TypeError:1,ReferenceError:1,RangeError:1};
  // lost connections and errors from browser extensions are not the app's bugs
  var SKIP=/failed to fetch|load failed|networkerror|network request failed|importing a module script failed|script error|resizeobserver loop|cancell?ed|aborted/i;

  function code(v){v=String(v==null?'':v); return /^[A-Za-z0-9_.-]{1,40}$/.test(v)&&!/\d{6,}/.test(v)?v:''}
  // engine messages only ("x is not a function"); links, emails, numbers, quoted text and non-English text are blanked
  function text(s){
    return String(s||'').slice(0,400)
      .replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi,'[url]').replace(/\S+@\S+/g,'[x]')
      .replace(/(["'`])((?:(?!\1).)*)\1/g,function(m,q,t){return /^[\w$.()\[\]]{1,60}$/.test(t)&&!/\d{2,}/.test(t)?m:q+'[x]'+q})
      .replace(/[^\x20-\x7e]+/g,'[x]').replace(/[A-Za-z0-9_-]{25,}/g,'[x]').replace(/\d{2,}/g,'#').slice(0,160);
  }
  function path(u){
    var m=/^https?:\/\/([^\/?#]+)([^?#]*)/.exec(String(u||'')); if(!m)return '[other]';
    return m[1]===location.host?'app://'+m[2]:'https://'+m[1]+m[2];
  }
  function device(){
    var u=navigator.userAgent;
    return /iPhone/.test(u)?'iPhone':/iPad/.test(u)||(/Macintosh/.test(u)&&navigator.maxTouchPoints>1)?'iPad':/Android/.test(u)?'Android':'computer';
  }
  function browser(){
    var u=navigator.userAgent, m=/(Edg|SamsungBrowser|CriOS|FxiOS|Firefox|Chrome)\/(\d+)/.exec(u)||/(Version)\/(\d+).*Safari/.exec(u);
    return m?(m[1]==='Version'?'Safari':m[1])+' '+m[2]:'other';
  }
  function clean(ev,hint){
    if(sent>=MAX)return null;
    var x=ev.exception&&ev.exception.values, last=x&&x[x.length-1], o=hint&&hint.originalException;
    if(!last)return null;
    var raw=String(last.value||''), type=code(last.type)||'Error', msg;
    if(SKIP.test(raw)||SKIP.test(type)||(o&&typeof o==='object'&&SKIP.test(String(o.message||''))))return null;
    var frames=((last.stacktrace||{}).frames||[]).slice(-30);
    if(frames.some(function(f){return /-extension:\/\//.test(f.filename||'')}))return null;
    if(o&&o.__report)msg=o.__report;
    else if(KEEP[type])msg=text(raw);
    else msg=o&&typeof o==='object'?[code(o.code),code(o.status)].filter(Boolean).join(' '):'';
    sent++;
    var fp=o&&o.__report?[type,msg]:undefined;
    return {
      event_id:ev.event_id, timestamp:ev.timestamp, platform:'javascript', level:'error',
      release:APP+'@'+(code(window.APP_RELEASE)||'unknown'), environment:'production', fingerprint:fp, sdk:ev.sdk,
      tags:{device:device(), browser:browser()},
      exception:{values:[{
        type:type, value:msg||'(message hidden)', mechanism:{type:'generic',handled:!!(last.mechanism&&last.mechanism.handled)},
        stacktrace:frames.length?{frames:frames.map(function(f){return {filename:path(f.filename), function:/^[\w$.<> \[\]]{1,80}$/.test(f.function||'')?f.function:'?', lineno:f.lineno, colno:f.colno, in_app:true}})}:undefined
      }]}
    };
  }
  var off={userInfo:false,cookies:false,httpHeaders:false,httpBodies:[],urlQueryParams:false,graphQL:{document:false,variables:false},genAI:{inputs:false,outputs:false},databaseQueryData:false,queues:false,stackFrameVariables:false};
  var client=new S.BrowserClient({
    dsn:DSN, transport:S.makeFetchTransport, stackParser:S.defaultStackParser, dataCollection:off, sendClientReports:false, maxBreadcrumbs:0,
    integrations:[S.dedupeIntegration()], beforeSend:clean, beforeSendTransaction:function(){return null}
  });
  var scope=new S.Scope(); scope.setClient(client); client.init();
  function capture(e,handled){try{client.captureException(e,{originalException:e,mechanism:{type:'generic',handled:handled}},scope)}catch(x){}}
  // report('sync','42501'): a failure the app already handled; both words must be fixed codes, never text from the app's data
  window.reportIssue=function(where,c){
    var k=code(c)||'no code', e=new Error(k); e.name=code(where)||'handled'; e.__report=k; capture(e,true);
  };
  addEventListener('error',function(e){if(e.error)capture(e.error,false)});
  addEventListener('unhandledrejection',function(e){capture(e.reason===undefined?new Error('empty rejection'):e.reason,false)});
  early.forEach(function(e){capture(e,false)});
  // self-check: opening the app with ?monitor-check sends one test report and says on screen whether Sentry accepted it
  if(/[?&]monitor-check(&|=|$)/.test(location.search)){
    var box=document.createElement('button'), done=false;
    var say=function(t,c){if(done)return; done=c!=='#555'; box.textContent=t; box.style.background=c};
    box.type='button'; box.id='monitorCheck'; box.dir='rtl'; box.onclick=function(){box.remove()};
    box.style.cssText='position:fixed;left:16px;right:16px;bottom:calc(16px + env(safe-area-inset-bottom));z-index:2147483647;padding:14px;border:0;border-radius:12px;color:#fff;font:600 15px/1.6 system-ui,sans-serif;text-align:center';
    say('جاري إرسال التقرير التجريبي...','#555'); document.body.appendChild(box);
    client.on('afterSendEvent',function(ev,res){var s=res&&res.statusCode; if(s>=200&&s<300)say('وصل التقرير التجريبي ✓ المراقبة شغّالة. اضغط للإغلاق.','#0b6b46'); else say('ما وصل التقرير التجريبي'+(s?' ('+s+')':'')+'. اضغط للإغلاق.','#a32020')});
    window.reportIssue('monitor-check','test');
    setTimeout(function(){say('ما وصل التقرير التجريبي. تأكد من الإنترنت وجرب مرة ثانية. اضغط للإغلاق.','#a32020')},12000);
  }
})();
