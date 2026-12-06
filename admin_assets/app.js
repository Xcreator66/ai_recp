'use strict';
const $=id=>document.getElementById(id);let token='',offset=0,selected=null,paused=false,loading=false;
const money=n=>new Intl.NumberFormat('en-IN',{style:'currency',currency:'INR'}).format(Number(n||0)/100);
function node(tag,value){const e=document.createElement(tag);e.textContent=String(value??'—');return e;}
function button(text,fn){const b=node('button',text);b.addEventListener('click',fn);return b;}
function notice(t){$('notice').textContent=t;}
async function api(path,body){const r=await fetch('/admin/api/'+path,{cache:'no-store',headers:{Authorization:'Bearer '+token,...(body?{'Content-Type':'application/json'}:{})},...(body?{method:'POST',body:JSON.stringify(body)}:{})});if(!r.ok){if(r.status===401||r.status===403)lock();throw new Error('Request rejected ('+r.status+'). Check access or action eligibility.');}return r.json();}
function lock(){token='';offset=0;selected=null;$('token').value='';$('console').hidden=true;$('login').hidden=false;$('logout').hidden=true;$('detail').hidden=true;for(const id of ['metrics','workspaces','audit','invoices','details','ops-metrics','commercial-controls'])$(id).replaceChildren();$('rates').reset();$('business').textContent='';$('health').textContent='';$('rc7-release').textContent='Release flags not checked.';$('ops-health').textContent='Not checked';$('page').textContent='';}
async function safe(fn){if(loading)return;loading=true;try{notice('');await fn();}catch(e){notice(e.message||'Request failed');}finally{loading=false;}}
function metric(title,value){const d=node('div','');d.className='metric';d.append(node('small',title),node('strong',value));return d;}
async function refresh(){const d=await api('dashboard?offset='+offset);paused=d.paused;$('metrics').replaceChildren(metric('Workspaces',d.workspace_count),metric('Suspended',d.suspended_count),metric('Issued outstanding',money(d.issued_paise)),metric('Verified receipts',money(d.paid_receipts_paise)));$('health').textContent='Worker: '+(d.worker?('last heartbeat '+d.worker.last_tick+' · email '+(d.worker.last_email_ok?'OK':'issue')+' · voice '+(d.worker.last_voice_ok?'OK':'issue')):'No heartbeat recorded');$('global').textContent=paused?'Lift platform pause':'Emergency pause platform';$('page').textContent=(d.workspace_count?offset+1:0)+'–'+(offset+d.workspaces.length)+' of '+d.workspace_count;$('prev').disabled=offset===0;$('next').disabled=offset+50>=d.workspace_count;const rows=d.workspaces.map(w=>{const r=node('tr','');for(const v of [w.name,w.admin_suspended?'Suspended':w.automation_ready?'Ready':w.automation_on?'Not ready':'Off',(w.website_enabled?'Web ✓':'Web —')+' / '+(w.gmail_connected?'Email ✓':'Email —'),w.leads+' / '+w.needs_you,money(w.outstanding_paise)])r.append(node('td',v));const c=node('td','');c.append(button('Manage',()=>safe(()=>open(w))));r.append(c);return r;});$('workspaces').replaceChildren(...rows);$('audit').replaceChildren(...d.audit.map(a=>{const x=node('div','');x.className='audit';x.append(node('strong',a.action),node('p',a.reason),node('small',a.created_at+' · '+(a.actor||'Erased actor')+' · '+(a.business_id||'Platform')));return x;}));$('login').hidden=true;$('logout').hidden=false;$('console').hidden=false;await refreshOperations();await refreshRelease();await refreshConfigCenter();}
async function refreshConfigCenter(){
  try{
    const [rd, rt] = await Promise.all([api('config/readiness'), api('config/runtime')]);
    $('provider-readiness').replaceChildren(...Object.entries(rd.providers||{}).map(([k,v])=>metric(k.replaceAll('_',' '), v.state+' — '+v.label)));
    const envRows=(rd.env_registry||[]).map(e=>{const tr=node('tr','');for(const val of [e.key,e.provider,e.category+' ('+(e.where||'Render env')+')',e.present?'Present':'Missing ('+(e.format||'')+')',e.action+' [Approval: '+(e.external_approval||'None')+']'])tr.append(node('td',val));return tr;});
    $('env-registry').replaceChildren(...envRows);
    const cfgList=$('runtime-config-list');
    cfgList.replaceChildren(...Object.entries(rt.config||{}).map(([k,v])=>{
      const row=node('div','');row.className='audit';
      row.append(node('strong',k+' = '+JSON.stringify(v.value)),node('p',v.description+' ('+v.category+(v.read_only?' · read-only policy':'')+')'));
      if(!v.read_only){
        row.append(button('Edit '+k,()=>safe(async()=>{
          const nextRaw=window.prompt('New JSON value for '+k,JSON.stringify(v.value));if(nextRaw===null)return;
          const why=window.prompt('Reason (5–300 chars)');if(!why||why.trim().length<5)return;
          const r=await fetch('/admin/api/config/runtime',{method:'PUT',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({key:k,value:JSON.parse(nextRaw),reason:why.trim()})});
          if(!r.ok)throw new Error('Update rejected ('+r.status+')');
          await refreshConfigCenter();notice('Updated '+k);
        })));
      }
      return row;
    }));
  }catch(e){notice('Config center unavailable: '+(e.message||'error'));}
}
async function refreshOperations(){
  $('ops-metrics').replaceChildren();$('ops-health').textContent='Checking…';
  try{const d=await api('operations');$('ops-health').textContent='Worker: '+d.worker_state+' · '+Object.entries(d.loops).map(([k,v])=>k+': '+v).join(' · ');
  const labels={mailbox_attention:'Mailbox attention',mailbox_unverified_or_stale:'Mailbox stale / unverified',new_leads_over_15m:'New leads > 15 min',held_calls_over_15m:'Held calls > 15 min',uncertain_emails:'Uncertain emails',uncertain_calls:'Uncertain calls',uncertain_payments:'Uncertain payments',overdue_invoices:'Overdue invoices',unmetered_draft_invoices:'Unmetered invoice drafts'};
  $('ops-metrics').replaceChildren(...Object.entries(labels).map(([k,v])=>metric(v,d.counts[k])));
  }catch(e){$('ops-health').textContent='Monitoring unavailable';}
}
async function open(w){const d=await api('workspaces/'+w.id);selected=w;$('detail').hidden=false;$('business').textContent=w.name;$('suspend').textContent=w.admin_suspended?'Reactivate workspace':'Suspend outbound contact';$('details').replaceChildren(node('p','Workspace '+w.id),node('p','Current month usage: '+JSON.stringify(d.usage)),node('p',d.rates?'Rates (paise): '+JSON.stringify(d.rates):'No billing rates configured'));$('rates').hidden=!!d.rates;$('rates').reset();$('invoices').replaceChildren(...d.invoices.map(i=>{const r=node('tr','');for(const x of [i.period,money(i.total_paise),i.status,i.payment_status||'—'])r.append(node('td',x));const c=node('td','');if(i.status==='draft'&&i.unmetered===0)c.append(button('Issue',()=>safe(()=>act('issue_invoice',w.id,{invoice_id:i.id}))));else c.textContent=i.unmetered?'Unmetered usage':'—';r.append(c);return r;}));await showCommercial(w.id);$('detail').scrollIntoView({block:'nearest'});}
async function act(action,business_id,extra={}){const reason=window.prompt('Reason for '+action.replaceAll('_',' ')+'. Do not include customer personal information.');if(reason===null)return;if(reason.trim().length<5||reason.trim().length>300){notice('Enter a reason of 5–300 characters.');return;}if(!window.confirm('Confirm '+action.replaceAll('_',' ')+(business_id?' for the selected workspace':' across the platform')+'?'))return;await api('action',{action,business_id,reason,confirm:true,...extra});selected=null;$('detail').hidden=true;await refresh();notice('Action recorded.');}
$('connect').onclick=()=>safe(async()=>{token=$('token').value.trim();$('token').value='';if(!token)throw new Error('Enter an MFA access token.');await refresh();});$('logout').onclick=()=>{if(!loading)lock();};$('refresh').onclick=()=>safe(async()=>{selected=null;$('detail').hidden=true;await refresh();});if($('refresh-config'))$('refresh-config').onclick=()=>safe(refreshConfigCenter);$('prev').onclick=()=>safe(async()=>{offset=Math.max(0,offset-50);selected=null;$('detail').hidden=true;await refresh();});$('next').onclick=()=>safe(async()=>{offset+=50;selected=null;$('detail').hidden=true;await refresh();});$('global').onclick=()=>safe(()=>act(paused?'resume_all':'pause_all',null));$('close').onclick=()=>{selected=null;$('detail').hidden=true;};$('suspend').onclick=()=>safe(()=>selected&&act(selected.admin_suspended?'reactivate':'suspend',selected.id));$('note').onclick=()=>safe(()=>selected&&act('note',selected.id));$('rates').onsubmit=e=>{e.preventDefault();safe(()=>{if(!selected)return;const f=new FormData(e.target);return act('configure_rates',selected.id,{rates:{start_month:f.get('start_month'),email_paise:Number(f.get('email_paise')),call_minute_paise:Number(f.get('call_minute_paise')),ai_ktoken_paise:Number(f.get('ai_ktoken_paise')),tax_bps:Number(f.get('tax_bps')),tax_included:f.has('tax_included')}});});};

async function refreshRelease(){
  const field=$('rc7-release');
  try{const r=await fetch('/release-capabilities',{cache:'no-store'});if(!r.ok)throw Error('Unavailable');const d=await r.json();field.textContent=String(d.release)+' · RC7 reviews '+(d.rc7_review_enabled?'enabled':'off')+' · campaign approval '+(d.rc7_campaign_scheduling?'enabled':'off')+' · RC7 campaign dispatch '+(d.rc7_campaign_dispatch?'enabled':'off')+' · phone/WhatsApp service routing not activated. Flags are configuration, not provider or database health.';}catch(e){field.textContent='RC7 release flags unavailable.';}
}
