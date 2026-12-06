'use strict';
(() => {
  const panel = document.createElement('section');
  const requests = document.createElement('div');
  const clear = () => requests.replaceChildren();
  const load = async () => {
    if (!selected) return;
    const id = selected.id;
    const {cases} = await api('workspaces/'+id+'/cases');
    if (selected?.id !== id) return;
    clear();
    if (!cases.length) requests.append(node('p','No pending requests.'));
    for (const item of cases) {
      const row = document.createElement('article');
      row.append(node('h3',item.kind === 'support' ? 'Support request' : 'Business identity review'));
      row.append(node('p',item.message),node('small',new Date(item.created_at).toLocaleString()));
      const actions = item.kind === 'support' ? ['resolved'] : ['approved','declined'];
      for (const status of actions) {
        const label = {resolved:'Resolve request',approved:'Approve identity',declined:'Decline identity'}[status];
        row.append(button(label,()=>safe(async () => {
          if (selected?.id !== id) return;
          const reply = window.prompt('Reply to the customer');
          if (!reply || reply.trim().length<2 || reply.trim().length>1200) return;
          if (!window.confirm(label+' and send the reply?')) return;
          await api('workspaces/'+id+'/cases/'+item.id,{status,reply});
          await load();
        })));
      }
      requests.append(row);
    }
  };
  panel.append(node('h2','Customer requests'),button('Load pending requests',()=>safe(load)),requests);
  $('detail').append(panel);
  new MutationObserver(clear).observe($('business'),{childList:true,subtree:true});
  new MutationObserver(() => { if ($('detail').hidden) clear(); }).observe($('detail'),{attributes:true,attributeFilter:['hidden']});
})();

