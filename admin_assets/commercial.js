'use strict';

function entry(form, label, name, type, options) {
  const wrapper = node('label', label);
  const input = document.createElement(options ? 'select' : 'input');
  input.name = name;
  input.required = true;
  if (options) {
    options.forEach(value => input.append(new Option(value.replaceAll('_', ' '), value)));
  } else {
    input.type = type;
    if (type === 'number') { input.min = '0'; input.step = '1'; }
    if (type === 'text') input.maxLength = 300;
  }
  wrapper.append(input);
  form.append(wrapper);
  return input;
}

function operatorForm(parent, title, fields, submit) {
  const disclosure = document.createElement('details');
  disclosure.append(node('summary', title));
  const form = document.createElement('form');
  const inputs = fields.map(([label, name, type, options]) => entry(form, label, name, type, options));
  const reason = entry(form, 'Reason or approval reference', 'reason', 'text');
  reason.minLength = 5;
  const save = node('button', title);
  save.type = 'submit';
  form.append(save);
  form.onsubmit = event => {
    event.preventDefault();
    safe(async () => {
      const values = { reason: reason.value.trim() };
      inputs.forEach(input => {
        values[input.name] = input.type === 'number' ? Number(input.value) : input.value.trim();
      });
      if (!window.confirm(title + ' for this workspace?')) return;
      await submit(values);
      notice('Action recorded.');
    });
  };
  disclosure.append(form);
  parent.append(disclosure);
}

async function showCommercial(id) {
  const host = $('commercial-controls');
  host.replaceChildren();
  const path = 'workspaces/' + id;
  const [ledger, numbers] = await Promise.all([api(path + '/commercial'), api(path + '/number')]);
  if (selected?.id !== id) return;
  const data = node('div', '');
  data.className = 'metrics';
  data.append(metric('Subscription', ledger.status), metric('Verified receipts', money(ledger.receipts_paise)),
    metric('Recorded expenses', money(ledger.recorded_expenses_paise)),
    metric('Cash revenue excluding tax', money(ledger.net_revenue_paise)),
    metric('Margin after recorded expenses', money(ledger.net_margin_paise)),
    metric('Recorded margin', ledger.net_margin_percent == null ? '—' : Number(ledger.net_margin_percent).toFixed(2) + '%'));
  host.append(node('h3', 'Commercial controls'), data);
  if (ledger.valid_until) host.append(node('p', 'Access through ' + new Date(ledger.valid_until).toLocaleString()));
  const send = async (section, payload) => {
    if (selected?.id !== id) throw new Error('Select this workspace again.');
    await api(path + '/' + section, payload);
    await showCommercial(id);
  };
  operatorForm(host, 'Record a provider expense', [
    ['Amount in paise', 'amount_paise', 'number'], ['Unique expense reference', 'reference', 'text'],
  ], values => send('commercial', { ...values, action: 'expense' }));
  const review = node('details', '');
  review.append(node('summary', 'Review unsettled reservations'));
  const rows = node('div', '');
  const load = node('button', 'Load reservations');
  const next = node('button', 'Next 50');
  let offset = 0;
  next.hidden = true;
  const page = async position => {
    const state = await api(path + '/commercial/reservations?offset=' + position);
    if (selected?.id !== id) return;
    offset = position;
    rows.replaceChildren(node('p', state.open_count + ' open, ' + state.unpriced_count +
      ' without a known amount, ' + money(state.prior_month_known_paise) + ' known from earlier months'));
    for (const row of state.items) {
      const item = node('section', '');
      item.append(node('p', [row.kind, row.source_id, new Date(row.reserved_at).toLocaleDateString(),
        row.reserved_paise == null ? 'Amount unknown' : money(row.reserved_paise)].join(' / ')));
      if (row.reserved_paise != null) {
        operatorForm(item, 'Match a confirmed charge', [
          ['Exclusive tax in basis points from the original authorization (0 for tax included)', 'tax', 'number'],
        ], value => send('commercial/reservations', {
          kind: row.kind, source_id: row.source_id, exclusive_tax_bps: value.tax, reference: value.reason,
        }));
      }
      rows.append(item);
    }
    next.hidden = position + state.items.length >= state.open_count;
  };
  load.onclick = () => safe(() => page(0));
  next.onclick = () => safe(() => page(offset + 50));
  review.append(load, rows, next);
  host.append(review);
  operatorForm(host, 'Set complimentary access', [
    ['Access ends at local time', 'until', 'datetime-local'],
  ], values => send('commercial', { ...values, action: 'complimentary', until: new Date(values.until).toISOString() }));
  operatorForm(host, 'Configure spending protection', [
    ['Provider action', 'kind', 'select', ['ai','email','call','verification_email','sms','marketing_email','whatsapp','media_upload','media_download']],
    ['Maximum provider cost per attempt in paise', 'max_paise', 'number'],
    ['Customer charge per billing unit in paise', 'unit_price_paise', 'number'],
    ['Daily attempt limit', 'daily_attempts', 'number'], ['Monthly attempt limit', 'monthly_attempts', 'number'],
    ['Workspace daily ceiling in paise', 'daily_paise', 'number'], ['Workspace monthly ceiling in paise', 'monthly_paise', 'number'],
  ], values => send('commercial', { ...values, action: 'cost_limit' }));

  host.append(node('h3', 'Dedicated number'));
  const rental = numbers.rental;
  host.append(node('p', numbers.offer_monthly_paise ? 'Monthly quote ' + money(numbers.offer_monthly_paise) : 'No quote issued.'));
  operatorForm(host, 'Set rental quote', [['Full rental month price including tax, in paise', 'monthly_paise', 'number']],
    values => send('number', { ...values, action: 'offer' }));
  if (!rental) return;
  host.append(node('p', [rental.status.replaceAll('_',' '), rental.phone, rental.period_end && 'Term ends ' + new Date(rental.period_end).toLocaleString()].filter(Boolean).join(' · ')));
  const term = 'Confirm the provider term covers a full month from activation, has no automatic renewal, and its cost is covered by the approved quote.';
  const perform = (action, values, confirm) => {
    if (!window.confirm(confirm)) throw new Error('Action cancelled.');
    return send('number', { ...values, rental_id: rental.id, action, provider_term_confirmed: true });
  };
  if (rental.status === 'paid_pending_provisioning') {
    operatorForm(host, 'Authorize fixed-term provisioning', [], v => perform('authorize',v,term));
  }
  if (rental.status === 'provisioning') {
    operatorForm(host, 'Confirm provisioned number', [['ExoPhone in international format', 'phone', 'tel']],
      v => perform('activate',v,term));
  }
  if (['release_requested','active','expired','provisioning','paid_pending_provisioning','awaiting_payment'].includes(rental.status)) {
    operatorForm(host, 'Confirm provider release', [], v => perform('release',v,
      'Confirm that provider billing has stopped and any unsettled payment or refund has been reviewed.'));
  }
  if (rental.phone) {
    operatorForm(host, 'Import incoming call', [['Exotel call SID', 'sid', 'text']], async v => {
      await api(path+'/number/import-call', { sid:v.sid });
    });
  }
}
