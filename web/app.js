'use strict';

const $ = selector => document.querySelector(selector);
const page = $('#page');
const editor = $('#editor');
const dialog = $('#dialog');
const icons = {
  brand:'M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M7 12l3 3 7-7',
  overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  ports:'M3 4h18v6H3z M7 7h1 M12 7h5 M3 14h18v6H3z M7 17h1 M12 17h5',
  devices:'M14 16H2V4h16v3 M9 16v4 M5 20h8 M16 10h6v11h-6z M19 18.5h.01',
  white:'M3 4h15 M3 9h12 M3 14h6 M3 19h6 M13 16l3 3 6-7',
  black:'M3 4h15 M3 9h12 M3 14h6 M3 19h6 M14 14l6 6 M20 14l-6 6',
  client:'M9 14a5 5 0 0 0 7 0l4-4a5 5 0 0 0-7-7l-2 2 M15 10a5 5 0 0 0-7 0l-4 4a5 5 0 0 0 7 7l2-2',
  log:'M19 18V3H6v15q0 3-3 3h15q3 0 3-3v-3h-2 M6 15H2v4q0 2 2 2 M9 7h7 M9 11h7 M9 15h5',
  exit:'M11 3H4v18h7 M9 12h12 M16 7l5 5-5 5',
  refresh:'M20 5v6h-6 M4 19v-6h6 M20 10a8.5 8.5 0 0 0-15-3 M4 14a8.5 8.5 0 0 0 15 3',
  close:'M5 5l14 14 M19 5 5 19', menu:'M2 5h20 M2 12h20 M2 19h20',
  edit:'M3 21l1-5L17 3l4 4-13 13z M14 6l4 4',
  remove:'M3 6h18 M9 6V3h6v3 M6 7l1 14h10l1-14 M10 10v7 M14 10v7',
  plus:'M4 12h16 M12 4v16', copy:'M9 8h11v13H9z M15 5V3H4v13h2',
  arrow:'M9 5l7 7-7 7', info:'M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M12 11v5 M12 8h.01'
};
const svg = key => `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${icons[key]}"/></svg>`;
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
  '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
})[c]);
const labels = {
  overview:'Обзор', ports:'Защита портов', devices:'Доверенные устройства',
  white:'Белый список', black:'Чёрный список', client:'Клиент', log:'Журнал'
};
const names = {both:'TCP и UDP', tcp:'TCP', udp:'UDP'};
const services = [
  ['tcp',21,'FTP'], ['tcp',22,'SSH'], ['tcp',23,'Telnet'], ['tcp',25,'SMTP'],
  ['both',53,'DNS'], ['udp',67,'DHCP'], ['tcp',80,'HTTP'], ['tcp',110,'POP3'],
  ['udp',123,'NTP'], ['udp',137,'Служба имён NetBIOS'], ['udp',138,'Служба датаграмм NetBIOS (NBDS)'],
  ['tcp',139,'Служба сеансов NetBIOS (NBSS)'], ['tcp',143,'Протокол приёма почты (IMAP)'],
  ['tcp',443,'Протокол HTTPS'], ['tcp',445,'MS Active Directory Services'],
  ['udp',500,'ISAKMP / IKE'], ['udp',514,'Syslog server'], ['tcp',587,'SMTP Submission'],
  ['tcp',993,'IMAPS'], ['tcp',995,'POP3S'], ['udp',1194,'OpenVPN'], ['tcp',1433,'MS SQL Server'],
  ['udp',1701,'L2TP'], ['tcp',1723,'PPTP'], ['tcp',3306,'MySQL'],
  ['both',3389,'Удалённый рабочий стол (RDP)'], ['udp',4500,'IPsec NAT-T'],
  ['both',5060,'SIP'], ['tcp',5432,'PostgreSQL'], ['tcp',5900,'VNC'], ['tcp',8080,'HTTP'],
  ['tcp',8443,'HTTPS'], ['udp',51820,'WireGuard']
];

let state = null, cfg = null, dirty = false, conflict = false, busy = false;
let current = 'overview', editing = null, expires = 0, messageTimer, pollInFlight = false;
let epoch = 0;
const copy = data => JSON.parse(JSON.stringify(data));
const cleanConfig = config => {
  const snapshot = copy(config);
  for(const key of ['white','black','ports','devices','wan']) snapshot[key] ??= [];
  return snapshot;
};

async function api(path, body) {
  const ctrl = new AbortController();
  const timer = setTimeout(()=>ctrl.abort(), 20000);
  try {
    const response = await fetch('/api/' + path,{
      credentials:'same-origin', cache:'no-store', redirect:'error', signal:ctrl.signal,
      ...(body === undefined ? {} : {method:'POST',
        headers:{'Content-Type':'application/json','X-IPBanKeen':'1'},
        body:JSON.stringify(body)})
    });
    if(response.status === 401) {
      showLogin();
      throw new Error(path === 'login' ? 'Проверьте пароль администратора.' : 'Сеанс завершён. Войдите снова.');
    }
    const result = await response.json();
    if(!response.ok) throw new Error(result.error || `Ошибка ${response.status}`);
    return result;
  } catch(e) {
    if(e.name === 'AbortError' || e instanceof TypeError || e instanceof SyntaxError)
      throw new Error('Панель не отвечает. Проверьте соединение и обновите состояние.');
    throw e;
  } finally { clearTimeout(timer); }
}

function showLogin() {
  epoch++;
  state = cfg = null;
  dirty = conflict = false;
  expires = 0;
  document.title = 'Вход · IPBanKeen';
  if(dialog.open) dialog.close();
  page.replaceChildren();
  $('#fields').replaceChildren();
  $('#login').reset();
  $('#login-error').textContent = '';
  $('#failure').hidden = true;
  $('#failure').textContent = '';
  $('#savebar').dataset.kind = '';
  $('#savebar').replaceChildren();
  toggleMenu(false);
  $('#startup').hidden = $('#app').hidden = $('#toast').hidden = true;
  $('#auth').hidden = false;
  $('#password').focus();
}

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(()=>el.hidden = true, 4800);
}

function connectionError(message = '') {
  $('#connection').hidden = !message;
  $('#connection').textContent = message;
  $('#status').innerHTML = message ? dot('Нет связи', 'bad') : dot('На связи','ok');
}

function accept(next) {
  state = next;
  cfg = cleanConfig(next.config);
  expires = next.pending > 0 ? Date.now() + next.pending * 1000 : 0;
  dirty = conflict = false;
  $('#auth').hidden = $('#startup').hidden = true;
  $('#app').hidden = false;
  $('#failure').hidden = true;
  $('#version').textContent = `IPBanKeen ${state.version}`;
  connectionError();
  render();
}

async function refresh(force=false) {
  if(busy || pollInFlight && !force) return;
  const stamp = ++epoch;
  pollInFlight = true;
  try {
    const next = await api('state');
    if(stamp !== epoch) return;
    if(!state || force || next.revision !== state.revision || !!next.pending !== !!state.pending) {
      if((dirty || dialog.open) && !force) {
        conflict = true;
        updateBars();
      } else accept(next);
    } else {
      state = next;
      expires = next.pending > 0 ? Date.now() + next.pending * 1000 : 0;
      if(!dirty && !dialog.open && !page.contains(document.activeElement)
          && ['overview','devices','log'].includes(current) && !window.getSelection()?.toString()) render();
      else {
        const status = $('#client-status');
        if(status) status.textContent = state.clientStatus || 'Нет данных';
        updateBars();
      }
    }
    connectionError();
  } catch(e) {
    if(state) connectionError(e.message);
    else if($('#auth').hidden) {
      $('#startup').innerHTML = `<span>${esc(e.message)}</span><button data-action="refresh">Повторить</button>`;
    }
  } finally { pollInFlight = false; }
}

async function mutate(path) {
  if(busy || !state || conflict && path!=='logout') return;
  if(path === 'apply' && !$('#settings').reportValidity()) return;
  if(path === 'logout' && dirty && !window.confirm('Выйти без сохранения изменений?')) return;
  busy = true;
  epoch++;
  const buttons = [...document.querySelectorAll('#app button:enabled, #app input:enabled, #app textarea:enabled')];
  for(const b of buttons) b.disabled = true;
  try {
    const body = ['ping','logout'].includes(path) ? {} : {revision:state.revision};
    if(path === 'apply') body.config = cfg;
    const updated = await api(path,body);
    if(path === 'logout') return showLogin();
    accept(updated);
    if(updated.pending) $('#toast').hidden=true;
    else toast(({apply:'Настройки сохранены.',
      revert:'Предыдущие настройки восстановлены.', confirm:'Настройки подтверждены.', ping:'Проверка завершена.'})[path]);
  } catch(e) {
    if(state) {
      const box = $('#failure');
      box.textContent = e.message;
      box.hidden = false;
      window.scrollTo(0,0);
    }
  } finally {
    busy = false;
    for(const b of buttons) b.disabled = false;
    tick();
  }
}


const checked = b => b ? 'checked' : '';
const disabled = b => b ? 'disabled' : '';
const dot = (s,kind='') => `<span class="dot ${kind}">${esc(s)}</span>`;
const button = (action,text,icon='',kind='',extra='') =>
  `<button type="button" class="${kind}" data-action="${action}" ${extra}>${icon ? svg(icon) : ''}${esc(text)}</button>`;
const iconBtn = (action,title,icon,idx) =>
  `<button type="button" class="icon" data-action="${action}" title="${esc(title)}" aria-label="${esc(title)}" data-index="${idx}">${svg(icon)}</button>`;
const addBtn = (text,full) => button('add',text,'plus','outline',disabled(full));
const rowBtns = i => `<div class="row-actions">${iconBtn('edit','Изменить','edit',i)}${iconBtn('remove','Удалить','remove',i)}</div>`;
const toggle = (id,text,on) => `<label class="toggle"><input type="checkbox" data-key="${id}" ${checked(on)}><span></span>${text}</label>`;
const field = (title,key,value,params='') =>
  `<label class="field"><span>${title}</span><input data-key="${key}" name="${key}" value="${esc(value)}" ${params}></label>`;
const share = (title,value,id) => `<div class="share"><label class="field"><span>${title}</span>
  <input id="${id}" readonly value="${esc(value)}" aria-label="${title}"></label>
  ${button('copy','Копировать','copy','outline',`data-target="${id}"`)}</div>`;
const intro = msg => `<p class="intro">${msg}</p>`;
const hint = msg => `<div class="hint">${svg('info')}<div>${msg}</div></div>`;
const block = (title,details,action='') =>
  `<section class="block"><div class="heading"><h2>${esc(title)}</h2>${action}</div>${details}</section>`;
const table = (heads,rows,empty) => !rows.length ? `<div class="empty">${esc(empty)}</div>` :
  `<div class="table-wrap"><table><thead><tr>${heads.map(s=>`<th>${esc(s)}</th>`).join('')}</tr></thead>
  <tbody>${rows.map(cells=>`<tr>${cells.map((s,i)=>`<td data-label="${esc(heads[i])}">${s}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
const range = p => `${p.from}${p.to === p.from ? '' : '–' + p.to}`;
const rulesTable = (ports,actions) => table(['Протокол','Внешний порт','Служба',...(actions ? [''] : [])],
  ports.map((p,i)=>{
    const srv = services.find(([pr,no])=>no === p.from && no === p.to && (pr === p.proto || pr === 'both' || p.proto === 'both'));
    return [esc(names[p.proto]),esc(range(p)),srv ? esc(srv[2]) : 'По выбору',...(actions ? [rowBtns(i)] : [])];
  }),'Добавьте внешний порт или диапазон.');
const logTable = logs => table(['Время','Событие'],
  (logs || []).map(l=>[esc(l.time),esc(l.text)]),'Событий пока нет.');
const sharedNat = 'После подтверждения доступ получает весь внешний IP. Его могут использовать и другие устройства за тем же NAT.';
const detail = (name,val) => `<dt>${name}</dt><dd>${val}</dd>`;
const sectionLink = key => `<a href="#${key}" class="link">Открыть ${svg('arrow')}</a>`;
function overview() {
  const c = cleanConfig(state.config);
  const live = state.mode === 'live';
  return `<div class="summary">${[
    ['ports','Сервер',state.fault ? 'Нужна проверка' : c.server ? (live ? 'Включён' : 'На стенде') : 'Выключен',
      c.server ? `TCP ${c.control}` : 'Защита портов',c.server && !state.fault],
    ['devices','Устройства',`${(state.leases||[]).length} из ${c.devices.length}`,
      'С активным доступом',!!state.leases?.length],
    ['client','Клиент',c.client ? 'Включён' : 'Выключен',
      state.clientStatus || 'Подключение к серверу', c.client]
  ].map(([k,label,value,caption,on])=>`<a class="summary-item" href="#${k}">${svg(k)}<span>${label}</span>
    <strong>${dot(value,on && live ? 'ok' : '')}</strong><small>${esc(caption)}</small></a>`).join('')}</div>`+
  block('Защита портов',`<dl>
    ${detail('Состояние',esc(state.firewall || 'Нет данных'))}
    ${detail('Входящие интерфейсы',esc(c.wan.join(', ') || 'Не выбраны'))}
    ${detail('TCP и UDP', c.all ? 'Все внешние порты' : `Выбрано правил — ${c.ports.length}`)}
    ${detail('Белый список',`<a href="#white">${c.white.length} записей</a>`)}
    ${detail('Чёрный список',`<a href="#black">${c.black.length} записей</a>`)}
    </dl>`,sectionLink('ports')) + block('Последние события',logTable((state.log||[]).slice(0,5)),sectionLink('log'));
}

function ports() {
  const options = [...new Set([...cfg.wan,...state.interfaces||[]])];
  return intro('Ограничьте доступ к самому роутеру и к переадресованным портам со стороны интернета. Укажите номера внешних портов до переадресации.')+
    toggle('server','Включить сервер и защиту портов',cfg.server)+
    `<div class="field-grid">
      ${field('Домен или внешний IP сервера','host',cfg.host,'maxlength="253" placeholder="vpn.example.org" autocomplete="off"')}
      ${field('Порт подтверждения TCP','control',cfg.control,'type="number" min="1" max="65535" required')}
    </div>`+
    `<p>Для подтверждения устройств разрешите входящий TCP на служебный порт в правилах роутера. Этот порт не должен входить в выбранные диапазоны TCP.</p>`+
    block('Вход из интернета',`<p>Выберите WAN-интерфейсы Linux. Не выбирайте домашнюю сеть или интерфейс управления.</p>
    <div class="checks">${options.map(n=>`<label class="check"><input type="checkbox" data-interface="${esc(n)}" ${checked(cfg.wan.includes(n))}>${esc(n)}</label>`).join('')}</div>
    <div class="inline">${field('Имя интерфейса','custom','',`maxlength="15" placeholder="ppp0" autocomplete="off"`)}
      ${button('interface','Добавить','plus','outline')}</div>`)+
    block('Защищаемые порты',`<div class="radios">
      <label class="check"><input type="radio" name="scope" value="selected" ${checked(!cfg.all)}>Только выбранные</label>
      <label class="check"><input type="radio" name="scope" value="all" ${checked(cfg.all)}>Все порты TCP и UDP</label></div>`+
      (cfg.all ? hint(`Режим охватывает публичные сервисы на этих интерфейсах, включая удалённое управление. Служебный TCP-порт подтверждения останется доступен по правилам роутера.`)
        : `<div class="toolbar">${addBtn('Добавить правило',cfg.ports.length>=64)}</div>`+rulesTable(cfg.ports,true)))+
    hint('Перед применением оставьте открытым резервный доступ к панели и проверьте белый список. Для подтверждения настроек будет 120 секунд.');
}

function devices() {
  const leases = state.leases || [];
  const rows = cfg.devices.map((d,i)=>{
    const active = leases.find(l=>l.token===d.token);
    return [esc(d.name),`<span class="mono" title="${esc(d.token)}">${esc(d.token.slice(0,10))}…${esc(d.token.slice(-4))}</span>`,
      active ? `${esc(active.ip)}<small>Ещё ${esc(active.seconds)} с</small>` : '—',
      `<label class="toggle"><input type="checkbox" aria-label="Разрешить доступ устройству ${esc(d.name)}" data-device="${i}" ${checked(d.enabled)}><span></span>${d.enabled ? 'Вкл.' : 'Выкл.'}</label>`,rowBtns(i)];
  });
  return intro('Вставьте публичный токен ZHD2- из IPBan на компьютере или из раздела «Клиент» другого роутера. Передайте этому устройству код подключения сервера.')+
    (state.invite ? share('Код подключения сервера',state.invite,'invite') :
      hint('Для выдачи кода укажите внешний адрес в разделе <a href="#ports">«Защита портов»</a> и сохраните настройки сервера.'))+
    block('Доступ устройств',table(['Название','Токен','Текущий IP','Доступ',''],rows,'Пока нет доверенных устройств.'),addBtn('Добавить устройство',cfg.devices.length>=64))+
    hint(sharedNat);
}

function list(key) {
  const white = key==='white';
  const rows = cfg[key].map((e,i)=>[esc(e.address),esc(e.name||'—'),rowBtns(i)]);
  return intro(white
    ? 'Эти IP-адреса и подсети допускаются к защищаемым портам без подтверждения токеном. Остальные правила роутера продолжат действовать.'
    : 'Запретите доступ к защищаемым портам для отдельных IP-адресов или подсетей. Чёрный список имеет приоритет над белым списком и подтверждением устройства.')+
    `<div class="toolbar">${addBtn('Добавить адрес или подсеть',cfg[key].length>=256)}
    <input aria-label="Поиск по IP или названию" type="search" placeholder="Поиск по IP или названию" id="search"></div>`+
    table(['IP-адрес или сеть','Название',''],rows,'В этом списке пока нет записей.')+
    `<p id="count">Записей — ${rows.length} из 256</p>`;
}

function client() {
  return intro('Подключите этот роутер к серверу IPBan на компьютере или другом роутере. Клиент и сервер могут работать одновременно.')+
    toggle('client','Включить клиент',cfg.client)+
    block('Подключение к серверу',`<p>1. Скопируйте токен этого роутера. На сервере добавьте его в доверенные устройства.</p>
      ${share('Токен этого устройства',state.token,'token')}
      <p>2. Вставьте код подключения, который выдал сервер, и сохраните настройки.</p>
      <label class="field"><span>Код подключения сервера</span>
      <textarea data-key="invitation" maxlength="3072" spellcheck="false" autocomplete="off" placeholder="ZHS2|…" rows="4">${esc(cfg.invitation)}</textarea></label>
      <div class="inline"><span id="client-status">${esc(state.clientStatus || 'Нет данных')}</span>
      ${button('ping','Проверить связь','refresh','outline',disabled(!state.config.client || state.mode!=='live' || dirty))}</div>`)+
    hint(sharedNat+' Подтверждение и подключение к защищённому порту должны идти через один внешний адрес.');
}


function render() {
  if(!state) return;
  const name = location.hash.slice(1);
  current = Object.hasOwn(labels,name) ? name : 'overview';
  document.title = `${labels[current]} · IPBanKeen`;
  $('nav').innerHTML = Object.entries(labels).map(([k,s])=>`<a href="#${k}" ${k===current?'aria-current="page"':''}>${svg(k)}${s}</a>`).join('');
  const views = {overview,ports,devices,white:()=>list('white'),black:()=>list('black'),client,log:()=>logTable(state.log)};
  page.innerHTML = `<h1>${labels[current]}</h1><form id="settings" method="post"><fieldset>${views[current]()}</fieldset></form>`;
  updateBars();
}

function updateDirty() {
  dirty = JSON.stringify(cfg) !== JSON.stringify(cleanConfig(state.config));
  const test = $('[data-action="ping"]');
  if(test) test.disabled = dirty || !state.config.client || state.mode !== 'live';
  updateBars();
}

function updateBars() {
  if(!state) return;
  const box = $('#notice');
  const bar = $('#savebar');
  const preview = state.mode === 'preview' ? hint('Стенд. Правила не меняют сетевой трафик. Проверка связи недоступна.') : '';
  let content = '';
  if(conflict || state.pending) {
    for (const el of page.querySelectorAll('input:not([readonly],#search),textarea,button:not([data-action="copy"])'))
      el.disabled = true;
  }
  if(conflict) {
    content = 'Настройки изменились в другом сеансе. Обновите состояние перед редактированием.';
  } else if(state.pending) {
    content = 'Откройте новое подключение с доверенного устройства. Без подтверждения вернутся прежние настройки.';
  }
  box.hidden = !content && !preview && !state.fault;
  box.innerHTML = preview + (state.fault ? `<div class="warning">${esc(state.firewall)}</div>` : '') + (content ? `<div class="warning">${content}</div>` : '');
  bar.hidden = !(dirty || state.pending || conflict);
  const kind = conflict ? 'conflict' : state.pending ? 'pending' : dirty ? 'dirty' : '';
  if(bar.dataset.kind !== kind){
    bar.dataset.kind=kind;
    bar.innerHTML = ({
      conflict:button('refresh','Загрузить настройки','refresh','primary'),
      pending:`<strong id="remaining"></strong>` + button('confirm','Подтвердить доступ','','primary')+button('revert','Вернуть прежние настройки'),
      dirty:button('apply',state.config.server || cfg.server ? 'Применить на 120 секунд' : 'Сохранить','','primary')+button('discard','Отменить'),
      '':''
    })[kind];
  }
  const save = $('[data-action="apply"]');
  if(save)save.textContent = state.config.server || cfg.server ? 'Применить на 120 секунд' : 'Сохранить';
  tick();
}
function tick() {
  const box = $('#remaining');
  if(!box) return;
  const n = Math.max(0,Math.ceil((expires-Date.now())/1000));
  box.textContent = n ? `Откат через ${n} с` : 'Проверка отката…';
  $('[data-action="confirm"]').disabled = n===0 || busy;
}

function edit(index=-1) {
  const entry = cfg[current][index];
  let title = '', fields = '';
  if(current === 'ports') {
    title = 'Правило защиты портов';
    const proto = entry?.proto || 'tcp';
    const value = entry ? range(entry).replace('–','-') : '';
    const options = [['all','Все порты TCP и UDP'],...Object.keys(names).map(k=>[k,names[k]])].concat(
      services.map(([k,n,desc])=>[k+'-'+n,`${names[k]}/${n} - ${desc}`]));
    fields = intro('Выберите протокол и укажите внешний порт или диапазон. Чтобы заполнить оба поля сразу, выберите службу в списке.')+
      `<div class="picker">
        <span class="caption" id="proto-label">Протокол</span>
        <button id="protocol" type="button" aria-labelledby="proto-label protocol" aria-expanded="false" aria-haspopup="listbox" aria-controls="options" data-action="pick" data-value="${esc(proto)}">${esc(names[proto])}</button>
        <div id="options" role="listbox" aria-labelledby="proto-label" hidden>
          ${options.map(([k,s])=>`<button type="button" role="option" aria-selected="${k===proto}" data-option="${k}">${s}</button>`).join('')}
        </div></div>`+
      field('Внешний порт или диапазон','port',value,'placeholder="3389 или 5000-5010" required maxlength="13" autocomplete="off"')+
      '<p id="port-hint">Допустимые номера портов от 1 до 65535.</p>';
  } else if(current==='devices') {
    title = 'Доверенное устройство';
    fields = intro('Получите токен в разделе «Клиент» на другом роутере или в IPBan для Windows.')+
      field('Название','name',entry?.name,'required maxlength="64" autofocus autocomplete="off"')+
      field('Токен устройства','token',entry?.token,'required maxlength="60" placeholder="ZHD2-…" spellcheck="false" autocomplete="off"')+
      `<label class="check"><input type="checkbox" name="enabled" ${checked(entry?.enabled ?? true)}>Разрешить доступ</label>`;
  } else {
    title = 'IP-адрес или подсеть';
    fields = intro(`Раздел «${labels[current]}». Укажите IPv4, IPv6 или подсеть с длиной префикса.`)+
      field('IP-адрес или подсеть','address',entry?.address,'required maxlength="64" placeholder="192.0.2.1 или 192.0.2.0/24" autofocus autocomplete="off"')+
      field('Название','name',entry?.name,'maxlength="64" autocomplete="off"');
  }
  editing = {index,section:current};
  $('#modal-title').textContent = title;
  $('#fields').innerHTML=fields;
  $('#modal-error').textContent='';
  $('#modal-ok').textContent = entry ? 'Сохранить' : 'Добавить';
  dialog.showModal();
}

function submitEntry(event) {
  event.preventDefault();
  if(!editing || editing.section!==current || !state) return;
  const fail = s => $('#modal-error').textContent=s;
  if(conflict) return fail('Обновите настройки. Они изменились в другом сеансе.');
  const fields = new FormData(editor);
  const name = fields.get('name')?.trim() || '';
  const i = editing.index, rows = cfg[current];
  const duplicate = test => rows.some((item,n)=>i!==n && test(item));
  let entry;
  if(current==='ports'){
    if($('#protocol').dataset.value==='all'){
      cfg.all=true;
      dialog.close();
      updateDirty();
      render();
      return;
    }
    const m=/^(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?$/.exec(fields.get('port').trim());
    if(!m) return fail('Введите один порт или диапазон через дефис.');
    const from=Number(m[1]),to=Number(m[2]||m[1]),proto=$('#protocol').dataset.value;
    if(!from || to<from || to>65535) return fail('Проверьте границы диапазона от 1 до 65535.');
    if(proto!=='udp' && cfg.control>=from && cfg.control<=to) return fail('Диапазон включает служебный TCP-порт подтверждения.');
    if(duplicate(p=>(proto===p.proto || proto==='both' || p.proto==='both') && from<=p.to && to>=p.from))
      return fail('Диапазон пересекается с добавленным правилом.');
    entry={proto,from,to};
  }else if(current==='devices'){
    const token=fields.get('token').trim();
    if(!name) return fail('Введите название устройства.');
    if(!/^ZHD2-[\w-]{43}$/.test(token))return fail('Проверьте токен устройства. Он начинается с ZHD2-.');
    if(duplicate(d=>d.token===token))return fail('Устройство с таким токеном уже добавлено.');
    entry={name,token,enabled:fields.has('enabled')};
  }else{
    const address=fields.get('address').trim();
    if(!address || !/^[0-9a-f:.]+(?:\/\d{1,3})?$/i.test(address))return fail('Проверьте IP-адрес или подсеть.');
    if(duplicate(d=>d.address===address))return fail('Адрес уже есть в этом списке.');
    entry={name,address};
  }
  if(i<0)rows.push(entry);else rows[i]=entry;
  dialog.close();
  updateDirty();
  render();
}

function picker(show){
  $('#options').hidden = !show;
  $('#protocol').setAttribute('aria-expanded',String(show));
  if(show)$('#options [aria-selected="true"]').focus();
}
function choose(el){
  const [proto,n]=el.dataset.option.split('-');
  const b=$('#protocol');
  b.dataset.value=proto;
  b.textContent=el.textContent;
  $('#options [aria-selected="true"]').setAttribute('aria-selected','false');
  el.setAttribute('aria-selected','true');
  editor.elements.port.disabled=proto==='all';
  $('#port-hint').textContent=proto==='all'
    ? 'Защита охватит все внешние порты TCP и UDP, кроме служебных исключений. Предыдущий выбор сохранится в режиме «Только выбранные».'
    : 'Допустимые номера портов от 1 до 65535.';
  $('#modal-ok').textContent = proto==='all' ? 'Выбрать все порты' : editing.index<0 ? 'Добавить' : 'Сохранить';
  if(n)editor.elements.port.value=n;
  picker(false);
  (proto==='all' ? b : editor.elements.port).focus();
}
dialog.addEventListener('keydown',e=>{
  if(!$('#options'))return;
  const open=!$('#options').hidden;
  if(e.key==='Escape' && open){
    e.preventDefault();
    picker(false);
    $('#protocol').focus();
  } else if(e.key==='Tab' && open) picker(false);
  else if(['ArrowDown','ArrowUp','Home','End'].includes(e.key) && e.target.closest('.picker')){
    e.preventDefault();
    if(!open) return picker(true);
    const options=$('#options');
    const el=({ArrowDown:e.target.nextElementSibling,ArrowUp:e.target.previousElementSibling,
      Home:options.firstElementChild,End:options.lastElementChild})[e.key];
    el?.focus();
  }
});
dialog.addEventListener('close',()=>{editing=null;$('#fields').replaceChildren();});

page.addEventListener('input',e=>{
  const el=e.target;
  const key=el.dataset.key;
  if(el.id==='search'){
    const term=el.value.toLowerCase().trim();
    let seen=0;
    for(const tr of page.querySelectorAll('tbody tr')){
      tr.hidden=!tr.textContent.toLowerCase().includes(term);
      if(!tr.hidden)seen++;
    }
    $('#count').textContent=`Показано ${seen} из ${cfg[current].length}`;
  } else if(key && key!=='custom'){
    cfg[key] = el.type==='checkbox' ? el.checked : el.type==='number' ? Number(el.value) : el.value.trim();
    updateDirty();
  }
});
page.addEventListener('change',e=>{
  const el=e.target;
  if(el.name==='scope'){
    cfg.all=el.value==='all';
  } else if(el.dataset.device!==undefined){
    cfg.devices[Number(el.dataset.device)].enabled=el.checked;
  } else if(el.dataset.interface!==undefined){
    const n=el.dataset.interface;
    if(el.checked && cfg.wan.length>=8) {
      el.checked=false;
      return toast('Можно выбрать до 8 интерфейсов.');
    }
    cfg.wan=el.checked?[...cfg.wan,n]:cfg.wan.filter(v=>v!==n);
  }else return;
  updateDirty();
  render();
});
page.addEventListener('submit',e=>e.preventDefault());

function toggleMenu(show) {
  $('#app').classList.toggle('open',show);
  $('#menu').setAttribute('aria-expanded',String(show));
}
async function clipboard(id) {
  const el=document.getElementById(id);
  try{
    await navigator.clipboard.writeText(el.value);
  }catch{
    el.select();
    if(!document.execCommand('copy'))return toast('Выделено. Скопируйте текст вручную.');
  }
  toast('Скопировано.');
}

document.addEventListener('click',e=>{
  const el=e.target.closest('button');
  if(e.target.closest('nav a'))toggleMenu(false);
  if($('#options') && !e.target.closest('.picker'))picker(false);
  if(!el || el.disabled || busy) return;
  if(el.dataset.option)return choose(el);
  const action=el.dataset.action;
  const i=Number(el.dataset.index);
  switch(action){
    case 'menu':return toggleMenu(!$('#app').classList.contains('open'));
    case 'copy':return clipboard(el.dataset.target);
    case 'close':return dialog.close();
    case 'pick':return picker($('#options').hidden);
    case 'refresh':
      if(!dirty || window.confirm('Отменить несохранённые изменения и загрузить настройки?'))refresh(true);
      break;
    case 'apply':case 'confirm':case 'revert':case 'ping':case 'logout':return mutate(action);
    case 'discard':cfg=cleanConfig(state.config);dirty=false;render();break;
    case 'add':return edit();
    case 'edit':return edit(i);
    case 'remove':{
      const item=cfg[current][i];
      if(!window.confirm(`Удалить «${item.name || item.address || names[item.proto]+' '+range(item)}»?`))return;
      cfg[current].splice(i,1);
      updateDirty();render();break;
    }
    case 'interface':{
      const name=$('[data-key="custom"]').value.trim();
      if(name==='lo' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/.test(name))return toast('Введите имя внешнего интерфейса Linux.');
      if(cfg.wan.includes(name))return toast('Интерфейс уже выбран.');
      if(cfg.wan.length>=8)return toast('Можно выбрать до 8 интерфейсов.');
      cfg.wan.push(name);
      updateDirty();render();break;
    }
  }
});

$('#login').addEventListener('submit',async e=>{
  e.preventDefault();
  if(busy)return;
  busy=true;
  const btn=$('#login button');
  btn.disabled=true;
  try{
    await api('login',{password:$('#password').value});
    $('#login').reset();
    $('#login-error').textContent='';
    accept(await api('state'));
  }catch(error){$('#login-error').textContent=error.message;}
  finally {btn.disabled=busy=false;}
});
editor.addEventListener('submit',submitEntry);
window.addEventListener('hashchange',()=>{
  if(dialog.open)dialog.close();
  toggleMenu(false);
  render(); window.scrollTo(0,0);
});
window.addEventListener('beforeunload',event=>{
  if(dirty){event.preventDefault();event.returnValue=true;}
});
document.addEventListener('keydown',event=>{if(event.key==='Escape')toggleMenu(false);});
for(const el of document.querySelectorAll('[data-icon]'))el.innerHTML=svg(el.dataset.icon);
refresh();
setInterval(tick,1000);
setInterval(()=>{if(state && (!document.hidden || state.pending))refresh();},5000);
