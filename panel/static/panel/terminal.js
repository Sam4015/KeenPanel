(() => {
  "use strict";
  const root = document.querySelector("#ssh-workspace");
  const list = root.querySelector("#ssh-list");
  const rows = [...list.querySelectorAll(".ssh-row")];
  const edit = root.querySelector("#ssh-edit"), form = edit.querySelector("form");
  const address = root.querySelector("#ssh-address");
  const user = root.querySelector("#ssh-user"), port = root.querySelector("#ssh-port");
  const password = root.querySelector("#ssh-password"), save = root.querySelector("#ssh-save");
  const forget = root.querySelector("#ssh-forget"), status = root.querySelector("#ssh-status");
  const tabs = root.querySelector("#ssh-tabs"), sessions = new Map();
  const confirmBox = root.querySelector("#ssh-confirm");
  const viewport = window.visualViewport;
  function resizeConsole() {
    if (!viewport || viewport.scale !== 1) return;
    root.style.setProperty("--ssh-height", viewport.height + "px");
    root.style.setProperty("--ssh-top", viewport.offsetTop + "px");
  }
  viewport?.addEventListener("resize", resizeConsole);
  viewport?.addEventListener("scroll", resizeConsole);
  resizeConsole();
  let editing, active, connecting;
  const encoder = new TextEncoder();
  function message(text = "", error = false) {
    status.textContent = text;
    status.classList.toggle("error", error);
    status.hidden = !text;
  }

  function confirmAction(title, text, code, action) {
    if (confirmBox.open) return Promise.resolve(false);
    confirmBox.querySelector("h2").textContent = title;
    confirmBox.querySelector("p").textContent = text;
    confirmBox.querySelector("code").textContent = code;
    const ok = confirmBox.querySelector(".primary");
    ok.textContent = action;
    ok.onclick = () => confirmBox.close("accept");
    confirmBox.returnValue = "";
    confirmBox.showModal();
    return new Promise(resolve => confirmBox.addEventListener("close", () => {
      confirmBox.querySelector("code").textContent = "";
      resolve(confirmBox.returnValue === "accept");
    }, {once:true}));
  }

  async function post(url, data) {
    const response = await fetch(url, {
      method:"POST", mode:"same-origin", credentials:"same-origin", redirect:"error",
      headers:{"X-CSRFToken":form.elements.csrfmiddlewaretoken.value},
      body:new URLSearchParams(data), signal:AbortSignal.timeout(12000)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Обновите список клиентов.");
    return result;
  }

  function render() {
    const groups = list.querySelectorAll("section");
    for (const row of rows) {
      const d = row.dataset, saved = !!d.profile;
      const meta = row.querySelector(".ssh-meta");
      meta.querySelector("svg").toggleAttribute("hidden", !saved);
      meta.querySelector("span").textContent = saved ? d.username + " · порт " + d.port : d.address;
      row.querySelector(".ssh-go").textContent = sessions.has(row) ? "Вернуться" : saved ? "Открыть" : "Настроить";
      row.querySelector(".ssh-edit").hidden = !saved;
      groups[saved ? 0 : 1].querySelector(".card").append(row);
    }
    for (const group of groups) {
      const count = group.querySelectorAll(".ssh-row").length;
      group.querySelector(".ssh-count").textContent = count;
      group.hidden = !count;
    }
  }

  function configure(row) {
    if (connecting) return;
    editing = row;
    const d = row.dataset;
    edit.querySelector("strong").textContent = d.name;
    edit.querySelector(".ssh-destination small").textContent = d.lan ? "" : "VPN · " + d.ip;
    address.replaceChildren();
    if (d.lan) address.add(new Option("Локальный IP · " + d.lan, d.lan));
    address.add(new Option("IP туннеля · " + d.ip, d.ip));
    address.value = d.address;
    edit.querySelector("#ssh-address-label").hidden = !d.lan;
    edit.querySelector("#ssh-access").textContent = d.auto === "yes" ?
      "На время сеанса панель разрешит доступ к порту только хабу через AmneziaWG." :
      "Автонастройка правил выключена. Порт должен быть доступен хабу через AmneziaWG.";
    user.value = d.username || "root";
    port.value = d.port || "222";
    save.checked = !!d.profile;
    password.value = "";
    edit.querySelector("#ssh-hint").textContent = d.profile ?
      "Для замены данных введите пароль повторно. Разовый вход не изменит профиль." :
      "222 — пример. Укажите порт SSH Entware на роутере.";
    if (sessions.has(row)) edit.querySelector("#ssh-hint").textContent += " Новый вход завершит текущий сеанс.";
    forget.hidden = !d.profile;
    form.querySelector(".primary").disabled = row.querySelector(".ssh-go").disabled;
    updateLabel();
    edit.showModal();
  }
  function updateLabel() {
    form.querySelector(".primary").textContent = save.checked ? "Сохранить и подключиться" : "Подключиться";
  }
  save.onchange = updateLabel;
  edit.onclose = () => {
    password.value = "";
    edit.querySelector('.password-toggle[aria-pressed="true"]')?.click();
  };
  form.onsubmit = event => {
    event.preventDefault();
    const row = editing, secret = password.value;
    password.value = "";
    edit.close();
    connect(row, {mode:"manual", address:address.value, username:user.value.trim(), port:port.value, remember:save.checked?"yes":"no"}, secret);
  };
  forget.onclick = async () => {
    const row = editing;
    edit.close();
    if (!await confirmAction("Удалить данные входа?", "Сохранённый пароль и ключ SSH для «" +
      row.dataset.name + "» будут удалены из панели. Активный сеанс завершится.", "", "Удалить")) return;
    try {
      await post(row.dataset.forget, {profile:row.dataset.profile});
      Object.assign(row.dataset, {profile:"", username:"", port:"", address:row.dataset.lan || row.dataset.ip});
      if (sessions.has(row)) end(sessions.get(row));
      render();
      message("Данные входа удалены.");
    } catch { message("Не удалось удалить данные. Обновите список.", true); }
  };

  function show(session) {
    active = session;
    message();
    list.hidden = !!active;
    tabs.hidden = sessions.size === 0;
    for (const item of sessions.values()) {
      item.view.hidden = active !== item;
      item.tab.setAttribute("aria-pressed", String(item === active));
    }
    if (session) {
      session.fit.fit();
      session.term.focus();
    }
  }
  tabs.querySelector("button").onclick = () => show(null);

  function end(s, reason = "") {
    if (sessions.get(s.row) !== s) return;
    sessions.delete(s.row);
    s.cancel?.();
    s.ws.close();
    s.observer.disconnect();
    s.cleanup();
    s.term.dispose();
    s.tab.remove();
    s.view.remove();
    render();
    show(active === s ? null : active);
    if (reason) message(s.row.dataset.name + " · " + reason, true);
  }

  function send(s, bytes) {
    if (s.ws.readyState !== WebSocket.OPEN || s.ws.bufferedAmount > 524288) {
      end(s, "Связь прервана.");
      return;
    }
    for (let i=0; i<bytes.length; i+=16384) s.ws.send(bytes.subarray(i,i+16384));
  }

  function create(row, ws, login, number, target) {
    const view = root.querySelector("#ssh-session").content.firstElementChild.cloneNode(true);
    const screen = view.querySelector(".ssh-screen"), tab = document.createElement("button");
    const dot = document.createElement("span"), label = document.createElement("span");
    dot.className = "status-led";
    label.textContent = row.dataset.name;
    tab.append(dot, label);
    tabs.querySelector(".row").append(tab);
    view.querySelector("header strong").textContent = login + "@" + target + " · " + number;
    root.querySelector("#ssh-sessions").append(view);
    const term = new Terminal({
      fontFamily:'"DejaVu Sans Mono", "Courier New", monospace',fontSize:14,scrollback:3000,
      cursorBlink:true, allowProposedApi:false, allowTransparency:false,scrollOnUserInput:true,
      theme:{background:"#0d192a",foreground:"#e3efff",cursor:"#99d3ff",selectionBackground:"#365882"}
    });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(screen);
    const s = {view, row, term, fit, tab, ws, ready:false};
    sessions.set(row,s);
    tab.onclick = () => show(s);
    view.querySelector(".ssh-clients").onclick = () => show(null);
    view.querySelectorAll(".ssh-end").forEach(button => button.onclick = () => end(s));
    const max = view.querySelector(".ssh-max");
    max.onclick = () => {
      const expanded = view.classList.toggle("maximized");
      max.setAttribute("aria-label", expanded ? "Свернуть" : "На весь экран");
      term.focus();
    };
    s.observer = new ResizeObserver(() => { if (!view.hidden && screen.clientHeight) fit.fit(); });
    s.observer.observe(screen);
    term.onResize(size => {
      if (s.ready && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(size));
    });
    const keys = view.querySelector(".ssh-keys"), ctrl = keys.firstElementChild;
    const codes = {Tab:"\t",Esc:"\x1b","←":"\x1b[D","→":"\x1b[C","↑":"\x1b[A","↓":"\x1b[B"};
    keys.onpointerdown = e => e.preventDefault();
    keys.onclick = e => {
      if (e.target === ctrl) ctrl.setAttribute("aria-pressed", String(ctrl.getAttribute("aria-pressed") !== "true"));
      else if (codes[e.target.textContent]) term.input(codes[e.target.textContent]);
      term.focus();
    };
    term.onData(data => {
      if (!s.ready) return;
      if (ctrl.getAttribute("aria-pressed")==="true" && data.length === 1) {
        ctrl.setAttribute("aria-pressed","false");
        data = String.fromCharCode(data.toUpperCase().charCodeAt(0) & 31);
      }
      send(s,encoder.encode(data));
    });
    term.onBinary(data => {if (s.ready) send(s,Uint8Array.from(data,c=>c.charCodeAt(0)));});
    s.cleanup = terminalSelection(view, term, () => active === s && s.ready, confirmAction);
    render();
    show(s);
    return s;
  }

  async function connect(row, options, secret = "") {
    if (connecting) return;
    if (sessions.has(row)) end(sessions.get(row));
    connecting = row;
    const d = row.dataset;
    message("Подключаемся к «" + d.name + "»…");
    let ws, s, timer;
    function finish(reason) {
      clearTimeout(timer);
      secret = "";
      if (connecting === row && !s?.ready) connecting = null;
      if (s) {
        if (sessions.get(row) !== s) return;
        if (confirmBox.open && !s.ready) confirmBox.close();
        end(s, reason);
      } else {
        ws?.close();
        message(reason, true);
      }
    }
    try {
      const result = await post(d.connect, {...options, profile:d.profile});
      ws = new WebSocket(result.url);
      ws.binaryType = "arraybuffer";
      s = create(row, ws, options.username || d.username, options.port || d.port, result.address);
      s.cancel = () => {
        clearTimeout(timer);
        secret = "";
        ws.onclose = ws.onopen = ws.onmessage = null;
        if (!s.ready && connecting === row) connecting = null;
      };
      message("Соединение с «" + d.name + "»…");
      ws.onopen = () => ws.send(JSON.stringify({ticket:result.ticket}));
      timer = setTimeout(()=>finish("Время подключения истекло."), 150000);
      ws.onclose = () => finish(s.ready ? "Сеанс завершён." : "Не удалось подключиться к шлюзу SSH.");
      ws.onmessage = async event => {
        if (sessions.get(row) !== s) return;
        if (event.data instanceof ArrayBuffer) {
          if (s.ready) s.term.write(new Uint8Array(event.data));
          return;
        }
        const msg = JSON.parse(event.data);
        if (msg.type === "error") return finish(msg.message);
        if (msg.type === "host" && !s.ready) {
          if (!msg.trusted && !await confirmAction("Проверка ключа SSH", "Сверьте отпечаток сервера «" +
            d.name + "» с ключом Entware на роутере перед отправкой пароля.",msg.fingerprint,"Подтвердить")) {
            return finish("");
          }
          if (ws.readyState !== WebSocket.OPEN) return;
          ws.send(JSON.stringify({accept:msg.fingerprint, password:secret, cols:s.term.cols, rows:s.term.rows}));
          secret = "";
        } else if (msg.type === "ready") {
          clearTimeout(timer);
          connecting = null;
          s.ready = true;
          if (options.remember === "yes") {
            Object.assign(d,{profile:String(msg.profile),username:options.username,port:options.port,address:result.address});
            render();
          }
          for (const node of [s.tab,s.view]) node.querySelector(".status-led").classList.add("online");
          message();
          if (active===s) s.term.focus();
        }
      };
    } catch (e) {
      finish(e.constructor === Error ? e.message : "Не удалось открыть терминал. Обновите страницу.");
    }
  }
  for (const row of rows) {
    const go = row.querySelector(".ssh-go");
    row.querySelector(".ssh-edit").onclick = () => configure(row);
    row.querySelector(".ssh-identity").onclick = go.onclick = () => {
      if (go.disabled) return;
      if (sessions.has(row)) return show(sessions.get(row));
      if (row.dataset.profile) connect(row,{mode:"saved"});
      else configure(row);
    };
  }
  window.addEventListener("pagehide", () => {
    edit.close();
    confirmBox.close();
    root.querySelector("#ssh-text").close();
    for (const s of sessions.values()) end(s);
  });
  render();
  const initial = rows.find(row=>row.dataset.id===new URLSearchParams(location.search).get("client"));
  if (initial) {
    initial.scrollIntoView({block:"center"});
    initial.querySelector(".ssh-go").focus();
    if (!initial.dataset.profile && !initial.querySelector(".ssh-go").disabled) configure(initial);
  }
})();
