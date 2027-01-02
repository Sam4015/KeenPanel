// Both the file picker and the advanced editor keep ACME account data local.
function certificateName(data) {
  const acme = data.acme ?? data;
  const device = /^[a-f0-9]{24}\.(keenetic|netcraze)\.io$/i;
  const link = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(keenetic|netcraze)\.link$/i;
  let name = acme["default-domain"];
  if (typeof name !== "string" || !device.test(name) || acme["default-domain-certificate-valid"] === false) {
    name = acme["ndns-domain"];
    if (typeof name !== "string" || !link.test(name) || acme["ndns-domain-acme"] !== true
        || acme["ndns-domain-error"] !== false) {
      const entries = Array.isArray(data.certificate) ? data.certificate : [];
      const names = [...new Set(entries.filter(c => c?.["is-ndns"] === true && c["is-expired"] === false
        && typeof c.domain === "string").map(c => c.domain.toLowerCase()))];
      const devices = names.filter(n => device.test(n));
      const options = devices.length ? devices : names.filter(n => link.test(n));
      name = options.length === 1 ? options[0] : "";
    }
  }
  return name.toLowerCase();
}

let themeTimer;
document.querySelectorAll("#theme-toggle, [data-theme-toggle]").forEach(button => {
  button.addEventListener("click", () => {
    const root = document.documentElement;
    root.classList.add("changing-theme");
    clearTimeout(themeTimer);
    themeTimer = setTimeout(() => root.classList.remove("changing-theme"), 230);
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("theme", root.dataset.theme); } catch {}
  });
});
function bindFields(scope) {
  scope.querySelectorAll("[data-certificate-file]").forEach(form => {
    const picker = form.querySelector('input[type="file"]'); // No name: never included in the POST.
    const button = form.querySelector("button");
    const status = form.querySelector('[role="status"]');
    button.addEventListener("click", () => picker.click());
    picker.addEventListener("change", async () => {
      const file = picker.files[0];
      if (!file) return;
      picker.value = "";
      button.disabled = true;
      let name;
      try {
        if (file.size <= 65536) name = certificateName(JSON.parse(await file.text()));
      } catch { /* Do not echo the file or a parser error. */ }
      if (!name) {
        status.textContent = "Нет однозначного имени сертификата. Проверьте файл show acme.";
        button.disabled = false;
        return;
      }
      form.elements.hostname.value = name;
      status.textContent = "Проверяем сертификат и вход через AmneziaWG…";
      form.requestSubmit();
    });
  });

  scope.querySelector("input[data-acme]")?.addEventListener("paste", event => {
    const text = event.clipboardData?.getData("text/plain").trim();
    if (!text) return;
    const field = event.currentTarget;
    if (/^https?:/i.test(text)) {
      event.preventDefault();
      field.value = "";
      field.setCustomValidity("Нужен адрес HTTPS с доменным именем или ответ show acme.");
      try {
        const url = new URL(text);
        if (url.protocol === "https:" && !url.port && !url.username && !url.password
            && /^[a-z0-9.-]+\.[a-z]{2,63}$/i.test(url.hostname)) {
          field.value = url.hostname;
          field.setCustomValidity("");
        }
      } catch {}
      field.reportValidity();
      return;
    }
    if (!text.startsWith("{")) return;
    event.preventDefault();
    field.value = "";
    field.setCustomValidity("Не удалось выбрать сертификат. Укажите его действующее имя.");
    try {
      const data = JSON.parse(text);
      const name = certificateName(data);
      if (name) {
        field.value = name.toLowerCase();
        field.setCustomValidity("");
      }
    } catch {}
    field.reportValidity();
  });
  scope.querySelector("input[data-acme]")?.addEventListener("input", event => {
    event.currentTarget.setCustomValidity("");
  });

  scope.querySelectorAll("input[pattern]").forEach(input=>{input.addEventListener("invalid",()=>{if(input.validity.patternMismatch)input.setCustomValidity("Введите домен без протокола, пути и порта.")});input.addEventListener("input",()=>input.setCustomValidity(""))});
  scope.querySelectorAll('input[type="password"]').forEach(input=>{const wrapper=document.createElement("span");wrapper.className="password-field";input.parentNode.insertBefore(wrapper,input);wrapper.append(input);const toggle=document.createElement("button");toggle.type="button";toggle.className="password-toggle";toggle.textContent="Показать";toggle.setAttribute("aria-label","Показать пароль");toggle.setAttribute("aria-pressed","false");toggle.addEventListener("click",event=>{event.preventDefault();event.stopPropagation();const visible=input.type==="password";input.type=visible?"text":"password";toggle.textContent=visible?"Скрыть":"Показать";toggle.setAttribute("aria-label",visible?"Скрыть пароль":"Показать пароль");toggle.setAttribute("aria-pressed",String(visible));input.focus()});wrapper.append(toggle)});

  scope.querySelectorAll("select[data-wg-login]").forEach(mode=>{
    const fields = ["login", "password"].map(key=>mode.form.elements.namedItem(key));
    const shared = mode.form.elements.namedItem("router_password");
    const own = mode.closest("[data-own-login]");
    function showLogin() {
      const useRouter = Boolean(shared?.checked);
      if (own) own.hidden = useRouter;
      mode.disabled = useRouter;
      const preview = own?.querySelector("[data-login-preview]");
      if (preview) preview.textContent = mode.value === "manual" ? "Вручную" : "Автовход";
      const manual = useRouter || mode.value === "manual";
      const hint = mode.form.querySelector("[data-login-hint]");
      if (hint) hint.textContent = ({
        manual: "Приложение откроется в браузере. Введите данные на его странице, если оно их запросит.",
        awg: "Укажите логин и пароль от веб-интерфейса роутера. Их получит AWG Manager.",
        awg_entware: "Нужна отдельная учётная запись Entware, обычно root. Проверьте, что этот способ есть на странице входа AWG Manager.",
        hydra: "Используйте логин и пароль от HydraRoute.",
        web: "Подходит для обычной формы входа или HTTP Basic. Если форма не распознана, войдите вручную."
      })[mode.value] || "Используйте данные HTTP Basic этого приложения.";
      fields[0].placeholder = ({awg: "admin", awg_entware: "root"})[mode.value] || "";
      for (const field of fields) {
        field.disabled = manual;
        field.closest("p").hidden = manual;
      }
    }
    shared?.addEventListener("change", () => {
      mode.value = "manual";
      for (const field of fields) field.value = "";
      showLogin();
    });
    mode.addEventListener("change", () => {
      for (const field of fields) field.value = "";
      showLogin();
    });
    showLogin();
  });

  scope.querySelectorAll('input[list="wg-app-ports"]').forEach(name=>{
    const port = name.form.elements.port;
    let suggested = "";
    port.addEventListener("input", ()=>{ suggested = ""; });
    function suggestPort() {
      if (port.value && port.value !== suggested) return;
      const label = name.value.trim().toLowerCase();
      const option = Array.from(name.list.options).find(item=>item.value.toLowerCase() === label);
      suggested = option?.dataset.port || "";
      port.value = suggested;
    }
    name.addEventListener("input", suggestPort);
    suggestPort();
  });

  scope.querySelectorAll("[data-target-preview]").forEach(preview => {
    const form = preview.closest("form");
    const {scheme, lan_ip} = form.elements;
    function showTarget() {
      const ip = lan_ip.value || "IP туннеля · " + preview.dataset.ip;
      preview.textContent = scheme.value.toUpperCase() + " · " + ip;
    }
    form.addEventListener("input", showTarget);
    showTarget();
  });

  scope.querySelectorAll("select[data-wg-rci]").forEach(scheme=>{
    const {hostname, port, internal, auth_method, username, password} = scheme.form.elements;
    function showLogin() {
      const token = auth_method.value === "token";
      username.closest("p").hidden = username.disabled = token;
      username.required = !token;
      password.labels[0].textContent = token ? "Токен доступа" : "Пароль Keenetic";
    }
    auth_method.addEventListener("change", () => { password.value = ""; showLogin(); });
    showLogin();
    function showFields() {
      const tls = scheme.value === "https";
      for (const [field, active] of [[hostname, tls], [internal, !tls]]) {
        field.closest("p").hidden = !active;
        field.disabled = !active;
        field.required = active;
      }
    }
    scheme.addEventListener("change", ()=>{
      if (["80", "443", ""].includes(port.value)) port.value = scheme.value === "https" ? "443" : "80";
      showFields();
    });
    showFields();
  });

  scope.querySelectorAll("[data-ip-choices]").forEach(box => {
    const select = box.querySelector("select");
    const consent = box.querySelector("[data-http-consent]");
    const checkbox = consent.querySelector("input");
    const lan = box.querySelector("[data-auto-lan]");
    function sync() {
      const auto = !select.value;
      const http = select.value.startsWith("http-");
      if (lan) {
        const field = lan.querySelector("input");
        lan.hidden = field.disabled = !auto;
        if (!auto) field.checked = false;
      }
      consent.hidden = checkbox.disabled = !auto && !http;
      if (checkbox.disabled) checkbox.checked = false;
      checkbox.required = http && !select.form.classList.contains("wg-setup");
      consent.querySelector("small").hidden = !auto;
      box.querySelector("[data-auto-info]").hidden = !auto;
    }
    select.addEventListener("change", () => { checkbox.checked = false; sync(); });
    select.form.addEventListener("reset", () => setTimeout(sync, 0));
    sync();
  });

  scope.querySelectorAll("[data-wg-intro]").forEach(intro => {
    const form = intro.closest("form");
    const mode = intro.querySelector("[data-setup-mode]");
    const submit = intro.querySelector("[data-allow-rules]");
    const {wg_username: login, wg_password: password, wg_http: http} = form.elements;
    const summary = intro.querySelector("[data-access-summary]");
    const automatic = summary.textContent;
    function sync() {
      const tunnel = mode.value === "tunnel";
      for (const fields of intro.querySelectorAll("[data-wg-credentials], [data-wg-manual]")) {
        fields.hidden = fields.disabled = tunnel;
      }
      intro.querySelector("[data-mode-label]").textContent =
        !tunnel && form.elements.wg_ssh.checked ? "Дополнительно · SSH разрешён" : "Дополнительно";
      summary.textContent = http.checked ? automatic : "Для входа используем только HTTPS через AmneziaWG.";
      intro.querySelector("[data-login-notice]").hidden = tunnel;
      intro.querySelector("[data-login-only]").hidden = mode.value !== "login";
      intro.querySelector("[data-rule-notice]").hidden = mode.value !== "managed";
      intro.querySelector("[data-tunnel-only]").hidden = !tunnel;
      submit.value = mode.value;
      login.required = password.required = !tunnel;
    }
    mode.addEventListener("change", sync);
    http.addEventListener("change", sync);
    form.elements.wg_ssh.addEventListener("change", sync);
    form.addEventListener("reset", () => setTimeout(sync, 0));
    // An implicit Enter must not opt in to firewall changes.
    form.addEventListener("keydown", event => {
      if (intro.disabled || event.isComposing || event.key !== "Enter" || event.target.tagName !== "INPUT") return;
      event.preventDefault();
      if ([form.elements.name, login].includes(event.target) && mode.value !== "tunnel" && !password.value) password.focus();
      else submit.focus();
    });
    form.addEventListener("submit", event => {
      if (!intro.disabled && event.submitter !== submit) event.preventDefault();
    });
    sync();
  });
}

bindFields(document);

// Older browsers target the dialog itself for clicks on its backdrop.
for (const box of document.querySelectorAll('dialog[closedby="any"]')) {
  if ("closedBy" in box) continue;
  const outside = event => {
    if (event.target !== box) return false;
    const rect = box.getBoundingClientRect();
    return event.clientX < rect.left || event.clientX >= rect.right ||
           event.clientY < rect.top || event.clientY >= rect.bottom;
  };
  let startedOutside = false;
  box.addEventListener("pointerdown", event => {
    startedOutside = event.isPrimary && event.button === 0 && outside(event);
  });
  box.addEventListener("pointercancel", () => { startedOutside = false; });
  box.addEventListener("click", event => {
    if (startedOutside && outside(event)) box.close();
    startedOutside = false;
  });
}

const clientDialog = document.querySelector("#client-create-dialog");
if (clientDialog) {
  const form = clientDialog.querySelector("[data-create]");
  const intro = form.querySelector("[data-wg-intro]");
  const https = form.querySelector("[data-https-fields]");
  const {username, password, auth_method: auth} = form.elements;
  function showCredentials() {
    if (!auth) return;
    const token = auth.value === "token";
    form.querySelector("[data-login]").hidden = token;
    username.disabled = token;
    username.required = !token;
    password.labels[0].textContent = token ? "Токен доступа" : "Пароль Keenetic";
  }
  function showMethod(wg) {
    if (!https) return;
    if (intro) {
      intro.hidden = intro.disabled = !wg;
      form.querySelector("[data-vpn-label]").hidden = !wg;
      form.elements.via.value = wg ? "wg" : "https";
    }
    https.disabled = https.hidden = wg;
    if (wg && intro) {
      const note = intro.querySelector("[data-capacity]");
      if (note) {
        note.hidden = true;
        fetch(form.action + "?capacity=1", {mode:"same-origin", cache:"no-store", redirect:"error"})
          .then(response => response.json())
          .then(({hint}) => { note.textContent = hint; note.hidden = !hint; })
          .catch(() => {}); // The allocator rechecks atomically at submission.
      }
    }
    showCredentials();
    clientDialog.scrollTop = 0;
  }
  form.querySelector("[data-to-https]")?.addEventListener("click", () => showMethod(false));
  form.querySelector("[data-to-wg]")?.addEventListener("click", () => showMethod(true));
  auth?.addEventListener("change", () => {
    password.value = "";
    showCredentials();
  });
  form.addEventListener("submit", event => {
    if (event.defaultPrevented) return;
    if (form.dataset.submitting) event.preventDefault();
    else form.dataset.submitting = "true";
  });
  document.querySelectorAll("[data-open-client-dialog]").forEach(button => button.addEventListener("click", () => {
    showMethod(!!intro);
    clientDialog.showModal();
  }));
  window.addEventListener("pageshow", () => { delete form.dataset.submitting; });
  const close = clientDialog.querySelector("[data-close-client-dialog]");
  close.addEventListener("click", () => clientDialog.close());
  clientDialog.addEventListener("close", () => {
    form.reset();
    if (intro) intro.querySelector(".wg-more").open = false;
    for (const toggle of form.querySelectorAll('.password-toggle[aria-pressed="true"]')) toggle.click();
    if (clientDialog.dataset.autoOpen === "true") location.assign(close.dataset.returnToOverview);
  });
  if (clientDialog.dataset.autoOpen === "true") {
    showMethod(!!intro && !form.hasAttribute("data-retry"));
    clientDialog.showModal();
  }
}

const download = document.querySelector("form[data-download-now]");
if (download) {
  download.removeAttribute("data-download-now");
  window.addEventListener("load", () => download.requestSubmit(), {once: true});
}

// Update only the authenticated content. Do not restart the outer navigation,
// notification poller, a file download or a submitted form.
const content = document.querySelector("main");
let lifetime = new AbortController();
let refreshing = false;

function canRefresh() {
  return !document.hidden && !document.querySelector("dialog[open]") &&
    !content.querySelector("form[data-dirty], .is-dragging, .interface-groups-list[aria-busy], .interface-type-filter[aria-busy], [data-alert-url][aria-busy], [data-interface-drag-handle]:focus, " +
      "input:focus:not([data-search]), textarea:focus, select:focus, form.check[aria-busy=true]");
}
function reveal(element, offset = 0) {
  if (!element?.animate || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  element.animate([{opacity:offset ? .25 : .82, transform:"translateX(" + offset + "px)"},
                   {opacity:1, transform:"none"}], {duration:175, easing:"cubic-bezier(.22,.76,.28,1)"});
}

async function refreshContent(response = null) {
  if (refreshing || !canRefresh()) return false;
  refreshing = true;
  try {
    const url = new URL(location.href);
    url.hash = "";
    // Setup can trigger a one-time download. A refresh is never a new setup.
    url.searchParams.delete("setup");
    url.searchParams.delete("edit");
    if (!response) {
      response = await fetch(url, {cache:"no-store", mode:"same-origin", redirect:"error",
        signal:AbortSignal.timeout(10000)});
    }
    if (!response.ok || new URL(response.url).pathname !== url.pathname ||
        !response.headers.get("Content-Type")?.startsWith("text/html")) return false;
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    const fresh = page.querySelector("main.shell");
    if (!fresh || !content.dataset.owner || fresh.dataset.owner !== content.dataset.owner ||
        fresh.dataset.page !== content.dataset.page || !canRefresh()) return false;

    const search = content.querySelector("[data-search]");
    const nextSearch = fresh.querySelector("[data-search]");
    const focused = search && document.activeElement === search;
    const y = scrollY;
    const position = focused ? [search.selectionStart, search.selectionEnd] : null;
    if (search && nextSearch) {
      nextSearch.value = search.value;
      nextSearch.dataset.activeFilter = search.dataset.activeFilter || "all";
    }
    // Retain expanded sections when their identity survives the refresh.
    const key = node => {
      if (node.id) return "id:" + node.id;
      const connection = node.querySelector(":scope > summary [data-live-connection]");
      if (connection) return "connection:" + connection.dataset.liveConnection;
      return node.querySelector(":scope > summary strong")?.textContent;
    };
    const opened = new Set(Array.from(content.querySelectorAll("details[open]"), key).filter(Boolean));
    for (const node of fresh.querySelectorAll("details")) {
      if (opened.has(key(node))) node.open = true;
    }
    const route = content.querySelector("[data-route-select]")?.selectedOptions[0]?.text;
    const option = [...fresh.querySelectorAll("[data-route-select] option")].find(o => o.text === route);
    if (option) option.selected = true;

    lifetime.abort();
    lifetime = new AbortController();
    content.replaceChildren(...fresh.childNodes);
    document.title = page.title;
    bindFields(content);
    bindContent(content, lifetime.signal);
    document.dispatchEvent(new Event("keen:content"));
    if (focused && nextSearch) {
      nextSearch.focus({preventScroll:true});
      nextSearch.setSelectionRange(...position);
    }
    window.scrollTo(0, y);
    // Leave unchanged rows steady. Only newly displayed content fades in.
    const freshStatus = content.querySelector(".wg-guide, .wg-progress");
    if (freshStatus) reveal(freshStatus);
    return true;
  } finally {
    refreshing = false;
  }
}

function bindContent(scope, signal) {
  scope.querySelectorAll(".login-toggle").forEach(toggle => {
    toggle.form.addEventListener("submit", () => toggle.classList.add("switching"));
    window.addEventListener("pageshow", () => toggle.classList.remove("switching"), {signal});
  });
  scope.querySelectorAll("[data-modal]").forEach(button => {
    button.addEventListener("click", () => document.getElementById(button.dataset.modal).showModal());
  });
  scope.querySelectorAll("[data-dismiss]").forEach(button => {
    button.addEventListener("click", () => button.closest("dialog").close());
  });
  document.querySelectorAll(".client-removed").forEach(note => setTimeout(() => note.remove(), 5000));

  bindInventory(signal);
  bindChecks(scope, signal);
  bindRouter(signal);
  bindInterfaces(signal);
  bindHealth(signal);
}

function bindInventory(signal) {
  const inventory = document.querySelector("[data-inventory]");
  const deleting = [...document.querySelectorAll("[data-deleting]")];
  if (inventory || deleting.length) {
    const clients = document.querySelector("main").dataset.clientsUrl +
      (inventory?.hasAttribute("data-fw-revision") ? "?firmware=1" : "");
    const busy = deleting.length || inventory?.hasAttribute("data-fw-busy");
    let checking = false, timer;
    async function checkInventory() {
      if (checking) return;
      clearTimeout(timer);
      if (document.hidden) return;
      checking = true;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        if (document.querySelector("dialog[open]")) return;
        const response = await fetch(clients, {headers: {Accept: "application/json"}, cache: "no-store",
          credentials: "same-origin", mode: "same-origin", redirect: "error", signal: controller.signal});
        if (!response.ok) return;
        const {deleting: pending, paused = [], revision, firmware} = await response.json();
        if (signal.aborted || document.hidden || document.querySelector("dialog[open]")) return;
        if (deleting.some(row => !pending.includes(Number(row.dataset.deleting)))) {
          location.replace(document.querySelector("main").dataset.clientsUrl);
        } else if ((firmware && inventory?.dataset.fwRevision !== firmware) ||
                   (inventory && revision && inventory.dataset.inventory !== revision) ||
                   deleting.some(row => row.hasAttribute("data-paused") !== paused.includes(Number(row.dataset.deleting)))) {
          await refreshContent();
        }
      } catch { /* Retry when the tab is visible or the server is back. */ }
      finally {
        clearTimeout(timeout);
        checking = false;
        if (!signal.aborted && !document.hidden) timer = setTimeout(checkInventory, busy ? 4000 : 60000);
      }
    }
    document.addEventListener("visibilitychange", checkInventory, {signal});
    window.addEventListener("pageshow", event => { if (event.persisted) checkInventory(); }, {signal});
    signal.addEventListener("abort", () => clearTimeout(timer));
    timer = setTimeout(checkInventory, busy ? 1500 : 60000);
  }

  document.querySelector("#client-delete form")?.addEventListener("submit", event => {
    const button = event.currentTarget.querySelector("[type=submit]");
    button.disabled = true;
    button.textContent = "Удаляем…";
  });

  const search = document.querySelector("[data-search]");
  if (search) {
    const filters = document.querySelector(".client-filters");
    const buttons = [...filters.querySelectorAll("[data-filter]")];
    const table = document.querySelector(".client-table");
    const rows = table.querySelectorAll("[data-client]");
    const tools = document.querySelector("[data-firmware-tools]");
    const empty = document.querySelector("[data-no-results]");
    const noMatches = empty.textContent;
    const all = tools?.querySelector("[data-fw-install]");
    const canInstallAll = all && !all.disabled;
    const actions = table.querySelectorAll("[data-fw-install], .fw-check, [data-fw-unavailable]");
    if (tools) {
      const dialog = document.getElementById("firmware-confirm");
      const form = dialog.querySelector("form");
      const offers = [...table.querySelectorAll("[data-fw-install]")];
      for (const button of [all, ...offers]) {
        button.addEventListener("click", () => {
          const selected = button === all ? offers : [button];
          if (selected.some(item => item.closest("[data-client]").hidden)) return;
          const list = dialog.querySelector("[data-fw-list]");
          list.replaceChildren();
          for (const item of selected) {
            const row = document.createElement("li");
            const version = document.createElement("strong");
            version.textContent = item.dataset.version;
            row.append(item.dataset.name, version);
            list.append(row);
          }
          dialog.querySelector("[data-fw-single]").hidden = selected.length !== 1;
          dialog.querySelector("[data-fw-many]").hidden = selected.length === 1;
          form.elements.scope.value = button.dataset.scope;
          form.elements.approval.value = button.dataset.approval;
          dialog.showModal();
        });
      }
    }
    function applyFilter() {
      const term = search.value.trim().toLowerCase();
      const filter = search.dataset.activeFilter;
      const updates = filter === "updates";
      if (tools) {
        tools.hidden = !updates;
        for (const action of actions) action.hidden = !updates;
        all.disabled = !canInstallAll || !!term;
        tools.querySelector("[data-fw-search]").hidden = !term || !canInstallAll;
      }
      let any = false;
      for (const row of rows) {
        const match = filter === "all" || row.dataset.status === filter ||
          (filter === "updates" && row.hasAttribute("data-has-update"));
        row.hidden = !match || !row.dataset.client.toLowerCase().includes(term);
        if (!row.hidden) any = true;
      }
      table.hidden = !any;
      empty.hidden = any;
      empty.textContent = updates && !term ? "Нет найденных обновлений KeeneticOS." : noMatches;
    }
    function selectFilter(button) {
      search.dataset.activeFilter = button.dataset.filter;
      for (const option of buttons) option.setAttribute("aria-pressed", String(button === option));
      applyFilter();
    }
    for (const button of buttons) button.addEventListener("click", () => selectFilter(button));
    search.addEventListener("input", applyFilter);
    selectFilter(buttons.find(b => b.dataset.filter === search.dataset.activeFilter) || buttons[0]);
    filters.hidden = false;
  }

  document.querySelector("[data-open-updates]")?.addEventListener("click", () => {
    document.querySelectorAll("[data-update]").forEach(details => { details.open = true; });
  });
}

function bindChecks(scope, signal) {
  // A single check uses the ordinary POST and its resulting page, including
  // diagnostic messages. Multiple connections keep their individual checks.
  scope.querySelectorAll("form.check").forEach(form => {
    const targets = form.querySelectorAll("[data-check-url]");
    if (targets.length < 2 && !scope.querySelector("[data-inventory], [data-router-card]")) return;
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (form.hasAttribute("aria-busy")) return;
      const button = form.querySelector("button");
      form.setAttribute("aria-busy", "true");
      const label = button.getAttribute("aria-label");
      button.setAttribute("aria-label", "Идёт проверка");
      button.disabled = true;
      let failed = false, result = null;
      try {
        if (targets.length < 2) {
          result = await fetch(form.action, {method:"POST", mode:"same-origin", body:new FormData(form)});
          if (result.redirected && new URL(result.url).pathname !== location.pathname) {
            location.assign(result.url);
            return;
          }
          if (!result.ok) throw Error();
        } else {
          for (const target of targets) {
            try {
              const response = await fetch(target.dataset.checkUrl, {
                method:"POST", mode:"same-origin", redirect:"error", body:new FormData(form),
                headers:{Accept:"application/json"}
              });
              if (!response.ok || (await response.json()).status === "error") failed = true;
            } catch { failed = true; }
          }
        }
        form.removeAttribute("aria-busy");
        if (signal.aborted) return;
        if (!await refreshContent(result)) failed = true;
      } catch { failed = true; }
      finally {
        form.removeAttribute("aria-busy");
        button.disabled = false;
        if (label) button.setAttribute("aria-label", label);
        else button.removeAttribute("aria-label");
      }
      if (failed) {
        const note = document.createElement("p");
        note.className = "notice warning";
        note.setAttribute("role","status");
        note.textContent = "Не все результаты проверки удалось показать. Обновите страницу.";
        content.prepend(note);
      }
    });
  });
}

function bindRouter(signal) {
  const picker = document.querySelector("[data-route-select]");
  if (picker) {
    function showRoute() {
      document.querySelectorAll("[data-route]").forEach(route => {
        route.hidden = route.dataset.route !== picker.value;
      });
    }
    picker.addEventListener("change", showRoute);
    window.addEventListener("pageshow", showRoute, {signal});
    showRoute();
  }

  const editClient = document.querySelector("[data-open-router-rename-dialog]");
  const clientSettings = document.getElementById("client-rename-dialog");
  editClient?.addEventListener("click", () => clientSettings.showModal());
  document.querySelector("[data-open-firewall]")?.addEventListener("click", () => {
    clientSettings.close();
    openFirewall();
  });
}

function bindInterfaceAlerts(panel, csrf, feedback) {
  const section = panel.querySelector("[data-alert-url]");
  if (!section) return;
  const master = section.querySelector("[data-all-alerts]");
  const bells = panel.querySelectorAll("[data-alert-key]");
  panel.addEventListener("click", async event => {
    const button = event.target.closest("[data-all-alerts],[data-alert-key]");
    if (!button || section.hasAttribute("aria-busy")) return;
    const enabled = button.getAttribute("aria-pressed") === "false";
    const target = button === master ? {all:true} : {interface:button.dataset.alertKey};
    section.setAttribute("aria-busy", "true");
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(section.dataset.alertUrl, {
        method:"POST", credentials:"same-origin", redirect:"error", signal:controller.signal,
        headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf || "")},
        body:JSON.stringify({...target, enabled})
      });
      if (!response.ok) throw new Error();
      const {alerts} = await response.json();
      const values = Object.values(alerts);
      const count = values.filter(Boolean).length;
      for (const bell of bells) {
        const value = alerts[bell.dataset.alertKey];
        if (typeof value === "boolean") bell.setAttribute("aria-pressed", String(value));
      }
      master.setAttribute("aria-pressed", !count ? "false" : count === values.length ? "true" : "mixed");
      master.setAttribute("aria-label", (count ? "Отключить" : "Включить") + " уведомления для всех интерфейсов клиента");
      section.querySelector("[data-alert-count]").textContent = "Включено " + count + " из " + values.length;
    } catch {
      feedback("Не удалось сохранить уведомления. Обновите список.", 6000);
    } finally {
      clearTimeout(timeout);
      section.removeAttribute("aria-busy");
    }
  });
}

function bindInterfaceFilter(panel, rows, csrf, feedback) {
  const filter = panel.querySelector("[data-interface-type-filter]");
  if (!filter) return;
  const toggle = panel.querySelector("[data-interface-type-filter-toggle]");
  const modes = filter.querySelectorAll("[data-interface-mode]");
  const all = filter.querySelector("[data-select-groups]");
  const inputs = [...filter.querySelectorAll("[data-interface-visibility-toggle]")];
  const categories = [...filter.querySelectorAll(".interface-category")];
  const hiddenGroups = () => inputs.filter(input => !input.checked).map(input => input.value);
  let activeOnly = filter.querySelector('[data-interface-mode="active"]').getAttribute("aria-pressed") === "true";

  const transitions = new WeakMap();
  function render(live = false) {
    const animate = live && panel.offsetHeight && !matchMedia("(prefers-reduced-motion: reduce)").matches;
    const hidden = new Set(hiddenGroups());
    for (const row of rows) {
      const hide = hidden.has(row.dataset.interfaceType) || (activeOnly && row.dataset.status !== "online");
      transitions.get(row)?.cancel();
      transitions.delete(row);
      if (row.hidden === hide) continue;
      if (!animate) {
        row.hidden = hide;
        continue;
      }
      row.hidden = false;
      const animation = row.animate([
        {height:"0px", opacity:0, overflow:"hidden"},
        {height:row.offsetHeight + "px", opacity:1, overflow:"hidden"}
      ], {duration:230, easing:"ease-in-out", direction:hide ? "reverse" : "normal"});
      transitions.set(row, animation);
      animation.onfinish = () => {
        if (transitions.get(row) !== animation) return;
        row.hidden = hide;
        transitions.delete(row);
      };
    }
    for (const mode of modes) {
      mode.setAttribute("aria-pressed", String((mode.dataset.interfaceMode === "active") === activeOnly));
    }
    filter.querySelector("[data-group-count]").textContent = (inputs.length - hidden.size) + " из " + inputs.length;
    all.textContent = hidden.size ? "Выбрать все" : "Снять все";
    for (const category of categories) {
      const selected = category.querySelectorAll("input:checked").length;
      category.querySelector("[data-category-count]").textContent = selected + " из " + category.querySelectorAll("input").length;
    }
  }

  panel.addEventListener("keen:interface-states", event => {
    if (panel.querySelector(".is-sorting")) return;
    let changed = false;
    for (const row of rows) {
      const bell = row.querySelector("[data-alert-key]");
      if (!bell) continue;
      const state = event.detail[bell.dataset.alertKey];
      if (!Array.isArray(state)) continue;
      const [status, stamp] = state;
      const us = Math.round(stamp * 1e6);
      if (us <= Number(bell.dataset.observedUs) || !["online", "offline"].includes(status)) continue;
      bell.dataset.observedUs = us;
      if (status === row.dataset.status) continue;
      row.dataset.status = status;
      const led = row.querySelector(".status-led");
      led.className = "status-led " + status;
      led.setAttribute("aria-label", "Состояние интерфейса: " + (status === "online" ? "Подключён" : "Отключён"));
      changed = true;
    }
    if (!changed) return;
    const total = panel.closest("#network")?.querySelector("summary small");
    const active = rows.filter(row => row.dataset.status === "online").length;
    if (total) total.title = "Активны " + active + " из " + rows.length;
    render(true);
  });

  // Send one setting at a time. Rapid changes replace the pending selection.
  const saved = {hide_inactive:activeOnly, hidden_groups:hiddenGroups()};
  const pending = new Map();
  async function save(key, value) {
    render();
    pending.set(key, value);
    if (filter.hasAttribute("aria-busy")) return;
    filter.setAttribute("aria-busy","true");
    let failed = false;
    while (pending.size) {
      const [field, next] = pending.entries().next().value;
      pending.delete(field);
      feedback("Сохраняем фильтр…");
      try {
        const response = await fetch(panel.dataset.saveInterfaceVisibilityUrl, {
          method:"POST", credentials:"same-origin", redirect:"error",
          headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf || "")},
          body:JSON.stringify({[field]:next})
        });
        if (!response.ok) throw new Error("save failed");
        saved[field] = next;
      } catch {
        if (pending.has(field)) continue;
        failed = true;
        if (field === "hide_inactive") activeOnly = saved.hide_inactive;
        else for (const input of inputs) input.checked = !saved.hidden_groups.includes(input.value);
        render();
      }
    }
    filter.removeAttribute("aria-busy");
    if (failed) feedback("Не удалось сохранить фильтр", 6000);
    else feedback("Фильтр сохранён", 2500);
  }

  toggle.addEventListener("click", () => {
    filter.hidden = !filter.hidden;
    toggle.setAttribute("aria-expanded", String(!filter.hidden));
    toggle.title = filter.hidden ? "Фильтр интерфейсов" : "Скрыть фильтр";
    toggle.setAttribute("aria-label", toggle.title);
  });
  for (const mode of modes) mode.addEventListener("click", () => {
    const active = mode.dataset.interfaceMode === "active";
    if (active === activeOnly) return;
    activeOnly = active;
    save("hide_inactive", activeOnly);
  });
  all.addEventListener("click", () => {
    const select = inputs.some(input => !input.checked);
    for (const input of inputs) input.checked = select;
    save("hidden_groups", hiddenGroups());
  });
  filter.addEventListener("change", event => {
    if (event.target.matches("[data-interface-visibility-toggle]")) save("hidden_groups", hiddenGroups());
  });
  render();
}

function bindInterfaces(signal) {
  document.querySelectorAll("[data-interface-panel]").forEach(panel=>{
    const status=panel.querySelector("[data-interface-order-status]");
    let feedbackTimer;
    function feedback(message, duration) {
      if (!status) return;
      clearTimeout(feedbackTimer);
      status.textContent = message;
      if (duration) feedbackTimer = setTimeout(() => { status.textContent = ""; }, duration);
    }
    const endpoint=panel.dataset.saveOrderUrl;
    const csrf=(document.cookie.match(/(?:^|; )__Host-keen-csrf=([^;]+)/)||document.cookie.match(/(?:^|; )csrftoken=([^;]+)/)||[])[1];
    const groupList=panel.querySelector(".interface-groups-list");
    const interfaceRows=groupList?[...groupList.querySelectorAll(":scope > .diagnostic-interface")]:[];
    bindInterfaceFilter(panel, interfaceRows, csrf, feedback);
    bindInterfaceAlerts(panel, csrf, feedback);
    const persistOrder=async()=>{
      if(!endpoint||!status)return;
      feedback("Сохраняем порядок…");
      try{
        const order=[...groupList.querySelectorAll(":scope > .diagnostic-interface")].map(row=>row.dataset.interfaceId);
        const response=await fetch(endpoint,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf||"")},body:JSON.stringify({order})});
        if(!response.ok)throw new Error("save failed");
        feedback("Порядок сохранён", 2500);
      }catch(error){feedback("Не удалось сохранить порядок", 6000)}
    };
    if (groupList) bindInterfaceOrder(groupList, persistOrder, signal);
  });
}

function bindInterfaceOrder(list, save, signal) {
  const visible = () => [...list.children].filter(row => row.matches(".diagnostic-interface:not([hidden])"));
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const nav = document.querySelector(".mobile-nav");
  let drag = null, frame = 0;
  let saving = Promise.resolve();

  // Commit once on release. Start the settling motion from the actual on-screen
  // positions, including any neighbours that were still sliding into place.
  function settle(rows, from, to) {
    const row = rows[from];
    const tops = rows.map(item => item.getBoundingClientRect().top);
    for (const animation of list.getAnimations({subtree:true})) {
      if (animation.id === "reorder") animation.cancel();
    }
    list.classList.remove("is-sorting");
    row.classList.remove("is-dragging");
    for (const item of rows) item.style.transform = "";
    if (to !== from) {
      list.insertBefore(row, to < from ? rows[to] : rows[to].nextSibling);
      list.setAttribute("aria-busy", "true");
      const pending = saving = saving.then(save);
      pending.then(() => {
        if (saving === pending) list.removeAttribute("aria-busy");
      });
    }
    if (reduced.matches) return;
    const deltas = rows.map((item, i) => tops[i] - item.getBoundingClientRect().top);
    rows.forEach((item, i) => {
      const delta = deltas[i];
      if (Math.abs(delta) > .5) item.animate(
        [{transform:"translateY(" + delta + "px)"}, {transform:"none"}],
        {id:"reorder", duration:185, easing:"cubic-bezier(.22,.76,.28,1)"}
      );
    });
  }

  function preview() {
    const {row, rows, from, y, grip} = drag;
    const bounds = list.getBoundingClientRect();
    const height = row.offsetHeight, origin = row.offsetTop;
    const top = Math.max(0, Math.min(y - grip - bounds.top, bounds.height - height));
    // Compare against layout positions, not the animated rectangles. Project
    // the other rows into a list with the picked-up row removed.
    let to = 0;
    for (const item of rows) {
      if (item === row) continue;
      const middle = item.offsetTop + item.offsetHeight / 2 - (item.offsetTop > origin ? height : 0);
      if (top < middle) break;
      to++;
    }
    row.style.transform = "translateY(" + (top - origin) + "px)";
    if (drag.to === to && drag.height === height) return;
    drag.to = to;
    drag.height = height;
    rows.forEach((item, i) => {
      if (item === row) return;
      const shift = i >= to && i < from ? height : i > from && i <= to ? -height : 0;
      item.style.transform = shift ? "translateY(" + shift + "px)" : "";
    });
  }

  function move(time) {
    frame = 0;
    const {y, last} = drag;
    const bottom = innerHeight - (nav?.offsetHeight || 0);
    const edge = 56;
    const overflow = y < edge ? y - edge : Math.max(0, y - bottom + edge);
    drag.last = time;
    if (overflow) {
      const bounds = list.getBoundingClientRect();
      const remaining = overflow < 0 ? -bounds.top : bounds.bottom - bottom;
      const speed = Math.min(1, Math.abs(overflow) / edge);
      const step = Math.min(remaining, speed * Math.min(time - last || 16, 32) * .75);
      if (step > 0) {
        const before = scrollY;
        window.scrollBy(0, Math.sign(overflow) * step);
        if (before !== scrollY) frame = requestAnimationFrame(move);
      }
    }
    preview();
  }

  function finish(commit) {
    if (!drag) return;
    cancelAnimationFrame(frame);
    frame = 0;
    const {rows, from, to, pointerId} = drag;
    drag = null;
    if (list.hasPointerCapture(pointerId)) list.releasePointerCapture(pointerId);
    settle(rows, from, commit ? to : from);
  }

  list.addEventListener("pointerdown", event => {
    if (drag || !event.isPrimary || event.button !== 0 || !event.target.closest("[data-interface-drag-handle]")) return;
    const row = event.target.closest(".diagnostic-interface");
    const rows = visible(), from = rows.indexOf(row);
    if (from < 0 || rows.length < 2) return;
    event.preventDefault();
    list.setPointerCapture(event.pointerId);
    const grip = event.clientY - row.getBoundingClientRect().top;
    drag = {rows, row, from, to:from, pointerId:event.pointerId, grip, y:event.clientY};
    row.getAnimations().filter(a => a.id === "reorder").forEach(a => a.cancel());
    list.classList.add("is-sorting");
    row.classList.add("is-dragging");
    preview();
  });
  list.addEventListener("pointermove", event => {
    if (event.pointerId !== drag?.pointerId) return;
    drag.y = event.clientY;
    if (!frame) frame = requestAnimationFrame(move);
  });
  list.addEventListener("pointerup", event => {
    if (event.pointerId !== drag?.pointerId) return;
    drag.y = event.clientY;
    preview();
    finish(true);
  });
  for (const type of ["pointercancel", "lostpointercapture"]) {
    list.addEventListener(type, event => {
      if (event.pointerId === drag?.pointerId) finish(false);
    });
  }
  window.addEventListener("scroll", () => {
    if (drag && !frame) preview();
  }, {signal, passive:true});
  window.addEventListener("blur", () => finish(false), {signal});
  window.addEventListener("keydown", event => {
    if (event.key === "Escape") finish(false);
  }, {signal});
  list.addEventListener("keydown", event => {
    if (drag || !event.target.matches("[data-interface-drag-handle]")) return;
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    event.preventDefault();
    const rows = visible(), from = rows.indexOf(event.target.closest(".diagnostic-interface"));
    const to = from + (event.key === "ArrowUp" ? -1 : 1);
    if (!rows[to]) return;
    settle(rows, from, to);
    event.target.focus();
  });
}

function bindHealth(signal) {
  document.querySelectorAll("[data-app-status-url]").forEach(card => {
    const rows = new Map(Array.from(card.querySelectorAll("[data-app-health]"), row => [row.dataset.appHealth, row]));
    const tunnel = card.querySelector("[data-live-tunnel]");
    const isCard = card.hasAttribute("data-router-card");
    if (!rows.size && !isCard) return;
    let timer, loading = false, quick = 5;
    const notice = card.querySelector("[data-health-notice]");
    function write(element, text) {
      if (element.textContent !== text) element.textContent = text;
    }
    function badge(element, state, label) {
      element.classList.remove("online", "offline", "unknown");
      element.classList.add(state);
      write(element.querySelector("span"), label);
    }
    function updateTunnel(live) {
      // Replace setup instructions with the metrics or the SNI prompt once.
      document.querySelectorAll(".notice.check-alert").forEach(note => {
        const id = note.className.match(/\bcheck-(\d+)\b/)?.[1];
        if (id && (!live.connections[id] || live.connections[id].status === "online")) note.remove();
      });
      const access = live.connections[card.dataset.awaitAccess]?.status;
      const statusChanged = access && access !== card.dataset.accessState;
      const tunnelChanged = access === "offline" && live.tunnel !== card.dataset.tunnelState;
      const actionChanged = card.dataset.accessRevision && live.revision !== card.dataset.accessRevision;
      if (statusChanged || tunnelChanged || actionChanged) {
        refreshContent().catch(() => { /* Next poll will retry the pending layout change. */ });
      }
      badge(tunnel, live.tunnel, live.tunnel_label);
      badge(card.querySelector("[data-live-client]"), live.state, live.state === "unknown" ? "Нет данных" : live.label);
      const partial = card.querySelector("[data-live-partial]");
      if (partial) partial.hidden = !live.partial || !!card.querySelector("[data-guide]");
      card.querySelector("[data-rules-note]").hidden = !live.fields.rules;
      for (const field of card.querySelectorAll("[data-live]")) {
        write(field, live.fields[field.dataset.live]);
      }
      for (const row of card.querySelectorAll("[data-live-connection]")) {
        const connection = live.connections[row.dataset.liveConnection];
        if (connection) badge(row, connection.status, connection.label);
      }
      for (const intro of card.querySelectorAll("[data-before-join]")) intro.hidden = live.joined;
      for (const ready of card.querySelectorAll("[data-after-join]")) ready.hidden = !live.joined;
    }
    async function refresh() {
      clearTimeout(timer);
      if (loading || document.hidden) return;
      loading = true;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      let waiting = false;
      try {
        const response = await fetch(card.dataset.appStatusUrl, {
          credentials: "same-origin", mode: "same-origin", cache: "no-store",
          redirect: "error", signal: controller.signal
        });
        if (!response.ok && response.status !== 404) throw new Error();
        const {apps, live, deleting, missing, interface_states} = await response.json();
        if (signal.aborted) return;
        if (isCard && ((response.status === 404 && missing) || (response.ok && deleting))) {
          location.replace(document.querySelector("main").dataset.clientsUrl);
          return;
        }
        if (!response.ok) throw new Error();
        if (isCard && interface_states) {
          card.querySelector("[data-interface-panel]")?.dispatchEvent(
            new CustomEvent("keen:interface-states", {detail:interface_states}));
        }
        if (isCard && !!tunnel !== !!live) {
          await refreshContent();
          return;
        }
        if (tunnel) {
          updateTunnel(live);
          if (["waiting", "checking", "retry"].includes(live.step)) waiting = true;
        }
        for (const app of apps) {
          const row = rows.get(String(app.id));
          if (!row) continue;
          row.querySelector(".status-led").className = "status-led " + app.status;
          write(row.querySelector("[data-label-text]"), app.label);
          const checked = row.querySelector("[data-check-time]");
          checked.title = app.checked;
          const fullTime = row.closest(".app-item")?.querySelector("[data-full-time]");
          if (fullTime) write(fullTime, app.checked ? "Проверено " + app.checked : "");
          const time = checked.hasAttribute("data-short-time") ? app.checked.slice(11, 16) : "Проверено " + app.checked;
          write(checked, app.checked ? " · " + time : "");
          const reason = row.querySelector("[data-check-message]");
          write(reason, app.message);
          reason.hidden = !app.message;
          if (app.status === "unknown") waiting = true;
        }
        if (notice) notice.hidden = true;
      } catch {
        if (tunnel) {
          badge(tunnel, "unknown", "Нет свежих данных");
          badge(card.querySelector("[data-live-client]"), "unknown", "Нет свежих данных");
        }
        if (notice) notice.hidden = false;
      } finally {
        clearTimeout(timeout);
        loading = false;
        if (!waiting) quick = 5;
        const fast = waiting && quick > 0;
        if (fast) quick--;
        if (!signal.aborted && !document.hidden) timer = setTimeout(refresh, fast ? 2000 : 15000);
      }
    }
    card.addEventListener("input", event => {
      if (event.target.matches("input:not([type=hidden]),textarea,select")) {
        const form = event.target.closest("form");
        if (form && !form.closest("dialog")) form.dataset.dirty = "true";
      }
    });
    signal.addEventListener("abort", () => clearTimeout(timer));
    document.addEventListener("visibilitychange", refresh, {signal});
    window.addEventListener("pageshow", event => { if (event.persisted) refresh(); }, {signal});
    timer = setTimeout(refresh, 1500);
  });
}

function openFirewall() {
  const firewall = document.getElementById("wg-firewall");
  if (!firewall) return;
  firewall.closest(".wg-tools").open = firewall.open = true;
  firewall.querySelector("summary").focus();
}

bindContent(document, lifetime.signal);
if (location.hash === "#wg-firewall") openFirewall();

// Activity belongs to the signed-in account. Keep device names out of browser storage.
const bell = document.querySelector("[data-bell]");
if (bell) {
  const box = document.getElementById("events");
  const find = name => box.querySelector("[data-" + name + "]");
  const count = bell.querySelector("[data-count]");
  const feed = find("feed"), status = find("feed-status"), more = find("older");
  const readAll = find("read-all"), clear = find("clear-all");
  const kinds = {login:"Вход", success:"Готово", info:"Событие", warning:"Требует внимания", error:"Ошибка"};
  let busy = false, last = 0, unread = 0, revision = 0, logins = false;
  function switchTab(value) {
    if (busy) return;
    logins = value;
    last = 0;
    feed.inert = true;
    feed.setAttribute("aria-busy", "true");
    more.hidden = true;
    find("events-tab").setAttribute("aria-pressed", String(!value));
    find("logins-tab").setAttribute("aria-pressed", String(value));
    readAll.hidden = value;
    box.querySelector(".event-caption").hidden = !value;
    update();
  }
  find("events-tab").onclick = () => switchTab(false);
  find("logins-tab").onclick = () => switchTab(true);
  function badge(n) {
    unread = n;
    count.hidden = !n;
    count.textContent = n > 99 ? "99+" : String(n);
    bell.setAttribute("aria-label", n ? "Непрочитанных уведомлений — " + n : "Уведомления");
  }
  function node(tag, value) {
    const element = document.createElement(tag);
    if (value) element.textContent = value;
    return element;
  }
  function row(item) {
    const li = node("li"), body = node("div"), head = node("div");
    li.dataset.id = item.id;
    li.className = "event " + item.level + (item.read ? "" : " fresh");
    const symbol = node("span", {login:"↗", success:"✓", info:"i", warning:"!", error:"!"}[item.level]);
    symbol.setAttribute("aria-hidden", "true");
    const title = node("strong", item.interface || kinds[item.level]);
    const message = node("p", item.text);
    if (item.interface) {
      li.classList.add("interface-event");
      if (item.source === "RCI") message.append(node("small", item.source));
      if (item.url) {
        const link = node("a");
        link.href = item.url;
        link.append(title);
        head.append(link);
      } else head.append(title);
    } else head.append(title);
    head.append(node("time", item.date));
    body.append(head, message);
    if (item.url && !item.interface) {
      const link = node("a", "Подробности");
      link.href = item.url;
      body.append(link);
    }
    li.append(symbol, body);
    if (!item.read) {
      const mark = node("button", "✓");
      mark.className = "square";
      mark.title = "Прочитать";
      mark.setAttribute("aria-label", "Прочитать уведомление от " + item.date);
      mark.onclick = () => update("read", item.id, li);
      li.append(mark);
    }
    return li;
  }
  async function update(action = "", id = last, item = null) {
    if (busy) return;
    busy = true;
    const turn = ++revision;
    const url = new URL(box.dataset.url, location.href);
    if (logins) url.searchParams.set("logins","1");
    const options = {credentials:"same-origin", mode:"same-origin", redirect:"error", cache:"no-store",
                     signal:AbortSignal.timeout(10000)};
    if (action === "more") url.searchParams.set("before", feed.lastElementChild.dataset.id);
    else if (action) {
      options.method = "POST";
      options.body = new URLSearchParams({action, last:String(id),
        csrfmiddlewaretoken:box.querySelector("[name=csrfmiddlewaretoken]").value});
    }
    status.textContent = feed.childElementCount ? "" : "Загрузка…";
    readAll.disabled = clear.disabled = more.disabled = true;
    try {
      const result = await fetch(url, options);
      if (!result.ok) throw Error();
      const data = await result.json();
      if (turn !== revision) return;
      badge(data.unread);
      if (item) {
        item.classList.remove("fresh");
        item.querySelector("button")?.remove();
      } else {
        if (action !== "more") {
          feed.replaceChildren();
          last = data.items[0]?.id || 0;
          feed.parentElement.scrollTop = 0;
        }
        feed.append(...data.items.map(row));
        if (!action) reveal(feed, logins ? 10 : -10);
        more.hidden = !data.more;
      }
      status.textContent = feed.childElementCount ? "" : (logins ? "Входов пока нет" : "Событий пока нет");
    } catch {
      if (!action) feed.replaceChildren();
      status.textContent = "Не удалось обновить журнал. Откройте его повторно.";
    } finally {
      feed.inert = false;
      feed.removeAttribute("aria-busy");
      busy = false;
      readAll.disabled = !unread || !last;
      clear.disabled = !last;
      more.disabled = false;
    }
  }
  async function poll() {
    if (document.hidden || busy || box.open) return;
    const turn = ++revision;
    try {
      const response = await fetch(box.dataset.url + "?count=1", {cache:"no-store", mode:"same-origin",
        redirect:"error", signal:AbortSignal.timeout(8000)});
      if (response.ok) {
        const data = await response.json();
        if (revision === turn) badge(data.unread);
      }
    } catch { /* Keep the last confirmed count until the next successful poll. */ }
  }
  bell.onclick = () => { box.showModal(); switchTab(false); };
  clear.onclick = () => update("clear_all");
  more.onclick = () => update("more");
  readAll.onclick = () => update("read_all");
  document.addEventListener("visibilitychange", poll);
  window.addEventListener("pageshow", e => { if (e.persisted) poll(); });
  setInterval(poll, 30000);
}
