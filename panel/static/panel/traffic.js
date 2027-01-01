(() => {
  "use strict";
  const numbers = [1,2].map(maximumFractionDigits => new Intl.NumberFormat("ru-RU", {maximumFractionDigits}));
  const fmt = (n, digits = 1) => numbers[digits-1].format(n);
  const mbps = n => n > 0 && n < 0.01 ? "<0,01" : fmt(n, n < 10 ? 2 : 1);
  function scaled(n, units) {
    let i = 0;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
    return fmt(n, 2) + " " + units[i];
  }
  const bytes = n => scaled(n, ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"]);
  const rate = n => scaled(n, ["бит/с", "кбит/с", "Мбит/с", "Гбит/с"]);
  const day = new Intl.DateTimeFormat("ru-RU", {month:"2-digit", day:"2-digit"});
  const minute = new Intl.DateTimeFormat("ru-RU", {hour:"2-digit", minute:"2-digit"});
  const second = new Intl.DateTimeFormat("ru-RU", {hour:"2-digit", minute:"2-digit", second:"2-digit"});
  const stamp = (seconds, period, full = false) => {
    const d = new Date(seconds * 1000);
    if (period > 86400) return day.format(d) + (full ? " " + minute.format(d) : "");
    return (full && period === 300 ? second : minute).format(d);
  };

  const dateTime = t => stamp(t, 604800, true);
  function setText(element, value) {
    if (element.textContent !== value) element.textContent = value;
  }
  function source(totals, stale) {
    if (!totals) return "Нет замера";
    const label = totals.observed ? "Учёт с " + dateTime(totals.started) : "С последнего сброса";
    return stale ? label : label + " · Обновлено " + dateTime(totals.updated);
  }

  function showPrevious(box, periods) {
    const section = box.querySelector(".traffic-previous");
    section.hidden = !periods.length;
    const reason = {link:"Переподключение", boot:"Перезагрузка", reset:"Сброс счётчиков", device:"Смена интерфейса"};
    const entries = periods.map(item => {
      const row = document.createElement("div");
      const date = document.createElement("span");
      date.textContent = reason[item.ended_by] + " · Замер " + dateTime(item.updated);
      const volume = document.createElement("strong");
      volume.textContent = "↓ " + bytes(item.rx) + " · ↑ " + bytes(item.tx) + " · Всего " + bytes(item.total);
      row.append(date, volume);
      return row;
    });
    section.querySelector("div").replaceChildren(...entries);
  }

  // Each point represents a real measured interval. Nulls interrupt the lines.
  function liveSeries(data, key) {
    const rows = Array(60).fill(null), start = data.now - 300;
    for (const [t, rx, tx, dt] of data.live[key] || []) {
      const i = Math.max(0, Math.min(59, Math.ceil((t - start) / 5) - 1));
      const prev = rows[i] || [0, 0, 0];
      rows[i] = [prev[0] + rx, prev[1] + tx, prev[2] + dt];
    }
    return {start, step:5, rows};
  }

  function chart(canvas, series, mini = false) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    const ratio = Math.min(3, window.devicePixelRatio || 1);
    canvas.width = Math.round(w * ratio);
    canvas.height = Math.round(h * ratio);
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    const css = getComputedStyle(canvas);
    const color = name => css.getPropertyValue("--" + name).trim();
    const colors = [color("blue"), color("teal")];
    const {rows, step, start} = series, period = step * rows.length;
    const values = rows.map(r => r && [0,1].map(j => mini ? r[j] * 8 / r[2] : r[j]));
    const peak = Math.max(1, ...values.flat());
    let max = peak;
    const left = mini ? 0 : 39, right = w - (mini ? 0 : 7);
    const top = mini ? 2 : 10, bottom = h - (mini ? 2 : 25);
    const dx = (right - left) / values.length;
    const x = i => left + dx * (i + 0.5);
    const y = n => bottom - (bottom - top) * n / max;
    if (!mini) {
      const units = ["Б","КБ","МБ","ГБ","ТБ"];
      const power = Math.min(units.length - 1, Math.floor(Math.log10(peak) / 3));
      const divisor = 1000 ** power;
      const base = 10 ** Math.floor(Math.log10(peak / divisor / 4));
      const tick = Math.ceil(peak / divisor / 4 / base) * base;
      max = tick * 4 * divisor;
      const panel = canvas.closest(".traffic-detail");
      const stepLabel = step < 60 ? step+" с" : step < 3600 ? step/60+" мин" : step/3600+" ч";
      panel.querySelector("[data-scale]").textContent = "Трафик за " + stepLabel + ", " + units[power];
      ctx.font = "11px system-ui, sans-serif";
      ctx.fillStyle = color("muted");
      ctx.textAlign = "right";
      ctx.setLineDash([3,4]);
      for (let k=0; k<=4; k++) {
        const yy = y(k * tick * divisor);
        ctx.strokeStyle = color("line");
        ctx.beginPath(); ctx.moveTo(left, yy); ctx.lineTo(right, yy); ctx.stroke();
        ctx.fillText(fmt(k*tick,2), left-6, yy+4);
      }
      ctx.setLineDash([]);
      const count = w < 360 ? 2 : w < 550 ? 3 : 5;
      for (let i=0; i<=count; i++) {
        ctx.textAlign = i === 0 ? "left" : i === count ? "right" : "center";
        ctx.fillText(stamp(start + period*i/count,period), left + (right-left)*i/count, h-5);
      }
      const output = canvas.nextElementSibling;
      const inspect = event => {
        const pos = event.clientX - canvas.getBoundingClientRect().left;
        const i = Math.min(values.length-1, Math.max(0,Math.floor((pos-left)/dx)));
        const point = values[i];
        output.hidden = false;
        output.textContent = stamp(start+step*(i+1),period,true) + (point ?
          "\n↓ " + bytes(point[0]) + "\n↑ " + bytes(point[1]) : "\nНет замера");
        output.style.left = Math.max(0,Math.min(w-output.offsetWidth,x(i)+(pos>w/2?-output.offsetWidth-9:9))) + "px";
      };
      canvas.onpointermove = canvas.onpointerdown = inspect;
      canvas.onpointerleave = canvas.onpointercancel = () => {output.hidden = true;};
    }

    colors.forEach((c,j) => {
      ctx.fillStyle = ctx.strokeStyle = c;
      if (!mini) {
        values.forEach((r,i) => {
          if (!r) return;
          ctx.fillRect(x(i) + (j ? .02 : -.43)*dx, y(r[j]), dx*.41, bottom-y(r[j]));
        });
        return;
      }
      ctx.lineWidth = 1.4;
      ctx.lineJoin = "round";
      let first = -1;
      values.forEach((v,i) => {
        if (!v) return;
        if (first < 0) {first=i; ctx.beginPath(); ctx.moveTo(x(i), y(v[j]));}
        else ctx.lineTo(x(i),y(v[j]));
        if (values[i+1]) return;
        ctx.stroke();
        if (first !== i) {
          ctx.lineTo(x(i),bottom); ctx.lineTo(x(first),bottom); ctx.closePath();
          const gradient = ctx.createLinearGradient(0,top,0,bottom);
          gradient.addColorStop(0,c); gradient.addColorStop(1,"transparent");
          ctx.save(); ctx.globalAlpha=.22; ctx.fillStyle=gradient; ctx.fill(); ctx.restore();
        }
        ctx.beginPath(); ctx.arc(x(i), y(v[j]), 1.5, 0, 2*Math.PI); ctx.fill();
        first = -1;
      });
    });
  }

  function bindNetworkFold(network) {
    if (!CSS.supports("selector(::details-content)")) return;
    const summary = network.querySelector("summary");
    let motion;
    summary.addEventListener("click", event => {
      if (event.defaultPrevented || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      if (motion) {
        motion.reverse();
        return;
      }
      const {top, height} = network.getBoundingClientRect();
      const closed = summary.getBoundingClientRect().bottom - top;
      // Only move the visible part of a long list. Release the limit once it is offscreen.
      const viewport = Math.max(closed + 160, innerHeight - top);
      const expanded = network.open ? Math.min(height, viewport) : viewport;
      const limits = [closed + "px", expanded + "px"];
      network.classList.add("is-folding");
      motion = network.animate({maxHeight:network.open ? limits.reverse() : limits},
        {duration:380, easing:"cubic-bezier(.36,.06,.36,1)", fill:"both"});
      function release() {
        motion.cancel();
        network.classList.remove("is-folding");
        motion = null;
      }
      motion.finished.then(release, release);
    });
  }

  function init(panel) {
    const network = panel.closest("details"), template = panel.querySelector("[data-traffic-template]");
    if (!network) return;
    bindNetworkFold(network);
    if (!template) return;
    const listStatus = panel.querySelector("[data-traffic-status]");
    const updated = panel.querySelector("[data-traffic-updated]");
    const rows = Array.from(panel.querySelectorAll(".diagnostic-interface"));
    let open = null, period = null, paused = false, data = null, history = null;
    let timer, pending, failed = false, started = Date.now();
    const active = () => network.open && !document.hidden && !paused;
    const key = () => open?.dataset.interfaceId || "";

    function detail() {
      if (!open) return;
      const box = open.querySelector(".traffic-detail");
      const series = period === 300 && data ? liveSeries(data,key()) : history;
      const samples = series?.rows.filter(Boolean) || [];
      const totals = box.querySelectorAll(".traffic-totals b");
      const canvas = box.querySelector(".traffic-plot canvas");
      const empty = box.querySelector(".traffic-empty");
      const total = box.querySelector("[data-period-total]");
      const status = box.querySelector(".traffic-status");
      const info = box.querySelector(".traffic-info");
      const fresh = data?.online && data.stamp && data.now-data.stamp <= 15;
      if (failed) status.textContent = "Не удалось обновить статистику.";
      else if (period > 300) status.textContent = "Сохранённая история · замер раз в 3 часа";
      else if (!data) status.textContent = "Запрашиваем счётчики…";
      else if (paused) status.textContent = "Пауза · " + stamp(data.now,300,true);
      else if (!data.online) status.textContent = "Нет связи с роутером · доступна сохранённая история";
      else if (!fresh) status.textContent = Date.now()-started < 20000 ?
        "Запрашиваем счётчики…" : "Нет свежих данных. Проверьте службу сбора трафика.";
      else if (!data.known.length) status.textContent = "Роутер не передал счётчики трафика.";
      else status.textContent = "Обновление каждые 5 с · " + stamp(data.stamp,300,true);
      status.classList.toggle("history-note", period > 300 && !failed);
      canvas.hidden = !samples.length;
      empty.hidden = !!samples.length;
      if (!samples.length) {
        box.querySelector("[data-scale]").textContent = "";
        box.querySelector("output").hidden = true;
        total.textContent = "";
        info.textContent = "";
        totals.forEach(t => t.textContent = "—");
        if (failed) empty.textContent = "Измерения недоступны.";
        else if (!series) empty.textContent = "Загружаем измерения…";
        else if (!data.online) empty.textContent = "Подключение недоступно. За выбранный период нет измерений.";
        else if (data.stamp && !data.known.includes(key())) empty.textContent = "Роутер не передал счётчики этого интерфейса.";
        else if (period === 300) empty.textContent = "Для расчёта трафика нужны два замера.";
        else empty.textContent = "За выбранный период пока нет измерений.";
        return;
      }
      chart(canvas, series);
      const measured = samples.reduce((sum,r) => sum+r[2],0);
      info.textContent = measured < period*.97 ? "Учтены только интервалы с данными. " : "";
      if (period >= 86400) info.textContent += "Трафик между замерами распределён равномерно.";
      total.textContent = "Всего " + bytes(samples.reduce((sum,r) => sum+r[0]+r[1],0));
      for (let j=0; j<2; j++) {
        totals[j].textContent = bytes(samples.reduce((sum,r)=>sum+r[j],0));
        totals[2+j].textContent = rate(series.peaks?.[j] ?? Math.max(...samples.map(r=>r[j]*8/r[2])));
      }
    }

    // Live measurements already cover every interface, even filtered rows.
    const card = panel.closest(".net-wan");
    const uplinks = [...card.querySelectorAll("[data-wan-key]")];
    function updateWan() {
      const readings = uplinks.map(el => data.totals[el.dataset.wanKey]);
      if (!readings.length || !readings.every(Boolean)) return;
      const volumes = ["rx","tx"].map(key => readings.reduce((sum, r) => sum + r[key], 0));
      const total = volumes[0] + volumes[1];
      card.querySelector("[data-wan-total]").textContent = bytes(total);
      card.querySelector("[data-wan-period]").textContent = readings.some(r => r.observed) ?
        "С начала учёта" : "С подключения";
      const bar = card.querySelector(".net-bar");
      bar.hidden = !total;
      card.querySelectorAll(".net-flow strong").forEach((el, i) => {
        el.textContent = bytes(volumes[i]);
        bar.children[i].hidden = !volumes[i];
        bar.children[i].style.flex = String(volumes[i]);
      });
      uplinks.forEach((el, i) => {
        const amount = el.querySelector("b");
        if (amount) amount.textContent = bytes(readings[i].total);
      });
      const times = readings.map(r => r.updated);
      const partial = Math.min(...times) !== Math.max(...times);
      card.querySelector("[data-wan-stamp]").textContent =
        (partial ? "Неполные данные · " : "") + "Обновлено " + dateTime(Math.min(...times));
    }

    function draw() {
      if (!data || !network.open) return;
      updateWan();
      const fresh = data.online && data.stamp && data.now-data.stamp <= 15;
      const visible = rows.filter(row => !row.hidden);
      const latest = Math.max(0, ...visible.map(row => data.totals[row.dataset.interfaceId]?.updated || 0));
      setText(updated, latest ? "Обновлено " + dateTime(latest) : "");
      setText(listStatus, !visible.length ? "Все интерфейсы скрыты фильтром" :
        failed && !open ? "Не удалось обновить статистику." : "");
      for (const row of visible) {
        const id = row.dataset.interfaceId, samples = data.live[id] || [], last = samples.at(-1);
        const totals = data.totals[id];
        const total = row.querySelector(".traffic-total");
        setText(total.querySelector("b"), totals ? bytes(totals.total) : "—");
        total.classList.toggle("muted", !totals?.total);
        const directions = row.querySelector(".traffic-directions");
        // Keep zero counters inside the fold so the button itself never changes height on tap.
        const asof = row.querySelector(".traffic-asof");
        const meta = row.querySelector(".traffic-meta");
        if (totals && !totals.total) {
          if (directions.parentElement !== meta) meta.prepend(directions);
        } else if (directions.parentElement === meta) asof.before(directions);
        directions.hidden = !totals;
        if (totals) {
          setText(directions.querySelector(".traffic-rx b"), bytes(totals.rx));
          setText(directions.querySelector(".traffic-tx b"), bytes(totals.tx));
        }
        // Only share the timestamp when it actually matches the row's counters.
        const stale = totals && totals.updated < latest;
        setText(asof, stale ? "Обновлено " + dateTime(totals.updated) : "");
        setText(meta.querySelector(".traffic-source"), source(totals, stale));
        const live = row.querySelector(".traffic-live");
        live.hidden = !(open && period === 300 && samples.length);
        if (live.hidden) continue;
        const current = fresh && last && last[0] === data.stamp;
        const spark = row.querySelector(".spark");
        for (const [j,cls] of ["rx","tx"].entries()) {
          live.querySelector(".traffic-"+cls+" b").textContent = current ? mbps(last[j+1]*8/last[3]/1e6) : "—";
        }
        if (samples.length) {
          const canvas = spark.firstElementChild || spark.appendChild(document.createElement("canvas"));
          chart(canvas,liveSeries(data,id),true);
        } else spark.replaceChildren();
      }
      detail();
    }

    async function poll() {
      clearTimeout(timer);
      pending?.abort();
      if (!active()) return;
      const ctrl = pending = new AbortController();
      const long = period > 300 && open;
      const body = new URLSearchParams();
      if (open) {body.set("interface",key()); body.set("period",period);}
      const csrf = document.querySelector("input[name=csrfmiddlewaretoken]")?.value;
      try {
        const response = await fetch(panel.dataset.trafficUrl, {method:"POST", mode:"same-origin",
          redirect:"error", signal:ctrl.signal, headers:{"X-CSRFToken":csrf || ""}, body});
        if (!response.ok) throw new Error();
        const result = await response.json();
        if (ctrl.signal.aborted) return;
        failed = false;
        data = result;
        if (long) history=result.history;
        if (open) showPrevious(open, result.previous);
        draw();
      } catch {
        if (ctrl.signal.aborted) return;
        failed = true;
        if (data) draw();
        else if (open) detail();
        else listStatus.textContent = "Не удалось обновить статистику.";
      } finally {
        if (active() && open && period === 300 && !ctrl.signal.aborted) timer=setTimeout(poll,5000);
      }
    }

    function close() {
      if (!open) return;
      open.querySelector(".traffic-row").setAttribute("aria-expanded","false");
      const box = open.querySelector(".traffic-detail");
      box.inert=true;
      // Retain the canvas through collapse, including when the user reverses mid-transition.
      const content = box.querySelector(".traffic-content");
      const clear = () => { if (box.inert) content.replaceChildren(); };
      const motion = box.getAnimations().find(a => a.transitionProperty === "grid-template-rows");
      if (motion) motion.finished.then(clear, clear);
      else clear();
      open=null; history=null; paused=false;
    }

    panel.addEventListener("click", event => {
      const btn=event.target.closest("button");
      if (!btn) return;
      if (btn.matches(".traffic-row")) {
        const row = btn.closest(".diagnostic-interface"), same = row===open;
        const wasLive = open && period === 300;
        close();
        if (!same) {
          open=row; started=Date.now();
          const box = row.querySelector(".traffic-detail");
          box.querySelector(".traffic-content").replaceChildren(template.content.cloneNode(true));
          period=Number(box.querySelector('[data-period][aria-pressed="true"]').dataset.period);
          box.inert=false;
          btn.setAttribute("aria-expanded","true");
        }
        failed=false;
        // The list already has the last snapshot. Only live sparklines need clearing.
        if (wasLive && data) draw();
        else detail();
        poll();
      } else if (btn.hasAttribute("data-pause")) {
        paused=!paused;
        btn.textContent=paused?"Продолжить":"Пауза";
        btn.setAttribute("aria-pressed",String(paused));
        draw(); poll();
      } else if (btn.hasAttribute("data-period")) {
        for (const item of btn.parentElement.children) item.setAttribute("aria-pressed",String(item===btn));
        open.querySelector("output").hidden=true;
        period=Number(btn.dataset.period); history=null; failed=false; started=Date.now();
        const pause = open.querySelector("[data-pause]");
        pause.hidden = period !== 300;
        if (paused) {
          paused=false;
          pause.textContent="Пауза";
          pause.setAttribute("aria-pressed","false");
        }
        poll();
        detail();
      }
    });
    const visibility = new MutationObserver(() => {
      if (open?.hidden) {close();poll();}
      draw();
    });
    for (const row of rows) visibility.observe(row,{attributes:true,attributeFilter:["hidden"]});
    // The fold changes the panel height every frame. Only width changes affect the charts.
    let width;
    const resize = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width === width) return;
      width = entry.contentRect.width;
      draw();
    });
    resize.observe(panel);
    const theme = new MutationObserver(draw);
    theme.observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});
    function resume() {started=Date.now();poll();}
    network.addEventListener("toggle",resume);
    document.addEventListener("visibilitychange",resume);
    window.addEventListener("pageshow",resume);
    document.addEventListener("keen:content", () => {
      clearTimeout(timer);
      pending?.abort();
      resize.disconnect();
      theme.disconnect();
      visibility.disconnect();
      network.removeEventListener("toggle",resume);
      document.removeEventListener("visibilitychange",resume);
      window.removeEventListener("pageshow",resume);
    }, {once:true});
    if (active()) poll();
  }
  // Only keep the filter for the lifetime of this card, including a content refresh.
  const devices = {status:"all", search:false, query:"", expanded:false};
  function bindDevices(section) {
    const tools = section.querySelector(".device-tools");
    const filters = [...tools.querySelectorAll("[data-device-filter]")];
    const lens = tools.querySelector(".square");
    const search = tools.querySelector(".search");
    const input = search.querySelector("input");
    const list = section.querySelector("#device-list");
    const empty = list.querySelector(".device-empty");
    const more = section.querySelector(".device-more");
    const limit = 5;
    const rows = [...list.querySelectorAll("details")].map(row => ({
      row, status:row.dataset.status, ip:row.dataset.ip.toLowerCase(),
      name:row.querySelector(".device-name").textContent.toLowerCase(),
      mac:row.dataset.mac.replaceAll(":", "")
    }));
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");

    // Measure both ends, including the bottom inset. On a second tap reverse in place.
    // Keep details open while closing so Safari also paints the last frame.
    const motions = new WeakMap();
    section.addEventListener("click", event => {
      const summary = event.target.closest("summary");
      if (!summary || event.defaultPrevented || reduced.matches || !section.animate) return;
      event.preventDefault();
      const fold = summary.parentElement;
      const running = motions.get(fold);
      if (running) {
        fold.classList.toggle("is-closing");
        running.reverse();
        return;
      }
      const closing = fold.open;
      fold.open = true;
      const {top, height} = fold.getBoundingClientRect();
      const closed = summary.getBoundingClientRect().bottom - top;
      const visible = Math.min(height, Math.max(closed + 160, innerHeight - top));
      const heights = [closed + "px", visible + "px"];
      fold.classList.toggle("is-closing", closing);
      const motion = fold.animate({maxHeight:closing ? heights.reverse() : heights, overflow:["clip", "clip"]},
        {duration:290, easing:"cubic-bezier(.22,.74,.28,1)", fill:"both"});
      motions.set(fold, motion);
      motion.onfinish = () => {
        fold.open = !fold.classList.contains("is-closing");
        fold.classList.remove("is-closing");
        motions.delete(fold);
        motion.cancel();
      };
    });

    function render(animate = true) {
      const term = devices.query.trim().toLowerCase();
      const macTerm = term.replace(/[:-]/g, "");
      const before = animate ? list.getBoundingClientRect().height : 0;
      let total = 0;
      for (const {row, status, name, ip, mac} of rows) {
        const match = (devices.status === "all" || status === devices.status) &&
          (name.includes(term) || ip.includes(term) || (macTerm && mac.includes(macTerm)));
        if (match) total++;
        row.hidden = !match || (!devices.expanded && total > limit);
      }
      empty.hidden = total !== 0;
      more.hidden = total <= limit;
      more.setAttribute("aria-expanded", String(devices.expanded));
      if (!more.hidden) setText(more.querySelector("span"),
        devices.expanded ? "Свернуть список" : "Показать ещё " + (total - limit));
      for (const button of filters) button.setAttribute("aria-pressed", String(button.dataset.deviceFilter === devices.status));
      lens.setAttribute("aria-expanded", String(devices.search));
      search.hidden = !devices.search;
      if (!animate || reduced.matches || !list.animate) return;
      list.getAnimations().forEach(motion => motion.cancel());
      const {top, height} = list.getBoundingClientRect();
      const after = Math.min(height, Math.max(before + 160, innerHeight - top));
      if (before !== after) list.animate({height:[before + "px", after + "px"], overflow:["clip", "clip"]},
        {duration:220, easing:"cubic-bezier(.22,.74,.28,1)"});
    }

    for (const button of filters) button.addEventListener("click", () => {
      devices.status = button.dataset.deviceFilter;
      devices.expanded = false;
      render();
    });
    more.addEventListener("click", () => {
      devices.expanded = !devices.expanded;
      render();
    });
    input.addEventListener("input", () => {
      devices.query = input.value;
      devices.expanded = false;
      render();
    });
    lens.addEventListener("click", () => {
      devices.search = !devices.search;
      if (!devices.search) devices.query = input.value = "";
      render();
      if (devices.search) input.focus();
    });
    if (!filters.some(button => button.dataset.deviceFilter === devices.status)) devices.status = "all";
    input.value = devices.query;
    tools.hidden = false;
    render(false);
  }

  let activityOpen = true;
  function mount() {
    const section = document.getElementById("net-devices");
    if (section) bindDevices(section);
    document.querySelectorAll("[data-traffic-url]").forEach(init);
    document.querySelectorAll("[data-activity]").forEach(chart => {
      const section = chart.closest("details");
      section.open = activityOpen;
      section.addEventListener("toggle", () => { activityOpen = section.open; });
      const buttons = chart.querySelectorAll("button");
      function select(button) {
        buttons.forEach(b => b.setAttribute("aria-pressed", String(b === button)));
        chart.querySelector(".net-value").textContent = button.getAttribute("aria-label");
      }
      buttons.forEach(b => b.addEventListener("click", () => select(b)));
      select(buttons[buttons.length - 1]);
    });
  }
  mount();
  document.addEventListener("keen:content", mount);
})();
