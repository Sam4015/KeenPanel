// Coordinates are terminal cells, not UTF-16 offsets. Keep the original xterm
// selection so wrapped lines, scrollback and wide characters copy correctly.
function terminalSelection(view, term, usable, confirmAction) {
  "use strict";
  const screen = view.querySelector(".ssh-screen"), grid = screen.querySelector(".xterm-screen");
  const menu = view.querySelector(".ssh-clipboard"), grips = [...view.querySelectorAll(".ssh-grip")];
  const textBox = document.getElementById("ssh-text"), area = textBox.querySelector("textarea");
  const copyButton = menu.querySelector("[data-copy]");
  let held = false, touch = null, timer, blank = null;

  function dismissOutside(event) {
    if (!menu.contains(event.target) && !grips.some(g => g.contains(event.target))) clear();
  }
  function hideMenu() {
    menu.hidden = true;
    document.removeEventListener("pointerdown", dismissOutside, true);
    grips.forEach(g => g.hidden = true);
  }
  function paint() {
    const range = term.getSelectionPosition();
    if ((!range && !blank) || !usable() || view.hidden) return hideMenu();
    const box = grid.getBoundingClientRect(), frame = menu.parentElement.getBoundingClientRect();
    const cell = box.width / term.cols, line = box.height / term.rows;
    const clamp = (n, low, high) => Math.max(low, Math.min(high, n));
    const x = pos => box.left - frame.left + pos.x * cell;
    const y = pos => box.top - frame.top + (pos.y - term.buffer.active.viewportY) * line;
    const first = range ? range.start : blank, last = range ? range.end : blank;
    const top = y(first), bottom = y(last) + line;
    if (bottom <= box.top-frame.top || top >= box.bottom-frame.top) return hideMenu();
    grips.forEach((g,i) => {
      const pos = i ? last : first, row = pos.y - term.buffer.active.viewportY;
      g.hidden = !held || !range || row < 0 || row >= term.rows;
      if (g.hidden) return;
      g.style.left = clamp(x(pos), 12, frame.width-12) + "px";
      g.style.top = (i ? bottom : top) + "px";
    });

    copyButton.hidden = !range;
    menu.hidden = false;
    document.addEventListener("pointerdown", dismissOutside, true);
    // Keep the popup within the visible console, clear of the selection handles.
    const width = menu.offsetWidth, height = menu.offsetHeight;
    const center = first.y === last.y ? (x(first)+x(last))/2 : frame.width/2;
    const left = clamp(center-width/2, 4, frame.width-width-4);
    const viewport = window.visualViewport;
    const visibleBottom = viewport ? viewport.offsetTop + viewport.height : innerHeight;
    const min = Math.max(box.top, viewport?.offsetTop || 0) - frame.top;
    const max = Math.min(box.bottom, visibleBottom) - frame.top - height;
    const gap = held && range ? 23 : 12;
    const below = top-gap-height < min;
    // A selection spanning the whole viewport leaves no room on either side.
    const full = below && bottom+gap > max;
    const popupTop = full ? (min+max)/2 : below ? bottom+gap : top-gap-height;
    menu.classList.toggle("below", below);
    menu.classList.toggle("centered", full);
    menu.style.left = left + "px";
    menu.style.top = Math.max(4, popupTop) + "px";
    menu.style.setProperty("--tip", clamp(center-left, 15, width-15) + "px");
  }
  function point(x,y) {
    const rect = grid.getBoundingClientRect();
    const col = Math.min(term.cols-1, Math.max(0, Math.floor((x-rect.left)*term.cols/rect.width)));
    const row = Math.min(term.rows-1, Math.max(0, Math.floor((y-rect.top)*term.rows/rect.height)));
    return {x:col, y:term.buffer.active.viewportY+row};
  }
  function selectWord(x,y) {
    const p = point(x,y), line = term.buffer.active.getLine(p.y);
    if (!line) return;
    const word = i => {
      const cell = line.getCell(i);
      return cell && (cell.getWidth()===0 || cell.getChars().trim().length>0);
    };
    held=true;
    term.blur();
    if (word(p.x)) {
      let a=p.x, b=a+1;
      while (a>0 && word(a-1)) a--;
      while (b<term.cols && word(b)) b++;
      term.select(a,p.y,b-a);
    } else {
      // A hold on the cursor or empty space must not select the prompt.
      blank=p;
    }
    paint();
  }
  function selectAll() {
    if (!usable()) return;
    blank=null;
    held=true;
    term.selectAll();
    paint();
  }
  function clear() {
    held=false;
    blank=null;
    term.clearSelection();
    hideMenu();
  }
  function manual(text, copy) {
    if (textBox.open) return;
    textBox.querySelector("h2").textContent=copy?"Копирование":"Вставка";
    textBox.querySelector("p").textContent=copy?"Скопируйте выделенный текст через меню устройства.":
      "Вставьте текст через меню устройства и проверьте его перед отправкой.";
    area.value=text;
    area.readOnly=copy;
    const ok=textBox.querySelector(".primary");
    ok.hidden=copy;
    ok.onclick=()=>{
      const value=area.value;
      textBox.close();
      pasteText(value);
    };
    textBox.onclose=()=>{area.value="";ok.onclick=null;};
    textBox.showModal();
    area.focus();
    if (copy) area.select();
  }
  async function copy() {
    const value=term.getSelection();
    if (!value || !usable()) return;
    try {
      await navigator.clipboard.writeText(value);
      if (usable()) clear();
    } catch { if (usable()) manual(value,true); }
  }
  async function pasteText(value) {
    if (!value || !usable()) return;
    if (value.length > 65536) {
      manual(value,false);
      textBox.querySelector("p").textContent="За один раз можно вставить до 65 536 символов.";
      return;
    }
    if (/[\x00-\x1f\x7f]/.test(value)) {
      const ok=await confirmAction("Вставить в терминал?", "Текст содержит переносы строк или управляющие символы. Команды могут выполниться сразу.",
        value.slice(0,500)+(value.length>500?"…":""), "Вставить");
      if (!ok || !usable()) return;
    }
    clear();
    term.paste(value);
    term.focus();
  }
  async function paste() {
    if (!usable()) return;
    try { await pasteText(await navigator.clipboard.readText()); }
    catch { if (usable()) manual("",false); }
  }
  menu.onpointerdown=e=>e.preventDefault();
  copyButton.onclick=copy;
  menu.querySelector("[data-paste]").onclick=paste;
  menu.querySelector("[data-select]").onclick=selectAll;
  view.querySelector(".ssh-select").onclick=selectAll;
  view.querySelector(".ssh-paste").onclick=paste;
  term.onSelectionChange(paint);
  term.onScroll(()=>{if (blank) clear(); else paint();});
  term.onResize(paint);
  term.attachCustomKeyEventHandler(e=>{
    if (e.key==="Escape" && !menu.hidden) {
      clear();
      e.preventDefault();
      return false;
    }
    const key=e.key.toLowerCase();
    if (!(e.metaKey || (e.ctrlKey && e.shiftKey)) || !["c","v"].includes(key)) return true;
    if (e.type==="keydown") {
      e.preventDefault();
      if (key==="c") copy(); else paste();
    }
    return false;
  });
  screen.addEventListener("paste",e=>{
    e.preventDefault();
    e.stopPropagation();
    pasteText(e.clipboardData?.getData("text/plain"));
  },true);
  screen.addEventListener("contextmenu",e=>{
    if (held || touch || e.pointerType==="touch") e.preventDefault();
  },true);
  // A swipe scrolls the buffer. A stationary long press selects a word.
  screen.addEventListener("pointerdown",e=>{
    if (e.pointerType==="mouse") { held=false;paint();return; }
    clearTimeout(timer);
    if (!e.isPrimary || !usable()) {touch=null;return;}
    touch={id:e.pointerId,x:e.clientX,y:e.clientY,scroll:0};
    screen.setPointerCapture(e.pointerId);
    timer=setTimeout(()=>{
      if (!touch || !usable()) return;
      touch.selected=true;
      selectWord(touch.x,touch.y);
    },460);
  });
  screen.addEventListener("pointermove",e=>{
    if (!touch || touch.id!==e.pointerId || touch.selected) return;
    const dy=touch.y-e.clientY;
    if (Math.hypot(dy,touch.x-e.clientX)<9 && !touch.moved) return;
    clearTimeout(timer);
    touch.moved=true;
    const lines=Math.trunc(dy*term.rows/grid.getBoundingClientRect().height);
    term.scrollLines(lines-touch.scroll);
    touch.scroll=lines;
  });
  function release(e) {
    if (!touch || touch.id!==e.pointerId) return;
    clearTimeout(timer);
    if (e.type==="pointerup" && !touch.moved && !touch.selected) {
      clear();term.focus();
    }
    touch=null;
  }
  screen.addEventListener("pointerup",release);
  screen.addEventListener("pointercancel",release);
  screen.addEventListener("touchstart",e=>e.stopPropagation(),true);
  screen.addEventListener("touchmove",e=>{e.preventDefault();e.stopPropagation();},{capture:true,passive:false});
  screen.addEventListener("touchend",e=>{e.preventDefault();e.stopPropagation();},{capture:true,passive:false});
  grips.forEach((g,i)=>{
    g.onpointerdown=e=>{e.preventDefault();g.setPointerCapture(e.pointerId);};
    g.onpointermove=e=>{
      if (!g.hasPointerCapture(e.pointerId)) return;
      const r=term.getSelectionPosition();
      if (!r) return;
      const p=point(e.clientX,e.clientY+(i?-16:16));
      const n=v=>v.y*term.cols+v.x;
      const a=i?n(r.start):Math.min(n(p),n(r.end)-1);
      const b=i?Math.max(n(p)+1,n(r.start)+1):n(r.end);
      term.select(a%term.cols,Math.floor(a/term.cols),b-a);
      paint();
    };
  });
  term.onData(()=>{if (blank || term.hasSelection()) clear();});
  return () => {
    clearTimeout(timer);
    hideMenu();
  };
}
