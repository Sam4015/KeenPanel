(() => {
  const theme = document.querySelector('meta[name="theme-color"]');
  const root = document.documentElement;
  function syncTheme() {
    theme.content = root.dataset.theme === "dark" ? "#19283c" : "#ffffff";
  }
  syncTheme();
  new MutationObserver(syncTheme).observe(root, {attributeFilter: ["data-theme"]});

  if (!window.isSecureContext) return;
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js", {updateViaCache: "none"}).catch(error => {
      console.warn("Не удалось включить экран без связи", error);
    });
  }

  const button = document.querySelector("[data-install]");
  if (!button || navigator.standalone || matchMedia("(display-mode: standalone)").matches) return;

  const help = document.getElementById("install-help");
  let pending;
  button.hidden = false;
  window.addEventListener("beforeinstallprompt", event => {
    event.preventDefault();
    pending = event;
  });
  window.addEventListener("appinstalled", () => {
    button.hidden = true;
    pending = null;
    help.close();
  });
  button.addEventListener("click", async () => {
    if (pending) {
      const prompt = pending;
      pending = null;
      try {
        await prompt.prompt();
        return;
      } catch {
        // A browser can withdraw an earlier installation offer.
      }
    }
    help.showModal();
  });
})();
