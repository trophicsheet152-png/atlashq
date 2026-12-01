(() => {
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());

  const toast = document.getElementById("toast");
  let toastTimer;
  document.querySelectorAll("[data-toast]").forEach((button) => {
    button.addEventListener("click", () => {
      if (!toast) return;
      toast.textContent = button.getAttribute("data-toast") || "Coming soon.";
      toast.classList.add("show");
      window.clearTimeout(toastTimer);
      toastTimer = window.setTimeout(() => toast.classList.remove("show"), 3000);
    });
  });

  const notice = document.getElementById("cookieNote");
  const accept = document.getElementById("cookieAccept");
  const storageKey = "atlas_cookie_notice_v1";

  function showNotice() {
    if (notice) notice.hidden = false;
  }

  if (notice && accept) {
    try {
      if (window.localStorage.getItem(storageKey) !== "seen") showNotice();
    } catch {
      showNotice();
    }

    accept.addEventListener("click", () => {
      notice.hidden = true;
      try {
        window.localStorage.setItem(storageKey, "seen");
      } catch {
        // The notice still closes for this page view when storage is unavailable.
      }
    });
  }
})();