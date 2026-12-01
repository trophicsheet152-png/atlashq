(() => {
  const form = document.getElementById("ownerLoginForm");
  const input = document.getElementById("ownerPassword");
  const button = document.getElementById("ownerLoginButton");
  const message = document.getElementById("ownerLoginMessage");
  if (!form || !input || !button || !message) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = input.value;
    if (!password || password.length > 128) {
      message.textContent = "Enter your owner password.";
      return;
    }
    button.disabled = true;
    message.textContent = "Checking sign-in…";
    try {
      const response = await fetch("/api/admin/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password })
      });
      const result = await response.json();
      if (!response.ok || result.ok !== true) {
        message.textContent = result.error || "Sign-in failed.";
        input.value = "";
        input.focus();
        return;
      }
      input.value = "";
      window.location.replace("/admin");
    } catch {
      message.textContent = "Could not reach the sign-in service. Try again.";
    } finally {
      button.disabled = false;
    }
  });
})();