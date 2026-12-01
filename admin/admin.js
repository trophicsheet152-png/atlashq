(() => {
  const status = document.getElementById("ownerStatus");
  const logout = document.getElementById("logoutButton");

  async function loadDashboard() {
    try {
      const session = await fetch("/api/admin/session", { credentials: "same-origin", cache: "no-store" });
      if (session.status === 401) {
        window.location.replace("/admin/login");
        return;
      }
      if (!session.ok) throw new Error("Session check failed");
      const dashboard = await fetch("/api/admin/dashboard", { credentials: "same-origin", cache: "no-store" });
      if (!dashboard.ok) throw new Error("Dashboard request failed");
      const data = await dashboard.json();
      if (status) {
        status.textContent = "Signed in as the site owner. This is a pre-launch control panel; no orders or customer records exist here.";
      }
      const tiles = document.querySelectorAll(".admin-tile strong");
      const values = [
        data.storefront === "pre-launch" ? "PRE-LAUNCH" : "UNKNOWN",
        data.checkoutEnabled ? "ENABLED" : "DISABLED",
        data.publicFormsEnabled ? "ACTIVE" : "NONE ACTIVE",
        data.customerDatabaseConnected ? "CONNECTED" : "NOT CONNECTED"
      ];
      tiles.forEach((tile, index) => {
        if (values[index]) tile.textContent = values[index];
      });
    } catch {
      if (status) status.textContent = "Could not verify the control panel. Sign in again.";
    }
  }

  if (logout) {
    logout.addEventListener("click", async () => {
      logout.disabled = true;
      try {
        await fetch("/api/admin/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: "{}"
        });
      } finally {
        window.location.replace("/admin/login");
      }
    });
  }

  loadDashboard();
})();