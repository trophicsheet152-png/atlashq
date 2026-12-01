document.getElementById("year").textContent = new Date().getFullYear();
const toast = document.getElementById("toast");
let toastTimer;
document.getElementById("notifyButton").addEventListener("click", () => {
  toast.textContent = "The first drop is coming soon.";
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2600);
});
