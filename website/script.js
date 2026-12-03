(() => {
  const config = window.BATATS_SITE_CONFIG || {};
  const repo = config.repository || "abdelrahmanelharouny/Batats";
  const releaseUrl = config.downloadUrl || `https://github.com/${repo}/releases/latest/download/BATATS.vsix`;
  document.querySelectorAll("[data-download]").forEach((link) => link.href = releaseUrl);
  const menu = document.querySelector(".menu");
  const nav = document.querySelector("#nav");
  if (menu && nav) {
    menu.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      menu.setAttribute("aria-expanded", String(open));
    });
    nav.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => {
      nav.classList.remove("open");
      menu.setAttribute("aria-expanded", "false");
    }));
  }
})();