(() => {
  "use strict";

  const config = window.BATATS_SITE_CONFIG || {};
  const repository = config.repository || "abdelrahmanelharouny/Batats";
  const version = config.version || "2.0.0";
  const downloadUrl = config.downloadUrl || ("https://github.com/" + repository + "/releases/latest/download/BATATS.vsix");
  const releaseUrl = config.releaseUrl || ("https://github.com/" + repository + "/releases/tag/v" + version);

  document.querySelectorAll("[data-download]").forEach((link) => { link.href = downloadUrl; });
  document.querySelectorAll("[data-release]").forEach((link) => { link.href = releaseUrl; });
  document.querySelectorAll("[data-version]").forEach((node) => { node.textContent = version; });

  const toggle = document.querySelector("[data-nav-toggle]");
  const navigation = document.querySelector("#primary-navigation");
  if (!toggle || !navigation) return;

  const setNavigationOpen = (open) => {
    navigation.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  };

  toggle.addEventListener("click", () => {
    setNavigationOpen(toggle.getAttribute("aria-expanded") !== "true");
  });

  navigation.addEventListener("click", (event) => {
    const target = event.target;
    if (target instanceof Element && target.closest("a")) setNavigationOpen(false);
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
      setNavigationOpen(false);
      toggle.focus();
    }
  });

  document.addEventListener("click", (event) => {
    if (toggle.getAttribute("aria-expanded") !== "true") return;
    if (event.target instanceof Node && !toggle.contains(event.target) && !navigation.contains(event.target)) {
      setNavigationOpen(false);
    }
  });

  window.addEventListener("resize", () => {
    if (window.matchMedia("(min-width: 781px)").matches) setNavigationOpen(false);
  });
})();