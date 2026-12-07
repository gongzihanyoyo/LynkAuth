(function () {
  try {
    var value = localStorage.getItem("lynkauth_theme") || "auto";
    var dark =
      value === "dark" ||
      (value === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  } catch (error) {}
})();
