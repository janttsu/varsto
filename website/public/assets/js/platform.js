// Marks the visitor's own system in the download row of the home page.
(function () {
  // The platform row: mark this device's system (no motion involved).
  var ua = navigator.userAgent || "", pf = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  var os = /iPhone|iPad|iPod/.test(ua) || (/Mac/.test(pf) && navigator.maxTouchPoints > 1) ? "iOS"
    : /Android/.test(ua) ? "Android" : /Win/.test(pf + ua) ? "Windows" : /Mac/.test(pf + ua) ? "macOS" : /Linux|X11/.test(pf + ua) ? "Linux" : "";
  document.querySelectorAll(".platforms a").forEach(function (a) { if (a.textContent.trim() === os) { a.classList.add("here"); } });
})();
