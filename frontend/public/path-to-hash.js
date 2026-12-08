// The site routes with the #hash. A shared link such as /alerts would otherwise open the overview, so move the
// path into the hash. A separate file because the Content-Security-Policy does not allow inline scripts.
(function () {
  var p = location.pathname;
  if (p !== '/' && !/\.[a-z0-9]+$/i.test(p) && !location.hash) location.replace('/#' + p + location.search);
})();
