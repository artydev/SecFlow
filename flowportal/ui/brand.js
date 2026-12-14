// Nom affiché : celui de la distribution de FlowPortal (SecFlow…) s'il y en a une.
// Remplace « FlowPortal » / « CSFlow » dans le titre de la fenêtre, les titres h1 et les éléments [data-brand] ;
// le sous-titre va dans [data-brand-sous-titre]. Les vues dessinées en JavaScript lisent window.FLOWPORTAL_PRODUIT.
(function () {
  var motif = /FlowPortal|CSFlow/g;
  function appliquer(info) {
    if (!info || !info.nom) return;
    window.FLOWPORTAL_PRODUIT = info;
    document.title = document.title.replace(motif, info.nom);
    document.querySelectorAll('h1, [data-brand]').forEach(function (el) {
      el.childNodes.forEach(function (n) {
        if (n.nodeType === 3) n.nodeValue = n.nodeValue.replace(motif, info.nom);
      });
    });
    var sous = document.querySelector('[data-brand-sous-titre]');
    if (sous && info.sous_titre) sous.textContent = info.sous_titre;
    if (window.m && typeof window.m.redraw === 'function') window.m.redraw();
  }
  try { eel.product_info()(appliquer); } catch (e) { /* interface ouverte hors de l'application */ }
})();
