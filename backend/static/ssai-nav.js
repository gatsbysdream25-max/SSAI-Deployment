/* The side menu of Settings and of the dashboard's Developer view: open and close a section, find a setting, mark where the
 * reader is, and on a phone fold the whole menu behind one button. The menu is ordinary links, so it works without this file. */
(function (w, d) {
  'use strict';
  function menu(nav, options) {
    var opt = options || {};
    var toggle = d.querySelector('.side-toggle[aria-controls="' + nav.id + '"]');
    var find = nav.querySelector('.side-find'), none = nav.querySelector('.side-none');
    var secs = [].slice.call(nav.querySelectorAll('.side-sec'));
    var chosen = null;                     // the link just clicked stays marked until the reader scrolls: a short last part never reaches the top

    function setOpen(sec, open) {
      sec.classList.toggle('open', open);
      sec.querySelector('.side-caret').setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    function idOf(a) { var h = a.getAttribute('href'); return h.charAt(0) === '#' ? h.slice(1) : ''; }      // '' for a link to another page
    function links() { return [].slice.call(nav.querySelectorAll('a')).filter(idOf); }
    function linkTo(id) { return links().filter(function (a) { return idOf(a) === id; })[0] || null; }
    function mark(link, page) {
      links().forEach(function (a) {
        var on = a === link ? 'true' : (page && a.classList.contains('side-top') && idOf(a) === page ? 'page' : '');
        if (on) { if (a.getAttribute('aria-current') !== on) a.setAttribute('aria-current', on); }
        else a.removeAttribute('aria-current');
      });
      if (toggle) toggle.querySelector('span').textContent = (link || (page && linkTo(page)) || {}).firstChild ? (link || linkTo(page)).firstChild.textContent.trim() : 'Menu';
    }
    function seen(id) { var el = d.getElementById(id); return el && el.getClientRects().length ? el : null; }

    // The last part whose top has passed the top of the window is the one being read.
    function spy() {
      var best = null, page = opt.page ? opt.page() : '';
      if (chosen && seen(idOf(chosen))) { mark(chosen, page); return; }
      links().forEach(function (a) {
        var id = idOf(a), el = id !== page && seen(id);
        if (el && el.getBoundingClientRect().top <= (opt.offset || 0) + 40) {
          if (!best || el.getBoundingClientRect().top >= best.top) best = { a: a, top: el.getBoundingClientRect().top };
        }
      });
      mark(best && best.a, page);
    }
    var due = false;
    function later() { if (!due) { due = true; w.requestAnimationFrame(function () { due = false; spy(); }); } }
    w.addEventListener('scroll', later, { passive: true });
    w.addEventListener('resize', later, { passive: true });
    ['wheel', 'touchmove', 'keydown', 'mousedown'].forEach(function (t) {
      w.addEventListener(t, function (e) { if (!(e.target.closest && e.target.closest('.side-menu'))) chosen = null; }, { passive: true });
    });

    nav.addEventListener('click', function (e) {
      var caret = e.target.closest('.side-caret'), a = e.target.closest('a');
      if (caret) { var s = caret.closest('.side-sec'); setOpen(s, !s.classList.contains('open')); return; }
      if (!a) return;
      if (idOf(a)) { chosen = a; later(); }
      if (toggle) { nav.classList.remove('shown'); toggle.setAttribute('aria-expanded', 'false'); }
    });
    if (toggle) toggle.addEventListener('click', function () { toggle.setAttribute('aria-expanded', nav.classList.toggle('shown') ? 'true' : 'false'); });

    if (find) {
      var before = null;                   // which sections were open before the search, to put them back after it
      var text = function (a) { return (a.textContent + ' ' + (a.getAttribute('data-words') || '')).toLowerCase(); };
      find.addEventListener('input', function () {
        var words = find.value.trim().toLowerCase().split(/\s+/).filter(Boolean), any = false;
        if (words.length && !before) before = secs.map(function (s) { return s.classList.contains('open'); });
        secs.forEach(function (s, i) {
          var top = s.querySelector('.side-top'), whole = words.every(function (x) { return text(top).indexOf(x) >= 0; }), hit = false;
          [].forEach.call(s.querySelectorAll('.side-sub a'), function (a) {
            var t = text(a) + ' ' + top.textContent.toLowerCase();
            a.hidden = !(whole || words.every(function (x) { return t.indexOf(x) >= 0; }));
            if (!a.hidden) hit = true;
          });
          s.hidden = !(whole || hit); any = any || !s.hidden;
          if (words.length) setOpen(s, true); else if (before) setOpen(s, before[i]);
        });
        if (!words.length) before = null;
        none.hidden = any;
      });
      find.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { find.value = ''; find.dispatchEvent(new Event('input')); }
        if (e.key !== 'Enter' || !find.value.trim()) return;
        // the best first answer is a part that matches by itself; only then a whole section
        var all = [].slice.call(nav.querySelectorAll('.side-sec:not([hidden]) a:not([hidden])')), want = find.value.trim().toLowerCase();
        var hit = all.filter(function (a) { return text(a).indexOf(want) >= 0; })[0] || all[0];
        if (hit) { hit.click(); find.value = ''; find.dispatchEvent(new Event('input')); }
      });
    }

    // A count in the menu repeats a number shown elsewhere on the page, whoever changes that number.
    [].forEach.call(nav.querySelectorAll('[data-count-of]'), function (el) {
      var src = d.getElementById(el.getAttribute('data-count-of'));
      if (!src) return;
      var copy = function () { el.textContent = src.textContent; };
      new MutationObserver(copy).observe(src, { childList: true, characterData: true, subtree: true });
      copy();
    });
    // A link to a part that is not on the page right now (nothing waiting for approval, no Defender) is hidden with it.
    [].forEach.call(nav.querySelectorAll('[data-with]'), function (a) {
      var el = d.getElementById(a.getAttribute('data-with'));
      var match = function () { a.hidden = !el || el.style.display === 'none'; };
      if (el) new MutationObserver(match).observe(el, { attributes: true, attributeFilter: ['style'] });
      match();
    });
    later();
    return {
      refresh: later,
      pageOf: function (id) { var a = linkTo(id), s = a && a.closest('.side-sec'); return s ? s.getAttribute('data-section') : ''; },
      open: function (page) { secs.forEach(function (s) { if (!(find && find.value)) setOpen(s, s.getAttribute('data-section') === page); }); },
      choose: function (id) { chosen = linkTo(id); later(); }
    };
  }
  w.SSAINav = { menu: menu };
})(window, document);
