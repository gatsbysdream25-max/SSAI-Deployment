// The theme for every page but sign-in, which follows the device: dark, light, or whatever this device uses. Loaded in <head>, before anything is drawn, so a page
// does not flash in the other theme. <html data-theme> is the choice; <html data-scheme> is what it comes to: dark or light.
(function () {
  'use strict';
  const root = document.documentElement, KEY = 'ssai-theme', CHOICES = ['dark', 'light', 'system'];
  const device = window.matchMedia('(prefers-color-scheme: light)');
  function show(choice) {
    root.dataset.theme = CHOICES.includes(choice) ? choice : 'dark';
    root.dataset.scheme = root.dataset.theme === 'system' ? (device.matches ? 'light' : 'dark') : root.dataset.theme;
    document.querySelectorAll('select[data-theme-choice]').forEach(s => { s.value = root.dataset.theme; });
  }
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* private window */ }
  show(saved);
  if (device.addEventListener) device.addEventListener('change', () => show(root.dataset.theme));
  window.addEventListener('storage', e => { if (e.key === KEY) show(e.newValue); });      // changed in another tab
  document.addEventListener('DOMContentLoaded', () => show(root.dataset.theme));
  document.addEventListener('change', e => {
    if (!e.target.matches || !e.target.matches('select[data-theme-choice]')) return;
    show(e.target.value);
    try { localStorage.setItem(KEY, e.target.value); } catch (err) { /* it lasts until the page is closed */ }
  });
})();
