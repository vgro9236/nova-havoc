/* Nova Havoc challenge page: reads the challenge code from the address (c.html?c=NH3-48210) and fills in the page.
   Only the chapter number and the score are used, and only as text, so nothing in the address can change the page. */
(function () {
  'use strict';
  var NAMES = ['Orion Nursery', 'Pillars of Creation', 'Jupiter Storm', 'Veil Nebula', 'Solar Storm', 'Crab Pulsar', 'Cosmic Cliffs', 'Andromeda', 'Quasar Abyss', 'Galactic Core'];
  var raw = '';
  try { raw = decodeURIComponent(location.search + ' ' + location.hash); } catch (e) { raw = location.search + ' ' + location.hash; }
  var t = raw.toUpperCase().replace(/[\u2010-\u2015\u2212]/g, '-').replace(/NH\s*(10|[1-9]|E)(?:\s*-\s*|\s+)(?=\d)/g, 'NH$1-');
  var m = /NH(10|[1-9]|E)-(\d{1,7})(?!\d)/.exec(t);
  if (!m || !+m[2]) return;
  var ch = m[1] === 'E' ? 0 : +m[1], score = +m[2], code = 'NH' + (ch || 'E') + '-' + score;
  var full = String(score).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  var where = ch ? 'Chapter ' + ch + ', ' + NAMES[ch - 1] : 'The Beyond, the endless mode';
  var set = function (id, text) { var el = document.getElementById(id); if (el) el.textContent = text; };
  set('c-title', 'Can you beat ' + full + '?');
  set('c-what', 'Your friend scored ' + full + ' on ' + where + ' in Nova Havoc, the one-thumb space slingshot game. Beat it to win.');
  set('c-code', code);
  document.getElementById('c-box').hidden = false;
  document.getElementById('c-play').href = 'play/?c=' + code;
  document.getElementById('c-app').href = 'novahavoc://challenge?c=' + code;
  document.title = 'Can you beat ' + full + '? A Nova Havoc challenge';
})();
