// A finding that is chosen in the list shows its line and its sum. Under the dates, the line of today moves a week or a month on, and what it passes is late.
(function () {
  'use strict';
  var all = function (q, n) { return [].slice.call((n || document).querySelectorAll(q)); };
  var box = document.querySelector('.orders'), list = box && box.querySelector('.new'), own = document.querySelector('.sums .own');
  if (list && own) {
    var hint = document.querySelector('.pick'), old = box.querySelector('.old'), cells = all('td', own), stop = (document.querySelector('.sums small') || {}).textContent; hint.hidden = false; [list, old].forEach(function (l) { l.classList.add('live'); });
    var pick = function (id) {
      var li = list.querySelector('li[data-i="' + id + '"]'), was = li.classList.contains('on');
      all('.on', box).forEach(function (n) { n.classList.remove('on'); }); box.classList.toggle('some', !was); own.hidden = was || li.classList.contains('key'); if (was) return;   // two of them have their sum there already
      all('[data-i="' + id + '"]', box).forEach(function (n) { n.classList.add('on'); }); var line = box.querySelector('path.on'); line.parentNode.appendChild(line);
      var s = li.getAttribute('data-sum').split('|'); own.querySelector('b').textContent = li.querySelector('.w').textContent; own.querySelector('th span').textContent = li.querySelector('.m').textContent;
      cells[0].textContent = s[0]; cells[1].textContent = s[1]; cells[2].textContent = s[2] || '1'; cells[3].textContent = s[3]; cells[4].textContent = s[4];
      if (+s[3] > 100) { var m = document.createElement('small'); m.textContent = stop; cells[4].appendChild(m); }
    };
    all('li', list).forEach(function (li) { li.tabIndex = 0; li.setAttribute('role', 'button'); });
    [list, old].forEach(function (l) { l.addEventListener('click', function (e) { var li = e.target.closest('li'); if (li) pick(li.getAttribute('data-i')); }); });
    list.addEventListener('keydown', function (e) { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('li')) { e.preventDefault(); pick(e.target.getAttribute('data-i')); } });
  }
  var shift = document.querySelector('.shift'), lanes = document.querySelector('.lanes'), many = document.querySelector('.many');
  if (shift && lanes) {
    shift.hidden = false;
    shift.addEventListener('change', function (e) {
      var n = +e.target.value; lanes.style.setProperty('--now', e.target.getAttribute('data-at')); many.textContent = e.target.getAttribute('data-say');
      all('i', lanes).forEach(function (i) { i.classList.toggle('late', +i.getAttribute('data-left') < n); });
    });
  }
})();
