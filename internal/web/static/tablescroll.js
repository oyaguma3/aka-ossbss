// 一覧の表の横スクロールのバーを、画面の下の端に貼り付ける（画面仕様 §1.8。画面の改修の UI1）。
//
// 表の箱（.overflow-x-auto。直下に table を持つもの）は表と同じ高さなので、箱の横スクロールのバーは表の下の端にしか出ない。
// 長い一覧では、下まで送らないと横に動かせない。そこで、箱を包む要素（.hscroll-wrap）を足し、その中に、箱と連動する細いバー
// （.hscroll-bar。position: sticky; bottom: 0）を置く。表が画面に見えている間、バーは画面の下の端（表の下の端が見えていれば
// そこ）に出る。縦のスクロールはページだけのままにする（箱の中で縦には動かさない）。
//
// 表が横にはみ出していないときは、バーを出さない。このスクリプトが動かなければ、箱の横スクロールのバーのまま（今までどおり）。
// CSP（default-src 'self'）でインラインのスタイルは使えないが、スクリプトから style のプロパティを書くのは許されている。
(function () {
  'use strict';

  // tracked は付けた箱と、その見張り（箱が画面から消えたら見張りをやめる）。
  var tracked = [];

  function attach(box) {
    var keep = 0;
    var wrap = box.parentElement;
    if (wrap && wrap.classList.contains('hscroll-wrap')) {
      // htmx が箱だけを差し替えた（定期の読み込み）。包む要素は残っているので使い回し、横の位置を引き継ぐ。
      Array.prototype.forEach.call(wrap.querySelectorAll(':scope > .hscroll-bar'), function (old) {
        keep = old.scrollLeft;
        old.remove();
      });
    } else {
      wrap = document.createElement('div');
      wrap.className = 'hscroll-wrap';
      box.before(wrap);
      wrap.appendChild(box);
    }
    // 箱の外側の余白は、包む要素に移す（バーを箱のすぐ下に置くため）。
    Array.prototype.slice.call(box.classList).forEach(function (c) {
      if (/^m[tby]?-/.test(c)) {
        wrap.classList.add(c);
        box.classList.remove(c);
      }
    });

    var bar = document.createElement('div');
    bar.className = 'hscroll-bar';
    bar.setAttribute('aria-hidden', 'true');
    bar.tabIndex = -1;
    var inner = document.createElement('div');
    bar.appendChild(inner);
    wrap.appendChild(bar);

    var basePad = parseFloat(getComputedStyle(box).paddingBottom) || 0;

    function update() {
      var over = box.scrollWidth > box.clientWidth + 1;
      bar.hidden = !over;
      box.classList.toggle('hscroll-on', over);
      if (!over) {
        box.style.paddingBottom = '';
        bar.style.marginTop = '';
        return;
      }
      inner.style.width = box.scrollWidth + 'px';
      // バーは、箱の下の端（箱の自前のバーがあった所）に重ねて置く。
      var h = bar.offsetHeight;
      box.style.paddingBottom = (basePad + h) + 'px';
      bar.style.marginTop = (-h) + 'px';
      if (bar.scrollLeft !== box.scrollLeft) {
        bar.scrollLeft = box.scrollLeft;
      }
    }

    box.addEventListener('scroll', function () {
      if (bar.scrollLeft !== box.scrollLeft) {
        bar.scrollLeft = box.scrollLeft;
      }
    }, { passive: true });
    bar.addEventListener('scroll', function () {
      if (box.scrollLeft !== bar.scrollLeft) {
        box.scrollLeft = bar.scrollLeft;
      }
    }, { passive: true });

    var ro = null;
    if (window.ResizeObserver) {
      ro = new ResizeObserver(update);
      ro.observe(box);
      Array.prototype.forEach.call(box.children, function (c) { ro.observe(c); });
    }
    update();
    if (keep) {
      box.scrollLeft = keep;
      bar.scrollLeft = keep;
    }
    tracked.push({ box: box, update: update, ro: ro });
  }

  function scan() {
    tracked = tracked.filter(function (t) {
      if (t.box.isConnected) {
        return true;
      }
      if (t.ro) {
        t.ro.disconnect();
      }
      return false;
    });
    Array.prototype.forEach.call(document.querySelectorAll('.overflow-x-auto'), function (box) {
      if (box.querySelector(':scope > table') && !tracked.some(function (t) { return t.box === box; })) {
        attach(box);
      }
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scan);
  } else {
    scan();
  }
  // htmx が画面の一部を差し替えた後に、新しい表にも付ける。
  document.addEventListener('htmx:afterSettle', scan);
  document.addEventListener('htmx:oobAfterSwap', scan);
  window.addEventListener('resize', function () {
    tracked.forEach(function (t) { t.update(); });
  });
})();
