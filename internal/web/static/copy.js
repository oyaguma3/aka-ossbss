// コピーする値のボタン（画面仕様 §1.10。v1.5.0 の UX-1）。
//
// ホスト名やポートのように、利用者が別の画面（AP や Box の設定）へ写す値には、テンプレートの部品 copy-value が
// 値と「コピー」のボタン（button[data-copy]。初めは hidden）を並べて出す。このスクリプトは、クリップボードに書ける
// ブラウザーでだけボタンを出し、押されたら data-copy の値をクリップボードに書く。
//
// このスクリプトが動かないとき（クリップボードに書けないブラウザー、http の接続）は、ボタンは隠れたままで、
// 値を選んで写す（値の文字は 1 回押すと全体が選ばれる。css の .copy-text）。
(function () {
  'use strict';

  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
    return;
  }

  // show は、まだ隠れているボタンを出す（htmx が差し替えた部分にも付け直す）。
  function show() {
    Array.prototype.forEach.call(document.querySelectorAll('button[data-copy][hidden]'), function (b) {
      b.hidden = false;
    });
  }

  // flash は、ボタンの文を少しの間だけ変えて、結果を知らせる。
  function flash(b, text, cls) {
    if (!b.dataset.copyLabel) {
      b.dataset.copyLabel = b.textContent;
    }
    b.textContent = text;
    b.classList.add(cls);
    clearTimeout(b.copyTimer);
    b.copyTimer = setTimeout(function () {
      b.textContent = b.dataset.copyLabel;
      b.classList.remove(cls);
    }, 1500);
  }

  document.addEventListener('click', function (ev) {
    var b = ev.target instanceof Element ? ev.target.closest('button[data-copy]') : null;
    if (!b) {
      return;
    }
    navigator.clipboard.writeText(b.getAttribute('data-copy')).then(function () {
      flash(b, 'コピーしました', 'copy-done');
    }, function () {
      flash(b, 'コピーできません', 'copy-failed');
    });
  });

  show();
  document.addEventListener('htmx:afterSettle', show);
  document.addEventListener('htmx:oobAfterSwap', show);
})();
