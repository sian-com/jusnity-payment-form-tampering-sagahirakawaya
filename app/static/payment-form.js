// 教材用の架空ショップの決済フォーム処理（正規版）。
// 入力を同じオリジンの /api/orders にだけ送る。
(function () {
  "use strict";
  var form = document.getElementById("checkout-form");
  var result = document.getElementById("result");
  if (!form) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var data = {};
    for (var i = 0; i < form.elements.length; i++) {
      var el = form.elements[i];
      if (el.name) {
        data[el.name] = el.name === "quantity" ? Number(el.value) : el.value;
      }
    }
    fetch("/api/orders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
      credentials: "same-origin"
    })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        result.textContent = d.order_ref ? "注文番号 " + d.order_ref + " を受け付けました（架空）" : "受け付けできませんでした";
      })
      .catch(function () { result.textContent = "通信に失敗しました"; });
  });
})();
