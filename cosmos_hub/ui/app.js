"use strict";
const $ = (id) => document.getElementById(id);
// All index data is inserted with textContent, never innerHTML.
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}
function human(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return bytes.toFixed(i ? 1 : 0) + " " + units[i];
}
function card(item, isFolder) {
  const box = el("article", item.online ? "card" : "card offline");
  if (!isFolder && item.online && !item.blocked && item.category === "image") {
    const img = el("img");
    img.loading = "lazy";
    img.alt = "";
    img.src = "/thumb/" + item.id;
    img.onerror = () => img.remove();
    box.appendChild(img);
  }
  box.appendChild(el("h2", "", isFolder ? item.path : item.name));
  box.appendChild(el("p", "where", (item.online ? "● " : "○ offline · ") + item.disk + " › " + item.path));
  if (isFolder) {
    box.appendChild(el("p", "", item.file_count + " files"));
    return box;
  }
  box.appendChild(el("p", "", [item.category, human(item.size), item.year || ""].filter(Boolean).join(" · ")));
  if (item.snippet) box.appendChild(el("p", "snippet", item.snippet));
  if (item.copies.length) {
    const list = el("details");
    list.appendChild(el("summary", "", "+" + item.copies.length + " copies"));
    item.copies.forEach((c) => list.appendChild(el("p", "where", (c.online ? "● " : "○ ") + c.disk + " › " + c.path)));
    box.appendChild(list);
  }
  if (item.blocked) {
    box.appendChild(el("p", "blocked", "403 · protected path"));
  } else if (item.online) {
    const open = el("a", "", "Open");
    open.href = "/media/" + item.id;
    open.target = "_blank";
    open.rel = "noopener";
    box.appendChild(open);
  }
  return box;
}
async function run(event) {
  if (event) event.preventDefault();
  const q = $("q").value.trim();
  if (!q) return;
  const mode = $("mode").value;
  const started = performance.now();
  const res = await fetch("/api/" + mode + "?q=" + encodeURIComponent(q));
  const data = await res.json();
  $("results").replaceChildren();
  if (!data.ok) { $("status").textContent = data.error; return; }
  $("status").textContent = data.results.length + " results · " + Math.round(performance.now() - started) + " ms";
  data.results.forEach((item) => $("results").appendChild(card(item, mode === "folders")));
}
$("form").addEventListener("submit", run);
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
