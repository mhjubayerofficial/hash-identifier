import { identifyHash } from "./src/hash-identifier.js";

const input = document.getElementById("input");
const out = document.getElementById("out");

// Hashes of the word "hello", plus a made-up bcrypt-shaped string.
const SAMPLES = {
  "sample-md5": "5d41402abc4b2a76b9719d911017c592",
  "sample-sha256":
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
  "sample-bcrypt":
    "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
};

function show() {
  const result = identifyHash(input.value);
  out.innerHTML = "";
  if (!result.ok) {
    const p = document.createElement("p");
    p.className = "error";
    p.textContent = result.error;
    out.appendChild(p);
    return;
  }
  const summary = document.createElement("p");
  const strong = document.createElement("strong");
  strong.textContent = result.summary;
  summary.appendChild(strong);
  out.appendChild(summary);

  for (const c of result.candidates) {
    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("p");
    const name = document.createElement("strong");
    name.textContent = c.name;
    const status = document.createElement("span");
    status.className = "status";
    status.textContent = ` — ${c.statusLabel}`;
    title.append(name, status);
    const note = document.createElement("p");
    note.textContent = c.note;
    card.append(title, note);
    out.appendChild(card);
  }
}

document.getElementById("identify").onclick = show;
for (const [id, value] of Object.entries(SAMPLES)) {
  document.getElementById(id).onclick = () => { input.value = value; show(); };
}
