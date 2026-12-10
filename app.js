const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const EC = { name: "ECDH", namedCurve: "P-256" };
let me, ws, users = [], peer = null, registering = false;

// De la contraseña salen dos claves: una para el login y otra que NUNCA sale del dispositivo
async function derive(email, password) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode("sobre:" + email), iterations: 600000, hash: "SHA-256" }, base, 512);
  return {
    authKey: b64(bits.slice(0, 32)),
    wrapKey: await crypto.subtle.importKey("raw", bits.slice(32), "AES-GCM", false, ["encrypt", "decrypt"])
  };
}
async function seal(key, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(text));
  return { iv: b64(iv), body: b64(data) };
}
async function open(key, iv, body) {
  return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, key, unb64(body)));
}
async function api(path, data) {
  const res = await fetch("/api/" + path, {
    method: data ? "POST" : "GET",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + (me?.token || "") },
    body: data && JSON.stringify(data)
  });
  const json = await res.json().catch(() => ({}));
  if (res.status === 401 && me) logout();
  if (!res.ok) throw new Error(typeof json.detail === "string" ? json.detail : "Revisa los datos e intenta de nuevo");
  return json;
}

$("toggle").onclick = () => {
  registering = !registering;
  $("submit").textContent = registering ? "Crear cuenta" : "Entrar";
  $("toggle").textContent = registering ? "Ya tengo cuenta, entrar" : "No tengo cuenta, registrarme";
  $("error").textContent = "";
};

$("form").onsubmit = async e => {
  e.preventDefault();
  $("submit").disabled = true;
  $("error").textContent = "";
  try {
    const email = $("email").value.trim().toLowerCase();
    const { authKey, wrapKey } = await derive(email, $("password").value);
    let res;
    if (registering) {
      const pair = await crypto.subtle.generateKey(EC, true, ["deriveKey"]);
      const priv = JSON.stringify(await crypto.subtle.exportKey("jwk", pair.privateKey));
      res = await api("register", {
        email, auth_key: authKey,
        public_key: JSON.stringify(await crypto.subtle.exportKey("jwk", pair.publicKey)),
        private_key: JSON.stringify(await seal(wrapKey, priv))
      });
    } else res = await api("login", { email, auth_key: authKey });
    const box = JSON.parse(res.private_key);
    const session = { token: res.token, id: res.id, email: res.email, jwk: await open(wrapKey, box.iv, box.body) };
    sessionStorage.setItem("session", JSON.stringify(session));
    $("password").value = "";
    await start(session);
  } catch (err) {
    $("error").textContent = err.message || "No se pudo entrar";
  }
  $("submit").disabled = false;
};

async function start(session) {
  me = session;
  me.key = await crypto.subtle.importKey("jwk", JSON.parse(me.jwk), EC, false, ["deriveKey"]);
  $("auth").hidden = true;
  $("app").hidden = false;
  $("me").textContent = me.email;
  await loadUsers();
  connect();
}
function logout() {
  sessionStorage.clear();
  location.reload();
}
async function loadUsers() {
  users = await api("users");
  renderUsers();
}
function renderUsers() {
  const q = $("search").value.toLowerCase();
  const items = users.filter(u => u.email.includes(q)).map(u => {
    const li = document.createElement("li"), btn = document.createElement("button"), i = document.createElement("i");
    i.textContent = u.email[0].toUpperCase();
    btn.append(i, u.email);
    if (peer?.id === u.id) btn.className = "active";
    btn.onclick = () => select(u);
    li.append(btn);
    return li;
  });
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "note";
    li.textContent = users.length ? "No hay coincidencias." : "Aún no hay más usuarios. Invita a alguien a registrarse.";
    items.push(li);
  }
  $("users").replaceChildren(...items);
}

async function select(u) {
  u.key ||= await crypto.subtle.deriveKey(
    { name: "ECDH", public: await crypto.subtle.importKey("jwk", JSON.parse(u.public_key), EC, false, []) },
    me.key, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  peer = u;
  $("peer").textContent = u.email;
  $("empty").hidden = true;
  $("chat").hidden = false;
  $("app").classList.add("open");
  renderUsers();
  await loadHistory();
}
// Cola para que los mensajes se pinten siempre en orden
let queue = Promise.resolve();
const enqueue = fn => (queue = queue.then(fn).catch(console.error));
function loadHistory() {
  const current = peer;
  return enqueue(async () => {
    const rows = await api("messages/" + current.id);
    if (peer?.id !== current.id) return;
    $("messages").replaceChildren();
    for (const m of rows) await show(m);
  });
}
async function show(m) {
  const mine = m.sender === me.id;
  if (!peer || (mine ? m.receiver : m.sender) !== peer.id) return;
  if ($("messages").querySelector(`[data-id="${m.id}"]`)) return;
  const text = await open(peer.key, m.iv, m.body).catch(() => "No se pudo descifrar este mensaje");
  const div = document.createElement("div"), time = document.createElement("time");
  div.className = mine ? "msg mine" : "msg";
  div.dataset.id = m.id;
  time.textContent = new Date(m.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  div.append(text, time);
  $("messages").append(div);
  $("messages").scrollTop = $("messages").scrollHeight;
}

function connect() {
  ws = new WebSocket(location.origin.replace("http", "ws") + "/ws");
  ws.onopen = () => {
    ws.send(JSON.stringify({ token: me.token }));
    $("status").textContent = "Cifrado de extremo a extremo";
    loadUsers();
    if (peer) loadHistory();
  };
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.type === "users") loadUsers();
    else enqueue(() => show(m));
  };
  ws.onclose = e => {
    if (e.code === 4001) return logout();
    $("status").textContent = "Reconectando…";
    setTimeout(connect, 3000);
  };
}

$("send").onsubmit = async e => {
  e.preventDefault();
  const text = $("text").value.trim();
  if (!text || ws?.readyState !== 1) return;
  const to = peer.id, sealed = await seal(peer.key, text);
  ws.send(JSON.stringify({ to, ...sealed }));
  $("text").value = "";
};
$("search").oninput = renderUsers;
$("logout").onclick = logout;
$("back").onclick = () => { $("app").classList.remove("open"); peer = null; $("chat").hidden = true; $("empty").hidden = false; renderUsers(); };

const saved = sessionStorage.getItem("session");
if (saved) start(JSON.parse(saved)).catch(logout);
