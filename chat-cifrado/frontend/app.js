const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const EC = { name: "ECDH", namedCurve: "P-256" };

let me, ws, reconnectTimer = null;
let users = [], peer = null, registering = false;
let presence = {}, lastMsg = {}, preview = {}, unreadCount = {};
let trayKind = null;

const loadJSON = (k, d) => { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? d; } catch { return d; } };
// Contador de no leídos guardado por cuenta, para no mezclar sesiones en el mismo navegador.
let readSnap = {};
const snapKey = () => "xentanas.unread." + (me?.id ?? "anon");
const loadSnap = () => { readSnap = loadJSON(snapKey(), {}); };
const saveSnap = () => { try { localStorage.setItem(snapKey(), JSON.stringify(readSnap)); } catch {} };

/* ── Cripto ─────────────────────────────────────────────────────────── */

// De la contraseña salen dos claves: una para el login y otra que NUNCA sale del dispositivo.
// El sal "sobre:" es estable a propósito: cambiarlo volvería ilegibles todas las cuentas.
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

// Clave compartida con un contacto: se calcula una sola vez y se guarda en el objeto.
async function keyFor(u) {
  if (!u.key) {
    u.key = await crypto.subtle.deriveKey(
      { name: "ECDH", public: await crypto.subtle.importKey("jwk", JSON.parse(u.public_key), EC, false, []) },
      me.key, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  return u.key;
}

// El cuerpo viaje como JSON con etiqueta; los mensajes antiguos son texto plano.
const pack = obj => JSON.stringify({ v: 1, ...obj });
function unpack(raw) {
  try {
    const o = JSON.parse(raw);
    if (o && o.v === 1 && typeof o.t === "string") return o;
  } catch {}
  return { t: "text", x: String(raw ?? "") };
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

/* ── Sesión ─────────────────────────────────────────────────────────── */

$("toggle").onclick = () => {
  registering = !registering;
  $("submit").textContent = registering ? "Crear cuenta" : "Entrar";
  $("toggle").textContent = registering ? "Ya tengo cuenta, entrar" : "No tengo cuenta, registrarme";
  $("confirmWrap").hidden = !registering;
  $("confirm").required = registering;
  $("error").textContent = "";
};

$("form").onsubmit = async e => {
  e.preventDefault();
  const email = $("email").value.trim().toLowerCase();
  const pass = $("password").value;
  const fail = msg => { $("error").textContent = msg; };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail("Escribe un correo válido.");
  if (pass.length < 8) return fail("La contraseña debe tener al menos 8 caracteres.");
  if (registering && pass !== $("confirm").value) return fail("Las contraseñas no coinciden.");

  $("submit").disabled = true;
  $("error").textContent = "";
  try {
    const { authKey, wrapKey } = await derive(email, pass);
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
    $("confirm").value = "";
    await start(session);
  } catch (err) {
    fail(err.message || "No se pudo entrar");
  }
  $("submit").disabled = false;
};

async function start(session) {
  me = session;
  loadSnap();
  me.key = await crypto.subtle.importKey("jwk", JSON.parse(me.jwk), EC, false, ["deriveKey"]);
  $("auth").hidden = true;
  $("app").hidden = false;
  $("me").textContent = me.email;
  $("meAvatar").textContent = (me.email[0] || "?").toUpperCase();
  $("meAvatar").className = "avatar xs " + colorFor(me.email);
  $("logout").title = "Cerrar sesión · " + me.email;
  await loadUsers();
  connect();
}

function logout() {
  sessionStorage.clear();
  location.reload();
}

/* ── Lista de contactos ─────────────────────────────────────────────── */

async function loadUsers() {
  if (!me) return;
  let list = [], lasts = [], unreads = [];
  try {
    [list, lasts, unreads] = await Promise.all([api("users"), api("last"), api("unread")]);
  } catch { return; }

  users = list;
  lastMsg = {};
  for (const r of lasts) lastMsg[r.peer] = r;
  unreadCount = {};
  for (const r of unreads) unreadCount[r.sender] = Number(r.count) || 0;

  // La lista se reconstruye: conservamos la clave derivada del chat abierto.
  if (peer) {
    const fresh = users.find(u => u.id === peer.id);
    if (fresh) { fresh.key = peer.key; peer = fresh; }
  }
  await refreshPreviews();
  renderUsers();
}

async function refreshPreviews() {
  await Promise.all(users.map(u => updatePreview(u.id)));
}

// La vista previa de la lista se descifra al vuelo, también cuando entra un mensaje nuevo.
async function updatePreview(id) {
  const m = lastMsg[id];
  if (!m) { preview[id] = ""; return; }
  const u = users.find(x => x.id === id);
  if (!u) return;
  try {
    preview[id] = previewOf(unpack(await open(await keyFor(u), m.iv, m.body)));
  } catch {
    preview[id] = "Mensaje cifrado";
  }
}

function previewOf(p) {
  if (!p) return "";
  if (p.t === "photo") return "📷 Foto";
  if (p.t === "loc") return "📍 Ubicación";
  if (p.t === "audio") return "🎙 Audio";
  return String(p.x || "");
}

function colorFor(email) {
  let h = 0;
  for (const c of email) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return "c" + (h % 6);
}

function avatarEl(email, cls = "") {
  const a = document.createElement("span");
  a.className = `avatar ${colorFor(email)} ${cls}`.trim();
  a.textContent = (email[0] || "?").toUpperCase();
  return a;
}

function badgeFor(id) {
  return Math.max(0, (unreadCount[id] || 0) - (readSnap[id] || 0));
}

// Contador de no leídos en la pestaña: (1), (2)…
const BASE_TITLE = "Xentanas — mensajes cifrados";
function totalUnread() {
  let n = 0;
  for (const u of users) n += badgeFor(u.id);
  return n;
}
function updateTitle() {
  const n = totalUnread();
  document.title = n ? `(${n}) ${BASE_TITLE}` : BASE_TITLE;
}

function renderUsers() {
  const q = $("search").value.trim().toLowerCase();
  const list = users
    .filter(u => u.email.toLowerCase().includes(q))
    .sort((a, b) => (lastMsg[b.id]?.ts || 0) - (lastMsg[a.id]?.ts || 0) || a.email.localeCompare(b.email));

  const items = list.map(u => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "row" + (peer?.id === u.id ? " active" : "");

    const top = document.createElement("span");
    top.className = "row-top";
    const name = document.createElement("strong");
    name.textContent = u.email;
    top.append(name);
    const ts = lastMsg[u.id]?.ts;
    if (ts) { const t = document.createElement("time"); t.textContent = shortTime(ts); top.append(t); }

    const sub = document.createElement("span");
    sub.className = "row-sub";
    const prev = document.createElement("span");
    prev.className = "preview";
    prev.textContent = preview[u.id] || "Sin mensajes aún";
    sub.append(prev);
    const n = badgeFor(u.id);
    if (n) {
      const b = document.createElement("span");
      b.className = "badge";
      b.textContent = n > 99 ? "99+" : String(n);
      sub.append(b);
    }

    const main = document.createElement("span");
    main.className = "row-main";
    main.append(top, sub);
    btn.append(avatarEl(u.email), main);
    btn.onclick = () => select(u);
    li.append(btn);
    return li;
  });

  if (!items.length) {
    const li = document.createElement("li");
    li.className = "note";
    li.textContent = users.length ? "No hay coincidencias." : "Aún no hay más personas. Invita a alguien a registrarse.";
    items.push(li);
  }
  $("users").replaceChildren(...items);
  updateTitle();
}

/* ── Conversación ───────────────────────────────────────────────────── */

async function select(u) {
  if (recorder) cancelRecording();
  peer = u;
  await keyFor(u);
  $("peer").textContent = u.email;
  const av = $("peerAvatar");
  av.textContent = (u.email[0] || "?").toUpperCase();
  av.className = "avatar " + colorFor(u.email);
  $("empty").hidden = true;
  $("chat").hidden = false;
  $("app").classList.add("open");
  closeTray();
  markRead(u.id);
  renderUsers();
  updateStatus();
  $("messages").replaceChildren();
  await loadHistory();
}

function markRead(id) {
  if (badgeFor(id)) {
    readSnap[id] = unreadCount[id] || 0;
    saveSnap();
    renderUsers();
  }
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
    $("messages").scrollTop = $("messages").scrollHeight;
  });
}

const hhmm = ts => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

function dayLabel(ts) {
  const d = new Date(ts), n = new Date();
  const same = (a, b) => a.toDateString() === b.toDateString();
  if (same(d, n)) return "Hoy";
  if (same(d, new Date(n.getTime() - 864e5))) return "Ayer";
  return d.toLocaleDateString([], { day: "numeric", month: "long" });
}

function shortTime(ts) {
  const d = new Date(ts);
  return d.toDateString() === new Date().toDateString()
    ? hhmm(ts)
    : d.toLocaleDateString([], { day: "2-digit", month: "2-digit" });
}

function timeEl(ts) {
  const t = document.createElement("time");
  t.dateTime = new Date(ts).toISOString();
  t.textContent = hhmm(ts);
  return t;
}

function lastMsgEl() {
  const box = $("messages");
  let el = box.lastElementChild;
  while (el && el.classList.contains("day")) el = el.previousElementSibling;
  return el;
}

async function show(m) {
  const mine = m.sender === me.id;
  const other = mine ? m.receiver : m.sender;
  if (!peer || other !== peer.id) return;
  const box = $("messages");
  if (m.id != null && box.querySelector(`[data-id="${m.id}"]`)) return;

  let payload;
  try {
    payload = unpack(await open(await keyFor(peer), m.iv, m.body));
  } catch {
    payload = { t: "text", x: "No se pudo descifrar este mensaje", bad: true };
  }

  const prev = lastMsgEl();
  const label = dayLabel(m.ts);
  if (!prev || prev.dataset.day !== label) {
    const d = document.createElement("div");
    d.className = "day";
    d.textContent = label;
    box.append(d);
  }

  const el = document.createElement("div");
  el.className = "msg " + (mine ? "mine" : "theirs");
  if (payload.t === "sticker") el.className += " sticker";
  if (payload.bad) el.className += " bad";
  el.dataset.day = label;
  el.dataset.ts = m.ts;
  el.dataset.sender = m.sender;
  if (m.id != null) el.dataset.id = m.id;

  fill(el, payload, m.ts);

  // Agrupamos mensajes seguidos del mismo remitente: sin burbuja repetida ni hora.
  if (prev && prev.dataset.sender === String(m.sender) && m.ts - Number(prev.dataset.ts) < 5 * 60000) {
    el.classList.add("cont");
    const t = prev.querySelector("time");
    if (t) t.remove();
  }

  const near = box.scrollHeight - box.scrollTop - box.clientHeight < 180;
  box.append(el);
  if (mine || near) box.scrollTop = box.scrollHeight;
}

function fill(el, payload, ts) {
  if (payload.t === "photo") {
    const img = new Image();
    img.src = String(payload.x);
    img.alt = payload.cap || "Foto";
    img.loading = "lazy";
    img.draggable = false;
    img.addEventListener("click", () => openLightbox(img.src));
    el.classList.add("has-img");
    el.append(img);
    if (payload.cap) {
      const c = document.createElement("span");
      c.className = "cap";
      c.textContent = payload.cap;
      el.classList.add("has-cap");
      el.append(c);
    }
    el.append(timeEl(ts));
    return;
  }

  if (payload.t === "loc") {
    const lat = Number(payload.lat), lng = Number(payload.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
      el.append("Ubicación no válida", timeEl(ts));
      return;
    }
    const wrap = document.createElement("div");
    wrap.className = "map";
    el.classList.add("loc");
    const frame = document.createElement("iframe");
    frame.src = `https://maps.google.com/maps?q=${lat},${lng}&z=16&output=embed&hl=es`;
    frame.loading = "lazy";
    frame.title = "Ubicación compartida";
    frame.setAttribute("referrerpolicy", "no-referrer-when-downgrade");
    const a = document.createElement("a");
    a.href = `https://www.google.com/maps?q=${lat},${lng}&z=16`;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Abrir en Google Maps";
    wrap.append(frame, a);
    el.append(wrap, timeEl(ts));
    return;
  }

  if (payload.t === "sticker") {
    el.textContent = String(payload.x || "✨");
    return;
  }

  if (payload.t === "audio") {
    el.classList.add("audio");
    el.append(buildPlayer(String(payload.x), Number(payload.d) || 0), timeEl(ts));
    return;
  }

  el.append(document.createTextNode(String(payload.x ?? "")), timeEl(ts));
}

/* ── Notas de voz ───────────────────────────────────────────────────── */

const AUDIO_TYPES = ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg;codecs=opus", "audio/ogg"];
const fmtTime = ms => {
  const s = Math.max(0, Math.round(Number(ms) / 1000));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
};
// Patron fijo de "onda": igual en ambas capas para que el relleno encaje.
const WAVE = Array.from({ length: 46 }, (_, i) =>
  (0.22 + 0.78 * Math.abs(Math.sin(i * 1.73) * Math.cos(i * 0.61))).toFixed(3));

function svgIcon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  const p = document.createElementNS(ns, "path");
  if (name === "play") {
    p.setAttribute("d", "M7.4 5.1 15 10l-7.6 4.9Z");
    svg.classList.add("solid");
  } else p.setAttribute("d", "M7.6 5.2v9.6M12.4 5.2v9.6");
  svg.append(p);
  return svg;
}

function buildPlayer(src, durMs) {
  const wrap = document.createElement("div");
  wrap.className = "player";

  const audio = document.createElement("audio");
  audio.src = src;
  audio.preload = "metadata";

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "play";

  const wave = document.createElement("div");
  wave.className = "wave";
  const layers = [];
  for (const cls of ["bg", "fg"]) {
    const layer = document.createElement("div");
    layer.className = "layer " + cls;
    const bars = document.createElement("div");
    bars.className = "bars";
    for (const h of WAVE) {
      const s = document.createElement("i");
      s.style.height = Math.round(h * 100) + "%";
      bars.append(s);
    }
    layer.append(bars);
    layers.push(layer);
    wave.append(layer);
  }

  const dur = document.createElement("span");
  dur.className = "dur";
  dur.textContent = fmtTime(durMs);
  wrap.append(btn, wave, dur, audio);

  const setIcon = playing => {
    btn.replaceChildren(svgIcon(playing ? "pause" : "play"));
    btn.setAttribute("aria-label", playing ? "Pausar audio" : "Reproducir audio");
    wrap.classList.toggle("playing", playing);
  };
  setIcon(false);

  btn.onclick = async () => {
    if (audio.paused) {
      try { await audio.play(); }
      catch { toast("No se pudo reproducir este audio"); }
    } else audio.pause();
  };
  audio.onplay = () => setIcon(true);
  audio.onpause = () => setIcon(false);
  audio.onended = () => {
    setIcon(false);
    try { audio.currentTime = 0; } catch {}
    layers[1].style.clipPath = "inset(0 100% 0 0)";
  };
  audio.ontimeupdate = () => {
    const p = audio.duration ? Math.min(1, audio.currentTime / audio.duration) : 0;
    layers[1].style.clipPath = `inset(0 ${(100 - p * 100).toFixed(2)}% 0 0)`;
    if (audio.duration && isFinite(audio.duration)) dur.textContent = fmtTime(audio.duration * 1000);
  };
  audio.onerror = () => {
    if (wrap.classList.contains("failed")) return;
    wrap.classList.add("failed");
    btn.disabled = true;
    wave.remove();
    dur.remove();
    const a = document.createElement("a");
    a.className = "dl";
    a.href = src;
    a.download = "nota-de-voz";
    a.textContent = "Descargar audio";
    wrap.append(a);
  };
  return wrap;
}

const toDataURL = blob => new Promise((res, rej) => {
  const r = new FileReader();
  r.onload = () => res(r.result);
  r.onerror = () => rej(new Error("No se pudo leer el archivo"));
  r.readAsDataURL(blob);
});

let recorder = null, recChunks = [], recStart = 0, recTimer = null, recCancelled = false;

function setRecording(on) {
  $("send").classList.toggle("recording", on);
  $("rec").hidden = !on;
  $("mic").classList.toggle("on", on);
}

async function startRecording() {
  if (recorder) return;
  if (!peer) return toast("Elige una conversación primero");
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
    return toast("Tu navegador no permite grabar audio");
  }
  closeTray();

  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    return toast("No se pudo acceder al micrófono. Revisa los permisos del navegador.");
  }

  const mime = AUDIO_TYPES.find(t => {
    try { return MediaRecorder.isTypeSupported(t); } catch { return false; }
  }) || undefined;

  recChunks = [];
  recCancelled = false;
  recStart = Date.now();
  const rec = new MediaRecorder(stream, mime ? { mimeType: mime, audioBitsPerSecond: 24000 } : undefined);
  recorder = rec;

  rec.ondataavailable = e => { if (e.data && e.data.size) recChunks.push(e.data); };
  rec.onstop = async () => {
    const ms = Date.now() - recStart;
    const cancelled = recCancelled;
    recCancelled = false;
    clearInterval(recTimer);
    stream.getTracks().forEach(t => t.stop());
    recorder = null;
    setRecording(false);

    const blob = new Blob(recChunks, { type: mime || "audio/webm" });
    recChunks = [];
    if (cancelled || !blob.size || ms < 700) return;
    if (blob.size > 1_400_000) return toast("El audio es demasiado largo. Graba menos de 2 minutos.");
    try {
      await send({ t: "audio", x: await toDataURL(blob), d: Math.round(ms) });
      clearToast();
    } catch {
      toast("No se pudo enviar el audio");
    }
  };

  try {
    rec.start(250);
  } catch {
    recorder = null;
    stream.getTracks().forEach(t => t.stop());
    return toast("No se pudo iniciar la grabación");
  }

  setRecording(true);
  $("recTime").textContent = "0:00";
  recTimer = setInterval(() => {
    const ms = Date.now() - recStart;
    $("recTime").textContent = fmtTime(ms);
    if (ms >= 120000) stopRecording();
  }, 250);
}

function stopRecording() {
  if (recorder && recorder.state !== "inactive") recorder.stop();
}

function cancelRecording() {
  if (!recorder) return;
  recCancelled = true;
  stopRecording();
}

$("mic").onclick = () => { if (recorder) cancelRecording(); else startRecording(); };
$("recCancel").onclick = cancelRecording;
$("recSend").onclick = stopRecording;

/* ── WebSocket ──────────────────────────────────────────────────────── */

function connect() {
  if (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN)) return;
  const sock = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws = sock;

  sock.onopen = () => {
    if (ws !== sock) return;
    clearTimeout(reconnectTimer);
    sock.send(JSON.stringify({ token: me.token }));
    updateStatus();
    loadUsers().then(() => { if (peer) loadHistory(); });
  };

  sock.onmessage = e => {
    if (ws !== sock) return;
    let m;
    try { m = JSON.parse(e.data); } catch { return; }
    if (m.type === "users") loadUsers();
    else if (m.type === "presence") onPresence(m);
    else if (m.type === "error") toast(m.detail || "No se pudo enviar el mensaje");
    else if (m.type === "message") enqueue(() => onMessage(m));
  };

  sock.onclose = e => {
    if (ws !== sock) return;
    updateStatus();
    if (e.code === 4001) return logout();
    clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(connect, 2500);
  };
}

function onPresence(m) {
  if (Array.isArray(m.all)) {
    presence = {};
    for (const id of m.all) presence[id] = true;
  } else if (typeof m.id === "number") {
    presence[m.id] = !!m.online;
  }
  updateStatus();
}

function updateStatus() {
  if (!peer) return;
  const el = $("status");
  el.replaceChildren();
  const dot = document.createElement("span");
  dot.className = "dot";
  let label;
  if (ws?.readyState !== WebSocket.OPEN) label = "Reconectando…";
  else if (presence[peer.id]) { dot.classList.add("on"); label = "En línea"; }
  else label = "Desconectado";
  el.append(dot, document.createTextNode(label));
}

async function onMessage(m) {
  if (!m || m.type !== "message") return;
  const other = m.sender === me.id ? m.receiver : m.sender;
  lastMsg[other] = m;

  if (m.sender !== me.id) {
    unreadCount[other] = (unreadCount[other] || 0) + 1;
    if (peer?.id === other) { readSnap[other] = unreadCount[other]; saveSnap(); }
  }
  await updatePreview(other);
  renderUsers();
  if (peer && (m.sender === peer.id || m.receiver === peer.id)) await show(m);
}

/* ── Envío ──────────────────────────────────────────────────────────── */

async function send(obj) {
  if (!peer) return;
  if (ws?.readyState !== WebSocket.OPEN) return toast("Sin conexión. Reintentando…");
  try {
    const body = obj.t === "text" ? String(obj.x) : pack(obj);
    const sealed = await seal(await keyFor(peer), body);
    if (sealed.body.length > 3_600_000) return toast("El contenido es demasiado grande");
    ws.send(JSON.stringify({ to: peer.id, ...sealed }));
  } catch {
    toast("No se pudo enviar el mensaje");
  }
}

$("send").onsubmit = e => {
  e.preventDefault();
  if (recorder) return;
  const ta = $("text");
  const text = ta.value.trim();
  if (!text) return;
  ta.value = "";
  autoGrow();
  closeTray();
  send({ t: "text", x: text });
};

function autoGrow() {
  const ta = $("text");
  ta.style.height = "auto";
  ta.style.height = Math.min(ta.scrollHeight, 150) + "px";
}
$("text").addEventListener("input", autoGrow);
$("text").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    $("send").requestSubmit();
  }
});

/* ── Fotos ──────────────────────────────────────────────────────────── */

$("attach").onclick = () => $("file").click();

$("file").onchange = async () => {
  const file = $("file").files[0];
  $("file").value = "";
  if (!file) return;
  if (!peer) return toast("Elige una conversación primero");
  if (!file.type.startsWith("image/")) return toast("Solo se pueden enviar imágenes");
  toast("Preparando la foto…", 60000);
  try {
    const x = await compress(file);
    await send({ t: "photo", x });
    clearToast();
  } catch (err) {
    toast(err.message || "No se pudo cargar la imagen");
  }
};

function encode(canvas, quality) {
  for (const type of ["image/webp", "image/jpeg"]) {
    try {
      const d = canvas.toDataURL(type, quality);
      if (d.startsWith("data:" + type)) return d;
    } catch {}
  }
  return canvas.toDataURL("image/png");
}

// Reduce el tamaño hasta que entre en el mensaje cifrado, sin perder calidad visible.
async function compress(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise((res, rej) => {
      const i = new Image();
      i.onload = () => res(i);
      i.onerror = () => rej(new Error("No se pudo leer la imagen"));
      i.src = url;
    });
    const w0 = img.naturalWidth || img.width, h0 = img.naturalHeight || img.height;
    if (!w0 || !h0) throw new Error("Imagen no válida");

    let dim = 1280, q = 0.78, out = "";
    for (let i = 0; i < 4; i++) {
      const s = Math.min(1, dim / Math.max(w0, h0));
      const w = Math.max(1, Math.round(w0 * s)), h = Math.max(1, Math.round(h0 * s));
      const c = document.createElement("canvas");
      c.width = w; c.height = h;
      const ctx = c.getContext("2d");
      if (!ctx) throw new Error("Tu navegador no permite preparar imágenes");
      ctx.drawImage(img, 0, 0, w, h);
      out = encode(c, q);
      if (out.length <= 2_000_000) return out;
      dim = Math.round(dim * 0.72);
      q = Math.max(0.45, q - 0.15);
    }
    throw new Error("La imagen pesa demasiado");
  } finally {
    URL.revokeObjectURL(url);
  }
}

/* ── Bandeja de herramientas (emoji · stickers · ubicación) ─────────── */

const EMOJI = {
  "Caras": `😀 😃 😄 😁 😆 😅 🤣 😂 🙂 🙃 😉 😊 😇 🥰 😍 🤩 😘 😗 😚 😋 😛 😜 🤪 😝
            🤗 🤭 🤫 🤔 🤐 🤨 😐 😑 😶 😏 😒 🙄 😬 🤥 😌 😔 😪 🤤 😴 😷 🤒 🤕 🤢 🤮
            🥵 🥶 😵 🤯 🤠 🥳 😎 🤓 🧐 😢 😭 😤 😠 😡 🤬 🥺 👻 💀 🤖 🎃 😈 👿`.split(/\s+/),
  "Gestos": `👋 🤚 ✋ 🖖 ✌️ 🤞 🤟 🤘 🤙 👈 👉 👆 👇 ☝️ 👍 👎 👊 🤛 🤜 🙌 👏 🤝 🙏 💪
             🦾 🤲 👌 ✋ 🤌 🫰 🫱 🫲 🫶 💯 🆗 🆕 ⭐ ✨ 💫 🔥 💥`.split(/\s+/),
  "Corazones": `❤️ 🧡 💛 💚 💙 💜 🖤 🤍 🤎 💔 ❣️ 💕 💞 💓 💗 💖 💘 💝 💟 💋 💌 🕊️ 🐦`.split(/\s+/),
  "Naturaleza": `🌞 🌕 🌍 🌱 🌿 🍀 🌷 🌹 🌻 🌸 🌴 🌵 🌙 ⭐ ✨ ⚡ 🔥 🌊 ❄️ 🌈 ☁️ ⛅ 🍂 🍁 🌾 🦋 🐝 🐢`.split(/\s+/),
  "Comida": `🍎 🍐 🍊 🍋 🍌 🍉 🍓 🍒 🍑 🥭 🍍 🥝 🍅 🥑 🥕 🌽 🌶 🥦 🍄 🥜 🍞 🥐 🥖 🧀 🥚 🍳 🥞 🥓
             🍔 🍟 🍕 🌮 🥙 🍜 🍣 🍱 🍚 🍤 🍦 🍰 🎂 🧁 🍫 🍬 🍭 ☕ 🍵 🧃 🥤 🍺 🍻 🥂 🍷 🍸`.split(/\s+/),
  "Actividad": `⚽ 🏀 🏈 ⚾ 🎾 🏐 🏉 🎳 ⛳ 🎣 🥊 🥋 🏆 🥇 🥈 🥉 🎖 🏅 🎫 🎪 🎭 🎨 🎬 🎤 🎧 🎼 🎹
               🥁 🎷 🎺 🎸 🎻 🎲 ♟️ 🎯 🎳 🎮 🕹 💻 📱 ⌚ 📷 🔑 🚀 ✈️ 🚗 🚲 🛳️`.split(/\s+/),
  "Símbolos": `💯 🔴 🟠 🟡 🟢 🔵 🟣 ⚫ ⚪ 🟤 🔺 ⬛ ⬜ ◼️ ◽ ❗ ❓ ❌ ✅ ⛔ 🚫 ⏰ 💤 💬 💭 📣 🔔 📸 📍`.split(/\s+/)
};

const STICKERS = `🥳 🎉 🎊 💯 🔥 ❤️ 😂 🤣 😍 🥰 😭 😎 🤔 👍 👎 🎂 🎁 🌟 ⭐ 💤 🍀 🌈 ☀️ 🌙
                  🐶 🐱 🍕 ☕ 🎵 🎮 ⚽ 🏆 💔 ✅ ❌ ⏰ 📸 🚀 🤖 👻 💀 🙈`.split(/\s+/);

let emojiCat = Object.keys(EMOJI)[0];

function openTray(kind) {
  if (trayKind === kind) return closeTray();
  trayKind = kind;
  const t = $("tray");
  t.hidden = false;
  t.replaceChildren();
  if (kind === "emoji") buildEmoji(t);
  else if (kind === "sticker") buildSticker(t);
  else if (kind === "loc") buildLoc(t);
  syncTrayButtons();
}

function closeTray() {
  trayKind = null;
  const t = $("tray");
  t.hidden = true;
  t.replaceChildren();
  syncTrayButtons();
}

function syncTrayButtons() {
  document.querySelectorAll("[data-tray]").forEach(b => b.classList.toggle("on", b.dataset.tray === trayKind));
}

$("emojiBtn").onclick = () => openTray("emoji");
$("stickerBtn").onclick = () => openTray("sticker");
$("locBtn").onclick = () => openTray("loc");

document.addEventListener("pointerdown", e => {
  if (!trayKind) return;
  if ($("tray").contains(e.target)) return;
  if (e.target.closest && e.target.closest("[data-tray]")) return;
  closeTray();
});

document.addEventListener("keydown", e => {
  if (e.key !== "Escape") return;
  if (!$("lightbox").hidden) return closeLightbox();
  if (trayKind) closeTray();
});

function buildEmoji(t) {
  const tabs = document.createElement("div");
  tabs.className = "tabs";
  for (const k of Object.keys(EMOJI)) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = k;
    if (k === emojiCat) b.className = "on";
    b.onclick = () => { emojiCat = k; buildEmoji(t); };
    tabs.append(b);
  }
  const grid = document.createElement("div");
  grid.className = "emoji-grid";
  for (const e of EMOJI[emojiCat]) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = e;
    b.title = e;
    b.onclick = () => insertEmoji(e);
    grid.append(b);
  }
  t.append(tabs, grid);
}

function insertEmoji(e) {
  const ta = $("text");
  const s = ta.selectionStart ?? ta.value.length;
  const en = ta.selectionEnd ?? s;
  ta.value = ta.value.slice(0, s) + e + ta.value.slice(en);
  const p = s + e.length;
  ta.focus();
  ta.setSelectionRange(p, p);
  ta.dispatchEvent(new Event("input"));
}

function buildSticker(t) {
  const grid = document.createElement("div");
  grid.className = "sticker-grid";
  for (const s of STICKERS) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = s;
    b.title = "Enviar sticker";
    b.onclick = () => { closeTray(); send({ t: "sticker", x: s }); };
    grid.append(b);
  }
  t.append(grid);
}

function buildLoc(t) {
  const note = document.createElement("p");
  note.className = "tray-note";
  note.textContent = "El navegador te pedirá permiso para usar tu ubicación…";
  t.append(note);

  if (!navigator.geolocation) {
    note.textContent = "Tu navegador no permite compartir la ubicación.";
    return;
  }
  navigator.geolocation.getCurrentPosition(pos => {
    if (trayKind !== "loc") return;
    const lat = Number(pos.coords.latitude.toFixed(6));
    const lng = Number(pos.coords.longitude.toFixed(6));
    t.replaceChildren(locCard(lat, lng));
  }, err => {
    if (trayKind !== "loc") return;
    note.textContent =
      err?.code === 1
        ? "Permiso de ubicación denegado. Actívalo en los ajustes del navegador para poder compartirla."
        : err?.code === 3
          ? "Se agotó el tiempo esperando tu ubicación. Inténtalo de nuevo."
          : "No se pudo determinar tu ubicación. Revisa tu conexión o tu señal GPS.";
  }, { enableHighAccuracy: true, timeout: 12000, maximumAge: 60000 });
}

function mapSrc(lat, lng, zoom) {
  return `https://maps.google.com/maps?q=${lat},${lng}&z=${zoom}&output=embed&hl=es`;
}

function locCard(lat, lng) {
  const card = document.createElement("div");
  card.className = "loc-card";

  const frame = document.createElement("iframe");
  frame.src = mapSrc(lat, lng, 15);
  frame.loading = "lazy";
  frame.title = "Vista previa de tu ubicación";
  frame.setAttribute("referrerpolicy", "no-referrer-when-downgrade");

  const meta = document.createElement("div");
  meta.className = "loc-meta";
  const strong = document.createElement("strong");
  strong.textContent = "Tu ubicación";
  const small = document.createElement("small");
  small.textContent = `${lat}, ${lng}`;
  meta.append(strong, small);

  const actions = document.createElement("div");
  actions.className = "loc-actions";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "link";
  cancel.textContent = "Cancelar";
  cancel.onclick = closeTray;
  const ok = document.createElement("button");
  ok.type = "button";
  ok.className = "primary sm";
  ok.textContent = "Enviar ubicación";
  ok.onclick = () => { closeTray(); send({ t: "loc", lat, lng }); };
  actions.append(cancel, ok);

  card.append(frame, meta, actions);
  return card;
}

/* ── Utilidades visuales ────────────────────────────────────────────── */

let toastTimer;
function toast(msg, ms = 3000) {
  const el = $("toast");
  el.textContent = msg;
  el.hidden = false;
  el.classList.remove("show");
  void el.offsetWidth;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; el.classList.remove("show"); }, ms);
}

function clearToast() {
  clearTimeout(toastTimer);
  const el = $("toast");
  el.hidden = true;
  el.classList.remove("show");
}

function openLightbox(src) {
  $("lightboxImg").src = src;
  $("lightbox").hidden = false;
}
function closeLightbox() {
  $("lightbox").hidden = true;
  $("lightboxImg").removeAttribute("src");
}
$("closeLightbox").onclick = closeLightbox;
$("lightbox").onclick = e => { if (e.target === $("lightbox")) closeLightbox(); };

$("search").addEventListener("input", renderUsers);
$("logout").onclick = logout;
$("back").onclick = () => {
  if (recorder) cancelRecording();
  closeTray();
  $("app").classList.remove("open");
  peer = null;
  $("chat").hidden = true;
  $("empty").hidden = false;
  renderUsers();
};

const saved = sessionStorage.getItem("session");
if (saved) start(JSON.parse(saved)).catch(logout);
