import os
import time
import secrets
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory, render_template_string

app = Flask(__name__)

# ============ Config ============
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

SPECIAL_PROF_PASSWORD = "Xz2!3prof"

# ============ Stockage en mémoire ============
# users: {class_code: {username: {username, password_hash, is_prof, created_at}}}
# messages: {class_code: [ {id, author, text, attachments:[{name,url,type}], timestamp} ]}
users = {}
messages = {}

# ============ Helpers ============
def now_ts():
    return int(time.time() * 1000)

def hash_pw(s: str) -> str:
    # Hash simple non sécurisé (pour démo); remplace plus tard par bcrypt/werkzeug.security
    h = 0
    for ch in s:
        h = (h << 5) - h + ord(ch)
        h &= 0xFFFFFFFF
    return str(h)

def sanitize_class(code: str) -> str:
    return (code or "").strip().replace(" ", "-").upper()

def sanitize_user(u: str) -> str:
    return (u or "").strip()

def ensure_class(code: str):
    if code not in users:
        users[code] = {}
    if code not in messages:
        messages[code] = []

def find_user(class_code: str, username: str):
    return users.get(class_code, {}).get(username)

def is_authorized_delete(class_code: str, username: str, msg_author: str):
    u = find_user(class_code, username)
    return bool(u and (u["is_prof"] or username == msg_author))

# ============ Routes fichiers ============
@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=False)

# ============ Auth ============
@app.post("/signup")
def signup():
    class_code = sanitize_class(request.form.get("class_code", ""))
    username = sanitize_user(request.form.get("username", ""))
    password = request.form.get("password", "")

    if not class_code or not username or not password:
        return jsonify({"error": "class_code, username, password requis"}), 400

    ensure_class(class_code)

    if username in users[class_code]:
        return jsonify({"error": "Nom déjà pris dans cette classe"}), 400

    is_prof = (password == SPECIAL_PROF_PASSWORD)
    users[class_code][username] = {
        "username": username,
        "password_hash": hash_pw(password),
        "is_prof": is_prof,
        "created_at": now_ts()
    }
    return jsonify({"status": "ok", "is_prof": is_prof})

@app.post("/login")
def login():
    class_code = sanitize_class(request.form.get("class_code", ""))
    username = sanitize_user(request.form.get("username", ""))
    password = request.form.get("password", "")

    u = find_user(class_code, username)
    if not u or u["password_hash"] != hash_pw(password):
        return jsonify({"error": "Identifiants invalides"}), 401
    return jsonify({"status": "ok", "is_prof": u["is_prof"]})

# ============ Membres ============
@app.get("/users/<class_code>")
def list_users(class_code):
    class_code = sanitize_class(class_code)
    ensure_class(class_code)
    cls = users[class_code]
    # transforme en liste
    return jsonify(list(cls.values()))

@app.delete("/users/<class_code>/<username>")
def kick_user(class_code, username):
    class_code = sanitize_class(class_code)
    username = sanitize_user(username)
    ensure_class(class_code)

    # Vérification basique: requiert param "by" = auteur de l'action
    by = sanitize_user(request.args.get("by", ""))
    actor = find_user(class_code, by)
    if not actor or not actor["is_prof"]:
        return jsonify({"error": "Non autorisé"}), 403

    if username in users[class_code]:
        del users[class_code][username]
        # supprimer ses messages
        messages[class_code] = [m for m in messages[class_code] if m["author"] != username]
        return jsonify({"status": "user removed"})
    return jsonify({"error": "Utilisateur introuvable"}), 404

# ============ Messages ============
@app.get("/messages/<class_code>")
def get_messages(class_code):
    class_code = sanitize_class(class_code)
    ensure_class(class_code)
    # tri par timestamp croissant
    return jsonify(sorted(messages[class_code], key=lambda m: m["timestamp"]))

@app.post("/messages/<class_code>")
def post_message(class_code):
    class_code = sanitize_class(class_code)
    ensure_class(class_code)

    author = sanitize_user(request.form.get("author", ""))
    text = request.form.get("text", "").strip()
    if not author or (not text and "files" not in request.files):
        return jsonify({"error": "author requis et (text ou fichiers)"}), 400

    if not find_user(class_code, author):
        return jsonify({"error": "Auteur non inscrit dans cette classe"}), 400

    msg_id = secrets.token_hex(8)
    new_msg = {
        "id": msg_id,
        "author": author,
        "text": text,
        "timestamp": now_ts(),
        "attachments": []
    }

    # Pièces jointes
    files = request.files.getlist("files")
    for f in files:
        # nom de fichier safe et unique
        ext = ""
        try:
            base, ext = os.path.splitext(f.filename)
        except:
            pass
        safe_name = secrets.token_hex(10) + (ext or "")
        save_path = os.path.join(UPLOAD_DIR, safe_name)
        f.save(save_path)
        mime = f.mimetype or "application/octet-stream"
        new_msg["attachments"].append({
            "name": f.filename or safe_name,
            "url": f"/uploads/{safe_name}",
            "type": mime
        })

    messages[class_code].append(new_msg)
    return jsonify(new_msg)

@app.delete("/messages/<class_code>/<msg_id>")
def delete_message(class_code, msg_id):
    class_code = sanitize_class(class_code)
    ensure_class(class_code)

    by = sanitize_user(request.args.get("by", ""))  # auteur de l'action
    if not by:
        return jsonify({"error": "Paramètre 'by' requis"}), 400

    # retrouver le message
    idx = None
    target = None
    for i, m in enumerate(messages[class_code]):
        if m["id"] == msg_id:
            idx = i
            target = m
            break
    if idx is None:
        return jsonify({"error": "Message introuvable"}), 404

    if not is_authorized_delete(class_code, by, target["author"]):
        return jsonify({"error": "Non autorisé"}), 403

    # supprimer fichiers associés
    for att in target.get("attachments", []):
        try:
            filename = att["url"].split("/")[-1]
            path = os.path.join(UPLOAD_DIR, filename)
            if os.path.exists(path):
                os.remove(path)
        except:
            pass

    messages[class_code].pop(idx)
    return jsonify({"status": "deleted"})

# ============ Page front unique ============
# Le HTML/JS ci-dessous reprend l’esprit de ton pièce jointe:
# - Écran auth arrondi
# - Sidebar (membres, rôle, classe)
# - Bulles messages in/out
# - Envoi pièces jointes
# - Suppression/kick (prof)
# - Notifications navigateur
# Tu peux remplacer ce template par ton HTML exact si tu le souhaites.

HTML = r"""
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Réseau de classe — Prof & élèves</title>
<style>
:root {
  --green: #075e54;
  --teal: #128c7e;
  --light: #dcf8c6;
  --bg: #f5f5f5;
  --text: #222;
  --muted: #777;
  --bubble-in: #fff;
  --bubble-out: #dcf8c6;
  --link: #1a73e8;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: #111; color: var(--text);
  font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  display: grid; place-items: center; min-height: 100vh;
}
.app {
  width: 100%; max-width: 1100px; height: 92vh; background: #222; border-radius: 12px; overflow: hidden;
  box-shadow: 0 10px 28px rgba(0,0,0,0.35); display: grid; grid-template-columns: 320px 1fr;
}
.sidebar { background: #2a2f32; border-right: 1px solid #1f2326; display: grid; grid-template-rows: auto auto 1fr auto auto; }
.profile {
  background: var(--green); color: #fff; padding: 16px; display: flex; align-items: center; gap: 12px;
}
.avatar { width: 38px; height: 38px; border-radius: 50%; background: #eee; color: #333; font-weight: 700; display: grid; place-items: center; }
.profile .info .name { font-weight: 600; }
.profile .info .role { font-size: 12px; opacity: 0.9; }
.class-box { padding: 12px 16px; color: #ddd; border-bottom: 1px solid #1f2326; }
.class-box .label { font-size: 12px; color: #aaa; }
.participants { overflow: auto; }
.participants h4 { color: #bbb; margin: 8px 16px; font-size: 13px; font-weight: 700; text-transform: uppercase; }
.user-item { padding: 10px 16px; display: flex; align-items: center; gap: 10px; color: #ddd; }
.user-item .avatar { background: #cbd5e1; color: #1f2937; }
.user-item .role { font-size: 11px; color: #ccc; margin-left: auto; }
.user-item .kick-btn {
  background:#a11; color:#fff; border:none; border-radius:6px; padding:4px 8px; cursor:pointer; font-size:12px; margin-left:8px;
}
.notify, .logout { padding: 12px 16px; border-top: 1px solid #1f2326; display: flex; gap: 8px; align-items: center; color: #ccc; }
.notify input { margin-right: 8px; }
.logout .btn { flex: 1; background: #394046; color: #eee; border: none; padding: 10px; border-radius: 8px; font-weight: 600; cursor: pointer; }
.logout .btn.primary { background: var(--teal); }
.chat { background: var(--bg); display: grid; grid-template-rows: auto 1fr auto; }
.chat-header { background: var(--green); color: #fff; padding: 12px 16px; display: flex; align-items: center; gap: 12px; }
.chat-header .group-avatar { width: 40px; height: 40px; border-radius: 50%; background: #eee; color: #333; font-weight: 700; display: grid; place-items: center; }
.chat-header .meta .group { font-weight: 700; }
.chat-header .meta .detail { font-size: 12px; opacity: 0.9; }
.messages { padding: 20px; overflow: auto; }
.msg {
  max-width: 68%; padding: 8px 10px; border-radius: 8px; margin: 6px 0; position: relative; color: #111;
  box-shadow: 0 1px 1px rgba(0,0,0,0.15);
}
.msg.in { background: var(--bubble-in); margin-right: auto; }
.msg.out { background: var(--bubble-out); margin-left: auto; }
.msg .author { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.msg .text { font-size: 15px; white-space: pre-wrap; overflow-wrap: anywhere; }
.msg .text a { color: var(--link); text-decoration: underline; }
.msg .file {
  margin-top: 6px; padding: 8px; border: 1px dashed rgba(0,0,0,0.2); border-radius: 8px; background: rgba(255,255,255,0.85);
  display: flex; align-items: center; gap: 10px; font-size: 14px;
}
.msg .file .name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 60%; }
.msg .file .actions a { color: var(--teal); text-decoration: none; font-weight: 600; }
.msg .photo { margin-top: 6px; border-radius: 8px; overflow: hidden; border: 1px solid rgba(0,0,0,0.1); }
.msg .photo img { display: block; max-width: 100%; height: auto; }
.msg .toolbar { display:flex; gap:8px; align-items:center; margin-top:6px; font-size:12px; color:#666; }
.msg .toolbar .btn {
  background:#eee; border:1px solid #ddd; color:#333; border-radius:6px; padding:4px 8px; cursor:pointer; font-size:12px;
}
.timestamp { font-size: 11px; color: var(--muted); margin-top: 4px; text-align: right; }
.composer { background: #f0f0f0; padding: 10px; display: grid; grid-template-columns: auto 1fr auto; gap: 10px; align-items: center; border-top: 1px solid #ddd; }
.composer input[type="file"] { display: none; }
.input { width: 100%; padding: 12px; border-radius: 10px; border: 1px solid #ccc; font-size: 15px; }
.btn { background: #fff; border: 1px solid #ccc; color: #222; padding: 10px 12px; border-radius: 10px; cursor: pointer; font-weight: 600; }
.btn.primary { background: var(--teal); color: #fff; border-color: transparent; }
.auth {
  width: 100%; max-width: 460px; background: #1f2326; color: #eee; border-radius: 12px; padding: 22px;
  box-shadow: 0 10px 28px rgba(0,0,0,0.35);
}
.auth h2 { margin: 0 0 8px; }
.auth p { color: #bbb; margin-top: 0; }
.field { margin: 10px 0; }
.field label { display: block; font-size: 13px; color: #ccc; margin-bottom: 6px; }
.field input { width: 100%; padding: 10px; border-radius: 8px; border: 1px solid #3a4147; background: #2a2f32; color: #eee; }
.auth .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.auth .actions { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
.auth .note { font-size: 12px; color: #aaa; margin-top: 8px; }
.auth .hint { font-size: 12px; color: #aaa; margin-top: 8px; }
.hidden { display:none !important; }
</style>
</head>
<body>

<!-- Auth -->
<div id="auth" class="auth">
  <h2>Réseau de classe</h2>
  <p>Inscris-toi (élève ou professeur).</p>
  <div class="field">
    <label>Code de classe (ex: MARCQ-5E)</label>
    <input type="text" id="classCode" placeholder="MARCQ-5E" />
  </div>
  <div class="row">
    <div class="field">
      <label>Nom d'utilisateur</label>
      <input type="text" id="username" placeholder="prenom.nom" />
    </div>
    <div class="field">
      <label>Mot de passe</label>
      <input type="password" id="password" placeholder="••••••••" />
    </div>
  </div>
  <div class="actions">
    <button class="btn" id="signupBtn">Créer un compte</button>
    <button class="btn primary" id="loginBtn">Se connecter</button>
  </div>
  <div class="hint">Prof: utilise le mot de passe spécial pour t’inscrire.</div>
  <div class="note">Démo locale: données en mémoire (non sécurisé).</div>
</div>

<!-- App -->
<div id="app" class="app hidden">
  <aside class="sidebar">
    <div class="profile">
      <div class="avatar" id="meAvatar">ME</div>
      <div class="info">
        <div class="name" id="meName">Moi</div>
        <div class="role" id="meRole">Élève</div>
      </div>
    </div>
    <div class="class-box">
      <div class="label">Classe</div>
      <div id="classLabel">MARCQ-5E (Groupe)</div>
    </div>
    <div class="participants">
      <h4>Membres</h4>
      <div id="membersList"></div>
    </div>
    <div class="notify">
      <input type="checkbox" id="enableNotifications" />
      <label for="enableNotifications">Activer les notifications</label>
    </div>
    <div class="logout">
      <button id="switchClassBtn" class="btn">Changer de classe</button>
      <button id="logoutBtn" class="btn primary">Se déconnecter</button>
    </div>
  </aside>

  <main class="chat">
    <div class="chat-header">
      <div class="group-avatar" id="groupAvatar">GR</div>
      <div class="meta">
        <div class="group" id="groupName">Groupe de classe</div>
        <div class="detail" id="groupDetail">Tous les messages apparaissent pour ce code de classe</div>
      </div>
    </div>
    <div class="messages" id="messages"></div>
    <div class="composer">
      <label for="fileInput" class="btn">📎 Pièces jointes</label>
      <input type="file" id="fileInput" multiple
        accept=".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.doc,.docx,.ppt,.pptx,.xls,.xlsx,.svg,.zip,.rar,.7z,.mp4,.mov,.webm,.mp3,.wav" />
      <input type="text" id="messageInput" class="input" placeholder="Écrire un message…" />
      <button id="sendBtn" class="btn primary">Envoyer</button>
    </div>
  </main>
</div>

<script>
const API = location.origin;

function initials(str){
  const parts = (str||'').trim().split(/[\s._-]+/).filter(Boolean);
  const letters = parts.slice(0,2).map(p => (p[0]||'').toUpperCase());
  return letters.join('') || '??';
}
function escapeHTML(str){ return (str||'').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s])); }
function linkify(str){
  const urlRegex = /(https?:\/\/[^\s]+)/g;
  return str.replace(urlRegex, url => `<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>`);
}

const authEl = document.getElementById('auth');
const appEl = document.getElementById('app');
const classCodeEl = document.getElementById('classCode');
const usernameEl = document.getElementById('username');
const passwordEl = document.getElementById('password');
const signupBtn = document.getElementById('signupBtn');
const loginBtn = document.getElementById('loginBtn');
const meAvatarEl = document.getElementById('meAvatar');
const meNameEl = document.getElementById('meName');
const meRoleEl = document.getElementById('meRole');
const classLabelEl= document.getElementById('classLabel');
const groupAvatarEl = document.getElementById('groupAvatar');
const groupNameEl = document.getElementById('groupName');
const groupDetailEl = document.getElementById('groupDetail');
const membersListEl = document.getElementById('membersList');
const messagesEl = document.getElementById('messages');
const messageInput = document.getElementById('messageInput');
const fileInput = document.getElementById('fileInput');
const sendBtn = document.getElementById('sendBtn');
const notifyToggle = document.getElementById('enableNotifications');
const switchClassBtn = document.getElementById('switchClassBtn');
const logoutBtn = document.getElementById('logoutBtn');

let session = null; // {username, classCode, isProf}

function showAuth(){ authEl.classList.remove('hidden'); appEl.classList.add('hidden'); }
function showApp(){ authEl.classList.add('hidden'); appEl.classList.remove('hidden'); }

async function apiSignup(classCode, username, password){
  const fd = new FormData();
  fd.append('class_code', classCode);
  fd.append('username', username);
  fd.append('password', password);
  const res = await fetch(`${API}/signup`, { method:'POST', body:fd });
  if(!res.ok) throw new Error(await res.text());
  return res.json();
}
async function apiLogin(classCode, username, password){
  const fd = new FormData();
  fd.append('class_code', classCode);
  fd.append('username', username);
  fd.append('password', password);
  const res = await fetch(`${API}/login`, { method:'POST', body:fd });
  if(!res.ok) throw new Error(await res.text());
  return res.json();
}
async function apiUsers(classCode){
  const res = await fetch(`${API}/users/${encodeURIComponent(classCode)}`);
  if(!res.ok) throw new Error(await res.text());
  return res.json();
}
async function apiKick(classCode, targetUser, by){
  const res = await fetch(`${API}/users/${encodeURIComponent(classCode)}/${encodeURIComponent(targetUser)}?by=${encodeURIComponent(by)}`, { method:'DELETE' });
  return res;
}
async function apiListMessages(classCode){
  const res = await fetch(`${API}/messages/${encodeURIComponent(classCode)}`);
  if(!res.ok) throw new Error(await res.text());
  return res.json();
}
async function apiPostMessage(classCode, author, text, files){
  const fd = new FormData();
  fd.append('author', author);
  fd.append('text', text);
  (files||[]).forEach(f => fd.append('files', f));
  const res = await fetch(`${API}/messages/${encodeURIComponent(classCode)}`, { method:'POST', body:fd });
  if(!res.ok) throw new Error(await res.text());
  return res.json();
}
async function apiDeleteMessage(classCode, id, by){
  const res = await fetch(`${API}/messages/${encodeURIComponent(classCode)}/${encodeURIComponent(id)}?by=${encodeURIComponent(by)}`, { method:'DELETE' });
  return res;
}

function bootApp(){
  showApp();
  const { username, classCode, isProf } = session;
  meNameEl.textContent = username;
  meAvatarEl.textContent = initials(username);
  meRoleEl.textContent = isProf ? 'Professeur' : 'Élève';
  classLabelEl.textContent = `${classCode} (Groupe)`;
  groupNameEl.textContent = `Groupe ${classCode}`;
  groupDetailEl.textContent = `Tous les messages visibles par les membres de ${classCode}`;
  groupAvatarEl.textContent = initials(classCode);

  refreshMembers();
  refreshMessages();

  notifyToggle.onchange = async () => {
    const enabled = notifyToggle.checked;
    if(!enabled) return;
    if (Notification.permission === 'granted') return;
    try {
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') {
        notifyToggle.checked = false;
        alert('Notifications refusées par le navigateur.');
      }
    } catch {
      notifyToggle.checked = false;
    }
  };

  sendBtn.onclick = async () => {
    const text = messageInput.value.trim();
    const files = Array.from(fileInput.files || []);
    if(!text && files.length === 0){ alert('Message ou pièce jointe requis.'); return; }
    await apiPostMessage(classCode, username, text, files);
    messageInput.value = ''; fileInput.value = '';
    refreshMessages(true);
  };

  messageInput.onkeydown = async (e) => {
    if(e.key === 'Enter' && !e.shiftKey){ e.preventDefault(); sendBtn.click(); }
  };

  switchClassBtn.onclick = async () => {
    const newCode = prompt('Entrer un nouveau code de classe:');
    if(!newCode) return;
    session.classCode = sanitizeClass(newCode);
    // pas d’inscription automatique; juste bascule d’affichage
    bootApp();
  };
  logoutBtn.onclick = () => { session = null; showAuth(); };
}

async function refreshMembers(){
  const list = await apiUsers(session.classCode);
  const isProf = session.isProf;
  if(list.length === 0){
    membersListEl.innerHTML = `<div class="user-item" style="color:#999">Aucun membre pour ${escapeHTML(session.classCode)}.</div>`;
    return;
  }
  membersListEl.innerHTML = list.map(u => {
    const roleLabel = u.is_prof ? 'Prof' : 'Élève';
    const kickBtn = isProf && !u.is_prof ? `<button class="kick-btn" data-user="${escapeHTML(u.username)}">Supprimer</button>` : '';
    return `
      <div class="user-item">
        <div class="avatar">${initials(u.username)}</div>
        <div>${escapeHTML(u.username)}</div>
        <div class="role">${roleLabel}</div>
        ${kickBtn}
      </div>
    `;
  }).join('');

  if(isProf){
    membersListEl.querySelectorAll('.kick-btn').forEach(btn => {
      btn.onclick = async () => {
        const target = btn.getAttribute('data-user');
        if(!confirm(`Supprimer le membre "${target}" de la classe ?`)) return;
        const res = await apiKick(session.classCode, target, session.username);
        if(res.ok) refreshMembers();
      };
    });
  }
}

function renderAttachment(att){
  const { name, type, url } = att;
  const isImage = /^image\//.test(type || "");
  const safeName = escapeHTML(name || 'fichier');
  if(isImage){
    return `
      <div class="photo"><img src="${url}" alt="${safeName}" /></div>
      <div class="file">
        <div>🖼️</div>
        <div class="name">${safeName}</div>
        <div class="actions"><a href="${url}" download="${safeName}">Télécharger</a></div>
        <div style="margin-left:auto; color:#666; font-size:12px;">IMAGE</div>
      </div>
    `;
  } else {
    const ext = (safeName.split('.').pop() || '').toUpperCase();
    return `
      <div class="file">
        <div>📄</div><div class="name">${safeName}</div>
        <div class="actions"><a href="${url}" download="${safeName}">Télécharger</a></div>
        <div style="margin-left:auto; color:#666; font-size:12px;">${ext}</div>
      </div>
    `;
  }
}

function bubble(msg){
  const meName = session.username;
  const isProf = session.isProf;
  const side = msg.author === meName ? 'out' : 'in';
  const authorLine = msg.author === meName ? 'Moi' : escapeHTML(msg.author);
  const textHTML = msg.text ? `<div class="text">${linkify(escapeHTML(msg.text))}</div>` : '';
  const attachmentsHTML = (msg.attachments || []).map(renderAttachment).join('');
  const canDelete = isProf || msg.author === meName;
  const ts = new Date(msg.timestamp || Date.now()).toLocaleString([], { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
  const toolbar = canDelete ? `
    <div class="toolbar">
      <button class="btn" data-action="delete" data-id="${msg.id}">Supprimer</button>
    </div>
  ` : '';
  return `
    <div class="msg ${side}">
      <div class="author">${authorLine}</div>
      ${textHTML}
      ${attachmentsHTML}
      ${toolbar}
      <div class="timestamp">${ts}</div>
    </div>
  `;
}

async function refreshMessages(scroll=false){
  const list = await apiListMessages(session.classCode);
  messagesEl.innerHTML = list.map(bubble).join('');
  messagesEl.scrollTop = messagesEl.scrollHeight;

  messagesEl.onclick = async (e) => {
    const btn = e.target.closest('button[data-action="delete"]');
    if(!btn) return;
    const id = btn.getAttribute('data-id');
    if(!confirm('Supprimer ce message du groupe ?')) return;
    const res = await apiDeleteMessage(session.classCode, id, session.username);
    if(res.ok) refreshMessages(true);
  };

  // Notifications (simple): notif sur dernier message si auteur != moi
  const last = list[list.length-1];
  if(last && notifyToggle.checked && last.author !== session.username){
    const firstImg = (last.attachments||[]).find(a => /^image\//.test(a.type||""));
    try {
      new Notification(`Groupe ${session.classCode} — ${last.author}`, {
        body: (last.text||'Nouveau message'),
        icon: firstImg?.url
      });
    } catch {}
  }
}

// Auth flow
signupBtn.onclick = async () => {
  const classCode = sanitizeClass(classCodeEl.value);
  const username = sanitizeUser(usernameEl.value);
  const password = passwordEl.value;
  if(!classCode || !username || !password){ alert('Renseigne code de classe, nom et mot de passe.'); return; }
  try{
    const data = await apiSignup(classCode, username, password);
    session = { username, classCode, isProf: !!data.is_prof };
    bootApp();
  }catch(err){ alert('Inscription impossible: '+(err.message||err)); }
};
loginBtn.onclick = async () => {
  const classCode = sanitizeClass(classCodeEl.value);
  const username = sanitizeUser(usernameEl.value);
  const password = passwordEl.value;
  if(!classCode || !username || !password){ alert('Renseigne code de classe, nom et mot de passe.'); return; }
  try{
    const data = await apiLogin(classCode, username, password);
    session = { username, classCode, isProf: !!data.is_prof };
    bootApp();
  }catch(err){ alert('Connexion impossible: '+(err.message||err)); }
};

function sanitizeClass(str){ return (str||'').trim().replace(/\s+/g,'-').toUpperCase(); }
function sanitizeUser(str){ return (str||'').trim(); }

// Auto
classCodeEl.value = "MARCQ-5E";
</script>
</body>
</html>
"""

@app.get("/")
def home():
    return render_template_string(HTML)

# ============ Entrée ============
if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))  # Render fournit PORT
    app.run(host="0.0.0.0", port=port)
<<<<<<< HEAD
=======

>>>>>>> 37644f7d112224de1961f265be496da02f0b2d74

